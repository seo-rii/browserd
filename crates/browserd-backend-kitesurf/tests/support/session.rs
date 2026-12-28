use std::path::Path;

use browserd_backend_kitesurf::{KitesurfPage, ObservationError, SessionDomCommand};
use serde_json::{Value, json};
use url::Url;

fn named(snapshot: &Value, name: &str) -> u64 {
    snapshot["nodes"]
        .as_array()
        .expect("snapshot nodes")
        .iter()
        .find(|node| node["name"] == name)
        .and_then(|node| node["nodeId"].as_u64())
        .filter(|id| *id > 0)
        .expect("named node reference")
}

fn attribute(node: u64, name: &str) -> Value {
    json!({"nodeId":node,"field":"attribute","name":name})
}

/// The packaged host grants one connection per launch. Keep this whole
/// sequence on that connection, including both recoverable error paths.
#[tokio::test]
#[ignore = "run with services/kitesurf-host/test/live-runtime.mjs and a packaged Kitesurf runtime"]
async fn live_session_actions_and_read_recovery() {
    let socket = std::env::var_os("BROWSERD_KITESURF_TEST_SOCKET").expect("host socket");
    let ticket = std::env::var("BROWSERD_KITESURF_TEST_TICKET").expect("one-use ticket");
    let url = std::env::var("BROWSERD_KITESURF_TEST_URL").expect("form URL");
    let form = Url::parse(&url).expect("fixture URL");
    let mut page = KitesurfPage::open_session(Path::new(&socket), &ticket)
        .await
        .expect("claim session");
    let blank = page.inspect_session().await.expect("initial pin");
    page.navigate_session(&blank, Some((form.as_str(), "load")))
        .await
        .expect("open form");
    let original = page.inspect_session().await.expect("form pin");
    assert_eq!(original.url.as_deref(), Some(form.as_str()));
    let snapshot = page
        .document_command(&original, SessionDomCommand::Snapshot, json!({}))
        .await
        .expect("form snapshot");
    let email = named(&snapshot, "Email");
    let save = named(&snapshot, "Save");

    // A 204 retires the navigation token but leaves the original DOM in place.
    let empty = form.join("/empty").expect("204 fixture");
    assert!(matches!(
        page.navigate_session(&original, Some((empty.as_str(), "load")))
            .await,
        Err(ObservationError::Rejected)
    ));
    assert!(matches!(
        page.document_command(&original, SessionDomCommand::Read, attribute(save, "id"))
            .await,
        Err(ObservationError::Rejected)
    ));
    let current = page.inspect_session().await.expect("renewed form pin");
    assert!(current.token != original.token);
    assert_eq!(current.epoch, original.epoch);
    assert_eq!(current.url, original.url);
    let value = "rust@example.test";
    for action in [
        json!({"nodeId":email,"action":"fill","value":value}),
        json!({"nodeId":save,"action":"click"}),
    ] {
        assert_eq!(
            page.document_command(&current, SessionDomCommand::Act, action)
                .await
                .expect("act on pre-navigation reference"),
            json!({"ok":true})
        );
    }
    assert_eq!(
        page.document_command(
            &current,
            SessionDomCommand::Read,
            attribute(save, "Data-Value")
        )
        .await
        .expect("click handler updated the attribute"),
        json!({"value":value})
    );

    let large = form.join("/large").expect("large attribute fixture");
    page.navigate_session(&current, Some((large.as_str(), "load")))
        .await
        .expect("commit next document");
    let next = page.inspect_session().await.expect("new document pin");
    assert_eq!(next.url.as_deref(), Some(large.as_str()));
    let snapshot = page
        .document_command(&next, SessionDomCommand::Snapshot, json!({}))
        .await
        .expect("large attribute snapshot");
    let button = named(&snapshot, "Large");
    // Lowercase reads use the host, mixed case resolves a renderer object.
    for name in ["data-value", "DATA-VALUE"] {
        assert!(matches!(
            page.document_command(&next, SessionDomCommand::Read, attribute(button, name))
                .await,
            Err(ObservationError::ReadTooLarge)
        ));
    }
    assert_eq!(
        page.document_command(&next, SessionDomCommand::Read, attribute(button, "id"))
            .await
            .expect("same node after oversized reads"),
        json!({"value":"large"})
    );
    page.close().await.expect("target removed");
}
