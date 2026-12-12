#![allow(clippy::unwrap_used)]
//! Parse the documented object literals after substituting live-session values.
use browserd_api::ActionSubmitRequest;
use browserd_core::{ArtifactId, PageId};

#[test]
fn sdk_file_secret_and_checkpoint_examples_are_valid_requests() {
    for (readme, call, names) in [
        (
            include_str!("../../../sdk/python/README.md"),
            "client.create_action(session_id, ",
            [
                "page_id",
                "session_incarnation",
                "input_node_ref",
                "artifact_id",
            ],
        ),
        (
            include_str!("../../../sdk/typescript/README.md"),
            "client.createAction(sessionId, ",
            ["pageId", "sessionIncarnation", "inputNodeRef", "artifactId"],
        ),
    ] {
        let mut kinds = Vec::new();
        for example in readme
            .split("Attach available artifacts")
            .nth(1)
            .unwrap()
            .split(call)
            .skip(1)
        {
            let source = example
                .split_once(')')
                .unwrap()
                .0
                .replace(
                    &format!(": {}", names[0]),
                    &format!(": \"{}\"", PageId::new()),
                )
                .replace(&format!(": {}", names[1]), ": 1")
                .replace(&format!(": {}", names[2]), ": \"node-1\"")
                .replace(
                    &format!("[{}]", names[3]),
                    &format!("[\"{}\"]", ArtifactId::new()),
                );
            let request: ActionSubmitRequest = serde_json::from_str(&source).unwrap();
            request.validate().unwrap();
            kinds.push(serde_json::to_value(request).unwrap()["action"]["type"].clone());
        }
        assert_eq!(kinds, ["set_files", "fill_secret", "checkpoint"]);
    }
}
