#![allow(clippy::expect_used)]

use std::io::Cursor;

use axum::{Router, response::Html, routing::get};
use browserd_backend_kitesurf::{KitesurfPage, ObservationError};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{WebSocketStream, accept_async, tungstenite::Message};
use url::Url;

#[path = "support/session.rs"]
mod session;

#[derive(Clone, Copy)]
enum LastReply {
    Empty,
    Cancelled,
    Detached,
    Disconnected,
    WrongSession,
    WrongErrorId,
}

async fn request(socket: &mut WebSocketStream<TcpStream>, expected: &str) -> Value {
    let raw = socket
        .next()
        .await
        .expect("request")
        .expect("message")
        .into_text()
        .expect("text");
    let request: Value = serde_json::from_str(&raw).expect("JSON command");
    assert_eq!(request["method"], expected);
    request
}

async fn send(socket: &mut WebSocketStream<TcpStream>, reply: Value) {
    socket
        .send(Message::text(reply.to_string()))
        .await
        .expect("reply");
}

async fn open_mock(listener: TcpListener) -> WebSocketStream<TcpStream> {
    let (stream, _) = listener.accept().await.expect("accept");
    let mut socket = accept_async(stream).await.expect("handshake");
    for (method, result) in [
        ("Browser.getVersion", json!({"revision":"@kitesurf"})),
        ("Target.createTarget", json!({"targetId":"page"})),
        ("Target.attachToTarget", json!({"sessionId":"flat"})),
        (
            "Page.navigate",
            json!({"frameId":"main","loaderId":"first"}),
        ),
    ] {
        let request = request(&mut socket, method).await;
        let mut reply = json!({"id":request["id"],"result":result});
        if method == "Page.navigate" {
            assert_eq!(request["sessionId"], "flat");
            reply["sessionId"] = json!("flat");
        } else {
            assert!(request.get("sessionId").is_none());
        }
        send(&mut socket, reply).await;
    }
    socket
}

#[tokio::test]
async fn oversized_snapshot_preserves_the_document_connection() {
    use browserd_backend_kitesurf::{
        ENGINE_REVISION, FixtureReadGuard, SESSION_PROFILE, SessionDomCommand,
    };
    let url = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let pin = json!({"token":"01234567-89ab-cdef-0123-456789abcdef","leaseId":"lease","instance":"instance",
        "generation":"1","engine":ENGINE_REVISION,"profile":SESSION_PROFILE,"url":url.as_str(),"epoch":1,"revision":2});
    let guard: FixtureReadGuard = serde_json::from_value(pin.clone()).expect("pin");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let mut socket = open_mock(listener).await;
        for (method, result) in [
            ("Kitesurf.snapshotBrowserdPage", json!({"tooLarge":true})),
            ("Kitesurf.inspectBrowserdPage", pin),
        ] {
            let req = request(&mut socket, method).await;
            assert_eq!(req["sessionId"], "flat");
            send(
                &mut socket,
                json!({"id":req["id"],"sessionId":"flat","result":result}),
            )
            .await;
        }
    });
    let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
        .await
        .expect("open");
    assert!(matches!(
        page.document_command(&guard, SessionDomCommand::Snapshot, json!({}))
            .await,
        Err(ObservationError::SnapshotTooLarge)
    ));
    assert!(page.inspect_session().await.expect("same connection") == guard);
    server.await.expect("server");
}

#[tokio::test]
async fn mixed_case_attributes_use_the_stamped_element_and_discard_stale_results() {
    use browserd_backend_kitesurf::{
        ENGINE_REVISION, FixtureReadGuard, SESSION_PROFILE, SessionDomCommand,
    };
    let url = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let pin = json!({"token":"01234567-89ab-cdef-0123-456789abcdef","leaseId":"lease","instance":"instance",
        "generation":"1","engine":ENGINE_REVISION,"profile":SESSION_PROFILE,"url":url.as_str(),"epoch":1,"revision":2});
    let guard: FixtureReadGuard = serde_json::from_value(pin.clone()).expect("pin");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("address");
    let cases = [
        (
            json!({"field":"attribute","name":"CLASS"}),
            json!({"value":"active"}),
            false,
        ),
        (
            json!({"field":"attribute","name":"viewBox"}),
            json!({"value":null}),
            false,
        ),
        (
            json!({"field":"attribute","name":"CLASS"}),
            json!({"tooLarge":true}),
            false,
        ),
        (
            json!({"field":"attribute","name":"viewBox"}),
            json!({"tooLarge":true}),
            true,
        ),
        (
            json!({"field":"attribute","name":"CLASS"}),
            json!({"value":"stale"}),
            true,
        ),
        (
            json!({"field":"text"}),
            json!({"text":"previous document"}),
            true,
        ),
        (
            json!({"field":"text"}),
            json!({"text":"current document"}),
            false,
        ),
    ];
    let replies = cases.clone();
    let server = tokio::spawn(async move {
        let mut socket = open_mock(listener).await;
        for (params, result, replaced) in replies {
            let mut after = pin.clone();
            if replaced {
                after["epoch"] = json!(2);
            }
            for (method, result) in [
                (
                    "Kitesurf.resolveBrowserdNode",
                    json!({"objectId":"ps:doc:42"}),
                ),
                (
                    "Runtime.callFunctionOn",
                    json!({"result":{"type":"object","value":result}}),
                ),
                ("Runtime.releaseObject", json!({})),
                ("Kitesurf.inspectBrowserdPage", after),
            ] {
                let req = request(&mut socket, method).await;
                assert_eq!(req["sessionId"], "flat");
                if method == "Runtime.callFunctionOn" {
                    assert_eq!(req["params"]["objectId"], "ps:doc:42");
                    assert_eq!(req["params"]["arguments"][0]["value"], params["field"]);
                    assert_eq!(req["params"]["arguments"][2]["value"], params["name"]);
                }
                send(
                    &mut socket,
                    json!({"id":req["id"],"sessionId":"flat","result":result}),
                )
                .await;
            }
        }
    });
    let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
        .await
        .expect("open");
    for (mut params, expected, replaced) in cases {
        params["nodeId"] = json!(42);
        let read = page
            .document_command(&guard, SessionDomCommand::Read, params)
            .await;
        if replaced {
            assert!(matches!(read, Err(ObservationError::Rejected)));
        } else if expected == json!({"tooLarge":true}) {
            assert!(matches!(read, Err(ObservationError::ReadTooLarge)));
        } else {
            assert_eq!(read.expect("read stamped node"), expected);
        }
    }
    server.await.expect("server");
}

async fn reply(socket: &mut WebSocketStream<TcpStream>, request: &Value, result: Value) {
    let mut envelope = json!({"id":request["id"],"result":result});
    if let Some(session) = request.get("sessionId") {
        envelope["sessionId"] = session.clone();
    }
    send(socket, envelope).await;
}

#[derive(Clone, Copy)]
enum AfterNodeAction {
    Inspect,
    Close,
    CancelDuringRelease,
    LoseEffectReply,
}

#[tokio::test]
async fn confirmed_node_actions_complete_before_handle_cleanup() {
    use browserd_backend_kitesurf::{
        ENGINE_REVISION, FixtureReadGuard, SESSION_PROFILE, SessionDomCommand,
    };
    use std::time::Duration;

    let url = Url::parse("https://fixture.browserd.test/edit").expect("URL");
    let pin = json!({"token":"01234567-89ab-cdef-0123-456789abcdef","leaseId":"lease","instance":"instance",
        "generation":"1","engine":ENGINE_REVISION,"profile":SESSION_PROFILE,"url":url.as_str(),"epoch":1,"revision":2});
    let guard: FixtureReadGuard = serde_json::from_value(pin.clone()).expect("pin");
    for (action, after) in [
        ("click", AfterNodeAction::Inspect),
        ("fill", AfterNodeAction::Close),
        ("click", AfterNodeAction::CancelDuringRelease),
        ("click", AfterNodeAction::LoseEffectReply),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let endpoint = listener.local_addr().expect("address");
        let (completed, completion) = tokio::sync::oneshot::channel();
        let (releasing, release_started) = tokio::sync::oneshot::channel();
        let document = pin.clone();
        let server = tokio::spawn(async move {
            let mut socket = open_mock(listener).await;
            let req = request(&mut socket, "Kitesurf.resolveBrowserdNode").await;
            reply(&mut socket, &req, json!({"objectId":"ps:doc:42"})).await;
            let req = request(&mut socket, "Runtime.callFunctionOn").await;
            assert_eq!(req["params"]["arguments"][0]["value"], action);
            if matches!(after, AfterNodeAction::LoseEffectReply) {
                return;
            }
            reply(
                &mut socket,
                &req,
                json!({"result":{"type":"object","value":{"ok":true}}}),
            )
            .await;
            match after {
                AfterNodeAction::Close => {
                    let req = request(&mut socket, "Target.closeTarget").await;
                    reply(&mut socket, &req, json!({"success":true})).await;
                    let req = request(&mut socket, "Target.getTargets").await;
                    reply(&mut socket, &req, json!({"targetInfos":[]})).await;
                }
                AfterNodeAction::Inspect | AfterNodeAction::CancelDuringRelease => {
                    let req = request(&mut socket, "Runtime.releaseObject").await;
                    assert_eq!(req["params"]["objectId"], "ps:doc:42");
                    // Withhold the cleanup reply until the client has published the effect.
                    completion.await.expect("action completed");
                    if matches!(after, AfterNodeAction::CancelDuringRelease) {
                        releasing.send(()).expect("release started");
                        assert!(!matches!(socket.next().await, Some(Ok(Message::Text(_)))));
                        return;
                    }
                    reply(&mut socket, &req, json!({})).await;
                    let req = request(&mut socket, "Kitesurf.inspectBrowserdPage").await;
                    reply(&mut socket, &req, document).await;
                }
                AfterNodeAction::LoseEffectReply => {}
            }
        });
        let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
            .await
            .expect("open");
        let params = json!({"action":action,"nodeId":42,"value":"updated"});
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            page.document_command(&guard, SessionDomCommand::Act, params),
        )
        .await
        .expect("action deadline");
        if matches!(after, AfterNodeAction::LoseEffectReply) {
            assert!(matches!(result, Err(ObservationError::Disconnected)));
        } else {
            assert_eq!(result.expect("confirmed result"), json!({"ok":true}));
        }
        match after {
            AfterNodeAction::Inspect => {
                completed.send(()).expect("signal confirmation");
                assert!(page.inspect_session().await.expect("same connection") == guard);
            }
            AfterNodeAction::Close => page.close().await.expect("confirmed target closure"),
            AfterNodeAction::CancelDuringRelease => {
                completed.send(()).expect("signal confirmation");
                let release_in_progress = tokio::select! {
                    seen = release_started => seen.is_ok(),
                    _ = page.inspect_session() => false,
                };
                assert!(release_in_progress);
                assert!(matches!(
                    page.inspect_session().await,
                    Err(ObservationError::Disconnected)
                ));
            }
            AfterNodeAction::LoseEffectReply => {
                assert!(matches!(
                    page.inspect_session().await,
                    Err(ObservationError::Disconnected)
                ));
            }
        }
        server.await.expect("server");
    }
}

#[tokio::test]
async fn session_capture_accepts_large_pngs_and_rejects_a_replaced_document() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use browserd_backend_kitesurf::{ENGINE_REVISION, FixtureReadGuard, SESSION_PROFILE};
    let (width, height) = (2048, 1024);
    let mut png = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_compression(png::Compression::NoCompression);
        let mut writer = encoder.write_header().expect("header");
        writer
            .write_image_data(&vec![42; (width * height * 3) as usize])
            .expect("image");
        writer.finish().expect("finish PNG");
    }
    assert!(png.len() as u64 <= browserd_features::MAX_SCREENSHOT_BYTES);
    let pin = json!({"token":"00000000-0000-0000-0000-000000000111","leaseId":"lease","instance":"instance",
        "generation":"1","engine":ENGINE_REVISION,"profile":SESSION_PROFILE,"url":"https://fixture.browserd.test/read",
        "viewportWidth":width,"viewportHeight":height,"epoch":1,"revision":2});
    let guard: FixtureReadGuard = serde_json::from_value(pin.clone()).expect("pin");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("address");
    let data = STANDARD.encode(&png);
    assert!(data.len() > 8 * 1024 * 1024);
    let server = tokio::spawn(async move {
        let mut socket = open_mock(listener).await;
        for changed in [false, true] {
            let mut after = pin.clone();
            if changed {
                after["epoch"] = json!(2);
            }
            for (method, result) in [
                ("Kitesurf.inspectBrowserdPage", pin.clone()),
                ("Page.captureScreenshot", json!({"data":data})),
                ("Kitesurf.inspectBrowserdPage", after),
            ] {
                let req = request(&mut socket, method).await;
                assert_eq!(req["sessionId"], "flat");
                if method == "Page.captureScreenshot" {
                    assert_eq!(req["params"]["browserdDocumentGeneration"], 0);
                }
                send(
                    &mut socket,
                    json!({"id":req["id"],"sessionId":"flat","result":result}),
                )
                .await;
            }
        }
    });
    let url = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
        .await
        .expect("open");
    assert_eq!(
        page.session_screenshot(&guard, None)
            .await
            .expect("unchanged document"),
        png
    );
    assert!(matches!(
        page.session_screenshot(&guard, None).await,
        Err(ObservationError::Rejected)
    ));
    server.await.expect("server");
}

#[tokio::test]
async fn full_page_capture_uses_the_settled_document_size_and_ignores_viewport_fallbacks() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use browserd_backend_kitesurf::{ENGINE_REVISION, FixtureReadGuard, SESSION_PROFILE};

    // The 16x16 viewport is black. Every row below it is white.
    fn page_png(height: u32) -> Vec<u8> {
        let mut pixels = vec![0; 16 * height as usize];
        pixels[16 * 16..].fill(255);
        let mut png = Vec::new();
        let mut encoder = png::Encoder::new(&mut png, 16, height);
        encoder.set_color(png::ColorType::Grayscale);
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(&pixels).expect("pixels");
        writer.finish().expect("finish");
        png
    }
    fn metrics(height: u32) -> Value {
        json!({"cssContentSize":{"x":0,"y":0,"width":16,"height":height},
               "browserdFullPageRasterLimits":{"maxWidth":4096,"maxHeight":16384,"maxPixels":16777216}})
    }

    let url = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let pin = json!({"token":"00000000-0000-0000-0000-000000000111","leaseId":"lease","instance":"instance",
        "generation":"1","engine":ENGINE_REVISION,"profile":SESSION_PROFILE,"url":url.as_str(),
        "viewportWidth":16,"viewportHeight":16,"epoch":7,"revision":2});
    let guard: FixtureReadGuard = serde_json::from_value(pin.clone()).expect("pin");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("address");

    let png = page_png(48);
    let full = json!({"data":STANDARD.encode(&png)});
    let fallback = json!({"data":STANDARD.encode(page_png(16))});
    let server = tokio::spawn(async move {
        let mut socket = open_mock(listener).await;
        let inspect = "Kitesurf.inspectBrowserdPage";
        let measure = "Page.getLayoutMetrics";
        let capture = "Page.captureScreenshot";
        let mut replacement = pin.clone();
        replacement["epoch"] = json!(8);
        // The document is 48px tall when rasterized, then grows to 64px before the next command.
        for (method, result) in [
            (inspect, pin.clone()),
            (measure, metrics(24)),
            (
                capture,
                json!({"data":full["data"],"browserdRasterSize":{"width":16,"height":48}}),
            ),
        ] {
            let req = request(&mut socket, method).await;
            send(
                &mut socket,
                json!({"id":req["id"],"sessionId":"flat","result":result}),
            )
            .await;
        }
        let raw = socket
            .next()
            .await
            .expect("post-capture command")
            .expect("message");
        let req: Value = serde_json::from_slice(&raw.into_data()).expect("command");
        if req["method"] == measure {
            send(
                &mut socket,
                json!({"id":req["id"],"sessionId":"flat","result":metrics(64)}),
            )
            .await;
            return;
        }
        assert_eq!(req["method"], inspect);
        send(
            &mut socket,
            json!({"id":req["id"],"sessionId":"flat","result":pin}),
        )
        .await;

        // Invalid raster metadata or bytes of the wrong geometry must still fail.
        for size in [
            json!({"width": 16,"height": 49}),
            json!({"width": 4097,"height": 1}),
            Value::Null,
        ] {
            for (method, result) in [
                (inspect, pin.clone()),
                (measure, metrics(24)),
                (
                    capture,
                    json!({"data":full["data"],"browserdRasterSize":size}),
                ),
            ] {
                let req = request(&mut socket, method).await;
                send(
                    &mut socket,
                    json!({"id":req["id"],"sessionId":"flat","result":result}),
                )
                .await;
            }
        }

        for (method, result) in [
            (inspect, pin.clone()),
            (
                measure,
                json!({"cssContentSize":{"x":0,"y":0,"width":16,"height":24}}),
            ),
            (inspect, pin.clone()),
            (measure, metrics(u32::MAX)),
            (inspect, pin.clone()),
            (measure, metrics(24)),
            (capture, full.clone()),
            (measure, metrics(48)),
            (inspect, pin.clone()),
            (inspect, pin.clone()),
            (measure, metrics(16)),
            (capture, fallback),
            (measure, metrics(48)),
            (inspect, pin),
            (measure, metrics(48)),
            (capture, full),
            (measure, metrics(48)),
            (inspect, replacement),
        ] {
            let req = request(&mut socket, method).await;
            assert_eq!(req["sessionId"], "flat");
            if method == capture {
                assert_eq!(req["params"]["captureBeyondViewport"], true);
                assert_eq!(req["params"]["browserdDocumentGeneration"], 6);
                assert!(req["params"].get("clip").is_none());
            }
            send(
                &mut socket,
                json!({"id":req["id"],"sessionId":"flat","result":result}),
            )
            .await;
        }
    });
    let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
        .await
        .expect("open");
    let raced = page
        .session_full_page_screenshot(&guard)
        .await
        .expect("image from the captured layout");
    assert_eq!(raced, (png.clone(), 16, 48));
    for _ in 0..3 {
        assert!(matches!(
            page.session_full_page_screenshot(&guard).await,
            Err(ObservationError::InvalidConfiguration | ObservationError::InvalidResult)
        ));
    }
    for reason in ["engine without raster limits", "oversized document"] {
        assert!(
            matches!(
                page.session_full_page_screenshot(&guard).await,
                Err(ObservationError::InvalidConfiguration)
            ),
            "{reason}"
        );
    }
    let result = page
        .session_full_page_screenshot(&guard)
        .await
        .expect("full document");
    assert_eq!(result, (png, 16, 48));
    assert!(matches!(
        page.session_full_page_screenshot(&guard).await,
        Err(ObservationError::InvalidResult)
    ));
    assert!(matches!(
        page.session_full_page_screenshot(&guard).await,
        Err(ObservationError::Rejected)
    ));
    server.await.expect("server");
}

#[tokio::test]
async fn jpeg_captures_use_requested_quality_geometry_and_document() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use browserd_backend_kitesurf::{ENGINE_REVISION, FixtureReadGuard, SESSION_PROFILE};
    use browserd_features::{ScreenshotClip, ScreenshotFormat, ScreenshotOptions};

    // Produced by the pinned Kitesurf encode_jpeg_rgba using a 16x32 RGBA gradient.
    let jpeg = include_bytes!("fixtures/screenshot-16x32.jpg").as_slice();
    let url = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let pin = json!({"token":"00000000-0000-0000-0000-000000000111","leaseId":"lease","instance":"instance",
        "generation":"1","engine":ENGINE_REVISION,"profile":SESSION_PROFILE,"url":url.as_str(),
        "viewportWidth":16,"viewportHeight":32,"epoch":7,"revision":2});
    let guard: FixtureReadGuard = serde_json::from_value(pin.clone()).expect("pin");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("address");
    let full_metrics = json!({"cssContentSize":{"x":0,"y":0,"width":16,"height":32},
        "browserdFullPageRasterLimits":{"maxWidth":4096,"maxHeight":16384,"maxPixels":16777216}});
    let visible = ScreenshotOptions {
        format: ScreenshotFormat::Jpeg,
        ..Default::default()
    };
    let clip = ScreenshotClip {
        x: 2,
        y: 3,
        width: 16,
        height: 32,
    };
    let clipped = ScreenshotOptions {
        quality: Some(0),
        clip: Some(clip),
        ..visible.clone()
    };
    let full = ScreenshotOptions {
        quality: Some(100),
        full_page: true,
        ..visible.clone()
    };

    let cases = [
        (visible.clone(), 16, 32, None),
        (clipped, 32, 48, Some(1)),
        (full, 16, 16, Some(100)),
        (
            ScreenshotOptions {
                quality: Some(37),
                ..visible.clone()
            },
            16,
            32,
            Some(37),
        ),
    ];
    let expected = cases.clone();
    let server =
        tokio::spawn(async move {
            let mut socket = open_mock(listener).await;
            let inspect = "Kitesurf.inspectBrowserdPage";
            let measure = "Page.getLayoutMetrics";
            let capture = "Page.captureScreenshot";
            let data = json!({"data": STANDARD.encode(jpeg)});
            for (options, width, height, engine_quality) in expected {
                let mut view = pin.clone();
                view["viewportWidth"] = json!(width);
                view["viewportHeight"] = json!(height);
                let mut commands = vec![(inspect, &view)];
                if options.full_page {
                    commands.push((measure, &full_metrics));
                }
                commands.push((capture, &data));
                if options.full_page {
                    commands.push((measure, &full_metrics));
                }
                commands.push((inspect, &view));
                for (method, result) in commands {
                    let req = request(&mut socket, method).await;
                    assert_eq!(req["sessionId"], "flat");
                    if method == capture {
                        let params = &req["params"];
                        assert_eq!(params["format"], "jpeg");
                        assert_eq!(params["captureBeyondViewport"], options.full_page);
                        assert_eq!(params["browserdDocumentGeneration"], 6);
                        assert_eq!(
                            params.get("quality").cloned(),
                            engine_quality.map(|q| json!(q))
                        );
                        assert_eq!(params.get("clip").cloned(), options.clip.map(|c|
                        json!({"x":c.x,"y":c.y,"width":c.width,"height":c.height,"scale":1})));
                    }
                    send(
                        &mut socket,
                        json!({"id":req["id"],"sessionId":"flat","result":result}),
                    )
                    .await;
                }
            }
            // Reject an incomplete scan, appended bytes, another encoding and incorrect dimensions.
            for (data, height) in [
                (jpeg[..jpeg.len() - 4].to_vec(), 32),
                ([jpeg, &[0]].concat(), 32),
                (vec![0x89, b'P', b'N', b'G'], 32),
                (jpeg.to_vec(), 33),
            ] {
                let mut invalid_view = pin.clone();
                invalid_view["viewportHeight"] = json!(height);
                for (method, result) in [
                    (inspect, invalid_view),
                    (capture, json!({"data":STANDARD.encode(data)})),
                ] {
                    let req = request(&mut socket, method).await;
                    send(
                        &mut socket,
                        json!({"id":req["id"],"sessionId":"flat","result":result}),
                    )
                    .await;
                }
            }
        });
    let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
        .await
        .expect("open");
    for (options, width, height, _) in cases {
        let view = FixtureReadGuard {
            viewport_width: Some(width),
            viewport_height: Some(height),
            ..guard.clone()
        };
        let result = page
            .capture_session_screenshot(&view, &options)
            .await
            .expect("JPEG capture");
        assert_eq!(result, (jpeg.to_vec(), 16, 32));
    }
    for height in [32, 32, 32, 33] {
        let view = FixtureReadGuard {
            viewport_height: Some(height),
            ..guard.clone()
        };
        assert!(matches!(
            page.capture_session_screenshot(&view, &visible).await,
            Err(ObservationError::InvalidResult)
        ));
    }
    server.await.expect("server");
}

#[tokio::test]
async fn a_renderer_error_cannot_be_published_as_a_one_pixel_screenshot() {
    // The pinned engine returns this decodable transparent PNG alongside some renderer errors.
    const PIXEL: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNgAAIAAAUAAen63NgAAAAASUVORK5CYII=";
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let mut socket = open_mock(listener).await;
        for result in [
            json!({"data":PIXEL,"error":"renderHtmlToImage returned empty"}),
            json!({"data":PIXEL}),
        ] {
            let req = request(&mut socket, "Page.captureScreenshot").await;
            send(
                &mut socket,
                json!({"id":req["id"],"sessionId":"flat","result":result}),
            )
            .await;
        }
    });
    let fixture = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let mut page = KitesurfPage::open_fixture(endpoint, None, &fixture)
        .await
        .expect("open");
    assert!(matches!(
        page.screenshot(1, 1).await,
        Err(ObservationError::Rejected)
    ));
    assert!(page.screenshot(1, 1).await.is_ok());
    server.await.expect("server");
}

async fn exercise_mock(last: LastReply) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("socket");
    let server = tokio::spawn(async move {
        let mut socket = open_mock(listener).await;
        let read = request(&mut socket, "Runtime.evaluate").await;
        assert_eq!(read["sessionId"], "flat");
        send(&mut socket, json!({"id":read["id"],"sessionId":"flat","result":{
          "result":{"type":"object","value":{"url":"https://fixture.browserd.test/read","title":"Fixture","text":"fixture body"}}
        }})).await;
        let capture = request(&mut socket, "Page.captureScreenshot").await;
        assert_eq!(capture["sessionId"], "flat");
        let mut reply = json!({"id":capture["id"],"sessionId":"flat","result":{}});
        match last {
            LastReply::Empty => {}
            LastReply::Cancelled => {
                // Dropping the pending request must close its socket.
                let _ = socket.next().await;
                return;
            }
            LastReply::Detached => {
                reply = json!({"method":"Target.detachedFromTarget","params":{"sessionId":"flat"}});
            }
            LastReply::Disconnected => return,
            LastReply::WrongSession => reply["sessionId"] = json!("other-target-session"),
            LastReply::WrongErrorId => {
                reply =
                    json!({"id":0,"sessionId":"flat","error":{"code":-32000,"message":"rejected"}});
            }
        }
        send(&mut socket, reply).await;
    });
    let fixture = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let mut page = KitesurfPage::open_fixture(endpoint, None, &fixture)
        .await
        .expect("open");
    let observation = page.document().await.expect("matched result");
    assert_eq!(observation.url, fixture.as_str());
    assert_eq!(observation.title, "Fixture");
    assert_eq!(observation.text, "fixture body");
    if matches!(last, LastReply::Cancelled) {
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), page.screenshot(8, 8))
                .await
                .is_err()
        );
        assert!(matches!(
            page.document().await,
            Err(ObservationError::Disconnected)
        ));
        server.await.expect("cancelled connection closed");
        return;
    }
    let screenshot = page.screenshot(8, 8).await;
    match last {
        LastReply::Empty => assert!(matches!(screenshot, Err(ObservationError::InvalidResult))),
        LastReply::WrongSession | LastReply::WrongErrorId => {
            assert!(matches!(screenshot, Err(ObservationError::Protocol)));
        }
        _ => assert!(matches!(screenshot, Err(ObservationError::Disconnected))),
    }
    if !matches!(last, LastReply::Empty) {
        assert!(matches!(
            page.document().await,
            Err(ObservationError::Disconnected)
        ));
    }
    server.await.expect("mock completed");
}

#[tokio::test]
async fn replies_are_bound_to_the_assigned_page_and_socket() {
    for last in [
        LastReply::Empty,
        LastReply::Cancelled,
        LastReply::Detached,
        LastReply::Disconnected,
        LastReply::WrongSession,
        LastReply::WrongErrorId,
    ] {
        exercise_mock(last).await;
    }
}

#[tokio::test]
async fn a_rejected_command_leaves_the_session_available_for_another_observation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let endpoint = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let mut socket = open_mock(listener).await;
        let rejected = request(&mut socket, "Page.captureScreenshot").await;
        send(
            &mut socket,
            json!({"id":rejected["id"],"sessionId":"flat","error":{"code":-32000,"message":"capture unavailable"}}),
        ).await;
        let read = request(&mut socket, "Runtime.evaluate").await;
        assert_eq!(read["sessionId"], "flat");
        send(
            &mut socket,
            json!({"id":read["id"],"sessionId":"flat","result":{"result":{"type":"object","value":{
                "url":"https://fixture.browserd.test/read","title":"Still open","text":"same document"
            }}}}),
        ).await;
    });

    let url = Url::parse("https://fixture.browserd.test/read").expect("URL");
    let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
        .await
        .expect("open");
    assert!(matches!(
        page.screenshot(8, 8).await,
        Err(ObservationError::Rejected)
    ));
    assert_eq!(
        page.document().await.expect("same session").text,
        "same document"
    );
    server.await.expect("server");
}

#[tokio::test]
async fn close_requires_ack_and_delisting_on_the_same_connection() {
    for (ack, inventory, confirmed) in [
        (None, None, false),
        (Some(json!({})), None, false),
        (Some(json!({"success":false})), None, false),
        (Some(json!({"success":true})), None, false),
        (Some(json!({"success":true})), Some(json!({})), false),
        (
            Some(json!({"success":true})),
            Some(json!({"targetInfos":[{}]})),
            false,
        ),
        (
            Some(json!({"success":true})),
            Some(json!({"targetInfos":[{"targetId":"page"}]})),
            false,
        ),
        (
            Some(json!({"success":true})),
            Some(json!({"targetInfos":[{"targetId":"unrelated"}]})),
            true,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let endpoint = listener.local_addr().expect("socket");
        let server = tokio::spawn(async move {
            let mut socket = open_mock(listener).await;
            let close = request(&mut socket, "Target.closeTarget").await;
            assert_eq!(close["params"]["targetId"], "page");
            assert!(close.get("sessionId").is_none());
            let Some(ack) = ack else { return };
            send(
                &mut socket,
                json!({"method":"Target.detachedFromTarget","params":{"sessionId":"flat"}}),
            )
            .await;
            send(&mut socket, json!({"id":close["id"],"result":ack})).await;
            if ack["success"] == true {
                let list = request(&mut socket, "Target.getTargets").await;
                assert!(list.get("sessionId").is_none());
                let Some(inventory) = inventory else { return };
                send(
                    &mut socket,
                    json!({"method":"Target.targetDestroyed","params":{"targetId":"page"}}),
                )
                .await;
                send(&mut socket, json!({"id":list["id"],"result":inventory})).await;
            }
            // A negative or uncertain result consumes the handle without another command.
            assert!(!matches!(socket.next().await, Some(Ok(Message::Text(_)))));
        });
        let fixture = Url::parse("https://fixture.browserd.test/read").expect("URL");
        let page = KitesurfPage::open_fixture(endpoint, None, &fixture)
            .await
            .expect("open");
        let closed = page.close().await;
        if confirmed {
            closed.expect("confirmed close");
        } else {
            assert!(matches!(closed, Err(ObservationError::CloseUnconfirmed)));
        }
        server.await.expect("close mock");
    }
}

#[tokio::test]
async fn rejects_untrusted_endpoints_and_fixtures_before_connect() {
    let local = "127.0.0.1:1".parse().expect("socket");
    let external = "192.0.2.1:1".parse().expect("socket");
    for (endpoint, fixture, ticket) in [
        (external, "http://127.0.0.1/read", None),
        (local, "https://example.com/read", None),
        (local, "https://user@fixture.browserd.test/read", None),
        (local, "http://127.0.0.1/read", Some("invalid ticket")),
    ] {
        assert!(matches!(
            KitesurfPage::open_fixture(endpoint, ticket, &Url::parse(fixture).expect("URL")).await,
            Err(ObservationError::InvalidConfiguration)
        ));
    }
}

/// Run explicitly against a source-pinned, local stock Kitesurf on the same network namespace:
/// BROWSERD_KITESURF_ENDPOINT=127.0.0.1:8787 cargo test -p browserd-backend-kitesurf --test observation live_local_kitesurf_document_and_png -- --ignored --exact --nocapture
#[tokio::test]
#[ignore = "requires a dedicated stock Kitesurf endpoint in the fixture network namespace"]
async fn live_local_kitesurf_document_and_png() {
    let endpoint = std::env::var("BROWSERD_KITESURF_ENDPOINT")
        .expect("set BROWSERD_KITESURF_ENDPOINT to the dedicated loopback socket")
        .parse()
        .expect("IP:port");
    let fixture = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fixture listener");
    let url = Url::parse(&format!(
        "http://{}/fixture",
        fixture.local_addr().expect("address")
    ))
    .expect("URL");
    let app = Router::new().route("/fixture", get(|| async {
        Html("<!doctype html><title>Rust observation fixture</title><body style='margin:0'><div style='width:8px;height:8px;background:#17498f'></div><main>owned fixture document</main></body>")
    }));
    let server = tokio::spawn(async move {
        axum::serve(fixture, app).await.expect("fixture server");
    });
    let mut page = KitesurfPage::open_fixture(endpoint, None, &url)
        .await
        .expect("dedicated Kitesurf page");
    let doc = page.document().await.expect("document");
    assert_eq!(doc.url, url.as_str());
    assert_eq!(doc.title, "Rust observation fixture");
    assert!(doc.text.contains("owned fixture document"));

    let png = page.screenshot(8, 8).await.expect("screenshot");
    let mut decoder = png::Decoder::new(Cursor::new(&png));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().expect("PNG metadata");
    let mut pixels = vec![0; reader.output_buffer_size().expect("small image")];
    let frame = reader.next_frame(&mut pixels).expect("pixels");
    assert_eq!((frame.width, frame.height), (8, 8));
    assert!(matches!(
        frame.color_type,
        png::ColorType::Rgb | png::ColorType::Rgba
    ));
    let offset = 4 * frame.line_size + 4 * frame.color_type.samples();
    assert_eq!(&pixels[offset..offset + 3], &[23, 73, 143]);
    page.close()
        .await
        .expect("target closed and absent from inventory");
    println!(
        "Kitesurf matched the owned fixture URL, title, body text and 8x8 PNG pixel [23, 73, 143], acknowledged closing the target and removed it from inventory."
    );
    server.abort();
}
