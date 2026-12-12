//! CDP client for one owned Kitesurf session and target. Production commands carry the
//! host's document pin so a navigation invalidates earlier observations and node actions.
//! The loopback fixture constructor is retained for standalone observations.

#![forbid(unsafe_code)]

mod node;

use std::{io::Cursor, net::SocketAddr, path::Path, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use browserd_cdp::{CdpCommand, CdpIncoming};
use browserd_features::{
    MAX_SCREENSHOT_BYTES, ScreenshotClip, ScreenshotFormat, ScreenshotLimits, ScreenshotOptions,
    ScreenshotRequest,
};
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream},
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderValue, header::AUTHORIZATION},
        protocol::WebSocketConfig,
    },
};
use url::{Host, Url};

pub const READER_FIXTURE: &str = "https://fixture.browserd.test/worker-read";
pub const ENGINE_REVISION: &str = "615b974a367b8a1751893c2e569330a447c84f97";
pub const SESSION_PROFILE: &str = "browserd-session-read-v1";
pub const READER_PROFILE: &str = "browserd-fixture-read-v1";

/// Private to one admitted host connection and its initial main document.
#[derive(Clone, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureReadGuard {
    pub token: String,
    #[serde(rename = "leaseId")]
    pub lease_id: String,
    pub instance: String,
    pub generation: String,
    pub engine: String,
    pub profile: String,
    /// English/UTC hosts predating localized sessions omit both fields.
    pub locale: Option<String>,
    pub timezone: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default, rename = "frameId")]
    pub frame_id: Option<String>,
    #[serde(default, rename = "viewportWidth")]
    pub viewport_width: Option<u32>,
    #[serde(default, rename = "viewportHeight")]
    pub viewport_height: Option<u32>,
    /// The host publishes the engine navigation generation plus one.
    pub epoch: u64,
    pub revision: u64,
}

#[derive(Clone, Copy)]
pub enum FixtureField {
    Url,
    Title,
    Html,
}

const DEADLINE: Duration = Duration::from_secs(10);
const MAX_MESSAGE: usize = 8 * 1024 * 1024;
const MAX_SCREENSHOT_BASE64: usize = (MAX_SCREENSHOT_BYTES as usize).div_ceil(3) * 4;
// The JSON envelope includes the request ID and the escaped, bounded CDP session ID.
const MAX_SCREENSHOT_MESSAGE: usize = MAX_SCREENSHOT_BASE64 + 4096;
const MAX_SIDE: u32 = 1024;
const DOCUMENT: &str = r#"(() => {
  const text = document.body?.innerText;
  if (typeof text !== 'string' || text.length > 65536 || document.title.length > 4096) return null;
  return {url: location.href, title: document.title, text};
})()"#;

#[derive(Debug, Error)]
pub enum ObservationError {
    #[error("the read exceeds the inline result budget")]
    ReadTooLarge,
    #[error("a dedicated loopback endpoint and trusted fixture URL are required")]
    InvalidConfiguration,
    #[error("the endpoint did not identify itself as Kitesurf")]
    WrongEngine,
    #[error("the Kitesurf connection is closed or unavailable")]
    Disconnected,
    #[error("the Kitesurf command exceeded its deadline")]
    Timeout,
    #[error("the Kitesurf reply did not match the outstanding command")]
    Protocol,
    #[error("Kitesurf rejected the command")]
    Rejected,
    #[error("Kitesurf did not return the requested observation")]
    InvalidResult,
    #[error("the snapshot exceeds the configured result size")]
    SnapshotTooLarge,
    #[error("could not confirm that Kitesurf removed the target")]
    CloseUnconfirmed,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
pub struct Document {
    pub url: String,
    pub title: String,
    pub text: String,
}

#[derive(Clone, Copy)]
enum Route {
    Browser,
    Page,
    Closing,
}

trait CdpStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> CdpStream for T {}

pub struct KitesurfPage {
    socket: Option<WebSocketStream<Box<dyn CdpStream>>>,
    next_id: u64,
    target_id: String,
    session_id: String,
    navigation_loader: Option<String>,
    pending_node_release: Option<String>,
}

#[derive(Clone, Copy)]
pub enum SessionDomCommand {
    Snapshot,
    Inspect,
    Read,
    Act,
}

impl KitesurfPage {
    #[must_use]
    pub fn attached_session_id(&self) -> &str {
        &self.session_id
    }

    pub async fn document_command(
        &mut self,
        guard: &FixtureReadGuard,
        command: SessionDomCommand,
        mut params: Value,
    ) -> Result<Value, ObservationError> {
        if guard.profile != SESSION_PROFILE {
            return Err(ObservationError::InvalidConfiguration);
        }
        if let Some(reply) = self.dispatch_node_command(guard, command, &params).await? {
            return Ok(reply);
        }
        let method = match command {
            SessionDomCommand::Snapshot => "Kitesurf.snapshotBrowserdPage",
            SessionDomCommand::Inspect => "Kitesurf.inspectBrowserdNode",
            SessionDomCommand::Read => "Kitesurf.readBrowserdNode",
            SessionDomCommand::Act => "Kitesurf.actBrowserdPage",
        };
        params["targetId"] = json!(self.target_id);
        params["token"] = json!(guard.token);
        let reply = self.command(method, params, Route::Page).await?;
        if matches!(command, SessionDomCommand::Read) && reply == json!({"tooLarge":true}) {
            return Err(ObservationError::ReadTooLarge);
        }
        if matches!(command, SessionDomCommand::Snapshot) && reply == json!({"tooLarge":true}) {
            return Err(ObservationError::SnapshotTooLarge);
        }
        Ok(reply)
    }

    /// Opens a fresh target and navigates it once. The caller supplies a fixture it controls.
    /// The optional ticket is sent on the loopback WebSocket upgrade only.
    pub async fn open_fixture(
        endpoint: SocketAddr,
        ticket: Option<&str>,
        fixture: &Url,
    ) -> Result<Self, ObservationError> {
        let fixture_host = match fixture.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            Some(Host::Domain("fixture.browserd.test")) => true,
            _ => false,
        };
        if !endpoint.ip().is_loopback()
            || !fixture_host
            || !matches!(fixture.scheme(), "http" | "https")
            || !fixture.username().is_empty()
            || fixture.password().is_some()
        {
            return Err(ObservationError::InvalidConfiguration);
        }
        let request = Self::upgrade_request(&format!("ws://{endpoint}/devtools/browser"), ticket)?;
        let stream = timeout(DEADLINE, TcpStream::connect(endpoint))
            .await
            .map_err(|_| ObservationError::Timeout)?
            .map_err(|_| ObservationError::Disconnected)?;
        let mut page = Self::attach(Box::new(stream), request).await?;
        let navigation = page
            .command(
                "Page.navigate",
                json!({"url":fixture.as_str()}),
                Route::Page,
            )
            .await?;
        if navigation.get("errorText").is_some() || read_id(&navigation, "frameId").is_err() {
            return Err(ObservationError::Rejected);
        }
        page.navigation_loader = read_id(&navigation, "loaderId").ok();
        Ok(page)
    }

    /// Each Unix socket belongs to one worker-owned engine process and one route ticket.
    pub async fn open_session(socket: &Path, ticket: &str) -> Result<Self, ObservationError> {
        let request = Self::upgrade_request("ws://localhost/devtools/browser", Some(ticket))?;
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|_| ObservationError::Disconnected)?;
        Self::attach(Box::new(stream), request).await
    }

    fn upgrade_request(
        ws_url: &str,
        ticket: Option<&str>,
    ) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, ObservationError> {
        let mut request = ws_url
            .into_client_request()
            .map_err(|_| ObservationError::InvalidConfiguration)?;
        if let Some(ticket) = ticket {
            if ticket.is_empty()
                || ticket.len() > 512
                || !ticket
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
            {
                return Err(ObservationError::InvalidConfiguration);
            }
            let mut header = HeaderValue::from_str(&format!("Bearer {ticket}"))
                .map_err(|_| ObservationError::InvalidConfiguration)?;
            header.set_sensitive(true);
            request.headers_mut().insert(AUTHORIZATION, header);
        }
        Ok(request)
    }

    async fn attach(
        stream: Box<dyn CdpStream>,
        request: tokio_tungstenite::tungstenite::handshake::client::Request,
    ) -> Result<Self, ObservationError> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_SCREENSHOT_MESSAGE))
            .max_frame_size(Some(MAX_SCREENSHOT_MESSAGE));
        let (socket, _) = timeout(DEADLINE, async {
            client_async_with_config(request, stream, Some(config))
                .await
                .map_err(|_| ObservationError::Disconnected)
        })
        .await
        .map_err(|_| ObservationError::Timeout)??;
        let mut page = Self {
            socket: Some(socket),
            next_id: 1,
            target_id: String::new(),
            session_id: String::new(),
            navigation_loader: None,
            pending_node_release: None,
        };
        let version = page
            .command("Browser.getVersion", json!({}), Route::Browser)
            .await?;
        if version["revision"] != "@kitesurf" {
            return Err(ObservationError::WrongEngine);
        }
        let target = page
            .command(
                "Target.createTarget",
                json!({"url":"about:blank"}),
                Route::Browser,
            )
            .await?;
        page.target_id = read_id(&target, "targetId")?;
        let attach = page
            .command(
                "Target.attachToTarget",
                json!({"targetId":page.target_id,"flatten":true}),
                Route::Browser,
            )
            .await?;
        page.session_id = read_id(&attach, "sessionId")?;
        Ok(page)
    }

    pub async fn set_viewport(&mut self, width: u32, height: u32) -> Result<(), ObservationError> {
        self.command(
            "Emulation.setDeviceMetricsOverride",
            json!({"width":width,"height":height,"deviceScaleFactor":1,"mobile":false}),
            Route::Page,
        )
        .await?;
        Ok(())
    }

    pub async fn inspect_session(&mut self) -> Result<FixtureReadGuard, ObservationError> {
        let result = self
            .command(
                "Kitesurf.inspectBrowserdPage",
                json!({"targetId": self.target_id}),
                Route::Page,
            )
            .await?;
        let guard: FixtureReadGuard =
            serde_json::from_value(result).map_err(|_| ObservationError::InvalidResult)?;
        if guard.engine != ENGINE_REVISION
            || guard.profile != SESSION_PROFILE
            || guard.epoch == 0
            || guard.revision == 0
            || guard.token.len() != 36
            || guard.url.as_ref().is_none_or(|url| url.len() > 8192)
        {
            return Err(ObservationError::InvalidResult);
        }
        Ok(guard)
    }

    pub async fn navigate_session(
        &mut self,
        guard: &FixtureReadGuard,
        destination: Option<(&str, &str)>,
    ) -> Result<Value, ObservationError> {
        self.navigate_session_until(guard, destination, std::time::Instant::now() + DEADLINE)
            .await
    }

    pub async fn navigate_session_until(
        &mut self,
        guard: &FixtureReadGuard,
        destination: Option<(&str, &str)>,
        deadline: std::time::Instant,
    ) -> Result<Value, ObservationError> {
        let mut params = json!({"targetId":self.target_id, "token":guard.token});
        let method = if let Some((url, wait)) = destination {
            params["url"] = json!(url);
            params["waitUntil"] = json!(wait);
            "Kitesurf.navigateBrowserdPage"
        } else {
            "Kitesurf.reloadBrowserdPage"
        };
        let result = self
            .command_until(method, params, Route::Page, deadline)
            .await?;
        if result != json!({"ok":true}) {
            return Err(ObservationError::InvalidResult);
        }
        Ok(result)
    }

    /// Checks the generation pin established by the authenticated fixture wrapper.
    pub async fn inspect_fixture(&mut self) -> Result<FixtureReadGuard, ObservationError> {
        let loader = self
            .navigation_loader
            .as_ref()
            .ok_or(ObservationError::InvalidResult)?;
        let result = self
            .command(
                "Kitesurf.inspectBrowserdFixture",
                json!({"targetId": self.target_id, "loaderId": loader}),
                Route::Page,
            )
            .await?;
        let guard: FixtureReadGuard =
            serde_json::from_value(result).map_err(|_| ObservationError::InvalidResult)?;
        if guard.engine != ENGINE_REVISION
            || guard.profile != READER_PROFILE
            || guard.epoch == 0
            || guard.revision == 0
            || guard.token.len() != 36
            || !guard
                .token
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return Err(ObservationError::InvalidResult);
        }
        Ok(guard)
    }

    /// The pinned embed reads only the requested field from the existing fixture document.
    pub async fn read_fixture_field(
        &mut self,
        guard: &FixtureReadGuard,
        field: FixtureField,
    ) -> Result<Value, ObservationError> {
        let key = match field {
            FixtureField::Url => "url",
            FixtureField::Title => "title",
            FixtureField::Html => "html",
        };
        let result = if guard.profile == SESSION_PROFILE {
            self.command(
                "Kitesurf.readBrowserdPage",
                json!({"targetId": self.target_id, "token": guard.token, "field": key}),
                Route::Page,
            )
            .await?
        } else {
            let loader = self
                .navigation_loader
                .as_ref()
                .ok_or(ObservationError::InvalidResult)?;
            self.command("Kitesurf.readBrowserdFixture",
            json!({"targetId": self.target_id, "loaderId": loader, "token": guard.token, "field": key}), Route::Page).await?
        };
        if result == json!({"tooLarge":true}) {
            return Err(ObservationError::ReadTooLarge);
        }
        let text = result
            .get(key)
            .and_then(Value::as_str)
            .ok_or(ObservationError::InvalidResult)?;
        if result.as_object().is_none_or(|m| m.len() != 1)
            || matches!(field, FixtureField::Url)
                && text != guard.url.as_deref().unwrap_or(READER_FIXTURE)
            || matches!(field, FixtureField::Title) && text.chars().any(char::is_control)
        {
            return Err(ObservationError::InvalidResult);
        }
        if text.len() > 65536 {
            return Err(ObservationError::ReadTooLarge);
        }
        Ok(result)
    }

    /// Reads URL, title and body text together in one synchronous main-document evaluation.
    pub async fn document(&mut self) -> Result<Document, ObservationError> {
        let result = self
            .command(
                "Runtime.evaluate",
                json!({"expression":DOCUMENT,"returnByValue":true}),
                Route::Page,
            )
            .await?;
        if result.get("exceptionDetails").is_some() || result["result"]["type"] != "object" {
            return Err(ObservationError::InvalidResult);
        }
        let document: Document = serde_json::from_value(result["result"]["value"].clone())
            .map_err(|_| ObservationError::InvalidResult)?;
        if document.url.len() > 8192
            || Url::parse(&document.url).is_err()
            || document.title.len() > 4 * 4096
            || document.text.len() > 4 * 65_536
        {
            return Err(ObservationError::InvalidResult);
        }
        Ok(document)
    }

    /// Captures a PNG clip at the top-left of the page, with width and height in CSS pixels.
    pub async fn screenshot(
        &mut self,
        width: u16,
        height: u16,
    ) -> Result<Vec<u8>, ObservationError> {
        let (width, height) = (u32::from(width), u32::from(height));
        if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
            return Err(ObservationError::InvalidConfiguration);
        }
        let params =
            json!({"format":"png","clip":{"x":0,"y":0,"width":width,"height":height,"scale":1}});
        let result = self
            .command("Page.captureScreenshot", params, Route::Page)
            .await?;
        Self::decode_screenshot(&result, ScreenshotFormat::Png, width, height, MAX_MESSAGE)
    }

    /// Capture the attached viewport or document-coordinate clip while its owner and document remain current.
    pub async fn session_screenshot(
        &mut self,
        guard: &FixtureReadGuard,
        clip: Option<(u32, u32, u32, u32)>,
    ) -> Result<Vec<u8>, ObservationError> {
        let options = ScreenshotOptions {
            clip: clip.map(|(x, y, width, height)| ScreenshotClip {
                x,
                y,
                width,
                height,
            }),
            ..Default::default()
        };
        let (png, _, _) = self.capture_session_screenshot(guard, &options).await?;
        Ok(png)
    }

    /// Preflights document geometry only on runtimes that enforce the same limits during rasterization.
    pub async fn full_page_dimensions(&mut self) -> Result<(u32, u32), ObservationError> {
        let metrics = self
            .command("Page.getLayoutMetrics", json!({}), Route::Page)
            .await?;
        let limits = ScreenshotLimits::for_page(MAX_SCREENSHOT_BYTES);
        let raster = &metrics["browserdFullPageRasterLimits"];
        if raster["maxWidth"] != limits.max_width
            || raster["maxHeight"] != limits.max_height
            || raster["maxPixels"] != limits.max_pixels
        {
            return Err(ObservationError::InvalidConfiguration);
        }
        let content = &metrics["cssContentSize"];
        let dimension = |key: &str, max: u32| {
            let value = content[key]
                .as_f64()
                .ok_or(ObservationError::InvalidResult)?;
            if !(value > 0.0 && value <= f64::from(max)) {
                return Err(ObservationError::InvalidConfiguration);
            }
            Ok(value.ceil() as u32)
        };
        let width = dimension("width", limits.max_width)?;
        let height = dimension("height", limits.max_height)?;
        Self::bounded_full_page_size(width, height)
    }

    fn bounded_full_page_size(width: u32, height: u32) -> Result<(u32, u32), ObservationError> {
        ScreenshotLimits::for_page(MAX_SCREENSHOT_BYTES)
            .preflight(ScreenshotRequest {
                width,
                height,
                capture_timeout: DEADLINE,
            })
            .map_err(|_| ObservationError::InvalidConfiguration)?;
        Ok((width, height))
    }

    /// Captures the whole document, including content laid out while pending resources load.
    pub async fn session_full_page_screenshot(
        &mut self,
        guard: &FixtureReadGuard,
    ) -> Result<(Vec<u8>, u32, u32), ObservationError> {
        let options = ScreenshotOptions {
            full_page: true,
            ..Default::default()
        };
        self.capture_session_screenshot(guard, &options).await
    }

    /// Captures and validates the requested encoding while the approved document remains current.
    pub async fn capture_session_screenshot(
        &mut self,
        guard: &FixtureReadGuard,
        options: &ScreenshotOptions,
    ) -> Result<(Vec<u8>, u32, u32), ObservationError> {
        if !options.validate() || options.omit_background {
            return Err(ObservationError::InvalidConfiguration);
        }
        if &self.inspect_session().await? != guard {
            return Err(ObservationError::Rejected);
        }
        // Native whole-document mode drains offscreen resources and preserves fixed-element placement.
        let mut params = json!({"format":options.format, "fromSurface":true,
            "captureBeyondViewport":options.full_page, "browserdDocumentGeneration":guard.epoch - 1});
        if let Some(quality) = options.quality {
            // Kitesurf maps zero to its default of 80. Its JPEG encoder's lowest quality is 1.
            params["quality"] = json!(quality.max(1));
        }
        let (mut width, mut height) = if options.full_page {
            self.full_page_dimensions().await?
        } else {
            let (width, height) = if let Some(clip) = options.clip {
                params["clip"] = json!({"x":clip.x,"y":clip.y,"width":clip.width,"height":clip.height,"scale":1});
                (clip.width, clip.height)
            } else {
                guard
                    .viewport_width
                    .zip(guard.viewport_height)
                    .ok_or(ObservationError::InvalidResult)?
            };
            let pixels = u64::from(width) * u64::from(height);
            if width == 0 || height == 0 || width > 2560 || height > 2560 || pixels > 2560 * 1440 {
                return Err(ObservationError::InvalidConfiguration);
            }
            (width, height)
        };
        let result = self
            .command("Page.captureScreenshot", params, Route::Page)
            .await?;
        let max_decoded = if options.full_page {
            // New hosts return the exact post-drain extent passed to the renderer.
            // Older hosts require a second layout measurement to detect viewport fallbacks.
            (width, height) = if let Some(size) = result.get("browserdRasterSize") {
                #[derive(Deserialize)]
                struct RasterSize {
                    width: u32,
                    height: u32,
                }
                let size =
                    RasterSize::deserialize(size).map_err(|_| ObservationError::InvalidResult)?;
                Self::bounded_full_page_size(size.width, size.height)?
            } else {
                self.full_page_dimensions().await?
            };
            4 * ScreenshotLimits::for_page(MAX_SCREENSHOT_BYTES).max_pixels as usize
        } else {
            4 * 2560 * 1440
        };
        let bytes = Self::decode_screenshot(&result, options.format, width, height, max_decoded)?;
        if &self.inspect_session().await? != guard {
            return Err(ObservationError::Rejected);
        }
        Ok((bytes, width, height))
    }

    fn decode_screenshot(
        result: &Value,
        format: ScreenshotFormat,
        width: u32,
        height: u32,
        max_decoded: usize,
    ) -> Result<Vec<u8>, ObservationError> {
        // The pinned renderer can return a valid placeholder PNG alongside an error.
        if result.get("error").is_some() {
            return Err(ObservationError::Rejected);
        }
        let encoded = result["data"]
            .as_str()
            .ok_or(ObservationError::InvalidResult)?;
        if encoded.len() > MAX_SCREENSHOT_BASE64 {
            return Err(ObservationError::InvalidResult);
        }
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| ObservationError::InvalidResult)?;
        if bytes.len() as u64 > MAX_SCREENSHOT_BYTES {
            return Err(ObservationError::InvalidResult);
        }
        match format {
            ScreenshotFormat::Png => Self::validate_png(&bytes, width, height, max_decoded)?,
            ScreenshotFormat::Jpeg => {
                let mut remaining = bytes.as_slice();
                let mut decoder = jpeg_decoder::Decoder::new(&mut remaining);
                decoder.set_max_decoding_buffer_size(max_decoded);
                decoder
                    .read_info()
                    .map_err(|_| ObservationError::InvalidResult)?;
                let info = decoder.info().ok_or(ObservationError::InvalidResult)?;
                if (u32::from(info.width), u32::from(info.height)) != (width, height) {
                    return Err(ObservationError::InvalidResult);
                }
                decoder
                    .decode()
                    .map_err(|_| ObservationError::InvalidResult)?;
                if !remaining.is_empty() {
                    return Err(ObservationError::InvalidResult);
                }
            }
        }
        Ok(bytes)
    }

    fn validate_png(
        bytes: &[u8],
        width: u32,
        height: u32,
        max_decoded: usize,
    ) -> Result<(), ObservationError> {
        let mut input = Cursor::new(bytes);
        let mut decoder = png::Decoder::new(&mut input);
        decoder.set_limits(png::Limits { bytes: max_decoded });
        let mut reader = decoder
            .read_info()
            .map_err(|_| ObservationError::InvalidResult)?;
        if reader.info().size() != (width, height) || reader.info().animation_control.is_some() {
            return Err(ObservationError::InvalidResult);
        }
        let size = reader
            .output_buffer_size()
            .filter(|s| *s <= max_decoded)
            .ok_or(ObservationError::InvalidResult)?;
        reader
            .next_frame(&mut vec![0; size])
            .map_err(|_| ObservationError::InvalidResult)?;
        reader
            .finish()
            .map_err(|_| ObservationError::InvalidResult)?;
        if input.position() != bytes.len() as u64 {
            return Err(ObservationError::InvalidResult);
        }
        Ok(())
    }

    /// Closes the target once and verifies its removal from the CDP inventory.
    /// Runtime resource reclamation requires separate evidence from the host.
    pub async fn close(mut self) -> Result<(), ObservationError> {
        // Destroying the target also disposes its object handles.
        self.pending_node_release = None;
        let reply = self
            .command(
                "Target.closeTarget",
                json!({"targetId":self.target_id}),
                Route::Closing,
            )
            .await
            .map_err(|_| ObservationError::CloseUnconfirmed)?;
        if reply["success"].as_bool() != Some(true) {
            return Err(ObservationError::CloseUnconfirmed);
        }
        let inventory = self
            .command("Target.getTargets", json!({}), Route::Closing)
            .await
            .map_err(|_| ObservationError::CloseUnconfirmed)?;
        let targets = inventory["targetInfos"]
            .as_array()
            .ok_or(ObservationError::CloseUnconfirmed)?;
        for target in targets {
            if read_id(target, "targetId").map_err(|_| ObservationError::CloseUnconfirmed)?
                == self.target_id
            {
                return Err(ObservationError::CloseUnconfirmed);
            }
        }
        let mut socket = self
            .socket
            .take()
            .ok_or(ObservationError::CloseUnconfirmed)?;
        timeout(DEADLINE, socket.close(None))
            .await
            .map_err(|_| ObservationError::CloseUnconfirmed)?
            .map_err(|_| ObservationError::CloseUnconfirmed)?;
        Ok(())
    }

    async fn command(
        &mut self,
        method: &str,
        params: Value,
        route: Route,
    ) -> Result<Value, ObservationError> {
        self.command_until(method, params, route, std::time::Instant::now() + DEADLINE)
            .await
    }

    async fn command_until(
        &mut self,
        method: &str,
        mut params: Value,
        route: Route,
        deadline: std::time::Instant,
    ) -> Result<Value, ObservationError> {
        if let Some(id) = self.pending_node_release.take() {
            match self
                .send_command(
                    "Runtime.releaseObject",
                    json!({"objectId":id}),
                    Route::Page,
                    deadline,
                )
                .await
            {
                // A matching rejection also finishes the release request on this connection.
                Ok(_) | Err(ObservationError::Rejected) => {}
                Err(error) => return Err(error),
            }
        }
        if matches!(
            method,
            "Kitesurf.navigateBrowserdPage" | "Kitesurf.reloadBrowserdPage"
        ) {
            let remaining = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis();
            if remaining == 0 {
                return Err(ObservationError::Timeout);
            }
            params["timeoutMs"] = json!(remaining.min(300_000));
        }
        self.send_command(method, params, route, deadline).await
    }

    async fn send_command(
        &mut self,
        method: &str,
        params: Value,
        route: Route,
        deadline: std::time::Instant,
    ) -> Result<Value, ObservationError> {
        if std::time::Instant::now() >= deadline {
            return Err(ObservationError::Timeout);
        }
        // Moving the socket into the future also fences cancellation between send and reply.
        let mut socket = self.socket.take().ok_or(ObservationError::Disconnected)?;
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(ObservationError::Protocol)?;
        let session = match route {
            Route::Browser | Route::Closing => None,
            Route::Page => Some(self.session_id.as_str()),
        };
        let mut command = CdpCommand::new(id, method, params);
        if let Some(session) = session {
            command = command.with_session_id(session);
        }
        let message = serde_json::to_string(&command).map_err(|_| ObservationError::Protocol)?;
        let result = tokio::time::timeout_at(deadline.into(), async {
            socket
                .send(Message::text(message))
                .await
                .map_err(|_| ObservationError::Disconnected)?;
            for _ in 0..1024 {
                let frame = socket.next().await.ok_or(ObservationError::Disconnected)?;
                let message = match frame.map_err(|_| ObservationError::Disconnected)? {
                    Message::Text(text) => text,
                    Message::Ping(_) | Message::Pong(_) => continue,
                    Message::Close(_) => return Err(ObservationError::Disconnected),
                    _ => return Err(ObservationError::Protocol),
                };
                let large_frame = message.len() > MAX_MESSAGE;
                if large_frame && method != "Page.captureScreenshot" {
                    return Err(ObservationError::Protocol);
                }
                match CdpIncoming::from_json(message.as_bytes())
                    .map_err(|_| ObservationError::Protocol)?
                {
                    CdpIncoming::Response {
                        id: reply_id,
                        result,
                        session_id,
                    } if reply_id == id && session_id.as_deref() == session => return Ok(result),
                    CdpIncoming::ProtocolError {
                        id: reply_id,
                        session_id,
                        ..
                    } if !large_frame && reply_id == id && session_id.as_deref() == session => {
                        return Err(ObservationError::Rejected);
                    }
                    CdpIncoming::Event {
                        method,
                        params,
                        session_id,
                    } if !large_frame => {
                        let detached = match method.as_str() {
                            "Target.detachedFromTarget" => {
                                params["sessionId"].as_str() == Some(self.session_id.as_str())
                            }
                            "Target.targetDestroyed" | "Target.targetCrashed" => {
                                params["targetId"].as_str() == Some(self.target_id.as_str())
                            }
                            "Inspector.detached" | "Inspector.targetCrashed" => {
                                session_id.as_deref() == Some(self.session_id.as_str())
                            }
                            _ => false,
                        };
                        let closing_event = matches!(route, Route::Closing)
                            && matches!(
                                method.as_str(),
                                "Target.detachedFromTarget"
                                    | "Target.targetDestroyed"
                                    | "Inspector.detached"
                            );
                        if detached && !closing_event {
                            return Err(ObservationError::Disconnected);
                        }
                    }
                    _ => return Err(ObservationError::Protocol),
                }
            }
            Err(ObservationError::Protocol)
        })
        .await
        .map_err(|_| ObservationError::Timeout)?;
        // A matching success or error completes the outstanding request on this session.
        if matches!(result, Ok(_) | Err(ObservationError::Rejected)) {
            self.socket = Some(socket);
        }
        result
    }
}

fn read_id(reply: &Value, key: &str) -> Result<String, ObservationError> {
    reply[key]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(ObservationError::InvalidResult)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_capture_ends_at_the_first_complete_image() -> Result<(), png::EncodingError> {
        let mut bytes = Vec::new();
        let mut writer = png::Encoder::new(&mut bytes, 1, 1).write_header()?;
        writer.write_image_data(&[23])?;
        writer.finish()?;
        assert!(KitesurfPage::validate_png(&bytes, 1, 1, MAX_MESSAGE).is_ok());

        bytes.extend_from_within(..);
        assert!(matches!(
            KitesurfPage::validate_png(&bytes, 1, 1, MAX_MESSAGE),
            Err(ObservationError::InvalidResult)
        ));
        Ok(())
    }
}
