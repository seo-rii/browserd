// The public CDP runtime locates stamped ps:<isolate>:<serial> handles only in
// that live isolate. All operations run against the receiver in one JS turn.
use super::{FixtureReadGuard, KitesurfPage, ObservationError, Route, SessionDomCommand};
use serde_json::{Value, json};

const ON_ELEMENT: &str = include_str!("on-element.js");

impl KitesurfPage {
    pub(super) async fn dispatch_node_command(
        &mut self,
        guard: &FixtureReadGuard,
        command: SessionDomCommand,
        params: &Value,
    ) -> Result<Option<Value>, ObservationError> {
        let action = match command {
            SessionDomCommand::Read if params["field"] == "text" => "text",
            // Only names with ASCII capitals can differ from a direct CDP attribute-list lookup.
            SessionDomCommand::Read
                if params["field"] == "attribute"
                    && params["name"]
                        .as_str()
                        .is_some_and(|name| name.bytes().any(|byte| byte.is_ascii_uppercase())) =>
            {
                "attribute"
            }
            SessionDomCommand::Act if params["action"] == "click" => "click",
            SessionDomCommand::Act if params["action"] == "fill" => "fill",
            _ => return Ok(None),
        };
        let node = params["nodeId"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or(ObservationError::InvalidConfiguration)?;
        let url = guard
            .url
            .as_ref()
            .ok_or(ObservationError::InvalidConfiguration)?;
        let value = match action {
            "attribute" => Some(
                params["name"]
                    .as_str()
                    .filter(|name| !name.is_empty() && name.len() <= 1024)
                    .ok_or(ObservationError::InvalidConfiguration)?,
            ),
            "fill" => Some(
                params["value"]
                    .as_str()
                    .ok_or(ObservationError::InvalidConfiguration)?,
            ),
            _ => None,
        };
        let resolved = self
            .command(
                "Kitesurf.resolveBrowserdNode",
                json!({"targetId":self.target_id,"token":guard.token,"nodeId":node}),
                Route::Page,
            )
            .await?;
        let id = resolved["objectId"]
            .as_str()
            .ok_or(ObservationError::InvalidResult)?;
        let mut parts = id.split(':');
        if id.len() > 192
            || parts.next() != Some("ps")
            || parts.next().is_none_or(str::is_empty)
            || parts
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .is_none_or(|n| n == 0)
            || parts.next().is_some()
        {
            return Err(ObservationError::InvalidResult);
        }
        let reply = self
            .command(
                "Runtime.callFunctionOn",
                json!({"objectId":id,"functionDeclaration":ON_ELEMENT,"returnByValue":true,
                "arguments":[{"value":action},{"value":url},{"value":value}]}),
                Route::Page,
            )
            .await;
        if self.socket.is_some() {
            // The effect reply determines the action outcome. Release this handle before
            // the next command, outside the confirmed action's remaining time budget.
            self.pending_node_release = Some(id.to_owned());
        }
        let reply = reply?;
        let result = &reply["result"]["value"];
        if reply.get("exceptionDetails").is_some()
            || reply["result"]["type"] != "object"
            || result.as_object().is_none_or(|fields| fields.len() != 1)
        {
            return Err(ObservationError::InvalidResult);
        }
        let read = match action {
            "attribute" => {
                let value = result
                    .get("value")
                    .filter(|value| value.is_string() || value.is_null())
                    .ok_or(ObservationError::InvalidResult)?;
                json!({"value":value})
            }
            "text" => node_text_result(
                result["text"]
                    .as_str()
                    .ok_or(ObservationError::InvalidResult)?,
            ),
            "click" | "fill" if result["ok"] == true => return Ok(Some(json!({"ok":true}))),
            _ => return Err(ObservationError::InvalidResult),
        };
        // Reads are valid only while their original document and lease remain current.
        if &self.inspect_session().await? != guard {
            return Err(ObservationError::Rejected);
        }
        Ok(Some(read))
    }
}

/// The worker records serialized JSON, so quotes and control characters also count
/// towards its 64 KiB inline result limit.
fn node_text_result(text: &str) -> Value {
    const MAX_TEXT_BYTES: usize = 65_536 - br#"{"text":""}"#.len();
    let mut remaining = MAX_TEXT_BYTES;
    for (index, ch) in text.char_indices() {
        let escaped_len = match ch {
            '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
            '\0'..='\x1f' => 6,
            _ => ch.len_utf8(),
        };
        if escaped_len > remaining {
            return json!({ "text": &text[..index] });
        }
        remaining -= escaped_len;
    }
    json!({ "text": text })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_text_fits_the_serialized_action_result() -> Result<(), Box<dyn std::error::Error>> {
        for text in [
            "한".repeat(24_000),
            "🦀".repeat(18_000),
            "\u{0000}\n\t\"\\".repeat(9000),
            "a".repeat(60_000),
        ] {
            let result = node_text_result(&text);
            let prefix = result["text"].as_str().ok_or("missing string result")?;
            assert!(text.starts_with(prefix));
            assert!(serde_json::to_vec(&result)?.len() <= 65_536);
            if let Some(next) = text[prefix.len()..].chars().next() {
                let longer = json!({"text": format!("{prefix}{next}")});
                assert!(serde_json::to_vec(&longer)?.len() > 65_536);
            }
        }
        Ok(())
    }
}
