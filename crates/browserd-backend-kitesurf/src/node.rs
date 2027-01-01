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
            || (action != "text" && result.as_object().is_none_or(|fields| fields.len() != 1))
        {
            return Err(ObservationError::InvalidResult);
        }
        // Check the pin before releasing any read result, including a size failure.
        if matches!(action, "attribute" | "text") && &self.inspect_session().await? != guard {
            return Err(ObservationError::Rejected);
        }
        let read = match action {
            "attribute" if result["tooLarge"] == true => {
                return Err(ObservationError::ReadTooLarge);
            }
            "attribute" => {
                let value = result
                    .get("value")
                    .filter(|value| value.is_string() || value.is_null())
                    .ok_or(ObservationError::InvalidResult)?;
                json!({"value":value})
            }
            "text" => {
                browserd_cdp::node_text_result(result).ok_or(ObservationError::InvalidResult)?
            }
            "click" | "fill" if result["ok"] == true => return Ok(Some(json!({"ok":true}))),
            _ => return Err(ObservationError::InvalidResult),
        };
        Ok(Some(read))
    }
}
