// The public CDP runtime locates stamped ps:<isolate>:<serial> handles only in
// that live isolate. All operations run against the receiver in one JS turn.
use super::{FixtureReadGuard, KitesurfPage, ObservationError, Route, SessionDomCommand};
use serde_json::{Value, json};

const ON_ELEMENT: &str = r#"function(action, expectedUrl, value) {
  const el = this, doc = el.ownerDocument;
  const live = () => el.isConnected && doc === document && doc.defaultView?.document === doc &&
    doc.location.href === expectedUrl;
  if (!live()) return null;
  if (action === 'text') {
    const text = el.innerText != null ? el.innerText : el.textContent;
    const value = String(text || '');
    let end = Math.min(value.length, 60000);
    if (end === 60000 && value.codePointAt(end - 1) > 0xffff) end--;
    return {text: value.slice(0, end)};
  }
  if (el.disabled || el.matches(':disabled')) return null;
  if (action === 'click') {
    if (typeof el.click !== 'function') return null;
    el.scrollIntoView({block:'center',inline:'center'});
    const rect = el.getBoundingClientRect();
    const left = Math.max(0, rect.left), top = Math.max(0, rect.top);
    const right = Math.min(innerWidth, rect.right), bottom = Math.min(innerHeight, rect.bottom);
    if (left >= right || top >= bottom || !live()) return null;
    const hit = doc.elementFromPoint((left + right) / 2, (top + bottom) / 2);
    if (!hit || (hit !== el && !el.contains(hit))) return null;
    let delivered = false;
    const capture = event => { if (event.target === el) delivered = true; };
    el.addEventListener('click', capture, true);
    try { el.click(); } finally { el.removeEventListener('click', capture, true); }
    return delivered ? {ok:true} : null;
  }
  if (action !== 'fill' || el.readOnly) return null;
  const tag = el.tagName.toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA') {
    if (tag === 'INPUT' && ['checkbox','radio','button','submit','reset','image','file','range','color','hidden'].includes(el.type)) return null;
    el.focus();
    if (!live() || el.disabled || el.readOnly || el.matches(':disabled')) return null;
    const proto = tag === 'INPUT' ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    if (setter) setter.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', {bubbles:true}));
    if (!live()) return null;
    el.dispatchEvent(new Event('change', {bubbles:true}));
    return el.value === value ? {ok:true} : null;
  }
  if (!el.isContentEditable) return null;
  el.focus();
  if (!live() || !el.isContentEditable) return null;
  el.textContent = value;
  el.dispatchEvent(new Event('input', {bubbles:true}));
  return el.textContent === value ? {ok:true} : null;
}"#;

impl KitesurfPage {
    pub(super) async fn dispatch_node_command(
        &mut self,
        guard: &FixtureReadGuard,
        command: SessionDomCommand,
        params: &Value,
    ) -> Result<Option<Value>, ObservationError> {
        let action = match command {
            SessionDomCommand::Read if params["field"] == "text" => "text",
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
            let _ = self
                .command("Runtime.releaseObject", json!({"objectId":id}), Route::Page)
                .await;
        }
        let reply = reply?;
        let result = &reply["result"]["value"];
        if reply.get("exceptionDetails").is_some()
            || reply["result"]["type"] != "object"
            || result.as_object().is_none_or(|fields| fields.len() != 1)
        {
            return Err(ObservationError::InvalidResult);
        }
        match action {
            "text" => result["text"]
                .as_str()
                .map(|text| Some(node_text_result(text)))
                .ok_or(ObservationError::InvalidResult),
            "click" | "fill" if result["ok"] == true => Ok(Some(json!({"ok":true}))),
            _ => Err(ObservationError::InvalidResult),
        }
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
