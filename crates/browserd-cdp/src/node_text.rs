use serde_json::{Value, json};

/// The worker records serialized JSON, so quotes and control characters also count
/// towards its 64 KiB inline result limit.
pub fn node_text_result(result: &Value) -> Option<Value> {
    let (text, original) = if let Some(text) = result.as_str() {
        (text, text.len() as u64)
    } else {
        let fields = result.as_object()?;
        let text = fields.get("text")?.as_str()?;
        let bytes = match (fields.len(), fields.get("original_bytes")) {
            (1, None) => text.len() as u64,
            (2, Some(bytes)) => bytes.as_u64()?,
            _ => return None,
        };
        (text, bytes)
    };
    if original < text.len() as u64 {
        return None;
    }
    if original == text.len() as u64
        && serde_json::to_vec(&json!({"text":text})).ok()?.len() <= 65_536
    {
        return Some(json!({"text":text}));
    }
    let mut result = json!({"text":"","truncated":true,"original_bytes":original});
    let mut remaining = 65_536_usize.checked_sub(serde_json::to_vec(&result).ok()?.len())?;
    let mut end = 0;
    for (index, ch) in text.char_indices() {
        let escaped_len = match ch {
            '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
            '\0'..='\x1f' => 6,
            _ => ch.len_utf8(),
        };
        if escaped_len > remaining {
            break;
        }
        remaining -= escaped_len;
        end = index + ch.len_utf8();
    }
    result["text"] = json!(&text[..end]);
    Some(result)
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
            let result = node_text_result(&json!({"text":text})).ok_or("invalid text")?;
            let prefix = result["text"].as_str().ok_or("missing string result")?;
            assert!(text.starts_with(prefix));
            assert!(serde_json::to_vec(&result)?.len() <= 65_536);
            if let Some(next) = text[prefix.len()..].chars().next() {
                assert_eq!(result["truncated"], true);
                assert_eq!(result["original_bytes"], text.len());
                let mut longer = result.clone();
                longer["text"] = json!(format!("{prefix}{next}"));
                assert!(serde_json::to_vec(&longer)?.len() > 65_536);
            }
        }
        let limited = node_text_result(&json!({"text":"한","original_bytes":66_666}))
            .ok_or("invalid prefix")?;
        assert_eq!(
            limited,
            json!({"text":"한","original_bytes":66_666,"truncated":true})
        );
        Ok(())
    }
}
