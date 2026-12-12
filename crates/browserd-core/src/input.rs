//! Shared admission and execution rules for browser actions.

pub const WAIT_RESPONSE_MARGIN_MS: u64 = 50;

pub fn wait_fits(timeout_ms: u64, quiet_ms: Option<u64>) -> bool {
    let available = timeout_ms.saturating_sub(WAIT_RESPONSE_MARGIN_MS);
    available > 0 && quiet_ms.is_none_or(|quiet| (1..=30_000).contains(&quiet) && quiet < available)
}

/// A resolved keyboard key ready for `Input.dispatchKeyEvent`.
pub struct KeyStroke {
    pub key: String,
    pub code: String,
    pub virtual_key_code: i64,
    pub text: Option<String>,
}

/// Resolves a `press_key` key name into the CDP fields a key event needs.
///
/// Named keys (Enter, Tab, arrows, editing and navigation keys) carry the virtual key code
/// Chromium requires to trigger their default action; a single printable character is sent
/// as inserted text with a best-effort code. Anything else is unresolvable and rejected.
pub fn resolve_key_stroke(key: &str) -> Option<KeyStroke> {
    if key.is_empty() || key.len() > 64 || key.chars().any(char::is_control) {
        return None;
    }
    let key = if key == "Space" { " " } else { key };
    let named = |code: &str, virtual_key_code: i64, text: Option<&str>| KeyStroke {
        key: key.to_owned(),
        code: code.to_owned(),
        virtual_key_code,
        text: text.map(str::to_owned),
    };
    let stroke = match key {
        "Control" => named("ControlLeft", 17, None),
        "Shift" => named("ShiftLeft", 16, None),
        "Alt" => named("AltLeft", 18, None),
        "Meta" => named("MetaLeft", 91, None),
        "Insert" => named("Insert", 45, None),
        "Enter" => named("Enter", 13, Some("\r")),
        "Tab" => named("Tab", 9, Some("\t")),
        "Backspace" => named("Backspace", 8, None),
        "Delete" => named("Delete", 46, None),
        "Escape" => named("Escape", 27, None),
        "ArrowUp" => named("ArrowUp", 38, None),
        "ArrowDown" => named("ArrowDown", 40, None),
        "ArrowLeft" => named("ArrowLeft", 37, None),
        "ArrowRight" => named("ArrowRight", 39, None),
        "Home" => named("Home", 36, None),
        "End" => named("End", 35, None),
        "PageUp" => named("PageUp", 33, None),
        "PageDown" => named("PageDown", 34, None),
        " " => named("Space", 32, Some(" ")),
        function if function.starts_with('F') && function.len() > 1 => {
            let index = function[1..].parse::<u8>().ok()?;
            if !(1..=24).contains(&index) || function != format!("F{index}") {
                return None;
            }
            named(function, 111 + i64::from(index), None)
        }
        other => {
            let mut chars = other.chars();
            match (chars.next(), chars.next()) {
                (Some(character), None) => {
                    let (code, virtual_key_code) = if character.is_ascii_alphabetic() {
                        let upper = character.to_ascii_uppercase();
                        (format!("Key{upper}"), i64::from(u32::from(upper)))
                    } else if character.is_ascii_digit() {
                        (format!("Digit{character}"), i64::from(u32::from(character)))
                    } else {
                        (String::new(), 0)
                    };
                    KeyStroke {
                        key: other.to_owned(),
                        code,
                        virtual_key_code,
                        text: Some(other.to_owned()),
                    }
                }
                _ => return None,
            }
        }
    };
    Some(stroke)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn named_keys_map_to_chromium_codes() {
        for (key, code) in [
            ("Space", 32),
            (" ", 32),
            ("Control", 17),
            ("Shift", 16),
            ("Alt", 18),
            ("Meta", 91),
            ("Enter", 13),
            ("Tab", 9),
            ("ArrowDown", 40),
        ] {
            assert_eq!(
                resolve_key_stroke(key).map(|s| s.virtual_key_code),
                Some(code)
            );
        }
        for n in 1..=24 {
            assert_eq!(
                resolve_key_stroke(&format!("F{n}")).map(|s| s.virtual_key_code),
                Some(111 + n)
            );
        }
        for key in ["", "F0", "F01", "F25", "F+1", "NotAKey", "Enter\n", "\t"] {
            assert!(resolve_key_stroke(key).is_none());
        }
    }
}
