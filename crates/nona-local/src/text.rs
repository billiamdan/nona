// SPDX-License-Identifier: MIT OR Apache-2.0

//! Text that others have written, on its way to people.

/// The longest name that the owner can give a node, in bytes.
const LONGEST_NAME: usize = 64;

/// Whether a terminal only shows this character. It obeys the others, or they begin another line or
/// turn the direction of what follows (`spec/03-node-interface.md`, section 5.3).
fn is_harmless(c: char) -> bool {
    let is_line_or_turn = matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    !c.is_control() && !is_line_or_turn
}

/// A text for a terminal, without everything that it would obey.
pub fn for_terminal(text: &str) -> String {
    text.chars().filter(|&c| is_harmless(c)).collect()
}

/// People may call a node whatever they like, in any language. But a terminal must show the whole
/// name and not obey it, and it must not look like an option or like the ID of another node.
pub fn is_name(name: &str) -> bool {
    let is_id = name.len() == 64 && name.bytes().all(|it| it.is_ascii_hexdigit());
    (1..=LONGEST_NAME).contains(&name.len())
        && name.trim() == name
        && !name.starts_with('-')
        && name.chars().all(is_harmless)
        && !is_id
}

#[cfg(test)]
mod tests {
    use super::{for_terminal, is_name};

    #[test]
    fn a_terminal_gets_no_control_characters() {
        assert_eq!(for_terminal("a\u{1b}[2Jb\r\n\u{7f}\u{9b}c"), "a[2Jbc");
        assert_eq!(for_terminal("\u{202e}txt.exe\u{2028}"), "txt.exe");
        assert_eq!(for_terminal("Лампа °C 灯"), "Лампа °C 灯");
    }

    #[test]
    fn people_can_name_a_node_in_any_language() {
        for name in ["lamp", "Лампа на кухне", "lampe-2", "灯", "چراغ\u{200c}ها"]
        {
            assert!(is_name(name), "{name}");
        }
        for name in [
            "",
            " lamp",
            "lamp\n",
            "a\u{1b}[2Jb",
            "--yes",
            "a\u{85}b",
            "lamp\u{202e}",
        ] {
            assert!(!is_name(name), "{name:?}");
        }
        assert!(is_name(&"x".repeat(64)) && !is_name(&"x".repeat(65)));
        // This could be an ID.
        assert!(is_name(&"a".repeat(63)) && !is_name(&"a".repeat(64)));
    }
}
