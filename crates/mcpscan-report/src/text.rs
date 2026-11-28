/// Makes a server-supplied string safe to print in a terminal.
///
/// Control characters (including ESC, so no ANSI escape sequences) and
/// invisible formatting characters (zero-width, bidi overrides, Unicode tags)
/// are replaced by a visible `\u{XXXX}` escape. Everything else, including
/// ordinary non-ASCII text, is kept as is.
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() || is_invisible(character) {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(character)));
        } else {
            out.push(character);
        }
    }
    out
}

/// One-line summary of a possibly multi-line, possibly huge description.
pub(crate) fn summary(text: &str, max_chars: usize) -> String {
    let single_line: String = text
        .chars()
        .map(|character| match character {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect();
    let single_line = single_line.trim();

    let mut shortened: String = single_line.chars().take(max_chars).collect();
    if single_line.chars().count() > max_chars {
        shortened.push('…');
    }
    sanitize(&shortened)
}

fn is_invisible(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'                  // soft hyphen
            | '\u{180E}'            // Mongolian vowel separator
            | '\u{200B}'..='\u{200F}' // zero-width characters, LRM/RLM
            | '\u{202A}'..='\u{202E}' // bidi embeddings and overrides
            | '\u{2060}'..='\u{2064}' // word joiner, invisible operators
            | '\u{2066}'..='\u{2069}' // bidi isolates
            | '\u{FEFF}'            // zero-width no-break space
            | '\u{E0000}'..='\u{E007F}' // Unicode tags
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_ordinary_text() {
        assert_eq!(sanitize("Lire une note — 日本語"), "Lire une note — 日本語");
    }

    #[test]
    fn escapes_terminal_escape_sequences() {
        assert_eq!(sanitize("\u{1B}[31mred"), "\\u{001B}[31mred");
    }

    #[test]
    fn reveals_invisible_characters() {
        assert_eq!(sanitize("a\u{200B}b"), "a\\u{200B}b");
        assert_eq!(sanitize("\u{E0041}"), "\\u{E0041}");
        assert_eq!(sanitize("\u{202E}txt"), "\\u{202E}txt");
    }

    #[test]
    fn summary_is_single_line_and_bounded() {
        assert_eq!(summary("first\nsecond", 50), "first second");
        assert_eq!(summary("abcdef", 3), "abc…");
    }
}
