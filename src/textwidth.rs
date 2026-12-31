use unicode_width::UnicodeWidthStr;

/// Terminal display width in columns.  Wide/full-width CJK characters count
/// as two columns while ambiguous-width symbols such as arrows remain one
/// column, matching typical Linux terminal behaviour.
pub fn display_width(value: &str) -> usize {
    value.width()
}

/// Pad a plain string on the right to a terminal display width.
/// Color must be applied after padding so ANSI escape sequences do not
/// participate in width calculations.
pub fn pad_end(value: &str, width: usize) -> String {
    let padding = width.saturating_sub(display_width(value));
    format!("{}{}", value, " ".repeat(padding))
}

/// Pad a plain string on the left to a terminal display width.
pub fn pad_start(value: &str, width: usize) -> String {
    let padding = width.saturating_sub(display_width(value));
    format!("{}{}", " ".repeat(padding), value)
}

/// Maximum terminal display width in a string iterator, with a minimum.
pub fn max_display_width<'a, I>(values: I, minimum: usize) -> usize
where
    I: IntoIterator<Item = &'a str>,
{
    values
        .into_iter()
        .map(display_width)
        .max()
        .unwrap_or(0)
        .max(minimum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cjk_display_width() {
        assert_eq!(display_width("abc"), 3);
        assert_eq!(display_width("哈希"), 4);
        assert_eq!(display_width("哈希获取成功:"), 13);
        assert_eq!(display_width("→"), 1);
    }

    #[test]
    fn test_pad_end_uses_terminal_columns() {
        assert_eq!(pad_end("abc", 5), "abc  ");
        assert_eq!(pad_end("哈希", 5), "哈希 ");
        assert_eq!(pad_end("哈希获取成功:", 13), "哈希获取成功:");
    }

    #[test]
    fn test_pad_start_uses_terminal_columns() {
        assert_eq!(pad_start("abc", 5), "  abc");
        assert_eq!(pad_start("哈希", 5), " 哈希");
    }

    #[test]
    fn test_max_display_width() {
        assert_eq!(max_display_width(["abc", "哈希"], 0), 4);
        assert_eq!(max_display_width(["abc"], 10), 10);
    }
}
