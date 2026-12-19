//! Lightweight language-aware lexing for line-oriented SAST matching.
//!
//! The lexer marks comments (replaced with spaces) and string literals while
//! preserving original byte lengths and code text. Rules run against the
//! masked line and accept matches only when they start in code, which prevents
//! patterns inside comments or string literals from triggering findings.

/// Source languages supported by the initial SAST rule set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Language {
    Rust,
    JavaScript,
    TypeScript,
    Python,
}

impl Language {
    /// Stable lowercase identifier used by discovery and reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Python => "python",
        }
    }

    /// Parse a discovery language identifier.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "rust" => Some(Self::Rust),
            "javascript" => Some(Self::JavaScript),
            "typescript" => Some(Self::TypeScript),
            "python" => Some(Self::Python),
            _ => None,
        }
    }

    fn is_js_like(self) -> bool {
        matches!(self, Self::JavaScript | Self::TypeScript)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteClass {
    Code,
    String,
    Comment,
}

/// Masked representation of one source line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedLine {
    /// Original line with comment bytes replaced by ASCII spaces.
    pub text: String,
    classes: Vec<ByteClass>,
}

impl MaskedLine {
    /// Whether the byte at `byte_index` is outside comments and string literals.
    pub fn is_code_at(&self, byte_index: usize) -> bool {
        self.classes.get(byte_index) == Some(&ByteClass::Code)
    }

    /// Same-length view with both comments and string literals replaced by
    /// ASCII spaces, useful for structural checks around literal arguments.
    pub fn code_text(&self) -> String {
        let mut bytes = self.text.as_bytes().to_vec();
        for (index, class) in self.classes.iter().enumerate() {
            if *class != ByteClass::Code {
                bytes[index] = b' ';
            }
        }
        String::from_utf8(bytes).expect("masking preserves valid UTF-8")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexState {
    Normal,
    BlockComment { depth: usize },
    RustString,
    RustRawString { hashes: usize },
    JsTemplate,
    PyTriple { quote: u8 },
}

/// Stateful line lexer. State carries block comments, normal/raw strings,
/// template literals and Python triple-quoted strings across line boundaries.
#[derive(Debug, Clone)]
pub struct LineLexer {
    language: Language,
    state: LexState,
}

impl LineLexer {
    pub fn new(language: Language) -> Self {
        Self {
            language,
            state: LexState::Normal,
        }
    }

    /// Mask comments for one line while retaining string literals for rules
    /// that inspect literal arguments (for example shell names or hash names).
    pub fn mask_line(&mut self, line: &str) -> MaskedLine {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut output = bytes.to_vec();
        let mut classes = vec![ByteClass::Code; len];
        let mut i = 0usize;

        while i < len {
            match self.state {
                LexState::BlockComment { depth } => {
                    if bytes[i..].starts_with(b"/*") {
                        mark_comment(&mut output, &mut classes, i, i + 2);
                        if self.language == Language::Rust {
                            self.state = LexState::BlockComment { depth: depth + 1 };
                        }
                        i += 2;
                    } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        mark_comment(&mut output, &mut classes, i, i + 2);
                        self.state = if depth <= 1 {
                            LexState::Normal
                        } else {
                            LexState::BlockComment { depth: depth - 1 }
                        };
                        i += 2;
                    } else {
                        mark_comment(&mut output, &mut classes, i, i + 1);
                        i += 1;
                    }
                }
                LexState::RustString => {
                    classes[i] = ByteClass::String;
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < len {
                            classes[i] = ByteClass::String;
                            i += 1;
                        }
                    } else if bytes[i] == b'"' {
                        i += 1;
                        self.state = LexState::Normal;
                    } else {
                        i += 1;
                    }
                }
                LexState::RustRawString { hashes } => {
                    classes[i] = ByteClass::String;
                    let closes = bytes[i] == b'"'
                        && i + 1 + hashes <= len
                        && bytes[i + 1..i + 1 + hashes]
                            .iter()
                            .all(|byte| *byte == b'#');
                    if closes {
                        for class in &mut classes[i..i + 1 + hashes] {
                            *class = ByteClass::String;
                        }
                        i += 1 + hashes;
                        self.state = LexState::Normal;
                    } else {
                        i += 1;
                    }
                }
                LexState::JsTemplate => {
                    classes[i] = ByteClass::String;
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < len {
                            classes[i] = ByteClass::String;
                            i += 1;
                        }
                    } else if bytes[i] == b'`' {
                        i += 1;
                        self.state = LexState::Normal;
                    } else {
                        i += 1;
                    }
                }
                LexState::PyTriple { quote } => {
                    if bytes[i] == b'\\' {
                        classes[i] = ByteClass::String;
                        i += 1;
                        if i < len {
                            classes[i] = ByteClass::String;
                            i += 1;
                        }
                    } else if i + 2 < len
                        && bytes[i] == quote
                        && bytes[i + 1] == quote
                        && bytes[i + 2] == quote
                    {
                        for class in &mut classes[i..i + 3] {
                            *class = ByteClass::String;
                        }
                        i += 3;
                        self.state = LexState::Normal;
                    } else {
                        classes[i] = ByteClass::String;
                        i += 1;
                    }
                }
                LexState::Normal => {
                    if (self.language == Language::Python && bytes[i] == b'#')
                        || (bytes[i..].starts_with(b"//") && self.language != Language::Python)
                    {
                        mark_comment(&mut output, &mut classes, i, len);
                        i = len;
                    } else if bytes[i..].starts_with(b"/*") && self.language != Language::Python {
                        mark_comment(&mut output, &mut classes, i, i + 2);
                        i += 2;
                        self.state = LexState::BlockComment { depth: 1 };
                    } else if self.language == Language::Rust && bytes[i] == b'r' {
                        let mut j = i + 1;
                        while j < len && bytes[j] == b'#' {
                            j += 1;
                        }
                        if j < len && bytes[j] == b'"' {
                            let hashes = j - (i + 1);
                            for class in &mut classes[i..=j] {
                                *class = ByteClass::String;
                            }
                            i = j + 1;
                            self.state = LexState::RustRawString { hashes };
                        } else {
                            i += 1;
                        }
                    } else if self.language == Language::Rust && bytes[i] == b'\'' {
                        if let Some(end) = find_rust_char_end(bytes, i) {
                            for class in &mut classes[i..=end] {
                                *class = ByteClass::String;
                            }
                            i = end + 1;
                        } else {
                            i += 1;
                        }
                    } else if self.language.is_js_like() && bytes[i] == b'`' {
                        classes[i] = ByteClass::String;
                        i += 1;
                        self.state = LexState::JsTemplate;
                    } else if bytes[i] == b'"' || bytes[i] == b'\'' {
                        let quote = bytes[i];
                        if self.language == Language::Python
                            && i + 2 < len
                            && bytes[i + 1] == quote
                            && bytes[i + 2] == quote
                        {
                            for class in &mut classes[i..i + 3] {
                                *class = ByteClass::String;
                            }
                            i += 3;
                            self.state = LexState::PyTriple { quote };
                        } else if self.language == Language::Rust && quote == b'"' {
                            let Some(end) = find_rust_string_end(bytes, i) else {
                                classes[i] = ByteClass::String;
                                i += 1;
                                self.state = LexState::RustString;
                                continue;
                            };
                            for class in &mut classes[i..=end] {
                                *class = ByteClass::String;
                            }
                            i = end + 1;
                        } else {
                            i = scan_quoted(bytes, &mut classes, i, quote);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
        }

        // Only comment bytes are changed (to ASCII spaces) and string bytes are
        // retained unchanged, so the output remains valid UTF-8 at the same
        // byte offsets as the original line.
        let text = String::from_utf8(output).expect("masking preserves valid UTF-8");
        MaskedLine { text, classes }
    }
}

fn mark_comment(output: &mut [u8], classes: &mut [ByteClass], start: usize, end: usize) {
    for index in start..end {
        output[index] = b' ';
        classes[index] = ByteClass::Comment;
    }
}

fn scan_quoted(bytes: &[u8], classes: &mut [ByteClass], start: usize, quote: u8) -> usize {
    let len = bytes.len();
    classes[start] = ByteClass::String;
    let mut i = start + 1;
    while i < len {
        classes[i] = ByteClass::String;
        if bytes[i] == b'\\' {
            if i + 1 < len {
                classes[i + 1] = ByteClass::String;
                i += 2;
            } else {
                i += 1;
            }
        } else if bytes[i] == quote {
            return i + 1;
        } else {
            i += 1;
        }
    }
    len
}

fn find_rust_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
        } else if bytes[i] == b'"' {
            return Some(i);
        } else {
            i += 1;
        }
    }
    None
}

fn find_rust_char_end(bytes: &[u8], start: usize) -> Option<usize> {
    // Single-byte character literal such as 'a' (but not a lifetime 'a).
    if start + 2 < bytes.len()
        && bytes[start + 1] != b'\\'
        && bytes[start + 1] != b'\''
        && bytes[start + 2] == b'\''
    {
        return Some(start + 2);
    }
    // Multi-byte UTF-8 character literal.
    if start + 1 < bytes.len() {
        let first = bytes[start + 1];
        let width = if first < 0x80 {
            1
        } else if first >> 5 == 0b110 {
            2
        } else if first >> 4 == 0b1110 {
            3
        } else if first >> 3 == 0b1_1110 {
            4
        } else {
            0
        };
        if width > 1 && start + 1 + width < bytes.len() && bytes[start + 1 + width] == b'\'' {
            return Some(start + 1 + width);
        }
    }
    // Escaped character literal such as '\n', '\'' or '\u{1F600}'.
    if bytes.get(start + 1) == Some(&b'\\') {
        let limit = bytes.len().min(start + 16);
        let mut i = start + 3;
        while i < limit {
            if bytes[i] == b'\'' {
                return Some(i);
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_roundtrips_discovery_names() {
        for language in [
            Language::Rust,
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
        ] {
            assert_eq!(Language::parse(language.as_str()), Some(language));
        }
        assert_eq!(Language::parse("go"), None);
        assert_eq!(Language::parse("Rust"), None);
    }

    #[test]
    fn rust_comments_and_strings_are_masked_without_changing_offsets() {
        let mut lexer = LineLexer::new(Language::Rust);
        let line = r#"let s = "eval(x)"; // unsafe { }"#;
        let masked = lexer.mask_line(line);
        assert_eq!(masked.text.len(), line.len());
        assert!(masked.text.contains("eval(x)"));
        assert!(masked.text.contains("let s"));
        let comment_start = line.find("//").unwrap();
        assert!(masked.text[comment_start..].trim().is_empty());
        assert!(!masked.is_code_at(line.find("eval").unwrap()));
        assert!(!masked.is_code_at(comment_start + 3));
        assert!(masked.is_code_at(0));
    }

    #[test]
    fn rust_block_comments_nest_across_lines_and_raw_strings_are_strings() {
        let mut lexer = LineLexer::new(Language::Rust);
        let first = lexer.mask_line("/* outer /* inner");
        assert!(first.text.trim().is_empty());
        let second = lexer.mask_line("still comment */ still */ unsafe { }");
        assert!(second.text.contains("unsafe { }"));
        assert!(!second.is_code_at(0));

        let raw = lexer.mask_line(r##"let s = r#"eval("x")"#; eval(y)"##);
        assert_eq!(raw.text, r##"let s = r#"eval("x")"#; eval(y)"##);
        assert!(!raw.is_code_at(raw.text.find("eval").unwrap()));
        let real_eval = raw.text.rfind("eval").unwrap();
        assert!(raw.is_code_at(real_eval));
    }

    #[test]
    fn javascript_template_strings_and_comments_are_tracked() {
        let mut lexer = LineLexer::new(Language::JavaScript);
        let first = lexer.mask_line("const t = `eval(x)");
        assert!(!first.is_code_at(first.text.find("eval").unwrap()));
        let second_line = "still template`; // innerHTML = x";
        let second = lexer.mask_line(second_line);
        let template_end = second.text.find('`').unwrap();
        assert!(!second.is_code_at(template_end.saturating_sub(2)));
        let comment = second_line.find("//").unwrap();
        assert!(second.text[comment..].trim().is_empty());
        let third = lexer.mask_line("eval(y); /* innerHTML = x */");
        assert!(third.is_code_at(third.text.find("eval").unwrap()));
        assert!(third.text.contains("eval(y);"));
        assert!(!third.text.contains("innerHTML = x"));
        assert!(!third.is_code_at("eval(y); /* innerHTML = x */".find("innerHTML").unwrap()));
    }

    #[test]
    fn python_comments_triple_strings_and_prefixes_are_handled() {
        let mut lexer = LineLexer::new(Language::Python);
        let doc = lexer.mask_line("def f():");
        assert!(doc.is_code_at(0));
        let first = lexer.mask_line("    \"\"\"os.system('ls')");
        assert!(!first.is_code_at(first.text.find("os.system").unwrap()));
        let second = lexer.mask_line("    eval(x)");
        assert!(!second.is_code_at(second.text.find("eval").unwrap()));
        let third_line = "    \"\"\"; eval(y)  # verify=False";
        let third = lexer.mask_line(third_line);
        let eval = third.text.find("eval(y)").unwrap();
        assert!(third.is_code_at(eval));
        let comment = third_line.find('#').unwrap();
        assert!(third.text[comment..].trim().is_empty());
        let string = lexer.mask_line("value = r\"pickle.loads(data)\"");
        assert!(!string.is_code_at(string.text.find("pickle").unwrap()));
    }

    #[test]
    fn rust_lifetimes_are_not_treated_as_characters() {
        let mut lexer = LineLexer::new(Language::Rust);
        let masked = lexer.mask_line("fn read<'a>(s: &'a str) -> &'a str { s }");
        assert_eq!(masked.text, "fn read<'a>(s: &'a str) -> &'a str { s }");
        assert!(masked.is_code_at(masked.text.find("read").unwrap()));
    }
}
