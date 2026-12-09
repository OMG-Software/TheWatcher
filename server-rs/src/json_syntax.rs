//! The syntax check of nlohmann/json 3.12.0, the parser the C++ server used.
//!
//! [`check`] decides which documents are accepted and words the error for one
//! that is not, byte for byte as `nlohmann::json::parse` does, so a malformed
//! request body gets the C++ server's `400` message. serde_json then builds
//! the value from the bytes this check accepted (see [`crate::json::parse`]).
//!
//! It is a port of nlohmann's lexer and parser state machines, kept to what
//! decides acceptance and the message: the position (line and column, counted
//! in bytes, with the end of input counted as a read), the text read since the
//! last string or number token began ("last read"), the error texts and the
//! token names. Two of nlohmann's rules are easy to miss: a NUL byte between
//! tokens ends the input (anything after it is ignored), and a number too large
//! for a double is the `out_of_range.406` error rather than a syntax error.

use std::ops::Range;

use crate::json::JsonError;

/// The bytes of a document the check accepted: after a UTF-8 byte order mark,
/// and up to the end of the input or a NUL byte between tokens.
pub type Document = Range<usize>;

/// Checks `text` as nlohmann/json 3.12.0 parses it (strict: nothing but white
/// space may follow the value). Returns the document's bytes, or nlohmann's
/// exception message.
pub fn check(text: &[u8]) -> Result<Document, JsonError> {
    Parser::new(text).parse()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Uninitialized,
    LiteralTrue,
    LiteralFalse,
    LiteralNull,
    ValueString,
    ValueUnsigned,
    ValueInteger,
    ValueFloat,
    BeginArray,
    BeginObject,
    EndArray,
    EndObject,
    NameSeparator,
    ValueSeparator,
    ParseError,
    EndOfInput,
    LiteralOrValue,
}

/// `lexer_base::token_type_name`.
fn token_name(token: Token) -> &'static str {
    match token {
        Token::Uninitialized => "<uninitialized>",
        Token::LiteralTrue => "true literal",
        Token::LiteralFalse => "false literal",
        Token::LiteralNull => "null literal",
        Token::ValueString => "string literal",
        Token::ValueUnsigned | Token::ValueInteger | Token::ValueFloat => "number literal",
        Token::BeginArray => "'['",
        Token::BeginObject => "'{'",
        Token::EndArray => "']'",
        Token::EndObject => "'}'",
        Token::NameSeparator => "':'",
        Token::ValueSeparator => "','",
        Token::ParseError => "<parse error>",
        Token::EndOfInput => "end of input",
        Token::LiteralOrValue => "'[', '{', or a literal",
    }
}

/// The names nlohmann gives control characters U+0000 to U+001F.
/// How much of "last read" an error message shows: enough to see where a token
/// went wrong, not a whole body of whitespace.
const LAST_READ_SHOWN_BYTES: usize = 64;

const CONTROL_NAMES: [&str; 32] = [
    "NUL", "SOH", "STX", "ETX", "EOT", "ENQ", "ACK", "BEL", "BS", "HT", "LF", "VT", "FF", "CR", "SO", "SI", "DLE",
    "DC1", "DC2", "DC3", "DC4", "NAK", "SYN", "ETB", "CAN", "EM", "SUB", "ESC", "FS", "GS", "RS", "US",
];

/// nlohmann's message for control character `byte` inside a string.
fn control_character_message(byte: u8) -> String {
    let short = match byte {
        0x08 => " or \\b",
        0x09 => " or \\t",
        0x0A => " or \\n",
        0x0C => " or \\f",
        0x0D => " or \\r",
        _ => "",
    };
    format!(
        "invalid string: control character U+{byte:04X} ({}) must be escaped to \\u{byte:04X}{short}",
        CONTROL_NAMES[usize::from(byte)]
    )
}

/// nlohmann's `lexer`: one byte at a time, with its position and the text read
/// since the last string or number began.
struct Lexer<'a> {
    input: &'a [u8],
    /// The index of the next byte the input gives.
    next: usize,
    /// The byte last read; `None` at the end of the input.
    current: Option<u8>,
    next_unget: bool,
    chars_read_total: usize,
    chars_read_current_line: usize,
    lines_read: usize,
    token_string: Vec<u8>,
    /// The text of the number being scanned.
    number: Vec<u8>,
    float_value: f64,
    error_message: String,
    /// Where the document starts: after a byte order mark.
    start: usize,
    /// Where the input ended: its length, or the index of a NUL byte.
    end: usize,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            next: 0,
            current: None,
            next_unget: false,
            chars_read_total: 0,
            chars_read_current_line: 0,
            lines_read: 0,
            token_string: Vec::new(),
            number: Vec::new(),
            float_value: 0.0,
            error_message: String::new(),
            start: 0,
            end: input.len(),
        }
    }

    fn get(&mut self) -> Option<u8> {
        self.chars_read_total += 1;
        self.chars_read_current_line += 1;
        if self.next_unget {
            self.next_unget = false;
        } else {
            self.current = self.input.get(self.next).copied();
            if self.current.is_some() {
                self.next += 1;
            }
        }
        if let Some(byte) = self.current {
            self.token_string.push(byte);
        }
        if self.current == Some(b'\n') {
            self.lines_read += 1;
            self.chars_read_current_line = 0;
        }
        self.current
    }

    fn unget(&mut self) {
        self.next_unget = true;
        self.chars_read_total -= 1;
        if self.chars_read_current_line == 0 {
            if self.lines_read > 0 {
                self.lines_read -= 1;
            }
        } else {
            self.chars_read_current_line -= 1;
        }
        if self.current.is_some() {
            self.token_string.pop();
        }
    }

    /// Starts a string or number token: "last read" begins at its first byte.
    fn reset(&mut self) {
        self.token_string.clear();
        self.number.clear();
        if let Some(byte) = self.current {
            self.token_string.push(byte);
        }
    }

    fn fail(&mut self, message: impl Into<String>) -> Token {
        self.error_message = message.into();
        Token::ParseError
    }

    /// "last read": control characters as `<U+XXXX>`, other bytes as they are
    /// (shown here with ill-formed UTF-8 replaced, as it cannot be sent).
    /// nlohmann shows everything read since the token began, which after a long
    /// run of whitespace is the whole body; only the last
    /// `LAST_READ_SHOWN_BYTES` are shown, after `...`, from a character start.
    fn token_string(&self) -> String {
        let read = self.token_string.as_slice();
        let (cut, mut tail) = match read.len().checked_sub(LAST_READ_SHOWN_BYTES) {
            Some(start) if start > 0 => (true, &read[start..]),
            _ => (false, read),
        };
        if cut {
            while let [first, rest @ ..] = tail {
                if *first & 0xC0 != 0x80 {
                    break;
                }
                tail = rest;
            }
        }
        let mut shown = Vec::with_capacity(tail.len() + 3);
        if cut {
            shown.extend_from_slice(b"...");
        }
        for &byte in tail {
            if byte <= 0x1F {
                shown.extend_from_slice(format!("<U+{byte:04X}>").as_bytes());
            } else {
                shown.push(byte);
            }
        }
        String::from_utf8_lossy(&shown).into_owned()
    }

    fn position(&self) -> String {
        format!(
            " at line {}, column {}",
            self.lines_read + 1,
            self.chars_read_current_line
        )
    }

    fn skip_bom(&mut self) -> bool {
        if self.get() == Some(0xEF) {
            let skipped = self.get() == Some(0xBB) && self.get() == Some(0xBF);
            if skipped {
                self.start = 3;
            }
            return skipped;
        }
        self.unget();
        true
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.get(), Some(b' ' | b'\t' | b'\n' | b'\r')) {}
    }

    fn scan(&mut self) -> Token {
        if self.chars_read_total == 0 && !self.skip_bom() {
            return self.fail("invalid BOM; must be 0xEF 0xBB 0xBF if given");
        }
        self.skip_whitespace();
        match self.current {
            Some(b'[') => Token::BeginArray,
            Some(b']') => Token::EndArray,
            Some(b'{') => Token::BeginObject,
            Some(b'}') => Token::EndObject,
            Some(b':') => Token::NameSeparator,
            Some(b',') => Token::ValueSeparator,
            Some(b't') => self.scan_literal(b"true", Token::LiteralTrue),
            Some(b'f') => self.scan_literal(b"false", Token::LiteralFalse),
            Some(b'n') => self.scan_literal(b"null", Token::LiteralNull),
            Some(b'"') => self.scan_string(),
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            Some(0) => {
                // The NUL byte just read ends the input.
                self.end = self.next - 1;
                Token::EndOfInput
            }
            None => Token::EndOfInput,
            Some(_) => self.fail("invalid literal"),
        }
    }

    fn scan_literal(&mut self, literal: &[u8], token: Token) -> Token {
        for &expected in &literal[1..] {
            if self.get() != Some(expected) {
                return self.fail("invalid literal");
            }
        }
        token
    }

    /// Four hex digits after `\u`, or `None` at the first byte that is not one.
    fn codepoint(&mut self) -> Option<u32> {
        let mut codepoint = 0;
        for _ in 0..4 {
            let digit = match self.get() {
                Some(byte @ b'0'..=b'9') => byte - b'0',
                Some(byte @ b'A'..=b'F') => byte - b'A' + 10,
                Some(byte @ b'a'..=b'f') => byte - b'a' + 10,
                _ => return None,
            };
            codepoint = (codepoint << 4) | u32::from(digit);
        }
        Some(codepoint)
    }

    /// Reads one continuation byte per range; false (with the message) at the
    /// first that is outside its range.
    fn bytes_in_ranges(&mut self, ranges: &[(u8, u8)]) -> bool {
        for &(low, high) in ranges {
            if !self.get().is_some_and(|byte| (low..=high).contains(&byte)) {
                self.error_message = "invalid string: ill-formed UTF-8 byte".to_string();
                return false;
            }
        }
        true
    }

    fn scan_string(&mut self) -> Token {
        self.reset();
        loop {
            let ranges: &[(u8, u8)] = match self.get() {
                None => return self.fail("invalid string: missing closing quote"),
                Some(b'"') => return Token::ValueString,
                Some(b'\\') => match self.scan_escape() {
                    Ok(()) => continue,
                    Err(message) => return self.fail(message),
                },
                Some(byte @ 0x00..=0x1F) => return self.fail(control_character_message(byte)),
                Some(0x20..=0x7F) => continue,
                Some(0xC2..=0xDF) => &[(0x80, 0xBF)],
                Some(0xE0) => &[(0xA0, 0xBF), (0x80, 0xBF)],
                Some(0xE1..=0xEC | 0xEE | 0xEF) => &[(0x80, 0xBF), (0x80, 0xBF)],
                Some(0xED) => &[(0x80, 0x9F), (0x80, 0xBF)],
                Some(0xF0) => &[(0x90, 0xBF), (0x80, 0xBF), (0x80, 0xBF)],
                Some(0xF1..=0xF3) => &[(0x80, 0xBF), (0x80, 0xBF), (0x80, 0xBF)],
                Some(0xF4) => &[(0x80, 0x8F), (0x80, 0xBF), (0x80, 0xBF)],
                Some(_) => return self.fail("invalid string: ill-formed UTF-8 byte"),
            };
            if !self.bytes_in_ranges(ranges) {
                return Token::ParseError;
            }
        }
    }

    /// The escape after a backslash.
    fn scan_escape(&mut self) -> Result<(), &'static str> {
        const HEX_DIGITS: &str = "invalid string: '\\u' must be followed by 4 hex digits";
        const LONE_HIGH: &str = "invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF";
        match self.get() {
            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => Ok(()),
            Some(b'u') => {
                let high = self.codepoint().ok_or(HEX_DIGITS)?;
                if (0xD800..=0xDBFF).contains(&high) {
                    if !(self.get() == Some(b'\\') && self.get() == Some(b'u')) {
                        return Err(LONE_HIGH);
                    }
                    let low = self.codepoint().ok_or(HEX_DIGITS)?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(LONE_HIGH);
                    }
                } else if (0xDC00..=0xDFFF).contains(&high) {
                    return Err("invalid string: surrogate U+DC00..U+DFFF must follow U+D800..U+DBFF");
                }
                Ok(())
            }
            _ => Err("invalid string: forbidden character after backslash"),
        }
    }

    fn scan_number(&mut self) -> Token {
        enum State {
            Minus,
            Zero,
            Any1,
            Decimal1,
            Decimal2,
            Exponent,
            Sign,
            Any2,
        }
        self.reset();
        let mut float = false;
        let mut state = match self.current {
            Some(b'-') => State::Minus,
            Some(b'0') => State::Zero,
            _ => State::Any1,
        };
        self.number.extend(self.current);
        loop {
            let byte = self.get();
            state = match (state, byte) {
                (State::Minus, Some(b'0')) => State::Zero,
                (State::Minus, Some(b'1'..=b'9')) => State::Any1,
                (State::Minus, _) => return self.fail("invalid number; expected digit after '-'"),
                (State::Zero | State::Any1, Some(b'.')) => State::Decimal1,
                (State::Zero | State::Any1 | State::Decimal2, Some(b'e' | b'E')) => State::Exponent,
                (State::Any1, Some(b'0'..=b'9')) => State::Any1,
                (State::Decimal1, Some(b'0'..=b'9')) => State::Decimal2,
                (State::Decimal1, _) => return self.fail("invalid number; expected digit after '.'"),
                (State::Decimal2, Some(b'0'..=b'9')) => State::Decimal2,
                (State::Exponent, Some(b'+' | b'-')) => State::Sign,
                (State::Exponent | State::Sign | State::Any2, Some(b'0'..=b'9')) => State::Any2,
                (State::Exponent, _) => {
                    return self.fail("invalid number; expected '+', '-', or digit after exponent");
                }
                (State::Sign, _) => return self.fail("invalid number; expected digit after exponent sign"),
                (State::Zero | State::Any1 | State::Decimal2 | State::Any2, _) => break,
            };
            if matches!(state, State::Decimal1 | State::Exponent) {
                float = true;
            }
            self.number.extend(byte);
        }
        self.unget();
        // An integer that does not fit 64 bits is read as a double, as
        // strtoull and strtoll report the overflow and nlohmann falls back.
        let text = String::from_utf8_lossy(&self.number);
        if !float {
            let fits = if text.starts_with('-') {
                text.parse::<i64>().is_ok()
            } else {
                text.parse::<u64>().is_ok()
            };
            if fits {
                return if text.starts_with('-') {
                    Token::ValueInteger
                } else {
                    Token::ValueUnsigned
                };
            }
        }
        // strtod: an overflow is an infinity, which the parser refuses.
        self.float_value = text.parse::<f64>().unwrap_or(f64::INFINITY);
        Token::ValueFloat
    }
}

/// nlohmann's `parser`, from `parse(strict = true)` down to its
/// `sax_parse_internal` state machine.
struct Parser<'a> {
    lexer: Lexer<'a>,
    last_token: Token,
}

impl<'a> Parser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            lexer: Lexer::new(input),
            last_token: Token::Uninitialized,
        }
    }

    fn get_token(&mut self) -> Token {
        self.last_token = self.lexer.scan();
        self.last_token
    }

    fn parse(mut self) -> Result<Document, JsonError> {
        self.get_token();
        self.parse_value()?;
        if self.get_token() != Token::EndOfInput {
            return Err(self.syntax_error(Some(Token::EndOfInput), "value"));
        }
        Ok(self.lexer.start..self.lexer.end)
    }

    /// `parse_error::create(101, position, ...)`.
    fn parse_error(&self, message: &str) -> JsonError {
        JsonError(format!(
            "[json.exception.parse_error.101] parse error{}: {message}",
            self.lexer.position()
        ))
    }

    /// `exception_message(expected, context)`.
    fn syntax_error(&self, expected: Option<Token>, context: &str) -> JsonError {
        let mut message = format!("syntax error while parsing {context} - ");
        if self.last_token == Token::ParseError {
            message.push_str(&format!(
                "{}; last read: '{}'",
                self.lexer.error_message,
                self.lexer.token_string()
            ));
        } else {
            message.push_str(&format!("unexpected {}", token_name(self.last_token)));
        }
        if let Some(expected) = expected {
            message.push_str(&format!("; expected {}", token_name(expected)));
        }
        self.parse_error(&message)
    }

    /// `sax_parse_internal`: one value, nested without recursion.
    fn parse_value(&mut self) -> Result<(), JsonError> {
        // true for an array, false for an object.
        let mut states: Vec<bool> = Vec::new();
        let mut skip_to_state_evaluation = false;
        loop {
            if skip_to_state_evaluation {
                skip_to_state_evaluation = false;
            } else {
                match self.last_token {
                    Token::BeginObject => {
                        if self.get_token() != Token::EndObject {
                            if self.last_token != Token::ValueString {
                                return Err(self.syntax_error(Some(Token::ValueString), "object key"));
                            }
                            if self.get_token() != Token::NameSeparator {
                                return Err(self.syntax_error(Some(Token::NameSeparator), "object separator"));
                            }
                            states.push(false);
                            self.get_token();
                            continue;
                        }
                    }
                    Token::BeginArray => {
                        if self.get_token() != Token::EndArray {
                            states.push(true);
                            continue;
                        }
                    }
                    Token::ValueFloat => {
                        if !self.lexer.float_value.is_finite() {
                            return Err(JsonError(format!(
                                "[json.exception.out_of_range.406] number overflow parsing '{}'",
                                self.lexer.token_string()
                            )));
                        }
                    }
                    Token::LiteralFalse
                    | Token::LiteralNull
                    | Token::LiteralTrue
                    | Token::ValueInteger
                    | Token::ValueString
                    | Token::ValueUnsigned => {}
                    Token::ParseError => return Err(self.syntax_error(None, "value")),
                    Token::EndOfInput => {
                        if self.lexer.chars_read_total == 1 {
                            return Err(self.parse_error(
                                "attempting to parse an empty input; check that your input string or stream contains the expected JSON",
                            ));
                        }
                        return Err(self.syntax_error(Some(Token::LiteralOrValue), "value"));
                    }
                    Token::Uninitialized
                    | Token::EndArray
                    | Token::EndObject
                    | Token::NameSeparator
                    | Token::ValueSeparator
                    | Token::LiteralOrValue => {
                        return Err(self.syntax_error(Some(Token::LiteralOrValue), "value"));
                    }
                }
            }

            let Some(&in_array) = states.last() else {
                return Ok(());
            };
            if in_array {
                if self.get_token() == Token::ValueSeparator {
                    self.get_token();
                    continue;
                }
                if self.last_token == Token::EndArray {
                    states.pop();
                    skip_to_state_evaluation = true;
                    continue;
                }
                return Err(self.syntax_error(Some(Token::EndArray), "array"));
            }
            if self.get_token() == Token::ValueSeparator {
                if self.get_token() != Token::ValueString {
                    return Err(self.syntax_error(Some(Token::ValueString), "object key"));
                }
                if self.get_token() != Token::NameSeparator {
                    return Err(self.syntax_error(Some(Token::NameSeparator), "object separator"));
                }
                self.get_token();
                continue;
            }
            if self.last_token == Token::EndObject {
                states.pop();
                skip_to_state_evaluation = true;
                continue;
            }
            return Err(self.syntax_error(Some(Token::EndObject), "object"));
        }
    }
}
