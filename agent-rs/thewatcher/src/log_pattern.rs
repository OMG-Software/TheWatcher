//! Static safety check for log-monitor regular expressions (port of
//! `common/log_pattern.hpp`, issue #169). The server rejects the same patterns
//! at save time; the agent refuses them again as defence in depth.
//!
//! The C++ agent matches with `std::regex`, which backtracks: a nested or
//! overlapping quantifier such as `(a+)+$`, `(a|aa)*c` or `.*.*.*z` takes
//! exponential or high-polynomial time on a line that almost matches. The Rust
//! agent's `regex` engine runs in linear time, but it applies the same rule so
//! that both agents (and the server) accept and refuse the same patterns.
//!
//! Rejected:
//!  - back-references (`\1`..`\9`, `\k`);
//!  - a group that is itself repeated (`*`, `+`, `{n,}` or `{n,m}` with m > 1)
//!    and contains a quantifier or an alternation, e.g. `(a+)+`, `(\w+\s?)*`;
//!  - two unbounded quantifiers in a row on the same atom or on `.`, e.g.
//!    `.*.*`, `a*a*`, `\d+\d+` (their matches overlap);
//!  - more than [`MAX_UNBOUNDED_QUANTIFIERS`] unbounded quantifiers in one pattern;
//!  - groups nested deeper than [`MAX_GROUP_DEPTH`] (stack use of `std::regex`
//!    grows with nesting, issue #140).
//!
//! The check is purely structural and deliberately conservative. It works on
//! bytes, exactly like the C++ one, so a multi-byte character is several atoms.

pub const MAX_GROUP_DEPTH: usize = 16;
pub const MAX_UNBOUNDED_QUANTIFIERS: usize = 3;

/// A quantifier following an atom.
#[derive(Default)]
struct Quantifier {
    /// A quantifier follows the atom.
    present: bool,
    /// It can match the atom more than once.
    repeats: bool,
    /// It has no upper limit (`*`, `+`, `{n,}`).
    unbounded: bool,
    /// Bytes used, including a lazy `?`.
    length: usize,
}

/// Reads decimal digits at `*j`, clamped so it never overflows. `None` when there are none.
fn read_number(pattern: &[u8], j: &mut usize) -> Option<u64> {
    let begin = *j;
    let mut value: u64 = 0;
    while let Some(digit) = pattern.get(*j).filter(|b| b.is_ascii_digit()) {
        value = (value * 10 + u64::from(digit - b'0')).min(1_000_000);
        *j += 1;
    }
    (*j > begin).then_some(value)
}

/// Parses an ECMAScript quantifier at `pattern[i]`. A `{` that does not form a
/// valid `{n}`, `{n,}` or `{n,m}` is not a quantifier.
fn parse_quantifier(pattern: &[u8], i: usize) -> Quantifier {
    let mut q = match pattern.get(i) {
        Some(b'*' | b'+') => Quantifier {
            present: true,
            repeats: true,
            unbounded: true,
            length: 1,
        },
        Some(b'?') => Quantifier {
            present: true,
            repeats: false,
            unbounded: false,
            length: 1,
        },
        Some(b'{') => {
            let mut j = i + 1;
            let Some(low) = read_number(pattern, &mut j) else {
                return Quantifier::default();
            };
            let mut high = low;
            let mut unbounded = false;
            if pattern.get(j) == Some(&b',') {
                j += 1;
                match read_number(pattern, &mut j) {
                    Some(value) => high = value,
                    None => unbounded = true,
                }
            }
            if pattern.get(j) != Some(&b'}') {
                return Quantifier::default();
            }
            Quantifier {
                present: true,
                repeats: unbounded || high > 1,
                unbounded,
                length: j - i + 1,
            }
        }
        _ => return Quantifier::default(),
    };
    // A trailing "?" makes the quantifier lazy; it does not change its reach.
    if pattern.get(i + q.length) == Some(&b'?') {
        q.length += 1;
    }
    q
}

/// One open group (the bottom frame is the whole pattern).
#[derive(Default)]
struct Frame<'a> {
    start: usize,
    /// A quantifier occurs somewhere inside.
    has_quantifier: bool,
    /// A `|` occurs somewhere inside.
    has_alternation: bool,
    /// Text of the previous atom if it had an unbounded quantifier, else empty.
    previous_unbounded: &'a [u8],
}

struct Checker<'a> {
    frames: Vec<Frame<'a>>,
    unbounded_count: usize,
}

impl<'a> Checker<'a> {
    fn top(&mut self) -> &mut Frame<'a> {
        // The bottom frame is the whole pattern and is never popped.
        self.frames.last_mut().expect("the bottom frame is never popped")
    }

    /// Registers one atom (`text`) with its quantifier in the current group.
    fn note_atom(&mut self, text: &'a [u8], q: &Quantifier) -> Result<(), String> {
        if q.present {
            self.top().has_quantifier = true;
        }
        if q.unbounded {
            self.unbounded_count += 1;
            if self.unbounded_count > MAX_UNBOUNDED_QUANTIFIERS {
                return Err(format!(
                    "pattern has more than {MAX_UNBOUNDED_QUANTIFIERS} unbounded quantifiers (*, + or {{n,}})"
                ));
            }
            let previous = self.top().previous_unbounded;
            if !previous.is_empty() && (previous == text || previous == b"." || text == b".") {
                return Err("pattern repeats overlapping atoms back to back (for example \".*.*\")".to_string());
            }
        }
        self.top().previous_unbounded = if q.unbounded { text } else { &[] };
        Ok(())
    }

    fn run(&mut self, pattern: &'a [u8]) -> Result<(), String> {
        let mut i = 0;
        while i < pattern.len() {
            let ch = pattern[i];
            if ch == b'|' {
                let top = self.top();
                top.has_alternation = true;
                top.previous_unbounded = &[];
                i += 1;
            } else if ch == b'(' {
                if self.frames.len() > MAX_GROUP_DEPTH {
                    return Err(format!("pattern nests groups deeper than {MAX_GROUP_DEPTH} levels"));
                }
                self.frames.push(Frame {
                    start: i,
                    ..Frame::default()
                });
                i += 1;
                // Skip the group prefix: (?: (?= (?!
                if pattern.get(i) == Some(&b'?') && matches!(pattern.get(i + 1), Some(b':' | b'=' | b'!')) {
                    i += 2;
                }
            } else if ch == b')' && self.frames.len() > 1 {
                let closed = self.frames.pop().unwrap_or_default();
                i += 1;
                let q = parse_quantifier(pattern, i);
                if q.repeats && (closed.has_quantifier || closed.has_alternation) {
                    return Err(
                        "pattern repeats a group that itself contains a quantifier or alternation (for \
                                example \"(a+)+\" or \"(a|aa)*\")"
                            .to_string(),
                    );
                }
                // Whatever the group contains counts for the enclosing group too.
                let top = self.top();
                top.has_quantifier |= closed.has_quantifier;
                top.has_alternation |= closed.has_alternation;
                self.note_atom(&pattern[closed.start..i], &q)?;
                i += q.length;
            } else {
                let mut length = 1;
                if ch == b'\\' && i + 1 < pattern.len() {
                    let next = pattern[i + 1];
                    if (b'1'..=b'9').contains(&next) || next == b'k' {
                        return Err("pattern uses a back-reference, which is not allowed".to_string());
                    }
                    length = 2;
                } else if ch == b'[' {
                    // ECMAScript: the class ends at the first unescaped "]".
                    let mut j = i + 1;
                    while j < pattern.len() && pattern[j] != b']' {
                        j += if pattern[j] == b'\\' && j + 1 < pattern.len() {
                            2
                        } else {
                            1
                        };
                    }
                    length = (j + 1).min(pattern.len()) - i;
                }
                let q = parse_quantifier(pattern, i + length);
                self.note_atom(&pattern[i..i + length], &q)?;
                i += length + q.length;
            }
        }
        Ok(())
    }
}

/// `None` when `pattern` is acceptable, otherwise why it is refused. It does
/// not check that the pattern compiles; the regex engine does that.
pub fn check_log_pattern(pattern: &str) -> Option<String> {
    let mut checker = Checker {
        frames: vec![Frame::default()],
        unbounded_count: 0,
    };
    checker.run(pattern.as_bytes()).err()
}
