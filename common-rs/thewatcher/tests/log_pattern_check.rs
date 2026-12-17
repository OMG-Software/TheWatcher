//! `check_log_pattern`: the structural ReDoS check shared with the server
//! (issue #169, issue #140 for the nesting limit).

use thewatcher::log_pattern::check_log_pattern;

const BACK_REFERENCE: &str = "pattern uses a back-reference, which is not allowed";
const REPEATED_GROUP: &str = "pattern repeats a group that itself contains a quantifier or alternation (for example \
                              \"(a+)+\" or \"(a|aa)*\")";
const OVERLAPPING: &str = "pattern repeats overlapping atoms back to back (for example \".*.*\")";
const TOO_MANY_UNBOUNDED: &str = "pattern has more than 3 unbounded quantifiers (*, + or {n,})";
const TOO_DEEP: &str = "pattern nests groups deeper than 16 levels";

fn refusal(pattern: &str) -> String {
    check_log_pattern(pattern).unwrap_or_else(|| panic!("{pattern:?} should be refused"))
}

#[test]
fn given_patterns_that_can_backtrack_exponentially_when_checked_then_each_is_refused_with_a_reason() {
    // GIVEN the patterns from the C++ test: nested or overlapping quantifiers and back-references
    let bad = [
        "(a+)+$",
        "(a|aa)*c",
        r"(\w+\s?)*$",
        "(a*)*b",
        "(a|a)+",
        "(ab+)*c",
        ".*.*.*z",
        "a*a*b",
        r"\d+\d+x",
        r"(a)\1",
        "(?:a+){2,}b",
        ".*a.*b.*c.*d",
    ];

    // WHEN each is checked
    // THEN each is refused and the reason is not empty
    for pattern in bad {
        assert!(!refusal(pattern).is_empty(), "{pattern:?}");
    }
}

#[test]
fn given_ordinary_monitoring_patterns_when_checked_then_each_is_accepted() {
    // GIVEN patterns an operator is likely to configure
    let good = [
        "ERROR",
        "ERROR.*timeout",
        "ERROR.*disk.*full",
        "(ERROR|WARN) disk",
        r"\d{4}-\d{2}",
        r"^\s*FATAL",
        "(ab)*c",
        "disk [a-z]+ (full|failing)",
        "ERROR$",
        "a?b?c?",
        "x{2,5}y",
    ];

    // WHEN each is checked
    // THEN none is refused
    for pattern in good {
        assert_eq!(check_log_pattern(pattern), None, "{pattern:?}");
    }
}

#[test]
fn given_each_rule_when_a_pattern_breaks_it_then_the_message_names_that_rule() {
    // GIVEN one pattern per rule
    // WHEN checked
    // THEN the message is the one the server shows
    assert_eq!(refusal(r"(a)\1"), BACK_REFERENCE);
    assert_eq!(refusal(r"\k<name>"), BACK_REFERENCE);
    assert_eq!(refusal("(a+)+"), REPEATED_GROUP);
    assert_eq!(refusal("(a|aa)*"), REPEATED_GROUP);
    assert_eq!(refusal(".*.*"), OVERLAPPING);
    assert_eq!(refusal("a*a*"), OVERLAPPING);
    assert_eq!(refusal("a*b*c*d*"), TOO_MANY_UNBOUNDED);
    assert_eq!(refusal(&format!("{}a{}", "(".repeat(17), ")".repeat(17))), TOO_DEEP);
}

#[test]
fn given_group_nesting_at_the_limit_when_checked_then_16_levels_pass_and_17_are_refused() {
    // GIVEN patterns nested 16 and 17 groups deep
    let nested = |depth: usize| format!("{}a{}b", "(".repeat(depth), ")".repeat(depth));

    // WHEN checked
    // THEN 16 pass and 17 are refused for depth
    assert_eq!(check_log_pattern(&nested(16)), None);
    assert_eq!(check_log_pattern(&nested(17)), Some(TOO_DEEP.to_string()));
}

#[test]
fn given_the_unbounded_quantifier_budget_when_checked_then_three_pass_and_four_are_refused() {
    // GIVEN patterns with three and four unbounded quantifiers on separated atoms
    // WHEN checked
    // THEN three pass and four are refused
    assert_eq!(check_log_pattern("a+b+c+"), None);
    assert_eq!(check_log_pattern("a+b+c+d+"), Some(TOO_MANY_UNBOUNDED.to_string()));
}

#[test]
fn given_a_dot_star_next_to_any_unbounded_atom_when_checked_then_the_overlap_is_refused() {
    // GIVEN "." followed or preceded by an unbounded atom, and two different atoms
    // WHEN checked
    // THEN overlapping atoms are refused and distinct ones are not
    assert_eq!(refusal("a*.*"), OVERLAPPING);
    assert_eq!(refusal(".*a*"), OVERLAPPING);
    assert_eq!(check_log_pattern("a*b*"), None);
}

#[test]
fn given_an_alternation_between_unbounded_atoms_when_checked_then_the_overlap_memory_resets() {
    // GIVEN the same atom repeated on both sides of a "|", which are alternatives, not neighbours
    // WHEN checked
    // THEN the pattern is accepted
    assert_eq!(check_log_pattern("a*|a*"), None);
}

#[test]
fn given_quantifier_spellings_when_checked_then_only_unbounded_repeats_of_groups_are_refused() {
    // GIVEN groups repeated with ?, {n}, {n,m} (m > 1) and {n,}
    // WHEN checked
    // THEN an optional or exactly-once group may hold a quantifier, a multi-repeat group may not
    assert_eq!(check_log_pattern("(a+)?"), None);
    assert_eq!(check_log_pattern("(a+){1}"), None);
    assert_eq!(check_log_pattern("(a+){0,1}"), None);
    assert_eq!(refusal("(a+){1,2}"), REPEATED_GROUP);
    assert_eq!(refusal("(a+){2,}"), REPEATED_GROUP);
    assert_eq!(refusal("(a+)*?"), REPEATED_GROUP);
    // A brace that is not a quantifier is a literal.
    assert_eq!(check_log_pattern("(a+){x}"), None);
}

#[test]
fn given_a_repeated_group_without_inner_quantifiers_when_checked_then_it_is_accepted() {
    // GIVEN a plain repeated group and a repeated group of literals
    // WHEN checked
    // THEN neither is refused
    assert_eq!(check_log_pattern("(ab)+"), None);
    assert_eq!(check_log_pattern("(?:ab){2,5}"), None);
}

#[test]
fn given_a_quantified_group_nested_in_a_repeated_group_when_checked_then_the_inner_quantifier_counts() {
    // GIVEN a quantifier two groups down inside a repeated group
    // WHEN checked
    // THEN it is refused because what a group contains counts for the enclosing group
    assert_eq!(refusal("((a+)b)*"), REPEATED_GROUP);
}

#[test]
fn given_classes_and_escapes_when_checked_then_their_contents_are_not_parsed_as_syntax() {
    // GIVEN a class holding "(", "*" and an escaped bracket, and escaped metacharacters
    // WHEN checked
    // THEN they are single atoms and are accepted
    assert_eq!(check_log_pattern(r"[(*+]x"), None);
    assert_eq!(check_log_pattern(r"[)\]]+x"), None);
    assert_eq!(check_log_pattern(r"\(a+\)+"), None);
    assert_eq!(check_log_pattern(r"\.*\.*x"), Some(OVERLAPPING.to_string()));
}

#[test]
fn given_a_group_prefix_when_checked_then_the_prefix_is_not_taken_for_a_quantifier() {
    // GIVEN non-capturing and look-ahead group prefixes
    // WHEN checked
    // THEN the "?" after "(" does not count as a quantifier, so the group holds none
    assert_eq!(check_log_pattern("(?:ab)+"), None);
    assert_eq!(check_log_pattern("(?=ab)+"), None);
    assert_eq!(check_log_pattern("(?!ab)+"), None);
}

#[test]
fn given_degenerate_patterns_when_checked_then_the_check_neither_panics_nor_refuses() {
    // GIVEN empty, unbalanced and truncated patterns
    // WHEN checked
    // THEN the structural check accepts them; compiling is a separate step
    for pattern in [
        "", ")", "))", "(", "((", "[", "[a", "\\", "a{", "a{1", "a{1,", "a{,2}", "a|", "|",
    ] {
        assert_eq!(check_log_pattern(pattern), None, "{pattern:?}");
    }
}

#[test]
fn given_a_lazy_quantifier_when_checked_then_it_counts_like_the_greedy_one() {
    // GIVEN lazy forms of the overlapping and repeated-group patterns
    // WHEN checked
    // THEN they are refused as their greedy forms are
    assert_eq!(refusal(".*?.*?"), OVERLAPPING);
    assert_eq!(refusal("(a+?)+?"), REPEATED_GROUP);
}

#[test]
fn given_non_ascii_text_when_checked_then_the_check_works_on_bytes_like_the_cpp_one() {
    // GIVEN a pattern with multi-byte characters
    // WHEN checked
    // THEN it is accepted and does not panic on a character boundary
    assert_eq!(check_log_pattern("ERROR é+ ü*"), None);
}

#[test]
fn given_overlapping_atoms_wrapped_in_groups_when_checked_then_the_overlap_is_still_refused() {
    // GIVEN ".*.*.*z" and "a*a*" with each atom in its own group, plain or nested
    // WHEN checked
    // THEN a group boundary does not separate the atoms, so they are refused as the bare forms are
    for pattern in [
        "(.*)(.*)(.*)z",
        "(?:.*)(?:.*)z",
        "(x(.*))(.*)z",
        "(a*)a*",
        "a*(a*)",
        "(ab)+(ab)+",
    ] {
        assert_eq!(refusal(pattern), OVERLAPPING, "{pattern:?}");
    }
}

#[test]
fn given_an_optional_or_zero_width_atom_between_overlapping_atoms_when_checked_then_the_overlap_is_refused() {
    // GIVEN overlapping atoms separated only by something that can match nothing
    // WHEN checked
    // THEN the separator does not count, so they are refused
    for pattern in [
        ".*x?.*z",
        ".*x{0,3}.*z",
        "a*b*a*",
        "a*(b)?a*",
        r".*\b.*z",
        ".*$.*",
        ".*(?=x).*z",
        ".*(?!x).*z",
    ] {
        assert_eq!(refusal(pattern), OVERLAPPING, "{pattern:?}");
    }
    // A separator that must match something still separates them.
    assert_eq!(check_log_pattern("a+ba+"), None);
    assert_eq!(check_log_pattern("a*b+a*"), None);
}

#[test]
fn given_an_alternation_when_checked_then_each_branch_touches_what_precedes_and_follows_the_group() {
    // GIVEN branches that start or end with an atom overlapping the group's neighbours
    // WHEN checked
    // THEN the overlap is refused, and branches that do not touch an overlapping neighbour are accepted
    assert_eq!(refusal("x*(a*|x*)"), OVERLAPPING);
    assert_eq!(refusal("(a*|b)a*"), OVERLAPPING);
    assert_eq!(check_log_pattern("(a|b*)c*"), None);
    assert_eq!(check_log_pattern("(ERROR|WARN).*failed"), None);
}

#[test]
fn given_posix_classes_in_brackets_when_checked_then_the_whole_bracket_is_one_atom() {
    // GIVEN repeated POSIX classes, which std::regex reads as one bracket expression each
    // WHEN checked
    // THEN the quantifier applies to the class, so back-to-back repeats overlap
    assert_eq!(refusal("[[:alpha:]]+[[:alpha:]]+x"), OVERLAPPING);
    assert_eq!(refusal("[[.a.]]+[[.a.]]+"), OVERLAPPING);
    assert_eq!(refusal("[[=a=]]*[[=a=]]*"), OVERLAPPING);
    assert_eq!(refusal("([[:digit:]]+)+"), REPEATED_GROUP);
    assert_eq!(check_log_pattern("[[:digit:]]+ ms"), None);
    assert_eq!(check_log_pattern("[[:alpha:]]x[[:alpha:]]"), None);
    // An unterminated POSIX class runs to the end without panicking.
    for pattern in ["[[:", "[[:a", "[[:a:", "[[:a:]"] {
        assert_eq!(check_log_pattern(pattern), None, "{pattern:?}");
    }
}
