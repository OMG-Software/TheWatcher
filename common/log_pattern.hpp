#pragma once

#include <algorithm>
#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace thewatcher
{

// Static safety check for log-monitor regular expressions (issue #169).
//
// The agent matches patterns with std::regex, which backtracks. A nested or
// overlapping quantifier such as "(a+)+$", "(a|aa)*c" or ".*.*.*z" takes
// exponential or high-polynomial time on a line that almost matches, and the
// search cannot be interrupted once it runs. The check is purely structural,
// so the server can reject a bad pattern at save time and the agent can refuse
// it again as defence in depth, both with the same rule.
//
// Rejected:
//  - back-references (\1..\9, \k): matching them is not regular and can be
//    exponential;
//  - a group that is itself repeated (*, +, {n,} or {n,m} with m > 1) and
//    contains a quantifier or an alternation, e.g. "(a+)+", "(\w+\s?)*", "(a|aa)*";
//  - two unbounded quantifiers in a row on the same atom or on ".", e.g.
//    ".*.*", "a*a*", "\d+\d+" (their matches overlap). "In a row" looks
//    through group boundaries ("(.*)(.*)"), optional atoms (".*x?.*") and
//    zero-width atoms (".*\b.*", ".*(?=x).*"), which do not separate them;
//  - more than max_log_pattern_unbounded unbounded quantifiers in one pattern;
//  - groups nested deeper than max_log_pattern_group_depth (stack use of
//    std::regex grows with nesting, issue #140).
// Plain literals, classes, alternation outside a repeated group, bounded
// repeats such as "\d{4}" and one or two ".*" between literals are accepted.
// The check is deliberately conservative: it may refuse an unusual but safe
// pattern, and it never needs to run a regex to decide. Bracket expressions
// are read as std::regex reads them, including POSIX classes ("[[:alpha:]]").
constexpr int max_log_pattern_group_depth = 16;
constexpr int max_log_pattern_unbounded = 3;

namespace log_pattern_detail
{

    struct Quantifier
    {
        bool present = false;   // a quantifier follows the atom
        bool repeats = false;   // it can match the atom more than once
        bool unbounded = false; // it has no upper limit (*, +, {n,})
        bool optional = false;  // it can match the atom zero times (*, ?, {0,...})
        std::size_t length = 0; // characters used, including a lazy "?"
    };

    // Parses an ECMAScript quantifier at pattern[i]. A "{" that does not form
    // a valid {n}, {n,} or {n,m} is not a quantifier.
    inline Quantifier parse_quantifier(const std::string& pattern, std::size_t i)
    {
        Quantifier q;
        if (i >= pattern.size())
            return q;
        const char ch = pattern[i];
        if (ch == '*' || ch == '+')
        {
            q = {true, true, true, ch == '*', 1};
        }
        else if (ch == '?')
        {
            q = {true, false, false, true, 1};
        }
        else if (ch == '{')
        {
            std::size_t j = i + 1;
            const auto read_number = [&](long& out) {
                const std::size_t begin = j;
                out = 0;
                while (j < pattern.size() && pattern[j] >= '0' && pattern[j] <= '9')
                {
                    out = std::min(out * 10 + (pattern[j] - '0'), 1000000L); // clamp, never overflows
                    ++j;
                }
                return j > begin;
            };
            long low = 0;
            long high = 0;
            if (!read_number(low))
                return q;
            bool unbounded = false;
            if (j < pattern.size() && pattern[j] == ',')
            {
                ++j;
                if (!read_number(high))
                    unbounded = true;
            }
            else
            {
                high = low;
            }
            if (j >= pattern.size() || pattern[j] != '}')
                return q;
            q = {true, unbounded || high > 1, unbounded, low == 0, j - i + 1};
        }
        else
        {
            return q;
        }
        // A trailing "?" makes the quantifier lazy; it does not change its reach.
        if (i + q.length < pattern.size() && pattern[i + q.length] == '?')
            ++q.length;
        return q;
    }

    // Texts of the unbounded atoms that can end right before a position, with
    // nothing consumed in between. An atom with an unbounded quantifier that
    // overlaps one of them backtracks against it.
    using Tails = std::vector<std::string>;

    inline void add_tail(Tails& tails, const std::string& text)
    {
        if (std::find(tails.begin(), tails.end(), text) == tails.end())
            tails.push_back(text);
    }

    // Two unbounded atoms overlap when they are the same atom or one is ".".
    inline bool overlaps(const std::string& a, const std::string& b)
    {
        return a == b || a == "." || b == ".";
    }

    // Atoms that match an empty string at a position: anchors and word boundaries.
    inline bool is_zero_width(const std::string& text)
    {
        return text == "^" || text == "$" || text == "\\b" || text == "\\B";
    }

    // Length of the bracket expression that starts at pattern[i] (a "["). As in
    // ECMAScript std::regex, it ends at the first unescaped "]", except that a
    // POSIX class [:name:], [.x.] or [=x=] inside it is read whole.
    inline std::size_t bracket_length(const std::string& pattern, std::size_t i)
    {
        std::size_t j = i + 1;
        while (j < pattern.size() && pattern[j] != ']')
        {
            const bool has_next = j + 1 < pattern.size();
            if (pattern[j] == '\\' && has_next)
            {
                j += 2;
            }
            else if (pattern[j] == '[' && has_next &&
                     (pattern[j + 1] == ':' || pattern[j + 1] == '.' || pattern[j + 1] == '='))
            {
                // Skip to the closing "delimiter]", or to the end if there is none.
                const std::string closing{pattern[j + 1], ']'};
                const auto end = pattern.find(closing, j + 2);
                j = end == std::string::npos ? pattern.size() : end + 2;
            }
            else
            {
                ++j;
            }
        }
        return std::min(j + 1, pattern.size()) - i;
    }

    // One open group (the bottom frame is the whole pattern).
    struct Frame
    {
        std::size_t start = 0;
        bool look_ahead = false;      // (?=...) or (?!...): it matches without consuming
        bool has_quantifier = false;  // a quantifier occurs somewhere inside
        bool has_alternation = false; // a "|" occurs somewhere inside
        Tails entry;                  // the tails in front of the group, where each branch starts
        Tails branch_tails;           // the tails at the end of the branches already closed by "|"
        Tails tails;                  // the tails at the current position
    };

} // namespace log_pattern_detail

// Returns an empty string when the pattern passes, otherwise the reason it is
// refused. It does not check that the pattern compiles; std::regex does that.
inline std::string log_pattern_error(const std::string& pattern)
{
    using namespace log_pattern_detail;

    std::vector<Frame> frames(1);
    int unbounded_count = 0;

    // Registers one atom (text) with its quantifier in the current group.
    // inner_tails are the tails at the end of the atom's own contents: empty
    // for a single character or class, the group's for a group.
    const auto note_atom = [&](const std::string& text, const Quantifier& q, bool zero_width,
                               Tails inner_tails) -> std::string {
        Frame& frame = frames.back();
        if (q.present)
            frame.has_quantifier = true;
        if (q.unbounded)
        {
            if (++unbounded_count > max_log_pattern_unbounded)
                return "pattern has more than " + std::to_string(max_log_pattern_unbounded) +
                       " unbounded quantifiers (*, + or {n,})";
            for (const auto& previous : frame.tails)
                if (overlaps(previous, text))
                    return "pattern repeats overlapping atoms back to back (for example \".*.*\")";
        }
        // A zero-width atom consumes nothing, so what came before it still
        // touches what comes after.
        if (zero_width)
            return {};
        // An atom that may be skipped leaves the earlier tails in place.
        if (q.optional)
            for (const auto& previous : frame.tails)
                add_tail(inner_tails, previous);
        if (q.unbounded)
            add_tail(inner_tails, text);
        frame.tails = std::move(inner_tails);
        return {};
    };

    std::size_t i = 0;
    while (i < pattern.size())
    {
        const char ch = pattern[i];
        if (ch == '|')
        {
            // The next branch starts where the group started.
            Frame& frame = frames.back();
            frame.has_alternation = true;
            for (const auto& tail : frame.tails)
                add_tail(frame.branch_tails, tail);
            frame.tails = frame.entry;
            ++i;
        }
        else if (ch == '(')
        {
            if (static_cast<int>(frames.size()) > max_log_pattern_group_depth)
                return "pattern nests groups deeper than " + std::to_string(max_log_pattern_group_depth) + " levels";
            Frame opened;
            opened.start = i;
            opened.look_ahead =
                i + 2 < pattern.size() && pattern[i + 1] == '?' && (pattern[i + 2] == '=' || pattern[i + 2] == '!');
            opened.entry = frames.back().tails;
            opened.tails = opened.entry;
            frames.push_back(std::move(opened));
            ++i;
            // Skip the group prefix: (?: (?= (?!
            if (i + 1 < pattern.size() && pattern[i] == '?' &&
                (pattern[i + 1] == ':' || pattern[i + 1] == '=' || pattern[i + 1] == '!'))
                i += 2;
        }
        else if (ch == ')' && frames.size() > 1)
        {
            Frame closed = std::move(frames.back());
            frames.pop_back();
            ++i;
            const auto q = parse_quantifier(pattern, i);
            if (q.repeats && (closed.has_quantifier || closed.has_alternation))
                return "pattern repeats a group that itself contains a quantifier or alternation (for example "
                       "\"(a+)+\" or \"(a|aa)*\")";
            // Whatever the group contains counts for the enclosing group too.
            frames.back().has_quantifier = frames.back().has_quantifier || closed.has_quantifier;
            frames.back().has_alternation = frames.back().has_alternation || closed.has_alternation;
            // The group can end at the end of any of its branches.
            Tails inner_tails = std::move(closed.branch_tails);
            for (const auto& tail : closed.tails)
                add_tail(inner_tails, tail);
            const auto text = pattern.substr(closed.start, i - closed.start);
            if (auto error = note_atom(text, q, closed.look_ahead, std::move(inner_tails)); !error.empty())
                return error;
            i += q.length;
        }
        else
        {
            std::size_t length = 1;
            if (ch == '\\' && i + 1 < pattern.size())
            {
                const char next = pattern[i + 1];
                if ((next >= '1' && next <= '9') || next == 'k')
                    return "pattern uses a back-reference, which is not allowed";
                length = 2;
            }
            else if (ch == '[')
            {
                length = bracket_length(pattern, i);
            }
            const auto text = pattern.substr(i, length);
            const auto q = parse_quantifier(pattern, i + length);
            if (auto error = note_atom(text, q, is_zero_width(text), Tails{}); !error.empty())
                return error;
            i += length + q.length;
        }
    }
    return {};
}

} // namespace thewatcher
