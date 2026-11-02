//! Linear-time guard against pathologically deep HTML nesting, run on
//! sender-controlled HTML *before* it reaches any real HTML parser.
//!
//! The HTML5 tree-construction algorithm rescans its stack of open
//! elements on most start tags, so parsing cost grows with the *square*
//! of nesting depth — measured against `html5ever` (used by both
//! `ammonia` on the daemon side and `scraper` on the GUI side): ~17 s for
//! 100,000 nested `<div>`s, a message of roughly 500 KB. Nothing in the
//! parsers bounds it, and nothing about a legitimate email nests past a
//! few dozen levels, so anything deeper is cut off here and replaced with
//! a notice.
//!
//! This is a best-effort estimator, not a second HTML parser, and what
//! matters is which way it errs: it must never *under*-count the work
//! `html5ever` will actually do, or a sender could hide it. So wherever
//! the two could disagree, it takes the pessimistic reading — it pushes
//! elements `html5ever` would drop, pops only when it is certain
//! `html5ever` would too, and follows the tokenizer's rules for comments,
//! attribute quoting and raw-text elements closely enough that markup
//! can't be smuggled past it inside something it thinks is text. The worst
//! outcome of an over-count is truncating a legitimate but unusually
//! sloppy message, which falls back to a notice, not a failure.
//!
//! Depth is not the only way a small message makes a large tree, so the
//! scanner guards two more things:
//!
//!  - **Foreign content.** `<style>`/`<title>`/`<noscript>`/… are raw-text
//!    containers in HTML but ordinary elements inside `<svg>`/`<math>`. An
//!    SVG `<style>` wrapping a `<foreignObject>` re-enters HTML and nests
//!    quadratically, while a scanner that always treated `<style>` as raw
//!    text would skip straight past it. So the scanner tracks whether it
//!    is in foreign content and, there, does not skip those names.
//!
//!  - **Formatting reconstruction.** The parser re-creates each still-open
//!    formatting element (`<b>`, `<i>`, `<font>`, `<a>`…) at the start of
//!    every following block, so a run of them left open before many blocks
//!    builds N×M elements from O(N+M) bytes. The scanner counts open
//!    formatting elements (per table-cell/`object`/… marker scope, which
//!    the parser clears) and truncates once too many accumulate.

use std::borrow::Cow;

/// Deepest nesting passed on to a real parser. Browsers cap their own
/// tree builders at a few hundred levels for the same reason.
pub const MAX_NESTING: usize = 512;

pub const TRUNCATED_NOTICE: &str = "[The rest of this message is nested too deeply to display.]";

const VOID_ELEMENTS: &[&[u8]] = &[
    b"area", b"base", b"basefont", b"bgsound", b"br", b"col", b"embed", b"frame", b"hr", b"img",
    b"input", b"keygen", b"link", b"meta", b"param", b"source", b"track", b"wbr",
];

/// Elements whose content the tokenizer treats as text, not markup, up to
/// the matching end tag. `noscript` is included because `html5ever`
/// treats it that way when scripting is enabled, and treating it that way
/// here is the pessimistic choice either way.
const RAW_TEXT_ELEMENTS: &[&[u8]] =
    &[b"script", b"style", b"textarea", b"title", b"xmp", b"iframe", b"noembed", b"noframes", b"noscript"];

/// Block-level start tags that close an open `<p>` (HTML's "close a p
/// element" step, from the spec's "in body" start-tag rules). Needed so a
/// stream of `<p>`-separated paragraphs that never writes `</p>` — the
/// normal way mail is generated — is seen as flat, not ever-deepening.
const P_CLOSING_STARTS: &[&[u8]] = &[
    b"address", b"article", b"aside", b"blockquote", b"center", b"details", b"dialog", b"dir", b"div",
    b"dl", b"fieldset", b"figcaption", b"figure", b"footer", b"header", b"hgroup", b"main", b"menu",
    b"nav", b"ol", b"p", b"section", b"summary", b"ul", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6",
    b"pre", b"listing", b"table", b"hr", b"form",
];

/// Phrasing elements an end tag for some outer element passes straight
/// through (`<td><font>x</td>` closes the `font` too, as `html5ever`
/// does). Only ever used to decide how far an end tag may pop; anything
/// not listed here stops it.
const INLINE_ELEMENTS: &[&[u8]] = &[
    b"a", b"abbr", b"acronym", b"b", b"bdi", b"bdo", b"big", b"cite", b"code", b"dfn", b"em", b"font",
    b"i", b"kbd", b"label", b"mark", b"q", b"s", b"samp", b"small", b"span", b"strike", b"strong", b"sub",
    b"sup", b"time", b"tt", b"u", b"var",
];

/// The HTML "formatting elements" (RFC-equivalent: the set the parser's
/// *active formatting elements* list holds). They are the ones the parser
/// re-creates at the start of every following block when they were left
/// open across it — the mechanism behind the amplification guarded by
/// [`MAX_FORMATTING_DEBT`]. A subset of `INLINE_ELEMENTS`.
const FORMATTING_ELEMENTS: &[&[u8]] = &[
    b"a", b"b", b"big", b"code", b"em", b"font", b"i", b"nobr", b"s", b"small", b"strike", b"strong",
    b"tt", b"u",
];

/// Inside SVG/MathML foreign content, these switch parsing back to HTML
/// for their children (so nesting under them is HTML nesting again, and
/// quadratic). Deliberately generous: naming one that isn't truly an
/// integration point only makes the scanner count *more*, never less.
const HTML_INTEGRATION_POINTS: &[&[u8]] = &[
    b"foreignobject", b"desc", b"title", b"annotation-xml", b"mtext", b"mi", b"mo", b"mn", b"ms",
];

/// Elements that insert a marker on the active-formatting list: formatting
/// opened inside one is cleared when it closes and is never reconstructed
/// past it, so each bounds the `formatting_debt` accumulated within it.
/// This is what keeps an unclosed `<font>` in every table cell (ordinary
/// in real mail) from ever being mistaken for the amplification attack.
const MARKER_ELEMENTS: &[&[u8]] =
    &[b"td", b"th", b"caption", b"object", b"applet", b"marquee", b"template"];

/// Most active formatting elements the scanner lets accumulate within one
/// marker scope before truncating. The parser re-creates every active
/// formatting element at the start of each following block, so N left open
/// before M blocks builds N×M elements out of O(N+M) bytes — tens of MB of
/// tree, and of cached `sanitized_html`, from a sub-100 KB message. A real
/// message balances its formatting and never leaves a stack of it open.
const MAX_FORMATTING_DEBT: usize = 32;

fn is_one_of(set: &[&[u8]], name: &[u8]) -> bool {
    set.iter().any(|s| s.eq_ignore_ascii_case(name))
}

/// One open element the scanner is tracking.
#[derive(Clone, Copy)]
struct Open<'a> {
    name: &'a [u8],
    /// Whether this element's children are parsed as HTML. `false` inside
    /// SVG/MathML foreign content, where `script`/`style`/`title`/… are
    /// ordinary elements rather than raw-text containers — skipping their
    /// content there (as the plain raw-text rule did) hid an HTML
    /// integration point and the quadratic nesting under it.
    html_content: bool,
    /// Whether this element put a marker on the active-formatting list, so
    /// its close restores the formatting debt saved on entry.
    marker: bool,
}

/// Returns `html` unchanged if its nesting stays within `MAX_NESTING`;
/// otherwise the part before the first level past it, plus a notice.
pub fn guard(html: &str) -> Cow<'_, str> {
    match limit_nesting(html) {
        (_, false) => Cow::Borrowed(html),
        (prefix, true) => Cow::Owned(format!("{prefix}<p>{TRUNCATED_NOTICE}</p>")),
    }
}

fn limit_nesting(html: &str) -> (&str, bool) {
    let b = html.as_bytes();
    let mut stack: Vec<Open<'_>> = Vec::new();
    // Formatting elements opened since the nearest marker and not yet
    // closed by their own end tag — an over-estimate of how many the
    // parser could reconstruct into each following block. `marks` saves
    // this at every marker element, to restore when it closes.
    let mut formatting_debt: usize = 0;
    let mut marks: Vec<usize> = Vec::new();
    let mut i = 0;

    while let Some(off) = b[i..].iter().position(|&c| c == b'<') {
        let lt = i + off;
        match b.get(lt + 1).copied() {
            Some(b'!') if b[lt..].starts_with(b"<!--") => match comment_end(b, lt + 2) {
                Some(end) => i = end,
                None => break, // unterminated: the rest is one comment
            },
            // Doctype, CDATA, processing instruction: tokenized as a
            // bogus comment that ends at the first '>'.
            Some(b'!') | Some(b'?') => match find_byte(b, lt + 2, b'>') {
                Some(p) => i = p + 1,
                None => break,
            },
            Some(b'/') => match b.get(lt + 2) {
                Some(c) if c.is_ascii_alphabetic() => {
                    let name_end = name_end(b, lt + 2);
                    let name = &b[lt + 2..name_end];
                    pop_through(&mut stack, name, &mut formatting_debt, &mut marks);
                    match tag_end(b, name_end) {
                        Some(end) => i = end,
                        None => break,
                    }
                }
                _ => match find_byte(b, lt + 2, b'>') {
                    Some(p) => i = p + 1,
                    None => break,
                },
            },
            Some(c) if c.is_ascii_alphabetic() => {
                let name_end = name_end(b, lt + 1);
                let name = &b[lt + 1..name_end];
                // An unterminated tag at EOF is dropped by the parser.
                let Some(end) = tag_end(b, name_end) else { break };

                if name.eq_ignore_ascii_case(b"plaintext") {
                    break; // everything after it is text
                }

                let parent_html = stack.last().is_none_or(|o| o.html_content);

                // The raw-text skip is only correct in HTML content. In
                // foreign (SVG/MathML) content the same names are ordinary
                // elements, and skipping to a matching end tag there would
                // hide an HTML integration point (`<foreignObject>`…) and
                // the quadratic HTML nesting under it.
                if parent_html && is_one_of(RAW_TEXT_ELEMENTS, name) {
                    match raw_text_end(b, end, name) {
                        Some(close) => i = close,
                        None => break,
                    }
                    continue;
                }

                // Void HTML elements don't nest. A *foreign* element written
                // self-closing (`<rect/>`, `<path/>` — inline SVG icons are
                // full of them) doesn't either; in HTML the slash is ignored
                // (`<div/>` still nests), so only honour it in foreign content.
                let self_closing = end >= lt + 2 && b[end - 2] == b'/';
                if (parent_html && is_one_of(VOID_ELEMENTS, name)) || (!parent_html && self_closing) {
                    i = end;
                    continue;
                }

                // Implied end tags / auto-close: a start tag that closes an
                // already-open element (a new cell/row, list item, dt/dd, or
                // a block after an open `<p>`) instead of nesting under it.
                // Ordinary mail omits those end tags, so without this the
                // estimate climbs one level per row or paragraph and
                // truncates a long but perfectly flat message. HTML content
                // only — foreign (SVG/MathML) elements of the same names are
                // not table rows or list items.
                if parent_html {
                    apply_implied_closes(&mut stack, name, &mut formatting_debt, &mut marks);
                }

                // Whether this element's children parse as HTML: `svg`/
                // `math` enter foreign content; inside it, only an
                // integration point returns to HTML; in HTML, stay HTML.
                let establishes_html = if name.eq_ignore_ascii_case(b"svg") || name.eq_ignore_ascii_case(b"math") {
                    false
                } else if parent_html {
                    true
                } else {
                    is_one_of(HTML_INTEGRATION_POINTS, name)
                };
                let marker = parent_html && is_one_of(MARKER_ELEMENTS, name);

                if marker {
                    marks.push(formatting_debt);
                    formatting_debt = 0;
                } else if parent_html && is_one_of(FORMATTING_ELEMENTS, name) {
                    formatting_debt += 1;
                    if formatting_debt > MAX_FORMATTING_DEBT {
                        return (&html[..lt], true);
                    }
                }

                if stack.len() >= MAX_NESTING {
                    return (&html[..lt], true);
                }
                stack.push(Open { name, html_content: establishes_html, marker });
                i = end;
            }
            _ => i = lt + 1,
        }
    }
    (html, false)
}

/// Pops `name` off the stack if it's the top, or sits below only inline
/// elements — the cases where `html5ever`'s own end-tag handling is
/// certain to pop it. Anything else (a block element in the way, no such
/// element open) leaves the stack alone, which can only over-count.
///
/// Adjusts the formatting debt as it pops: the elements *above* the match
/// are removed without their own end tag, so if they were formatting the
/// parser keeps them active to reconstruct — they stay counted. Only the
/// matched element leaves for good: a marker restores the debt saved when
/// it opened; a formatting element decrements the debt by one.
fn pop_through<'a>(stack: &mut Vec<Open<'a>>, name: &[u8], debt: &mut usize, marks: &mut Vec<usize>) {
    for idx in (0..stack.len()).rev() {
        if stack[idx].name.eq_ignore_ascii_case(name) {
            let matched = stack[idx];
            stack.truncate(idx);
            if matched.marker {
                *debt = marks.pop().unwrap_or(0);
            } else if is_one_of(FORMATTING_ELEMENTS, matched.name) {
                *debt = debt.saturating_sub(1);
            }
            return;
        }
        if !is_one_of(INLINE_ELEMENTS, stack[idx].name) {
            return;
        }
    }
}

/// If a `target` element sits above the current point reachable through
/// only `intermediate` elements, pops everything down to and including it
/// and returns `true`; otherwise leaves the stack untouched. It scans
/// before it pops, so it never removes anything speculatively: it only
/// pops when the target is certainly there and `html5ever`'s own
/// implied-end-tag / auto-close step certainly reaches it. Marker elements
/// popped here (a table cell) restore the formatting debt saved when they
/// opened, exactly as the parser clears its active-formatting list back to
/// that marker; formatting elements popped here were left open (no end tag
/// of their own), so they stay counted, as the parser reconstructs them.
fn close_to<'a>(
    stack: &mut Vec<Open<'a>>,
    is_intermediate: impl Fn(&[u8]) -> bool,
    is_target: impl Fn(&[u8]) -> bool,
    debt: &mut usize,
    marks: &mut Vec<usize>,
) -> bool {
    let mut idx = stack.len();
    while idx > 0 {
        let name = stack[idx - 1].name;
        if is_target(name) {
            for popped in &stack[idx - 1..] {
                if popped.marker {
                    *debt = marks.pop().unwrap_or(0);
                }
            }
            stack.truncate(idx - 1);
            return true;
        }
        if !is_intermediate(name) {
            return false;
        }
        idx -= 1;
    }
    false
}

/// Applies HTML's implied-end-tag and auto-close steps for a start tag in
/// HTML content — the places a start tag closes an already-open element
/// rather than nesting under it. Each pop is one `html5ever` certainly
/// performs, so this only ever lowers the estimate where the parser also
/// does; where the details are more permissive than this models (closing a
/// `<p>` across a `<div>`, say), the scanner simply keeps the element,
/// which can only over-count.
fn apply_implied_closes<'a>(stack: &mut Vec<Open<'a>>, name: &[u8], debt: &mut usize, marks: &mut Vec<usize>) {
    let inline = |n: &[u8]| is_one_of(INLINE_ELEMENTS, n);
    let is = |n: &[u8], s: &[u8]| n.eq_ignore_ascii_case(s);

    if is(name, b"tr") {
        // A new row clears the cells and the previous row back to the table.
        close_to(stack, |n| inline(n) || is(n, b"td") || is(n, b"th"), |n| is(n, b"tr"), debt, marks);
    } else if is(name, b"td") || is(name, b"th") {
        // A new cell clears the previous cell back to the row.
        close_to(stack, inline, |n| is(n, b"td") || is(n, b"th"), debt, marks);
    } else if is(name, b"li") {
        close_to(stack, |n| inline(n) || is(n, b"p"), |n| is(n, b"li"), debt, marks);
    } else if is(name, b"dd") || is(name, b"dt") {
        close_to(stack, |n| inline(n) || is(n, b"p"), |n| is(n, b"dd") || is(n, b"dt"), debt, marks);
    } else if is(name, b"option") {
        close_to(stack, inline, |n| is(n, b"option"), debt, marks);
    } else if is(name, b"optgroup") {
        close_to(stack, inline, |n| is(n, b"option") || is(n, b"optgroup"), debt, marks);
    } else if is_one_of(P_CLOSING_STARTS, name) {
        close_to(stack, inline, |n| is(n, b"p"), debt, marks);
    }
}

fn name_end(b: &[u8], start: usize) -> usize {
    b[start..]
        .iter()
        .position(|&c| c.is_ascii_whitespace() || c == b'/' || c == b'>')
        .map_or(b.len(), |p| start + p)
}

fn find_byte(b: &[u8], from: usize, needle: u8) -> Option<usize> {
    b.get(from..)?.iter().position(|&c| c == needle).map(|p| from + p)
}

/// Index just past the end of a comment whose `<!--` opener ends at
/// `from + 2`. Searches from the opener's own dashes, so `<!-->` and
/// `<!--->` (empty comments, per the HTML tokenizer) close immediately,
/// and accepts both `-->` and `--!>` as the closer — the second is the
/// "incorrectly closed comment" form `html5ever` honours, which a
/// scanner knowing only `-->` would miss, mistaking everything after it
/// for comment text.
fn comment_end(b: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 2 < b.len() + 1 {
        if b[i..].starts_with(b"-->") {
            return Some(i + 3);
        }
        if b[i..].starts_with(b"--!>") {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

/// Index of the `<` of the end tag that closes a raw-text element's
/// content, if there is one.
fn raw_text_end(b: &[u8], from: usize, name: &[u8]) -> Option<usize> {
    let mut i = from;
    while let Some(p) = find_byte(b, i, b'<') {
        let after = p + 2 + name.len();
        if b.get(p + 1) == Some(&b'/')
            && b.get(p + 2..after).is_some_and(|n| n.eq_ignore_ascii_case(name))
            && b.get(after).is_none_or(|c| c.is_ascii_whitespace() || *c == b'/' || *c == b'>')
        {
            return Some(p);
        }
        i = p + 1;
    }
    None
}

/// Index just past the `>` that ends a tag, following the HTML
/// tokenizer's attribute states so a `>` or `<` inside a quoted value
/// doesn't end or start anything — and, just as important, so a quote
/// that the tokenizer does *not* treat as opening a value (one that
/// follows no `=`, or sits in an attribute name) isn't mistaken for one,
/// which would let `<div ="x>` + hidden markup + `">` swallow real tags.
fn tag_end(b: &[u8], from: usize) -> Option<usize> {
    enum S {
        BeforeName,
        Name,
        AfterName,
        BeforeValue,
        Dq,
        Sq,
        Unquoted,
        AfterQuoted,
    }
    let mut s = S::BeforeName;
    for (idx, &c) in b.iter().enumerate().skip(from) {
        let ws = c.is_ascii_whitespace();
        s = match s {
            S::BeforeName => match c {
                b'>' => return Some(idx + 1),
                _ if ws || c == b'/' => S::BeforeName,
                _ => S::Name, // includes '=', which starts a name here
            },
            S::Name => match c {
                b'>' => return Some(idx + 1),
                b'=' => S::BeforeValue,
                b'/' => S::BeforeName,
                _ if ws => S::AfterName,
                _ => S::Name,
            },
            S::AfterName => match c {
                b'>' => return Some(idx + 1),
                b'=' => S::BeforeValue,
                b'/' => S::BeforeName,
                _ if ws => S::AfterName,
                _ => S::Name,
            },
            S::BeforeValue => match c {
                b'>' => return Some(idx + 1),
                b'"' => S::Dq,
                b'\'' => S::Sq,
                _ if ws => S::BeforeValue,
                _ => S::Unquoted,
            },
            S::Dq => if c == b'"' { S::AfterQuoted } else { S::Dq },
            S::Sq => if c == b'\'' { S::AfterQuoted } else { S::Sq },
            S::Unquoted => match c {
                b'>' => return Some(idx + 1),
                _ if ws => S::BeforeName,
                _ => S::Unquoted,
            },
            S::AfterQuoted => match c {
                b'>' => return Some(idx + 1),
                b'/' => S::BeforeName,
                _ if ws => S::BeforeName,
                _ => S::Name,
            },
        };
    }
    None
}

/// Every evasion case below targets one specific way a scanner that
/// disagrees with the real tokenizer could be made to under-count — the
/// property that actually matters (see the module doc comment). Each one
/// was written to fail if the handling it names were removed.
#[cfg(test)]
mod tests {
    use super::*;

    fn truncated(html: &str) -> bool {
        limit_nesting(html).1
    }

    #[test]
    fn ordinary_and_moderately_deep_html_is_untouched() {
        let html = "<html><body>".to_string() + &"<div>".repeat(100) + "hi" + &"</div>".repeat(100) + "</body></html>";
        assert!(matches!(guard(&html), Cow::Borrowed(_)));
    }

    #[test]
    fn plain_deep_nesting_is_cut_near_the_limit() {
        let html = "<div>".repeat(100_000);
        let (prefix, cut) = limit_nesting(&html);
        assert!(cut);
        assert_eq!(prefix.len(), MAX_NESTING * "<div>".len());
        let guarded = guard(&html);
        assert!(guarded.contains(TRUNCATED_NOTICE));
    }

    /// `<div/>` is an open `div` in HTML (the slash is ignored on
    /// non-void elements), so self-closing syntax can't be trusted to
    /// mean "doesn't nest".
    #[test]
    fn self_closing_syntax_on_a_normal_element_still_nests() {
        assert!(truncated(&"<div/>".repeat(2000)));
    }

    /// A stray end tag the parser ignores must not pop anything here.
    #[test]
    fn unmatched_end_tags_do_not_hide_nesting() {
        assert!(truncated(&"<div></span>".repeat(2000)));
        assert!(truncated(&"<div></p></b></a>".repeat(2000)));
    }

    /// `--!>` closes a comment in the HTML tokenizer. A scanner that
    /// only knew `-->` would think the comment never ended and skip every
    /// tag after it.
    #[test]
    fn bang_closed_comment_does_not_swallow_following_tags() {
        assert!(truncated(&format!("<!-- x --!>{}", "<div>".repeat(2000))));
    }

    #[test]
    fn empty_comment_forms_close_immediately() {
        assert!(truncated(&format!("<!-->{}", "<div>".repeat(2000))));
        assert!(truncated(&format!("<!--->{}", "<div>".repeat(2000))));
    }

    /// A `<!--` inside a quoted attribute value is not a comment.
    #[test]
    fn comment_opener_inside_an_attribute_value_is_not_a_comment() {
        assert!(truncated(&format!("<div title=\"<!--\">{}", "<div>".repeat(2000))));
    }

    /// A quote that doesn't follow `=` is part of an attribute *name*,
    /// not a value delimiter: here the tag ends at the first `>`, and
    /// the `<div>`s after it are real. A scanner that treated the quote
    /// as opening a value would swallow them up to the closing quote.
    #[test]
    fn stray_quote_in_an_attribute_name_does_not_open_a_value() {
        assert!(truncated(&format!("<div =\"x>{}\">", "<div>".repeat(2000))));
    }

    /// Content of a raw-text element ends at its own end tag no matter
    /// what looks like a comment inside it.
    #[test]
    fn raw_text_element_ends_at_its_end_tag_despite_comment_opener() {
        assert!(truncated(&format!("<script><!--</script>{}", "<div>".repeat(2000))));
        assert!(truncated(&format!("<style><!--</STYLE>{}", "<div>".repeat(2000))));
        assert!(truncated(&format!("<noscript><!--</noscript>{}", "<div>".repeat(2000))));
    }

    /// The other direction — markup *inside* raw text isn't nesting, and
    /// legitimate mail is full of `<style>` blocks containing `<`.
    #[test]
    fn markup_inside_raw_text_is_not_counted() {
        let html = format!("<style>{}</style><p>hi</p>", "<div>".repeat(5000));
        assert!(!truncated(&html));
    }

    /// A raw-text name inside SVG/MathML foreign content is *not* raw
    /// text, so the scanner must keep counting through it. Otherwise
    /// `<svg><style><foreignObject>…` hides deep HTML nesting that
    /// html5ever still builds (a ~20 s parse of a 500 KB message). Each
    /// variant wraps the nesting in a different foreign raw-text name and
    /// a different integration point.
    #[test]
    fn foreign_content_does_not_get_the_raw_text_skip() {
        let deep = "<div>".repeat(5000);
        assert!(truncated(&format!("<svg><style><foreignObject>{deep}</style></svg>")));
        assert!(truncated(&format!("<svg><title>{deep}</title></svg>")));
        assert!(truncated(&format!("<svg><desc>{deep}</desc></svg>")));
        assert!(truncated(&format!("<math><mi>{deep}</mi></math>")));
        // Nested foreign/HTML/foreign still counts the inner HTML run.
        assert!(truncated(&format!("<svg><foreignObject><p><svg><title>{deep}</title></svg></foreignObject></svg>")));
    }

    /// But ordinary inline SVG — shallow, self-closing children, a normal
    /// stylesheet — must not be truncated.
    #[test]
    fn ordinary_inline_svg_is_not_truncated() {
        let icon = format!("<svg viewBox=\"0 0 16 16\">{}</svg>", "<path d=\"M0 0h4v4z\"/>".repeat(200));
        assert!(!truncated(&icon));
        assert!(!truncated("<svg><style>.a{fill:red}.b{fill:blue}</style><rect x=\"1\"/><circle r=\"2\"/></svg>"));
    }

    /// Many formatting elements left open, then many blocks, makes
    /// html5ever reconstruct the formatting into every block — N×M
    /// elements from O(N+M) bytes. The run of formatting elements must be
    /// cut, and cut *within* the run (near the cap), not after all 500.
    #[test]
    fn a_long_run_of_unclosed_formatting_elements_is_cut() {
        let opens: String = (0..500).map(|i| format!("<b id=x{i}>")).collect();
        let payload = format!("<p>{opens}</p>{}", "<p>z</p>".repeat(5000));
        let (prefix, cut) = limit_nesting(&payload);
        assert!(cut, "a 500-deep formatting run must be truncated");
        assert!(
            prefix.matches("<b ").count() <= MAX_FORMATTING_DEBT + 1,
            "cut must happen within the formatting run, not after it: kept {}",
            prefix.matches("<b ").count()
        );
        // The same shape with `<font>` (the other common one).
        let fonts: String = (0..200).map(|_| "<font>".to_string()).collect();
        assert!(truncated(&format!("{fonts}{}", "<p>z</p>".repeat(2000))));
    }

    /// Balanced formatting, however much of it, is fine: each element
    /// closes itself so nothing accumulates. A table cell is a marker that
    /// clears formatting, so an unclosed `<font>` *per cell* (ordinary in
    /// real newsletters) never adds up across cells either.
    #[test]
    fn balanced_or_cell_scoped_formatting_is_not_truncated() {
        assert!(!truncated(&"<b>bold</b> <i>it</i> <a href=x>link</a> <font>c</font> ".repeat(5000)));
        assert!(!truncated(&format!("<table>{}</table>", "<tr><td><font>cell</td></tr>".repeat(2000))));
        assert!(!truncated(&format!("<table>{}</table>", "<tr><th><b>h</th></tr>".repeat(2000))));
        // A handful of genuinely nested styles, repeated and closed, is fine.
        assert!(!truncated(&"<b><i><u>styled</u></i></b> ".repeat(5000)));
    }

    /// Mail that leaves out optional end tags (`</td>`, `</tr>`,
    /// `</li>`, `</p>`, `</dt>`, `</dd>`) is valid and common — a 1,000-row
    /// statement or a long list must not be mistaken for ever-deepening
    /// nesting and cut off. Each start tag closes the open one it implies.
    #[test]
    fn valid_markup_omitting_optional_end_tags_is_not_truncated() {
        // A long table written with no end tags at all.
        assert!(!truncated(&format!("<table>{}</table>", "<tr><td>a<td>b<td>c".repeat(1000))));
        // Lists.
        assert!(!truncated(&format!("<ul>{}</ul>", "<li>item".repeat(2000))));
        assert!(!truncated(&format!("<ul>{}</ul>", "<li><p>para".repeat(1000))));
        // Definition lists: dt and dd close each other.
        assert!(!truncated(&format!("<dl>{}</dl>", "<dt>term<dd>definition".repeat(1000))));
        // Paragraphs with no `</p>`. `<span>` is not a formatting element,
        // so an unclosed one per paragraph isn't reconstructed and doesn't
        // accumulate. (An unclosed *formatting* element per paragraph — e.g.
        // `<p><font>…` with no `</font>` — genuinely does nest in html5ever,
        // via reconstruction, and is correctly cut by the guard.)
        assert!(!truncated(&"<p>paragraph text".repeat(2000)));
        assert!(!truncated(&"<p><span>styled paragraph".repeat(2000)));
        // A block start after an open paragraph closes the paragraph.
        assert!(!truncated(&"<p>intro<div>body</div>".repeat(2000)));
    }

    /// The implied closes pop only
    /// phrasing/cell/list elements, never a block like `<div>`, so genuine
    /// deep nesting still can't be hidden behind a table or list tag.
    #[test]
    fn implied_closes_cannot_be_used_to_hide_nesting() {
        // A deep run of <div> with a <td>/<li>/<p> sprinkled in must still
        // be truncated — none of those pop a <div>.
        assert!(truncated(&"<div><td><li><p>".repeat(2000)));
        assert!(truncated(&format!("<table><tr>{}", "<td><div>".repeat(1000))));
    }

    /// Sloppy-but-real markup that relies on implied end tags and
    /// unclosed inline elements must not trip the limit.
    #[test]
    fn sloppy_legitimate_markup_is_not_truncated() {
        assert!(!truncated(&"<p>para".repeat(2000)));
        assert!(!truncated(&format!("<ul>{}</ul>", "<li>item".repeat(2000))));
        assert!(!truncated(&format!(
            "<table>{}</table>",
            "<tr><td><font>unclosed font</td></tr>".repeat(1000)
        )));
    }

    #[test]
    fn comments_doctypes_and_void_elements_are_not_nesting() {
        let html = format!(
            "<!DOCTYPE html>{}{}text",
            "<!-- <div><div><div> -->".repeat(3000),
            "<br><img src=x><hr>".repeat(3000)
        );
        assert!(!truncated(&html));
    }

    /// Hostile and truncated input must never panic, whatever it is.
    #[test]
    fn malformed_input_never_panics() {
        for case in [
            "<", "<!", "<!-", "<!--", "</", "</d", "<div", "<div a=\"", "<script>", "<script></scr",
            "<!--->", "<div ", "\u{0}<\u{0}>", "<é>", "</é>", "<a b=c d='e",
        ] {
            let _ = limit_nesting(case);
        }
        let _ = limit_nesting(&"<".repeat(100_000));
        let _ = limit_nesting(&"</".repeat(100_000));
        let _ = limit_nesting(&"<!--".repeat(100_000));
    }
}
