//! Runs a synced message's raw bytes through the privacy/security
//! inspection pipeline described in the project's design: sender
//! authenticity, HTML sanitization with default-deny remote content,
//! tracking-pixel heuristics, link anchor-vs-href mismatch detection, and
//! attachment safety checks.
//!
//! This never trusts a renderer to be the security
//! boundary — sanitization happens here, independent of rendering, so the
//! [`MessageVerdict::sanitized_html`] handed to a renderer has already had
//! every remote-fetch vector (and `<script>`, forms, iframes, etc.) removed.

use std::sync::{Arc, LazyLock, Mutex};

use ammonia::Builder as HtmlSanitizer;
use anyhow::{Context, Result};
use mail_auth::{AuthenticatedMessage, DkimResult, MessageAuthenticator};
use mail_parser::{Message, MessageParser, MimeHeaders};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkWarningReason {
    /// The visible link text itself looks like a URL/domain, but it isn't
    /// the domain the link actually points to.
    TextDomainMismatch,
    /// The link target's domain is punycode (contains non-Latin
    /// characters) — not inherently malicious, but a common lookalike-
    /// domain vector worth a user's attention.
    PunycodeDomain,
    /// The link goes to a bare IP address instead of a domain name —
    /// legitimate mail almost never does this, and it hides who runs the
    /// destination.
    IpAddressTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkWarning {
    pub display_text: String,
    pub href: String,
    pub reason: LinkWarningReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttachmentWarningReason {
    DangerousExtension,
    /// A safe-looking extension immediately followed by a dangerous one,
    /// e.g. `invoice.pdf.exe` — relies on a quick glance only seeing ".pdf".
    DoubleExtension,
    /// A Unicode bidi-override character in the filename, used to make an
    /// extension read differently than the actual bytes on disk.
    BidiOverride,
    /// The file's actual content (sniffed by magic bytes) doesn't match
    /// what its extension claims.
    MismatchedType { claimed: String, detected: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentWarning {
    pub filename: String,
    pub reason: AttachmentWarningReason,
}

/// Every attachment on the message, regardless of whether it triggered a
/// warning — the UI lists these so the user can save any of them; the
/// warnings above are what it calls out before letting that happen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentInfo {
    pub filename: String,
    pub size: usize,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MessageVerdict {
    /// Whether DKIM verification was attempted for this message. It only
    /// ever is when the user has opted in (`AppSettings::verify_dkim_locally`),
    /// because it needs a DNS lookup the sender controls the target of.
    /// Distinguishes "not checked" from "checked, and there was no
    /// signature" — both leave `dkim_verified` as `None`. Verdicts cached
    /// before this field existed read as `false` here even if they were
    /// verified; callers treat a `Some` in `dkim_verified` as checked too.
    #[serde(default)]
    pub dkim_checked: bool,
    /// `None` if not checked, or if the message has no DKIM-Signature.
    pub dkim_verified: Option<bool>,
    /// Signatures were present but the check couldn't finish — typically
    /// no network or DNS at that moment. Distinct from a failure: it says
    /// nothing about the message, and `dkim_verified` stays `None`.
    #[serde(default)]
    pub dkim_temp_error: bool,
    /// Whether a *passing* DKIM signature's domain actually aligns with
    /// the visible From address — a message can have a valid DKIM
    /// signature from an unrelated domain and still be spoofing the
    /// display name.
    pub dkim_aligned: Option<bool>,
    /// As reported by the Authentication-Results header our own mail
    /// provider's receiving server already added — we don't re-verify SPF
    /// ourselves, since that requires trusting a self-reported originating
    /// IP from the Received chain, which a client can't do reliably.
    pub spf_pass: Option<bool>,
    /// Same caveat as `spf_pass`.
    pub dmarc_pass: Option<bool>,
    /// The display name contains what looks like a different domain/email
    /// than the real From address (e.g. `"security@paypal.com" <x@evil.ru>`).
    pub sender_display_mismatch: bool,
    pub reply_to_mismatch: bool,
    pub from_domain_is_punycode: bool,
    /// HTML with every remote-fetch vector, `<script>`, form, iframe, and
    /// event handler already stripped. Safe to hand to a renderer as-is.
    pub sanitized_html: Option<String>,
    /// Remote image URLs that were present and got stripped from
    /// `sanitized_html` by default.
    pub blocked_remote_resources: Vec<String>,
    /// Subset of `blocked_remote_resources` that additionally look like
    /// tracking pixels (tiny dimensions or a known tracker domain) — still
    /// blocked either way, this is just extra context if the user opts to
    /// load images for a sender they trust.
    pub suspected_trackers: Vec<String>,
    /// Same sanitization as `sanitized_html` — script, forms, iframes,
    /// event handlers, CSS all still stripped — except `<img src>` is left
    /// in place instead of removed. Never rendered by default; only used
    /// if the user explicitly opts in to loading images for a given
    /// message, at which point those `src` URLs are the ones fetched.
    pub sanitized_html_with_images: Option<String>,
    pub link_warnings: Vec<LinkWarning>,
    pub attachment_warnings: Vec<AttachmentWarning>,
    pub attachments: Vec<AttachmentInfo>,
}

pub async fn inspect(raw: &[u8], verify_dkim: bool, trust: &AuthservTrust) -> Result<MessageVerdict> {
    let message = MessageParser::default()
        .parse(raw)
        .context("parsing message for inspection")?;

    let mut verdict = MessageVerdict::default();

    let from_domain = message
        .from()
        .and_then(|a| a.first())
        .and_then(|a| a.address.as_deref())
        .and_then(domain_of);

    inspect_sender(&message, from_domain.as_deref(), &mut verdict);
    inspect_provider_auth_results(&message, &mut verdict, trust);
    // Opt-in only, and nothing below this line runs without it: this is
    // the one place in message inspection that touches the network, and
    // where it goes (a name the sender chose) can tell them the message
    // was opened. See `AppSettings::verify_dkim_locally`.
    if verify_dkim {
        inspect_dkim(raw, from_domain.as_deref(), &mut verdict).await;
    }

    if let Some(html) = message.body_html(0) {
        inspect_html(&html, &mut verdict);
    }

    inspect_attachments(&message, &mut verdict);

    Ok(verdict)
}

fn domain_of(address: &str) -> Option<String> {
    address.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase())
}

/// A string that's structurally shaped like a domain name: at least two
/// dot-separated labels of alphanumerics/hyphens.
fn domain_like(s: &str) -> Option<String> {
    let s = s.trim_end_matches('.');
    let looks_like_domain = s.split('.').count() >= 2
        && s.split('.')
            .all(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    looks_like_domain.then(|| s.to_ascii_lowercase())
}

/// A link's visible text is often a full URL ("https://paypal.com/login"),
/// not a bare domain — pull just the host out before checking it.
fn domain_in_link_text(text: &str) -> Option<String> {
    let text = text.trim();
    let after_scheme = text.split_once("://").map(|(_, rest)| rest).unwrap_or(text);
    let host = after_scheme.split(['/', '?', '#']).next().unwrap_or(after_scheme);
    domain_like(host)
}

fn is_punycode(domain: &str) -> bool {
    domain.split('.').any(|label| label.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--")))
}

fn inspect_sender(message: &Message, from_domain: Option<&str>, verdict: &mut MessageVerdict) {
    let Some(from_domain) = from_domain else {
        return;
    };
    verdict.from_domain_is_punycode = is_punycode(from_domain);

    if let Some(name) = message.from().and_then(|a| a.first()).and_then(|a| a.name.as_deref()) {
        verdict.sender_display_mismatch = display_name_embeds_different_domain(name, from_domain);
    }

    if let Some(reply_domain) = message
        .reply_to()
        .and_then(|a| a.first())
        .and_then(|a| a.address.as_deref())
        .and_then(domain_of)
    {
        verdict.reply_to_mismatch = !reply_domain.eq_ignore_ascii_case(from_domain);
    }
}

/// Scans a display name for a domain-like or email-like substring and
/// checks whether it names a different domain than the real sender — the
/// classic `"PayPal <security@paypal.com>" <attacker@evil.ru>` trick.
fn display_name_embeds_different_domain(name: &str, real_domain: &str) -> bool {
    for token in name.split(|c: char| c.is_whitespace() || "<>()[]\"',;:".contains(c)) {
        // Try the token as a bare domain, and — since the classic version
        // of this trick uses a full email address as the display name —
        // also try whatever follows an '@' in it.
        let candidates = [Some(token), token.rsplit_once('@').map(|(_, d)| d)];
        if candidates
            .into_iter()
            .flatten()
            .filter_map(domain_like)
            .any(|candidate| !candidate.eq_ignore_ascii_case(real_domain))
        {
            return true;
        }
    }
    false
}

/// Which `Authentication-Results` headers to believe. The header is
/// plain text anyone can put in a message they send; it means something
/// only when it was written by the receiving server that actually ran the
/// checks, which RFC 8601 says a mail client must establish by its first
/// token — the "authserv-id", the name of the server that wrote it — and
/// ignore every header whose authserv-id isn't one it trusts.
#[derive(Debug, Clone, Default)]
pub struct AuthservTrust {
    /// Domains whose servers' headers are believed: an authserv-id is
    /// trusted if it is one of these or a subdomain of one.
    domains: Vec<String>,
    /// Whether a header with no authserv-id at all is believed. Microsoft
    /// Exchange Online writes its results without one.
    accept_unnamed: bool,
}

impl AuthservTrust {
    /// Believe headers naming these domains (or subdomains), and nothing
    /// else.
    pub fn trusting(domains: &[&str]) -> Self {
        Self { domains: domains.iter().map(|d| d.to_ascii_lowercase()).collect(), accept_unnamed: false }
    }

    /// The policy for an account: built-in knowledge of a few well-known
    /// providers, chosen by the account's own IMAP host, plus any extra
    /// names the user configured. An unrecognized provider with no extras
    /// trusts nothing, so SPF/DMARC read as unknown instead of as whatever
    /// the sender wrote.
    pub fn for_imap_host(imap_host: &str, extra: &[String]) -> Self {
        let host = imap_host.trim_end_matches('.').to_ascii_lowercase();
        let on = |domain: &str| crate::discover::host_in_domain(&host, domain);

        let mut trust = Self::default();
        if on("gmail.com") || on("googlemail.com") {
            trust.domains.push("google.com".into());
        }
        if on("office365.com") || on("outlook.com") || on("hotmail.com") {
            trust.accept_unnamed = true;
            trust.domains.push("outlook.com".into());
        }
        if on("yahoo.com") {
            trust.domains.push("yahoo.com".into());
        }
        if on("fastmail.com") {
            trust.domains.push("messagingengine.com".into());
            trust.domains.push("fastmail.com".into());
        }
        trust.domains.extend(extra.iter().map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()));
        trust
    }

    fn believes(&self, authserv_id: Option<&str>) -> bool {
        match authserv_id {
            None => self.accept_unnamed,
            Some(id) => self.domains.iter().any(|d| crate::discover::host_in_domain(id, d)),
        }
    }
}

/// The authserv-id of an `Authentication-Results` header value: its first
/// token, before the first `;` — unless that first clause is already a
/// `method=result` pair, which means the writer left the id out.
fn authserv_id(header: &str) -> Option<&str> {
    let first_clause = header.split(';').next().unwrap_or("").trim();
    if first_clause.is_empty() || first_clause.contains('=') {
        return None;
    }
    first_clause.split_whitespace().next()
}

fn inspect_provider_auth_results(message: &Message, verdict: &mut MessageVerdict, trust: &AuthservTrust) {
    // Two separate defenses, both needed:
    //
    // 1. *Who wrote it* — only a header whose authserv-id the account's
    //    own provider is known to use is believed at all (`trust`).
    //    Anything else is just text a sender typed, however official it
    //    looks. With no match, SPF/DMARC stay unknown.
    // 2. *Which one, if several* — the first believed header in document
    //    order. The provider prepends its own on delivery, so a copy a
    //    sender forged into the original message (even one claiming the
    //    provider's own name) ends up below it. A client can't do better
    //    than this without knowing more about the provider's setup, so
    //    it's best-effort, not independent verification — unlike the DKIM
    //    check, which needs no one's word for it.
    //
    // `Message::header_raw` was tried here first and empirically
    // confirmed (not assumed) to return the *last* matching header, not
    // the first — the opposite of what step 2 needs. `header_values`
    // iterates in document order.
    let Some(header) = message
        .header_values("Authentication-Results")
        .filter_map(|v| v.as_text())
        .find(|h| trust.believes(authserv_id(h)))
    else {
        return;
    };
    verdict.spf_pass = extract_auth_result(header, "spf");
    verdict.dmarc_pass = extract_auth_result(header, "dmarc");
}

/// Per RFC 8601, an Authentication-Results header is `;`-separated
/// `resinfo` clauses, each starting with its own `method=result` pair
/// (e.g. `spf=pass smtp.mailfrom=example.com`) — properties like that
/// `smtp.mailfrom=` are allowed to echo back sender-controlled data
/// (the envelope-from address, a header.from value, etc.), so this
/// deliberately checks each clause's *own leading* `method=` token,
/// not a flat substring search across the whole header text. A naive
/// `header.find("spf=")` would also match "spf=" appearing anywhere —
/// including inside some other clause's property value — which isn't
/// exploitable given how the clauses are actually ordered by a
/// well-behaved server, but there's no reason to rely on that when
/// parsing by clause is just as simple and removes the question
/// entirely.
fn extract_auth_result(header: &str, mechanism: &str) -> Option<bool> {
    let needle = format!("{mechanism}=");
    for clause in header.split(';') {
        let clause = clause.trim();
        let lower = clause.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(&needle) {
            let word: String = rest.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
            return match word.as_str() {
                "pass" => Some(true),
                "fail" | "softfail" | "none" | "neutral" | "temperror" | "permerror" => Some(false),
                _ => None,
            };
        }
    }
    None
}

/// Independently verifies DKIM ourselves — unlike SPF/DMARC, this needs no
/// trusted IP: it's a cryptographic signature over the message plus a DNS
/// lookup for the signer's public key, both of which we can check directly.
async fn inspect_dkim(raw: &[u8], from_domain: Option<&str>, verdict: &mut MessageVerdict) {
    verdict.dkim_checked = true;
    let Ok(authenticator) = MessageAuthenticator::new_system_conf() else {
        return;
    };
    let Some(mut authenticated) = AuthenticatedMessage::parse(raw) else {
        return;
    };
    cap_signatures(&mut authenticated);

    let results = authenticator.verify_dkim(&authenticated).await;
    if results.is_empty() {
        return;
    }

    verdict.dkim_verified = dkim_outcome(results.iter().map(|r| r.result()), &mut verdict.dkim_temp_error);

    if let Some(from_domain) = from_domain {
        verdict.dkim_aligned = Some(results.iter().any(|r| {
            matches!(r.result(), DkimResult::Pass)
                && r.signature().is_some_and(|sig| domain_aligns(&sig.d, from_domain))
        }));
    }
}

/// Folds per-signature results into one verdict: any pass is a pass; with
/// none, a signature that couldn't be *checked* (`TempError`: offline, DNS
/// timeout) leaves the answer unknown rather than reporting a failure the
/// message didn't earn; otherwise it's a fail.
fn dkim_outcome<'a>(results: impl Iterator<Item = &'a DkimResult>, temp_error: &mut bool) -> Option<bool> {
    let (mut pass, mut fail, mut temp) = (false, false, false);
    for result in results {
        match result {
            DkimResult::Pass => pass = true,
            // A *cryptographic* mismatch over the signed content — the only
            // result that is evidence against the message.
            DkimResult::Fail(_) => fail = true,
            // Offline / DNS timeout: nothing was learned.
            DkimResult::TempError(_) => temp = true,
            // `Neutral` (an expired signature, or a body-hash mismatch —
            // what a mailing list causes by appending a footer), `PermError`
            // (a missing or malformed key record), and `None` (no signature)
            // all mean "no valid signature to speak to", not "forged". Per
            // RFC 6376 §6.1 these are treated like no signature, so they must
            // not paint a legitimate message's badge red.
            _ => {}
        }
    }
    if pass {
        Some(true)
    } else if fail {
        Some(false)
    } else if temp {
        *temp_error = true;
        None
    } else {
        None
    }
}

/// Most signatures verified per message. Every one is a DNS lookup of a
/// name the sender chose, and a message can carry any number of them.
const MAX_DKIM_SIGNATURES_VERIFIED: usize = 3;

fn cap_signatures(message: &mut AuthenticatedMessage<'_>) {
    message.dkim_headers.truncate(MAX_DKIM_SIGNATURES_VERIFIED);
    // Each kept signature is one key lookup — but `mail-auth` does *extra*
    // sender-chosen DNS lookups per signature too: an ATPS record
    // (`<...>._atps.<domain>`, RFC 6541) when the signature carries `atps=`,
    // and a failure-report record (`_report._domainkey.<domain>`, RFC 6651)
    // when it sets `r=`. Both target names the sender controls, so without
    // this the real lookup count — the whole reason the leak is opt-in and
    // capped — is several times the signature count. Candor uses neither
    // third-party-authorization nor DKIM failure reporting, so clear the
    // fields that trigger them and hold the lookups to one key per kept
    // signature.
    for header in &mut message.dkim_headers {
        header.header.atps = None;
        header.header.atpsh = None;
        header.header.r = false;
    }
}

/// Relaxed alignment: the signing domain equals, or is a parent of, the
/// visible From domain (e.g. `d=example.com` covers `alerts.example.com`).
fn domain_aligns(signing_domain: &str, from_domain: &str) -> bool {
    let signing_domain = signing_domain.to_ascii_lowercase();
    let from_domain = from_domain.to_ascii_lowercase();
    from_domain == signing_domain || from_domain.ends_with(&format!(".{signing_domain}"))
}

static IMG_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<img\b([^>]*)>").unwrap());
static ANCHOR_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<a\b([^>]*)>(.*?)</a>").unwrap());
static STRIP_TAGS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<[^>]*>").unwrap());

/// The attributes the heuristics below read, each with its regex compiled
/// once. This used to build a fresh `Regex` on every call — per image, per
/// attribute, per link — and compiling a regex is orders of magnitude more
/// work than running one: a message of 50,000 one-pixel images or links
/// (about 3 MB) kept the daemon busy for well over 15 seconds, on every
/// open, and the markup is entirely the sender's to choose.
fn attr_regex(name: &str) -> Option<&'static Regex> {
    fn pattern(name: &str) -> Regex {
        Regex::new(&format!(r#"(?is){name}\s*=\s*"([^"]*)""#)).expect("fixed attribute names make a valid regex")
    }
    static SRC: LazyLock<Regex> = LazyLock::new(|| pattern("src"));
    static WIDTH: LazyLock<Regex> = LazyLock::new(|| pattern("width"));
    static HEIGHT: LazyLock<Regex> = LazyLock::new(|| pattern("height"));
    static HREF: LazyLock<Regex> = LazyLock::new(|| pattern("href"));
    match name {
        "src" => Some(&SRC),
        "width" => Some(&WIDTH),
        "height" => Some(&HEIGHT),
        "href" => Some(&HREF),
        _ => None,
    }
}

fn extract_attr(attrs: &str, name: &str) -> Option<String> {
    attr_regex(name)?.captures(attrs).map(|c| c[1].to_string())
}

/// Known email-tracking services, purely as a secondary signal — the
/// primary defense is that every remote image is blocked by default
/// regardless of whether it matches this (necessarily incomplete) list.
const KNOWN_TRACKER_SUBSTRINGS: &[&str] = &[
    "list-manage.com/track",
    "mailtrack.io",
    "mandrillapp.com/track",
    "sendgrid.net/wf/open",
    "click.e.",
    "trk.klclick",
    "mkto-ab", // Marketo
    "hubspotlinks.com",
];

fn inspect_html(html: &str, verdict: &mut MessageVerdict) {
    // Before any parser sees it: HTML parsing cost is quadratic in
    // nesting depth, so a ~500 KB message of nothing but `<div>`s would
    // pin this task for ~20 s on every open. See `html_nesting`.
    let html = crate::html_nesting::guard(html);
    let html = html.as_ref();

    // Sanitize once keeping images: this is html5ever's canonical
    // re-serialization — every attribute double-quoted, every character
    // reference resolved, the same tree the GUI's own parser will build.
    // The tracking-pixel and link heuristics run over *this*, not the raw
    // markup, so a sender can't hide a tiny pixel or a look-alike link
    // behind single quotes, no quotes, or HTML entities the way a
    // regex over the original source could be fooled by. Enforcement
    // (what actually renders, and the click-time scheme check) never
    // depended on these heuristics; this only stops the badge reading
    // "all clear" when it shouldn't.
    let with_images = base_sanitizer().clean(html).to_string();
    verdict.suspected_trackers = find_tracking_pixels(&with_images);
    verdict.link_warnings = find_link_warnings(&with_images);

    let blocked = Arc::new(Mutex::new(Vec::new()));
    let sanitized = sanitizer(Arc::clone(&blocked)).clean(html).to_string();

    verdict.sanitized_html = Some(sanitized);
    verdict.blocked_remote_resources = Arc::try_unwrap(blocked)
        .map(|m| m.into_inner().unwrap_or_default())
        .unwrap_or_default();

    verdict.sanitized_html_with_images = Some(with_images);
}

/// Decodes the handful of character references `html5ever` re-emits when it
/// serializes the sanitized tree (`&amp;` in attribute values, `&lt;`/
/// `&gt;`/`&amp;` in text, `&quot;`, the non-breaking space), so a URL or
/// link text read back out matches what the GUI's own parser produces and
/// what `blocked_remote_resources` records. Not a general HTML decoder: the
/// sanitizer already resolved every reference while parsing, so the input
/// here only ever contains these few.
fn decode_serialized_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&nbsp;", "\u{a0}")
        .replace("&amp;", "&")
}

/// ammonia's defaults, narrowed for a mail client: only `http`, `https`
/// and `mailto` links survive (its default list also allows `ssh:`,
/// `magnet:`, `sip:`, `irc:`, `sms:`… which launch registered handlers on
/// click), and relative links are dropped (they'd pass through untouched
/// and resolve against nothing — or, handed to `xdg-open`, against a local
/// path).
fn base_sanitizer() -> HtmlSanitizer<'static> {
    let mut builder = HtmlSanitizer::default();
    builder
        .url_schemes(std::collections::HashSet::from(["http", "https", "mailto"]))
        .url_relative(ammonia::UrlRelative::Deny);
    builder
}

fn sanitizer(blocked: Arc<Mutex<Vec<String>>>) -> HtmlSanitizer<'static> {
    let mut builder = base_sanitizer();
    // Defaults already strip <script>, <style>, <iframe>, <object>,
    // <embed>, <form>, event-handler attributes, and inline `style=`
    // (CSS is not in the default allowlist at all, which closes the
    // background-image/@import/@font-face vector without needing any
    // renderer-side resource interceptor). This filter closes the
    // remaining vector ammonia itself doesn't know is a problem: remote
    // images, which it allows by default since it only cares about XSS,
    // not network-level tracking.
    builder.attribute_filter(move |element, attribute, value| {
        if element == "img" && attribute == "src" {
            blocked.lock().unwrap().push(value.to_string());
            None
        } else {
            Some(value.into())
        }
    });
    builder
}

fn find_tracking_pixels(html: &str) -> Vec<String> {
    IMG_TAG
        .captures_iter(html)
        .filter_map(|cap| {
            let attrs = &cap[1];
            let src = decode_serialized_entities(&extract_attr(attrs, "src")?);
            let width = extract_attr(attrs, "width").and_then(|w| w.parse::<u32>().ok());
            let height = extract_attr(attrs, "height").and_then(|h| h.parse::<u32>().ok());
            let tiny = matches!((width, height), (Some(w), Some(h)) if w <= 2 && h <= 2);
            let known = KNOWN_TRACKER_SUBSTRINGS.iter().any(|d| src.contains(d));
            (tiny || known).then_some(src)
        })
        .collect()
}

fn find_link_warnings(html: &str) -> Vec<LinkWarning> {
    ANCHOR_TAG
        .captures_iter(html)
        .filter_map(|cap| {
            let attrs = &cap[1];
            let inner = &cap[2];
            let href = decode_serialized_entities(&extract_attr(attrs, "href")?);
            let parsed = url::Url::parse(&href).ok();
            let href_domain = parsed.as_ref().and_then(|u| u.domain().map(str::to_string));
            // `Url::domain()` is `None` for an IP host, which used to mean a
            // link reading "paypal.com" that went to `http://203.0.113.5/`
            // matched nothing below and raised no warning at all.
            let href_is_ip = parsed
                .as_ref()
                .is_some_and(|u| matches!(u.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))));
            let text = decode_serialized_entities(STRIP_TAGS.replace_all(inner, "").trim());

            if let Some(text_domain) = domain_in_link_text(&text) {
                let differs = match &href_domain {
                    Some(href_domain) => !text_domain.eq_ignore_ascii_case(href_domain),
                    None => href_is_ip,
                };
                if differs {
                    return Some(LinkWarning {
                        display_text: text,
                        href,
                        reason: LinkWarningReason::TextDomainMismatch,
                    });
                }
            }

            if href_is_ip {
                return Some(LinkWarning { display_text: text, href, reason: LinkWarningReason::IpAddressTarget });
            }

            if href_domain.as_deref().is_some_and(is_punycode) {
                return Some(LinkWarning {
                    display_text: text,
                    href,
                    reason: LinkWarningReason::PunycodeDomain,
                });
            }

            None
        })
        .collect()
}

const DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse", "wsf", "wsh", "msi",
    "msp", "ps1", "ps1xml", "psc1", "reg", "lnk", "jar", "apk", "appimage", "sh", "bash", "deb",
    "rpm", "hta", "chm", "cpl", "msc", "gadget",
    // Linux launchers and scripts: a `.desktop` file is what a file manager
    // runs on double-click, and is the most relevant one here.
    "desktop", "py", "pl", "rb", "run", "bin", "elf", "zsh", "fish", "x86_64", "ksh", "csh",
    // Opened by the browser: HTML smuggling carries its payload in the file.
    "html", "htm", "xhtml", "svg",
    // Disk images, and Office documents that carry macros.
    "iso", "img", "docm", "xlsm", "pptm", "dotm", "xlam",
];

const SAFE_LOOKING_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt",
    "zip", "csv",
];

fn has_dangerous_extension(filename: &str) -> bool {
    extension_of(filename).is_some_and(|ext| DANGEROUS_EXTENSIONS.contains(&ext.as_str()))
}

fn has_double_extension(filename: &str) -> bool {
    let parts: Vec<&str> = filename.rsplit('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts[0].to_ascii_lowercase();
    let second_last = parts[1].to_ascii_lowercase();
    DANGEROUS_EXTENSIONS.contains(&last.as_str()) && SAFE_LOOKING_EXTENSIONS.contains(&second_last.as_str())
}

fn contains_bidi_override(filename: &str) -> bool {
    filename
        .chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
}

/// The lowercased text after the last `.`, or `None` when there's no `.`
/// at all — a file called `README` has no extension, not an extension named
/// "readme".
fn extension_of(filename: &str) -> Option<String> {
    filename.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).filter(|e| !e.is_empty())
}

fn normalize_extension(ext: &str) -> String {
    match ext.to_ascii_lowercase().as_str() {
        "jpg" => "jpeg".to_string(),
        "htm" => "html".to_string(),
        other => other.to_string(),
    }
}

fn inspect_attachments(message: &Message, verdict: &mut MessageVerdict) {
    for part in message.attachments() {
        let Some(filename) = part.attachment_name() else {
            continue;
        };
        let filename = filename.to_string();
        let detected_kind = infer::get(part.contents());

        verdict.attachments.push(AttachmentInfo {
            filename: filename.clone(),
            size: part.contents().len(),
            content_type: detected_kind.map(|k| k.mime_type().to_string()),
        });

        if contains_bidi_override(&filename) {
            verdict.attachment_warnings.push(AttachmentWarning {
                filename: filename.clone(),
                reason: AttachmentWarningReason::BidiOverride,
            });
        }
        if has_double_extension(&filename) {
            verdict.attachment_warnings.push(AttachmentWarning {
                filename: filename.clone(),
                reason: AttachmentWarningReason::DoubleExtension,
            });
        }
        if has_dangerous_extension(&filename) {
            verdict.attachment_warnings.push(AttachmentWarning {
                filename: filename.clone(),
                reason: AttachmentWarningReason::DangerousExtension,
            });
        }

        if let (Some(kind), Some(claimed)) = (detected_kind, extension_of(&filename)) {
            let detected = kind.extension().to_string();
            if normalize_extension(&detected) != normalize_extension(&claimed) {
                verdict.attachment_warnings.push(AttachmentWarning {
                    filename: filename.clone(),
                    reason: AttachmentWarningReason::MismatchedType { claimed, detected },
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression test for a real bug: `inspect_provider_auth_results`
    /// used to read `Message::header_raw`, which — confirmed
    /// empirically against this exact pinned `mail-parser` version, not
    /// assumed from its documentation (which doesn't specify this) —
    /// returns the *last* matching header when a name repeats, not the
    /// first. That's exactly backwards: a forged `Authentication-Results`
    /// header a sender embeds in the original message ends up *below*
    /// the real receiving server's own header once the server prepends
    /// it, so trusting the last occurrence means trusting the forged
    /// one over the real one. This message simulates exactly that
    /// delivery shape — legitimate header on top, forged one beneath —
    /// and asserts the legitimate (first) values win.
    #[test]
    fn auth_results_trusts_the_first_header_not_the_last() {
        let raw = b"From: attacker@evil.com\r\n\
Authentication-Results: legit-server.example.com; spf=pass smtp.mailfrom=attacker.com; dmarc=pass\r\n\
Authentication-Results: forged-by-sender.invalid; spf=fail smtp.mailfrom=victim.com; dmarc=fail\r\n\
Subject: test\r\n\
\r\n\
body\r\n";
        let message = MessageParser::default().parse(raw).unwrap();
        let mut verdict = MessageVerdict::default();
        inspect_provider_auth_results(&message, &mut verdict, &AuthservTrust::trusting(&["example.com"]));

        assert_eq!(verdict.spf_pass, Some(true));
        assert_eq!(verdict.dmarc_pass, Some(true));
    }

    /// `extract_auth_result` parses by `;`-separated clause, matching
    /// only a clause's own leading `method=` token — not a flat
    /// substring search across the whole header. This constructs a
    /// header where the `dkim=` clause's own property happens to
    /// contain the literal text "spf=pass" (plausible if a sender gets
    /// to influence an echoed-back property value, however narrow that
    /// path really is) positioned *before* the real `spf=` clause, and
    /// asserts the real clause's result is still what gets picked up.
    #[test]
    fn auth_result_extraction_is_not_confused_by_substrings_in_other_clauses() {
        let header =
            "mx.example.com; dkim=fail header.d=\"spf=pass lookalike\"; spf=fail smtp.mailfrom=attacker.com";
        assert_eq!(extract_auth_result(header, "spf"), Some(false));
    }

    /// A message with only one Authentication-Results header (the
    /// common case) still needs to parse correctly — makes sure the
    /// fix for the above didn't just special-case the multi-header
    /// scenario.
    #[test]
    fn auth_results_single_header_still_works() {
        let raw = b"From: someone@example.com\r\n\
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=someone@example.com; dmarc=fail\r\n\
Subject: test\r\n\
\r\n\
body\r\n";
        let message = MessageParser::default().parse(raw).unwrap();
        let mut verdict = MessageVerdict::default();
        inspect_provider_auth_results(&message, &mut verdict, &AuthservTrust::trusting(&["example.com"]));

        assert_eq!(verdict.spf_pass, Some(false));
        assert_eq!(verdict.dmarc_pass, Some(false));
    }
}

/// Which `Authentication-Results` headers are believed. The header is
/// attacker-writable text; these pin that it counts only when written by
/// the receiving provider's own server (RFC 8601's authserv-id rule).
#[cfg(test)]
mod auth_results_trust_tests {
    use super::*;

    fn verdict_for(raw: &str, trust: &AuthservTrust) -> MessageVerdict {
        let message = MessageParser::default().parse(raw.as_bytes()).unwrap();
        let mut verdict = MessageVerdict::default();
        inspect_provider_auth_results(&message, &mut verdict, trust);
        verdict
    }

    /// Guards the forgery path: with no provider header present (or one
    /// the provider never wrote), whatever the sender typed used to be
    /// the topmost `Authentication-Results` header, and a forged
    /// `spf=pass; dmarc=pass` turned the security badge green.
    #[test]
    fn a_header_from_a_server_we_dont_trust_is_ignored() {
        let raw = "From: a@b.example\r\nAuthentication-Results: evil.example.net; spf=pass; dmarc=pass\r\n\r\nx";
        let v = verdict_for(raw, &AuthservTrust::trusting(&["example.com"]));
        assert_eq!((v.spf_pass, v.dmarc_pass), (None, None));
    }

    #[test]
    fn the_default_policy_believes_nothing() {
        let raw = "From: a@b.example\r\nAuthentication-Results: mx.google.com; spf=pass; dmarc=pass\r\n\r\nx";
        let v = verdict_for(raw, &AuthservTrust::default());
        assert_eq!((v.spf_pass, v.dmarc_pass), (None, None));
    }

    /// Even a forged header that *claims* the provider's name sits below
    /// the real one, because the provider prepends its own on delivery.
    #[test]
    fn a_forged_header_naming_the_provider_cannot_displace_the_real_one() {
        let raw = "Authentication-Results: mx.google.com; spf=fail; dmarc=fail\r\n\
                   From: a@b.example\r\n\
                   Authentication-Results: mx.google.com; spf=pass; dmarc=pass\r\n\r\nx";
        let v = verdict_for(raw, &AuthservTrust::for_imap_host("imap.gmail.com", &[]));
        assert_eq!((v.spf_pass, v.dmarc_pass), (Some(false), Some(false)));
    }

    /// An untrusted header on top doesn't stop the trusted one below it
    /// from being used (and isn't itself believed).
    #[test]
    fn untrusted_headers_are_skipped_not_treated_as_the_answer() {
        let raw = "Authentication-Results: attacker.example; spf=pass\r\n\
                   Authentication-Results: mx.google.com; spf=fail\r\n\
                   From: a@b.example\r\n\r\nx";
        let v = verdict_for(raw, &AuthservTrust::for_imap_host("imap.gmail.com", &[]));
        assert_eq!(v.spf_pass, Some(false));
    }

    /// Microsoft's headers carry no authserv-id. That form is believed
    /// only for accounts on Microsoft's servers — anywhere else an
    /// id-less header is just something a sender can write.
    #[test]
    fn id_less_headers_are_believed_only_for_providers_known_to_write_them() {
        let raw = "From: a@b.example\r\nAuthentication-Results: spf=pass smtp.mailfrom=a@b.example; dmarc=pass\r\n\r\nx";
        assert_eq!(verdict_for(raw, &AuthservTrust::default()).spf_pass, None);
        assert_eq!(verdict_for(raw, &AuthservTrust::for_imap_host("imap.gmail.com", &[])).spf_pass, None);
        assert_eq!(
            verdict_for(raw, &AuthservTrust::for_imap_host("outlook.office365.com", &[])).spf_pass,
            Some(true)
        );
    }

    #[test]
    fn built_in_provider_names_match_on_whole_labels_only() {
        let gmail = AuthservTrust::for_imap_host("imap.gmail.com", &[]);
        assert!(gmail.believes(Some("mx.google.com")));
        assert!(!gmail.believes(Some("mx.google.com.evil.net")));
        assert!(!gmail.believes(Some("evil-google.com")));
        assert!(!gmail.believes(None), "gmail doesn't write id-less headers");

        let unknown = AuthservTrust::for_imap_host("imap.example.org", &[]);
        assert!(!unknown.believes(Some("mx.example.org")), "an unrecognized provider trusts nothing by default");
        let configured = AuthservTrust::for_imap_host("imap.example.org", &["mail.example.org".to_string()]);
        assert!(configured.believes(Some("mx1.mail.example.org")));
    }

    #[test]
    fn authserv_id_is_the_first_token_unless_the_first_clause_is_a_result() {
        assert_eq!(authserv_id("mx.google.com; spf=pass"), Some("mx.google.com"));
        assert_eq!(authserv_id("  mx.example.com 1; spf=pass"), Some("mx.example.com"));
        assert_eq!(authserv_id("spf=pass smtp.mailfrom=a@b; dkim=pass"), None);
        assert_eq!(authserv_id(""), None);
        assert_eq!(authserv_id("; spf=pass"), None);
    }
}

/// DKIM verification is an opt-in because it leaks (see
/// `AppSettings::verify_dkim_locally`); these pin the "off means off"
/// side from inside `inspect`, which is where the lookup would start.
#[cfg(test)]
mod dkim_opt_in_tests {
    use super::*;

    const SIGNED: &[u8] = b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=tracker.example.invalid; \
s=recipient-unique-selector; h=from:to:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\n\
From: sender@tracker.example.invalid\r\n\
To: you@example.com\r\n\
Subject: hi\r\n\
\r\n\
body\r\n";

    /// A message carrying a signature must not cause any verification
    /// attempt when the setting is off. `dkim_checked` is set by the
    /// first line of `inspect_dkim`, before any DNS work, so it flips
    /// even if the lookup itself would have failed (no network, no
    /// resolver config) — this can't pass by accident the way a check on
    /// the *result* could.
    #[tokio::test]
    async fn no_dkim_verification_is_attempted_when_the_setting_is_off() {
        let verdict = inspect(SIGNED, false, &AuthservTrust::default()).await.unwrap();
        assert!(!verdict.dkim_checked, "verification ran with the setting off");
        assert_eq!(verdict.dkim_verified, None);
        assert_eq!(verdict.dkim_aligned, None);
    }

    /// The per-message cap on how many sender-chosen names get looked up.
    #[test]
    fn at_most_a_few_signatures_are_ever_verified() {
        let mut raw = Vec::new();
        for i in 0..10 {
            raw.extend_from_slice(
                format!(
                    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=t.example.invalid; \
s=sel{i}; h=from:to:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\n"
                )
                .as_bytes(),
            );
        }
        raw.extend_from_slice(b"From: a@t.example.invalid\r\nSubject: x\r\n\r\nbody\r\n");

        let mut message = AuthenticatedMessage::parse(&raw).expect("test message should parse");
        assert_eq!(message.dkim_headers.len(), 10, "test setup: all signatures should parse");
        cap_signatures(&mut message);
        assert_eq!(message.dkim_headers.len(), MAX_DKIM_SIGNATURES_VERIFIED);
    }
}

/// Hostile input fed to *this crate's own* inspection code, end to end —
/// not just to the third-party MIME parser, which is all the tests in
/// `adversarial_input_tests` below exercise. Each case asserts two things:
/// the answer is still *correct* (a pile of hostile input mustn't make the
/// pipeline silently report nothing), and it comes back in bounded time —
/// a message is attacker-controlled, and one that makes the daemon spend
/// minutes on it is a denial of service even though nothing panics. The
/// bounds are deliberately generous (these run in unoptimized test
/// builds); the failures this guards against are orders of magnitude
/// worse, not margins.
#[cfg(test)]
mod pipeline_adversarial_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Runs the whole pipeline on a worker thread and fails the test if it
    /// doesn't return within `limit`, instead of hanging it.
    fn inspect_within(raw: Vec<u8>, limit: Duration) -> (MessageVerdict, Duration) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let started = Instant::now();
            let verdict = runtime.block_on(inspect(&raw, false, &AuthservTrust::default()));
            let _ = tx.send((verdict, started.elapsed()));
        });
        let (verdict, took) = rx
            .recv_timeout(limit)
            .unwrap_or_else(|_| panic!("inspection did not finish within {limit:?}"));
        (verdict.expect("inspection must not error on hostile input"), took)
    }

    fn html_message(html: &str) -> Vec<u8> {
        format!("From: a@sender.example\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}").into_bytes()
    }

    const LIMIT: Duration = Duration::from_secs(30);

    #[test]
    fn tens_of_thousands_of_tracking_pixels_are_all_found_without_taking_forever() {
        let html = "<img src=\"https://t.example/p.gif\" width=\"1\" height=\"1\">".repeat(50_000);
        let (verdict, took) = inspect_within(html_message(&html), LIMIT);
        assert_eq!(verdict.suspected_trackers.len(), 50_000, "took {took:?}");
    }

    #[test]
    fn tens_of_thousands_of_mismatched_links_are_all_flagged_without_taking_forever() {
        let html = "<a href=\"https://evil.example/x\">https://paypal.com/login</a>".repeat(50_000);
        let (verdict, took) = inspect_within(html_message(&html), LIMIT);
        assert_eq!(verdict.link_warnings.len(), 50_000, "took {took:?}");
    }

    /// Enormous attribute values and unterminated markup: the answers here
    /// don't matter, only that nothing panics and nothing runs away.
    #[test]
    fn enormous_attributes_and_unterminated_markup_do_not_run_away() {
        let big = "x".repeat(2_000_000);
        let cases = [
            format!("<img src=\"https://t.example/{big}\" width=\"1\" height=\"1\">"),
            format!("<a href=\"https://a.example/{big}\">{big}</a>"),
            "<img src=\"x".repeat(50_000),
            "<a href=".repeat(50_000),
            "<a ".repeat(50_000),
            "<!--".repeat(50_000),
            "<img ".repeat(50_000),
            format!("<a href=\"https://x.example\">{}", "<a>".repeat(50_000)),
        ];
        for (i, html) in cases.iter().enumerate() {
            let (_, took) = inspect_within(html_message(html), LIMIT);
            eprintln!("case {i}: {took:?}");
        }
    }

    /// A filename can be any length and made of anything. The checks run
    /// on every attachment name, so they must not allocate per dot.
    #[test]
    fn pathological_attachment_names_are_handled_in_bounded_time() {
        let mut raw = String::from("From: a@b.example\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
        for name in ["a.".repeat(2_500_000) + "exe", ".".repeat(5_000_000), "\u{202E}".repeat(200_000) + "gpj.exe"] {
            raw.push_str(&format!(
                "--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\ndata\r\n"
            ));
        }
        raw.push_str("--B--\r\n");
        let (verdict, took) = inspect_within(raw.into_bytes(), LIMIT);
        assert_eq!(verdict.attachments.len(), 3, "took {took:?}");
    }

    #[test]
    fn thousands_of_attachments_are_all_listed_in_bounded_time() {
        let mut raw = String::from("From: a@b.example\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
        for i in 0..5_000 {
            raw.push_str(&format!(
                "--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"f{i}.pdf.exe\"\r\n\r\nMZ\r\n"
            ));
        }
        raw.push_str("--B--\r\n");
        let (verdict, took) = inspect_within(raw.into_bytes(), LIMIT);
        assert_eq!(verdict.attachments.len(), 5_000, "took {took:?}");
    }

    /// Invalid UTF-8 where a filename or header should be.
    #[test]
    fn invalid_utf8_in_names_and_headers_does_not_panic() {
        let mut raw = b"From: \xff\xfe@b.example\r\nSubject: \xc3\x28\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n".to_vec();
        raw.extend_from_slice(b"--B\r\nContent-Disposition: attachment; filename=\"\xff\xfe\x80.exe\"\r\n\r\nMZ\r\n--B--\r\n");
        let _ = inspect_within(raw, LIMIT);
    }

    /// Verification is off by default, so a pile of signatures must cost
    /// nothing — no lookups, no work.
    #[test]
    fn a_thousand_signatures_cost_nothing_when_verification_is_off() {
        let sig = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=t.example.invalid; s=s; h=from; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\n";
        let raw = format!("{}From: a@b.example\r\n\r\nbody", sig.repeat(1_000));
        let (verdict, _) = inspect_within(raw.into_bytes(), LIMIT);
        assert!(!verdict.dkim_checked);
    }

    /// Sender fields: enormous display names, thousands of addresses,
    /// malformed group syntax.
    #[test]
    fn hostile_sender_fields_do_not_panic_or_run_away() {
        let long_name = "paypal.com@x.y ".repeat(100_000);
        let many = (0..5_000).map(|i| format!("u{i}@d{i}.example")).collect::<Vec<_>>().join(", ");
        for from in [
            format!("\"{long_name}\" <a@evil.example>"),
            many.clone(),
            "undisclosed-recipients:;".to_string(),
            "<>".to_string(),
            "\"\" <>".to_string(),
            "a@".to_string(),
            "@b".to_string(),
            "<<<a@b>>>".to_string(),
        ] {
            let raw = format!("From: {from}\r\nReply-To: {many}\r\n\r\nbody");
            let _ = inspect_within(raw.into_bytes(), LIMIT);
        }
    }
}

/// Adversarial-input tests — deliberately distinct from `mod tests`
/// above. Those confirm a specific fix produces the *correct* result;
/// these confirm the inspection pipeline *fails safely* against input
/// that's actively hostile or malformed, which is the expected shape
/// of real email per this project's zero-trust-toward-email-content
/// policy (see `SECURITY.md`). A test in here is supposed to exercise
/// a failure path, not a success path — if one of these ever starts
/// needing a happy assertion to stay meaningful, it's drifted out of
/// this module's purpose and belongs in `mod tests` instead.
#[cfg(test)]
mod adversarial_input_tests {
    use super::*;

    /// Every one of these is either empty, truncated mid-structure, or
    /// outright not a valid email — the inspection pipeline's job is
    /// to not crash on any of it, not to make sense of it. A real
    /// inbox will eventually contain something this malformed, whether
    /// from a broken sender or a deliberately crafted attack, and a
    /// panic here would take down the daemon process handling every
    /// other account's mail too.
    #[test]
    fn garbage_bytes_never_panic_the_parser() {
        let cases: Vec<&[u8]> = vec![
            b"",
            b"\x00\x01\x02\xff\xfe garbage not an email at all",
            b"From: \r\n\r\n",
            b"Authentication-Results: ; spf= dmarc= spf=spf=spf=\r\n\r\n",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n--x\r\n--x\r\n--x\r\n",
            b"Subject: \xc3\x28 invalid utf8 sequence\r\n\r\n",
            b"From: a@b\r\nFrom: c@d\r\nFrom: e@f\r\n\r\nduplicate From headers",
        ];
        for raw in cases {
            let _ = MessageParser::default().parse(raw);
        }
    }

    /// A message can legitimately nest multipart sections a few levels
    /// deep; nothing legitimate nests them thousands of levels deep.
    /// This is exactly the shape of a resource-exhaustion attack
    /// (a tiny message that's expensive or crash-prone to parse) — the
    /// assertion here is just "this returns in a reasonable time and
    /// doesn't panic," not anything about the parsed result's content.
    #[test]
    fn pathologically_nested_mime_does_not_crash_or_hang() {
        let mut raw = String::from("Content-Type: multipart/mixed; boundary=b0\r\n\r\n");
        for i in 0..2000 {
            raw.push_str(&format!("--b0\r\nContent-Type: multipart/mixed; boundary=b{}\r\n\r\n", i + 1));
        }
        let _ = MessageParser::default().parse(raw.as_bytes());
    }

    /// `extract_auth_result` specifically, fed header text that's
    /// hostile in ways a real mail server would never produce but a
    /// crafted/forged header could: absurdly long, deeply repeated
    /// delimiters, no valid clause at all. The only requirement is
    /// "returns, doesn't panic" — `None` is the correct answer for
    /// all of these, same as for a header this function genuinely
    /// doesn't understand.
    #[test]
    fn auth_result_extraction_never_panics_on_hostile_header_text() {
        let cases = [
            "",
            ";;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;",
            "spf=",
            "spf=spf=spf=spf=spf=spf=spf=pass",
            &"spf=pass;".repeat(10_000),
            "spf=\u{0}\u{0}\u{0}pass",
            "spf=pásss", // non-ASCII near the result word
        ];
        for header in cases {
            let _ = extract_auth_result(header, "spf");
            let _ = extract_auth_result(header, "dmarc");
        }
    }
}

#[cfg(test)]
mod lows_tests {
    use super::*;

    fn warnings(html: &str) -> Vec<LinkWarningReason> {
        find_link_warnings(html).into_iter().map(|w| w.reason).collect()
    }

    /// Capping to three signatures isn't enough — each kept signature
    /// can still carry `atps=`/`r=`, which make `mail-auth` do extra
    /// sender-chosen DNS lookups (ATPS and failure-report records). The cap
    /// must also clear those fields, so an opted-in check is one key lookup
    /// per kept signature and no more.
    #[test]
    fn capping_signatures_also_disables_extra_sender_chosen_lookups() {
        use mail_auth::common::crypto::HashAlgorithm;
        use mail_auth::common::headers::Header;
        use mail_auth::dkim::Signature;

        let raw = b"From: a@example.com\r\nSubject: hi\r\n\r\nbody\r\n";
        let mut message = AuthenticatedMessage::parse(raw).unwrap();
        message.dkim_headers.clear();
        for _ in 0..5 {
            message.dkim_headers.push(Header {
                name: b"DKIM-Signature",
                value: b"v=1",
                header: Signature {
                    d: "example.com".into(),
                    atps: Some("example.com".into()),
                    atpsh: Some(HashAlgorithm::Sha256),
                    r: true,
                    ..Default::default()
                },
            });
        }

        cap_signatures(&mut message);

        assert_eq!(message.dkim_headers.len(), MAX_DKIM_SIGNATURES_VERIFIED, "too many signatures still verified");
        for header in &message.dkim_headers {
            assert!(header.header.atps.is_none(), "atps left set → an extra _atps DNS lookup");
            assert!(header.header.atpsh.is_none());
            assert!(!header.header.r, "r left set → an extra _report._domainkey DNS lookup");
        }
    }

    /// The heuristics read html5ever's canonical serialization of
    /// the sanitized tree, so these run the *whole* pipeline and confirm
    /// the evasions that fooled a raw-source regex are caught: a link
    /// written with single quotes, no quotes, or an entity-encoded scheme,
    /// and a tracking pixel with single-quoted dimensions.
    fn pipeline(html: &str) -> MessageVerdict {
        let raw = format!("From: a@sender.example\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}");
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(inspect(raw.as_bytes(), false, &AuthservTrust::default())).unwrap()
    }

    #[test]
    fn link_warnings_survive_quoting_and_entity_evasion() {
        for href_attr in [
            r#"href="http://203.0.113.5/login""#,
            r#"href='http://203.0.113.5/login'"#,
            r#"href=http://203.0.113.5/login"#,
        ] {
            let v = pipeline(&format!("<a {href_attr}>paypal.com</a>"));
            assert_eq!(
                v.link_warnings.iter().map(|w| w.reason).collect::<Vec<_>>(),
                vec![LinkWarningReason::TextDomainMismatch],
                "evasion not caught: {href_attr}"
            );
        }
        // Entity-encoded link text still resolves to the claimed domain.
        let v = pipeline(r#"<a href="https://evil.example/">pay&#112;al.com</a>"#);
        assert_eq!(v.link_warnings.len(), 1, "entity-encoded text evaded detection");
    }

    #[test]
    fn tracking_pixels_survive_quoting_evasion() {
        for img in [
            r#"<img src="https://t.example/p.gif" width="1" height="1">"#,
            r#"<img src='https://t.example/p.gif' width='1' height='1'>"#,
            r#"<img src=https://t.example/p.gif width=1 height=1>"#,
        ] {
            let v = pipeline(img);
            assert_eq!(v.suspected_trackers.len(), 1, "pixel evaded detection: {img}");
        }
    }

    /// A tracker URL carrying a query string reads back decoded, so it
    /// matches the blocked-image list the GUI correlates against.
    #[test]
    fn a_tracker_url_reads_back_decoded() {
        let v = pipeline(r#"<img src="https://t.example/o?u=1&c=2" width="1" height="1">"#);
        assert_eq!(v.suspected_trackers, vec!["https://t.example/o?u=1&c=2".to_string()]);
        assert!(v.blocked_remote_resources.contains(&"https://t.example/o?u=1&c=2".to_string()));
    }

    /// Text claiming a domain but linking to an IP must be flagged as a mismatch.
    #[test]
    fn a_domain_in_the_text_with_an_ip_target_is_a_mismatch() {
        let w = warnings(r#"<a href="http://203.0.113.5/login">paypal.com</a>"#);
        assert_eq!(w, vec![LinkWarningReason::TextDomainMismatch]);
        let w = warnings(r#"<a href="http://[2001:db8::1]/x">https://bank.example/secure</a>"#);
        assert_eq!(w, vec![LinkWarningReason::TextDomainMismatch]);
    }

    #[test]
    fn a_bare_ip_target_is_a_warning_on_its_own() {
        assert_eq!(warnings(r#"<a href="http://203.0.113.5/">click here</a>"#), vec![LinkWarningReason::IpAddressTarget]);
        assert!(warnings(r#"<a href="https://example.com/">click here</a>"#).is_empty());
    }

    /// The flag is set for any case of the prefix.
    #[test]
    fn punycode_is_recognised_in_any_case() {
        assert!(is_punycode("xn--pypal-4ve.com"));
        assert!(is_punycode("mail.XN--pypal-4ve.com"));
        assert!(!is_punycode("example.com"));
        assert!(!is_punycode("xn-x.com"));
        assert!(!is_punycode("é.com"), "a non-ASCII label must not panic on slicing");
    }

    /// Linux launchers and type-smuggling extensions are all flagged.
    #[test]
    fn linux_launchers_and_smuggling_types_are_dangerous() {
        for name in [
            "invoice.desktop", "x.py", "x.pl", "x.rb", "installer.run", "x.bin", "x.elf", "x.zsh", "x.fish",
            "game.x86_64", "page.html", "page.HTM", "pic.svg", "disk.iso", "disk.img", "a.docm", "a.xlsm", "a.pptm",
            "App.AppImage",
        ] {
            assert!(has_dangerous_extension(name), "{name} should be flagged");
        }
        for name in ["report.pdf", "photo.jpg", "notes.txt", "archive.zip"] {
            assert!(!has_dangerous_extension(name), "{name} should not be flagged");
        }
    }

    /// A name with no dot has no extension.
    #[test]
    fn a_name_without_a_dot_has_no_extension() {
        assert_eq!(extension_of("README"), None);
        assert_eq!(extension_of("exe"), None);
        assert_eq!(extension_of("trailing."), None);
        assert_eq!(extension_of("a.tar.GZ").as_deref(), Some("gz"));
        assert!(!has_dangerous_extension("sh"), "a file merely *named* sh is not a script");
    }

    /// DKIM results fold into pass / unknown / fail.
    #[test]
    fn dkim_results_fold_into_pass_unknown_or_fail() {
        let temp = DkimResult::TempError(mail_auth::Error::Io("offline".into()));
        let fail = DkimResult::Fail(mail_auth::Error::NotAligned);
        // `Neutral` is what mail-auth reports for an expired signature
        // or a body-hash mismatch (a mailing list appending a footer);
        // `PermError` for a missing/malformed key. Neither is a fail. (The
        // inner error is immaterial here — only the result variant is read.)
        let neutral = DkimResult::Neutral(mail_auth::Error::Dkim(mail_auth::dkim::DkimError::SignatureExpired));
        let perm = DkimResult::PermError(mail_auth::Error::ParseError);
        let run = |rs: &[&DkimResult]| {
            let mut t = false;
            let out = dkim_outcome(rs.iter().copied(), &mut t);
            (out, t)
        };
        assert_eq!(run(&[&temp]), (None, true), "offline is not a failure");
        assert_eq!(run(&[&neutral]), (None, false), "an expired / list-modified signature is not a fail");
        assert_eq!(run(&[&perm]), (None, false), "a missing/malformed key record is not a fail");
        assert_eq!(run(&[&fail]), (Some(false), false), "a cryptographic mismatch is a fail");
        assert_eq!(run(&[&fail, &DkimResult::Pass]), (Some(true), false));
        assert_eq!(run(&[&temp, &DkimResult::Pass]), (Some(true), false));
        assert_eq!(run(&[&neutral, &DkimResult::Pass]), (Some(true), false));
        // A definitive crypto fail outweighs a signature that couldn't be
        // checked; a neutral alongside a fail doesn't soften it.
        assert_eq!(run(&[&fail, &temp]), (Some(false), false));
        assert_eq!(run(&[&neutral, &fail]), (Some(false), false));
    }

    /// Only web and mail links survive sanitization; relative links go.
    #[test]
    fn non_web_schemes_and_relative_links_are_stripped() {
        let html = concat!(
            r#"<a href="https://ok.example/">web</a>"#,
            r#"<a href="mailto:a@b.example">mail</a>"#,
            r#"<a href="ssh://host/">ssh</a>"#,
            r#"<a href="magnet:?xt=urn:btih:1">magnet</a>"#,
            r#"<a href="sip:x@y.example">sip</a>"#,
            r#"<a href="/home/user/Downloads/x.html">abs</a>"#,
            r#"<a href="Downloads/x.sh">rel</a>"#,
            r#"<a href="file:///etc/passwd">file</a>"#,
        );
        let blocked = Arc::new(Mutex::new(Vec::new()));
        for cleaned in [sanitizer(blocked).clean(html).to_string(), base_sanitizer().clean(html).to_string()] {
            assert!(cleaned.contains(r#"href="https://ok.example/""#), "{cleaned}");
            assert!(cleaned.contains(r#"href="mailto:a@b.example""#), "{cleaned}");
            for gone in ["ssh:", "magnet:", "sip:", "/home/user", "Downloads/x.sh", "file:"] {
                assert!(!cleaned.contains(gone), "{gone} survived: {cleaned}");
            }
        }
    }
}
