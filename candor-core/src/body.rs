//! On-demand message fetch — a message's body is only pulled down the
//! first time it's actually opened. What gets cached locally is
//! extracted *display* content (subject/from/to/cc/message_id/plain-text
//! body) plus the inspection verdict ([`crate::inspect`]: DKIM/SPF/
//! DMARC, sanitized HTML, attachment *metadata* only) — never the raw
//! MIME bytes, and specifically never attachment *content*.
//!
//! Verifying DKIM still requires fetching the complete raw body over
//! the network — a DKIM signature covers the whole body as one blob,
//! attachments included, so there's no way to validate it from just the
//! text parts. Those raw bytes exist only transiently, in memory, for
//! the one fetch that extracts the above; nothing from them is ever
//! written to disk beyond that small extracted set. Attachment content
//! is fetched fresh, on demand, only when the user explicitly asks to
//! save it ([`fetch_and_save_attachments`]) — never automatically
//! alongside an ordinary open, and never cached either, by design: an
//! attachment is the single most common way a malicious email actually
//! does damage, so "it downloaded the moment I opened the message" is
//! not a sentence this project wants to be true.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use mail_parser::MimeHeaders;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::AccountConfig;
use crate::sync::connect_and_login;

fn cache_dir(account_id: &str, folder: &str) -> Result<PathBuf> {
    dirs::data_dir()
        .map(|p| {
            p.join("candor")
                .join("bodies")
                .join(account_id)
                .join(sanitize_folder(folder))
        })
        .context("could not resolve XDG data directory")
}

/// The cache directory name for a folder. It must be *injective*: two
/// different folders may never share a directory, or UID 5 of one folder
/// reads (and overwrites) UID 5 of the other, a UIDVALIDITY reset of one
/// wipes the other, and a click on one message shows another's content.
/// Flattening `/` and `\` to `_` was not injective (`Work/2026`,
/// `Work_2026` and `Work\2026` all became `Work_2026`).
///
/// So the name is a short readable prefix (letters, digits, `-`, `_`;
/// anything else becomes `_`) plus 16 hex digits of the SHA-256 of the exact
/// folder name. The prefix is only for people browsing the directory and
/// can never be `.`, `..` or empty or contain a separator; the hash is what
/// keeps folders apart.
fn sanitize_folder(folder: &str) -> String {
    use sha2::{Digest, Sha256};

    let prefix: String = folder
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(40)
        .collect();
    let digest = Sha256::digest(folder.as_bytes());
    let hash: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{prefix}~{hash}")
}

/// Reduces an attachment's claimed filename — straight from the
/// message's own Content-Disposition header, set by whoever sent the
/// email, not by the user or by us — to a bare basename safe to join
/// onto a caller-chosen save directory. Splits on *both* `/` and `\`
/// manually first, rather than relying on `Path::file_name()` alone:
/// that only recognizes this platform's own separator, so a filename
/// using the other style (`..\..\evil.exe`) would otherwise pass
/// through unsplit — inert as an actual traversal vector on Linux
/// specifically (the filesystem doesn't treat `\` as a separator
/// either), but there's no reason to depend on that distinction
/// holding when normalizing both explicitly is just as simple, and
/// `sanitize_folder` right above has the same separator concern for
/// folder names. Anything that leaves no sane basename at all (empty, ".",
/// "..") falls back to a generic name rather than being silently
/// skipped. Pulled out of `fetch_and_save_attachments` specifically so
/// this one security-critical piece of logic is unit-testable on its
/// own, without the network fetch and file I/O around it.
fn sanitize_attachment_filename(filename: &str) -> String {
    let last_segment = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let candidate = std::path::Path::new(last_segment)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    // Control characters can't be part of a sane name, and invisible/
    // bidi-override characters let an extension read differently than
    // the bytes on disk. Leading dots go too: a saved attachment never
    // gets a hidden name, since `.bashrc`/`.profile`/`.ssh` dropped into
    // a home directory are exactly the files whose replacement turns
    // into code execution on the next shell or login. (This also
    // subsumes the "."/".." cases: all-dots names reduce to nothing.)
    let cleaned: String = candidate.chars().filter(|c| !c.is_control() && !is_invisible_or_bidi(*c)).collect();
    let cleaned = cleaned.trim().trim_start_matches('.').trim_start();
    if cleaned.is_empty() {
        return "attachment".to_string();
    }
    cap_filename_length(cleaned)
}

/// Collapses text that came from a message (a subject, a sender name)
/// into one plain line for places that show it outside the app — a
/// desktop notification, say: no control characters or line breaks to
/// fake extra lines with, no invisible or bidi-override characters, runs
/// of whitespace folded to one space.
pub fn single_line_display_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_was_space = true;
    for c in text.chars() {
        if is_invisible_or_bidi(c) {
            continue;
        }
        if c.is_whitespace() || c.is_control() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(c);
            last_was_space = false;
        }
    }
    out.truncate(out.trim_end().len());
    out
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// Sender-controlled text made safe to put in a desktop notification,
/// whatever the notification server does with it. On top of
/// [`single_line_display_text`]'s cleaning it removes `<` and `>`, so no
/// markup tag can form — a `body-markup`-capable server (dunst, mako…)
/// would otherwise let a subject style itself or smuggle in a link or
/// image, exactly the way an email body can. Removing the characters,
/// rather than escaping them to `&lt;`/`&gt;`, is what keeps it correct on
/// a server that shows the body as plain text (GNOME), where escaping
/// would display a literal `&lt;`. The daemon's own notifier escapes
/// instead, because it queries the server and knows which case it's in;
/// the GUI uses `GNotification` and can't, so it strips.
pub fn notification_plain_text(text: &str) -> String {
    single_line_display_text(text).replace(['<', '>'], "")
}

/// Longest saved filename, in bytes — well under the usual 255-byte
/// filesystem limit so the ` (n)` suffix added for duplicates still fits.
const MAX_ATTACHMENT_FILENAME_BYTES: usize = 200;

/// Splits `name` into `(stem, extension-with-dot)` at the last dot — only
/// when that dot isn't the first character and the extension is short
/// enough to plausibly be one.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 && name.len() - i <= 16 => name.split_at(i),
        _ => (name, ""),
    }
}

fn cap_filename_length(name: &str) -> String {
    if name.len() <= MAX_ATTACHMENT_FILENAME_BYTES {
        return name.to_string();
    }
    let (stem, ext) = split_extension(name);
    let mut end = stem.len().min(MAX_ATTACHMENT_FILENAME_BYTES - ext.len());
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{ext}", &stem[..end])
}

/// Writes one attachment into `dest_dir` and returns the name it was
/// actually saved under. Never overwrites and never follows a symlink:
/// `create_new` is `O_CREAT | O_EXCL`, which fails on *any* existing
/// entry at that name — a regular file, a symlink, even a dangling one —
/// so a name collision gets a ` (1)`, ` (2)`... suffix instead of
/// truncating whatever was there (which `std::fs::write` did, including
/// through symlinks). Files are created `0600`: never executable, never
/// group/world readable.
fn write_attachment(dest_dir: &Path, filename: &str, bytes: &[u8]) -> Result<String> {
    let name = sanitize_attachment_filename(filename);
    for n in 0..1000u32 {
        let candidate = if n == 0 {
            name.clone()
        } else {
            let (stem, ext) = split_extension(&name);
            format!("{stem} ({n}){ext}")
        };
        let path = dest_dir.join(&candidate);
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(bytes) {
                    let _ = std::fs::remove_file(&path);
                    return Err(e).with_context(|| format!("writing attachment {candidate}"));
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating attachment {candidate}")),
        }
    }
    anyhow::bail!("too many existing files named like {name}")
}

fn body_path(account_id: &str, folder: &str, uid: u32) -> Result<PathBuf> {
    Ok(cache_dir(account_id, folder)?.join(format!("{uid}.json")))
}

/// Removes one message's reading-pane cache (display content + DKIM
/// verdict), if either file exists — used wherever a message is
/// confirmed gone from the server, so this cache never outlives the
/// message it describes. A no-op if nothing was cached, which is the
/// common case (most messages are never opened).
pub fn purge_cached_message(account_id: &str, folder: &str, uid: u32) -> Result<()> {
    let path = body_path(account_id, folder, uid)?;
    let vpath = verdict_path(&path);
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("purging cached message at {}", path.display()))?;
    }
    if vpath.exists() {
        std::fs::remove_file(&vpath).with_context(|| format!("purging cached verdict at {}", vpath.display()))?;
    }
    Ok(())
}

/// An account id is a slug this app generated (letters, digits,
/// underscores), used as a directory name. Anything else is refused
/// before it goes anywhere near a delete.
fn check_account_id_is_a_plain_name(account_id: &str) -> Result<()> {
    let ok = !account_id.is_empty()
        && account_id != "."
        && account_id != ".."
        && account_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ok {
        anyhow::bail!("refusing to treat {account_id:?} as an account directory name");
    }
    Ok(())
}

/// Deletes one account's whole on-disk reading-pane cache (every folder).
/// A no-op if it never cached anything.
pub fn purge_account_cache(account_id: &str) -> Result<()> {
    check_account_id_is_a_plain_name(account_id)?;
    let dir = account_cache_root(account_id)?;
    if dir.exists() {
        std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    Ok(())
}

/// Deletes the on-disk cache of every account directory not named in
/// `keep` — what's left by accounts removed before this existed. Returns
/// how many directories were removed.
pub fn purge_unconfigured_account_caches(keep: &[String]) -> Result<usize> {
    let root = account_cache_root("")?;
    let root = root.parent().map(Path::to_path_buf).context("cache root has no parent")?;
    purge_unconfigured_in(&root, keep)
}

fn purge_unconfigured_in(bodies_root: &Path, keep: &[String]) -> Result<usize> {
    if !bodies_root.exists() {
        return Ok(0);
    }
    let mut removed = 0;
    for entry in std::fs::read_dir(bodies_root).context("reading the cache root")?.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
        if keep.contains(&name) || !entry.path().is_dir() {
            continue;
        }
        std::fs::remove_dir_all(entry.path()).with_context(|| format!("removing {}", entry.path().display()))?;
        removed += 1;
    }
    Ok(removed)
}

/// Wipes the cached bodies for a folder — used when the server's
/// UIDVALIDITY changes, meaning cached UIDs (and so these filenames) no
/// longer refer to the same messages.
pub fn clear_cache(account_id: &str, folder: &str) -> Result<()> {
    let dir = cache_dir(account_id, folder)?;
    if dir.exists() {
        std::fs::remove_dir_all(&dir)
            .with_context(|| format!("clearing body cache at {}", dir.display()))?;
    }
    Ok(())
}

/// Reads the cached inspection verdict for an already-fetched message,
/// if one exists.
pub fn read_verdict(body_path: &Path) -> Result<Option<crate::inspect::MessageVerdict>> {
    let vpath = verdict_path(body_path);
    if !vpath.exists() {
        return Ok(None);
    }
    let raw = std::fs::read(&vpath).with_context(|| format!("reading verdict at {}", vpath.display()))?;
    serde_json::from_slice(&raw)
        .map(Some)
        .with_context(|| format!("parsing verdict at {}", vpath.display()))
}

fn verdict_path(body_path: &Path) -> PathBuf {
    let mut p = body_path.to_path_buf();
    p.set_extension("verdict.json");
    p
}

/// Everything about a message the reading pane (or a resumed draft)
/// needs beyond the inspection verdict — extracted once, at fetch time,
/// from the raw bytes while they're still in memory, and cached as this
/// small struct instead of the raw bytes themselves. Deliberately not
/// HTML-sanitized or whitespace-collapsed here — `candor-gui` already
/// applies its own `richtext` sanitization to every field it renders,
/// the same way it did when it re-parsed raw MIME directly; duplicating
/// that logic into `candor-core` just to do it twice isn't worth a new
/// cross-crate dependency.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CachedMessage {
    pub subject: Option<String>,
    pub from_address: Option<String>,
    pub from_name: Option<String>,
    /// Comma-joined, same shape `candor-gui`'s own `join_addresses`
    /// used to produce from raw bytes directly.
    pub to: String,
    pub cc: String,
    /// Wrapped in angle brackets already (`<...>`), matching what
    /// `candor-gui` needs for `In-Reply-To`/`References` when replying
    /// — `mail_parser::Message::message_id()` returns it bare.
    pub message_id: Option<String>,
    /// The message's own `References` chain (bare ids, as mail-parser
    /// returns them) — what a reply extends, so the thread stays intact in
    /// other mail clients. Untrusted: use via [`reply_references`].
    #[serde(default)]
    pub references: Vec<String>,
    pub body_text: Option<String>,
}

/// Most ids kept in an outgoing `References` header.
const MAX_REFERENCES: usize = 20;

/// The `References` value for a reply: the parent's chain followed by the
/// parent's own id, so other clients can thread a long conversation (a
/// reply that carried only the parent's id broke it).
///
/// Every id comes from the sender, and the result becomes a header of
/// *our* outgoing mail, so each is checked: only a bare token of at most
/// 255 characters with no whitespace, control characters or angle brackets
/// survives (a line break in one would otherwise be a header injection),
/// duplicates are dropped, and a chain longer than [`MAX_REFERENCES`] keeps
/// its first id (the thread root) and the most recent ones.
pub fn reply_references(parent_chain: &[String], parent_id: Option<&str>) -> Option<String> {
    let clean = |raw: &str| -> Option<String> {
        let id = crate::store::normalize_message_id(raw);
        let ok = !id.is_empty()
            && id.len() <= 255
            && !id.chars().any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>');
        ok.then(|| id.to_string())
    };

    let mut ids: Vec<String> = Vec::new();
    for id in parent_chain.iter().map(String::as_str).chain(parent_id).filter_map(clean) {
        // A repeated id moves to its latest position.
        ids.retain(|existing| *existing != id);
        ids.push(id);
    }
    if ids.len() > MAX_REFERENCES {
        let tail = ids.split_off(ids.len() - (MAX_REFERENCES - 1));
        ids.truncate(1);
        ids.extend(tail);
    }
    (!ids.is_empty()).then(|| ids.iter().map(|id| format!("<{id}>")).collect::<Vec<_>>().join(" "))
}

/// Reads an already-cached message's extracted display content, if any.
pub fn read_cached_message(path: &Path) -> Result<Option<CachedMessage>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read(path).with_context(|| format!("reading cached message at {}", path.display()))?;
    serde_json::from_slice(&raw)
        .map(Some)
        .with_context(|| format!("parsing cached message at {}", path.display()))
}

/// Returns the local path to the message's cached display content
/// ([`CachedMessage`]), fetching it from the server first if it isn't
/// already cached. Also ensures an inspection verdict is cached
/// alongside it on a fresh fetch — a failure there is logged but never
/// fails the fetch itself; seeing the body shouldn't be blocked on,
/// say, DNS being down for the DKIM check. A verdict that failed to
/// compute once stays missing until the cache is cleared (e.g. a
/// UIDVALIDITY change) — there's no raw-bytes cache left to retry it
/// from without a fresh network round trip, which is the deliberate
/// trade-off this module makes.
pub async fn fetch_body(
    account: AccountConfig,
    password: Zeroizing<String>,
    folder: String,
    uid: u32,
) -> Result<PathBuf> {
    let path = body_path(&account.id, &folder, uid)?;

    if !path.exists() {
        let (account2, password2, folder2, path2) = (account.clone(), password.clone(), folder.clone(), path.clone());
        let raw = tokio::task::spawn_blocking(move || {
            fetch_and_cache_blocking(&account2, &password2, &folder2, uid, &path2)
        })
        .await
        .context("body fetch task panicked")??;

        if let Err(e) = compute_and_cache_verdict(&path, &raw, &account).await {
            tracing::warn!(error = %e, path = %path.display(), "failed to compute inspection verdict");
        }
    }

    Ok(path)
}

/// Fetches a message's extracted plain-text body only — used by the
/// daemon's background star-triggered body-caching (`candor-daemon`'s
/// `fill_pending_body_cache`), where there's no GUI already holding a
/// parsed copy the way `open_message` does. Just reads `fetch_body`'s
/// already-cached (or freshly fetched) `CachedMessage` rather than
/// re-parsing anything — the extraction already happened once, in
/// `fetch_body`, from the only raw bytes that ever existed for this
/// message.
pub async fn fetch_body_text(
    account: AccountConfig,
    password: Zeroizing<String>,
    folder: String,
    uid: u32,
) -> Result<Option<String>> {
    let path = fetch_body(account, password, folder, uid).await?;
    Ok(read_cached_message(&path)?.and_then(|c| c.body_text))
}

/// Fetches a message's attachments fresh, over the network, and writes
/// each one straight to `dest_dir` — never cached anywhere else, never
/// fetched as a side effect of anything but this one explicit call.
/// The raw bytes this pulls down exist only for the duration of this
/// function; nothing from them persists beyond the files written here.
/// Returns how many attachments were saved.
pub async fn fetch_and_save_attachments(
    account: AccountConfig,
    password: Zeroizing<String>,
    folder: String,
    uid: u32,
    dest_dir: PathBuf,
) -> Result<usize> {
    tokio::task::spawn_blocking(move || {
        let raw = fetch_raw_blocking(&account, &password, &folder, uid)?;
        let parsed =
            mail_parser::MessageParser::default().parse(&raw).context("parsing message for attachments")?;

        let mut saved = 0;
        for part in parsed.attachments() {
            let Some(filename) = part.attachment_name() else {
                continue;
            };
            write_attachment(&dest_dir, filename, part.contents())?;
            saved += 1;
        }
        Ok(saved)
    })
    .await
    .context("attachment fetch task panicked")?
}

/// Whether the user has opted in to local DKIM verification. Read fresh
/// each time (not cached at startup) so flipping the setting takes
/// effect on the next message opened, without restarting the daemon.
fn dkim_lookups_enabled() -> bool {
    settings_allow_dkim(crate::config::load())
}

/// Anything other than an explicit `true` is off — an unreadable or
/// unparsable config must never be the thing that turns on DNS lookups
/// the sender controls the target of.
fn settings_allow_dkim(config: Result<crate::config::AppConfig>) -> bool {
    config.map(|c| c.settings.verify_dkim_locally).unwrap_or(false)
}

async fn compute_and_cache_verdict(body_path: &Path, raw: &[u8], account: &AccountConfig) -> Result<()> {
    let vpath = verdict_path(body_path);
    if vpath.exists() {
        return Ok(());
    }

    let trust =
        crate::inspect::AuthservTrust::for_imap_host(&account.imap_host, &account.trusted_authserv_ids);
    let verdict = crate::inspect::inspect(raw, dkim_lookups_enabled(), &trust).await.context("inspecting message")?;

    let json = serde_json::to_vec_pretty(&verdict).context("serializing verdict")?;
    tokio::fs::write(&vpath, json)
        .await
        .with_context(|| format!("writing verdict to {}", vpath.display()))?;
    // Same reasoning as `config::write_private` — this cache holds a
    // real DKIM/sender-authentication verdict for a specific message,
    // not opaque data, so it's tightened past the process umask's
    // default rather than left world-readable.
    tokio::fs::set_permissions(&vpath, std::fs::Permissions::from_mode(0o600))
        .await
        .with_context(|| format!("setting permissions on {}", vpath.display()))?;

    Ok(())
}

/// Fetches the raw bytes, extracts a [`CachedMessage`] from them, and
/// caches *that* (never the raw bytes) at `path` — then hands the raw
/// bytes back so the caller can compute the inspection verdict from
/// them too, without a second fetch or ever writing them anywhere.
fn fetch_and_cache_blocking(
    account: &AccountConfig,
    password: &str,
    folder: &str,
    uid: u32,
    path: &Path,
) -> Result<Vec<u8>> {
    let raw = fetch_raw_blocking(account, password, folder, uid)?;

    let parsed = mail_parser::MessageParser::default().parse(&raw);
    let cached = build_cached_message(parsed.as_ref());

    if let Some(dir) = path.parent() {
        crate::config::create_private_dir_all(dir)?;
    }
    let json = serde_json::to_vec_pretty(&cached).context("serializing cached message")?;
    crate::config::write_private(path, &json)?;

    Ok(raw)
}

fn build_cached_message(parsed: Option<&mail_parser::Message>) -> CachedMessage {
    let Some(msg) = parsed else {
        return CachedMessage::default();
    };
    let from = msg.from().and_then(|a| a.first());
    CachedMessage {
        subject: msg.subject().map(str::to_string),
        from_address: from.and_then(|a| a.address.as_deref()).map(str::to_string),
        from_name: from.and_then(|a| a.name.as_deref()).map(str::to_string),
        to: join_addresses(msg.to()),
        cc: join_addresses(msg.cc()),
        message_id: msg.message_id().map(|s| format!("<{s}>")),
        references: match msg.references() {
            mail_parser::HeaderValue::TextList(ids) => ids.iter().map(|s| s.to_string()).collect(),
            mail_parser::HeaderValue::Text(id) => vec![id.to_string()],
            _ => Vec::new(),
        },
        body_text: msg.body_text(0).map(|s| s.into_owned()),
    }
}

fn join_addresses(addr: Option<&mail_parser::Address>) -> String {
    addr.map(|a| a.iter().filter_map(|x| x.address.as_deref()).collect::<Vec<_>>().join(", "))
        .unwrap_or_default()
}

/// One cached message's files on disk — `{uid}.json` plus its
/// `{uid}.verdict.json` — treated as a unit so eviction never leaves a
/// message with one but not the other.
struct CacheGroup {
    size: u64,
    /// The *oldest* modification time among the group's files.
    mtime: std::time::SystemTime,
    paths: Vec<PathBuf>,
}

fn account_cache_root(account_id: &str) -> Result<PathBuf> {
    dirs::data_dir()
        .map(|p| p.join("candor").join("bodies").join(account_id))
        .context("could not resolve XDG data directory")
}

/// Pure filesystem scan, no database involved: this cache was never
/// tracked in SQLite to begin with, unlike `message_bodies` (see
/// `store::evict_expired_bodies`), which is a genuinely different cache
/// with its own caps.
fn scan_cache_groups(root: &Path) -> Result<Vec<CacheGroup>> {
    let mut groups: HashMap<PathBuf, CacheGroup> = HashMap::new();

    for folder_entry in std::fs::read_dir(root).context("reading body cache root")?.flatten() {
        let folder_path = folder_entry.path();
        if !folder_path.is_dir() {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&folder_path) else { continue };
        for file_entry in files.flatten() {
            let path = file_entry.path();
            let Ok(meta) = file_entry.metadata() else { continue };
            let Ok(mtime) = meta.modified() else { continue };
            // Keyed by (folder dir, uid stem) so `123.json` and
            // `123.verdict.json` land in the same group.
            let Some(stem) = path.file_name().and_then(|n| n.to_str()).map(|n| {
                n.split_once('.').map(|(stem, _)| stem.to_string()).unwrap_or_else(|| n.to_string())
            }) else {
                continue;
            };

            let group = groups
                .entry(folder_path.join(stem))
                .or_insert_with(|| CacheGroup { size: 0, mtime, paths: Vec::new() });
            group.size += meta.len();
            group.mtime = group.mtime.min(mtime);
            group.paths.push(path);
        }
    }
    Ok(groups.into_values().collect())
}

fn remove_group(group: &CacheGroup) {
    for path in &group.paths {
        let _ = std::fs::remove_file(path);
    }
}

/// Caps total disk usage of this account's display-content cache
/// (`AppSettings::reading_cache_max_bytes` — never attachment bytes,
/// see this module's doc comment) across every folder. Evicts the
/// oldest-modified message groups first. Returns how many message groups
/// were evicted.
pub fn enforce_cache_size_cap(account_id: &str, max_bytes: u64) -> Result<usize> {
    let root = account_cache_root(account_id)?;
    if !root.exists() {
        return Ok(0);
    }
    enforce_cache_size_cap_in(&root, max_bytes)
}

fn enforce_cache_size_cap_in(root: &Path, max_bytes: u64) -> Result<usize> {
    let mut groups = scan_cache_groups(root)?;
    let total: u64 = groups.iter().map(|g| g.size).sum();
    if total <= max_bytes {
        return Ok(0);
    }

    groups.sort_by_key(|g| g.mtime);
    let mut running = total;
    let mut evicted = 0usize;
    for group in groups {
        if running <= max_bytes {
            break;
        }
        remove_group(&group);
        running = running.saturating_sub(group.size);
        evicted += 1;
    }
    Ok(evicted)
}

/// Removes cached messages not touched for `max_age_days`, by file
/// modification time — i.e. how long ago *this app cached it*, not the
/// message's own date (this cache doesn't record that). Unlike the
/// searchable-text cache, nothing here is exempt: starred and sent mail's
/// permanence is a promise about search, and this is just the reading
/// pane's cache of what was opened, re-fetchable on demand.
pub fn enforce_cache_age(account_id: &str, max_age_days: u32) -> Result<usize> {
    let root = account_cache_root(account_id)?;
    if !root.exists() {
        return Ok(0);
    }
    enforce_cache_age_in(&root, max_age_days, std::time::SystemTime::now())
}

fn enforce_cache_age_in(root: &Path, max_age_days: u32, now: std::time::SystemTime) -> Result<usize> {
    let max_age = std::time::Duration::from_secs(u64::from(max_age_days) * 86_400);
    let mut evicted = 0usize;
    for group in scan_cache_groups(root)? {
        if now.duration_since(group.mtime).unwrap_or_default() > max_age {
            remove_group(&group);
            evicted += 1;
        }
    }
    Ok(evicted)
}

/// The one place that actually talks to IMAP to pull a message's full
/// raw body (`BODY.PEEK[]`, which never sets `\Seen` — fetching bytes
/// isn't the same as the user having read the message). Shared by the
/// cache-building fetch above and the on-demand attachment fetch below
/// — both need the complete raw body, just for different reasons
/// (extracting display content + verifying DKIM, vs. pulling out
/// attachment content), and neither one persists these bytes anywhere
/// beyond its own immediate purpose.
fn fetch_raw_blocking(account: &AccountConfig, password: &str, folder: &str, uid: u32) -> Result<Vec<u8>> {
    let mut session = connect_and_login(account, password)?;

    let mailbox = session
        .select(folder)
        .map_err(|e| anyhow::anyhow!("selecting {folder} failed: {e}"))?;
    // The UID came from the local index. If the server has renumbered the
    // folder since, it may now name a different message — and that
    // message's text would be shown (and cached) as the one clicked.
    crate::sync::ensure_folder_unchanged(&crate::store::open()?, &account.id, folder, &mailbox)?;

    let uid_str = uid.to_string();
    let fetches = session
        .uid_fetch(&uid_str, "BODY.PEEK[]")
        .map_err(|e| anyhow::anyhow!("UID FETCH body failed: {e}"))?;

    let bytes = fetches
        .iter()
        .find_map(|f| f.body())
        .context("message not found or server returned no body")?
        .to_vec();

    let _ = session.logout();

    Ok(bytes)
}

/// Security regression suite for this file — see the project's
/// `SECURITY.md` for the methodology these tests are part of. Each
/// test here guards one specific, previously-real failure mode, not a
/// coverage target: if a test here would still pass with the fix it
/// guards reverted, it isn't doing its job.
#[cfg(test)]
mod security_regression_tests {
    use super::*;

    /// Guards the path-traversal fix: an attachment filename is
    /// attacker-controlled (set by whoever sent the email), and used
    /// to be joined onto the save directory unsanitized. Confirmed
    /// against the pre-fix code that every one of these would have
    /// escaped the caller's chosen directory.
    #[test]
    fn attachment_filename_traversal_payloads_are_neutralized() {
        let cases = [
            ("../../../../.bashrc", "bashrc"),
            ("../../.ssh/authorized_keys", "authorized_keys"),
            ("/etc/cron.d/evil", "evil"),
            ("..\\..\\windows-style\\evil.exe", "evil.exe"),
            ("normal-invoice.pdf", "normal-invoice.pdf"),
        ];
        for (payload, expected) in cases {
            let safe = sanitize_attachment_filename(payload);
            assert_eq!(safe, expected, "payload {payload:?} produced {safe:?}");
            // Joined onto a directory, the result must stay directly inside
            // it — the real property, rather than a textual `..` check
            // (see the adversarial test below for why that was wrong).
            let base = std::path::Path::new("/tmp/candor-test-dest");
            assert_eq!(base.join(&safe).parent(), Some(base), "payload {payload:?} -> {safe:?} escaped");
        }
    }

    /// Dotfile names (`.bashrc`, `.profile`, `.ssh`...) are what make a
    /// blind overwrite dangerous: dropped into a home directory they
    /// silently become code that runs on the next shell or login. A saved
    /// attachment never gets a hidden name at all.
    #[test]
    fn attachment_filename_never_produces_a_hidden_file() {
        for (payload, expected) in [
            (".bashrc", "bashrc"),
            ("...bashrc", "bashrc"),
            (".ssh", "ssh"),
            ("..hidden.txt", "hidden.txt"),
            (" .profile", "profile"),
        ] {
            assert_eq!(sanitize_attachment_filename(payload), expected, "payload {payload:?}");
        }
    }

    #[test]
    fn attachment_filename_strips_control_and_bidi_characters_and_caps_length() {
        assert_eq!(sanitize_attachment_filename("a\u{0}b\nc.txt"), "abc.txt");
        assert_eq!(sanitize_attachment_filename("\u{202E}gpj.exe"), "gpj.exe");
        let long = format!("{}.pdf", "x".repeat(5_000));
        let safe = sanitize_attachment_filename(&long);
        assert!(safe.len() <= MAX_ATTACHMENT_FILENAME_BYTES, "len {}", safe.len());
        assert!(safe.ends_with(".pdf"), "extension should survive truncation: {safe}");
    }

    fn scratch_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "candor_attach_test_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Guards the overwrite bug: `std::fs::write` truncates whatever is
    /// already at the target, so saving an attachment named like an
    /// existing file destroyed it. Checks the original's *contents*, not
    /// just that a new file appeared.
    #[test]
    fn saving_an_attachment_never_overwrites_an_existing_file() {
        let dir = scratch_dir("overwrite");
        std::fs::write(dir.join("resume.pdf"), b"original").unwrap();

        let first = write_attachment(&dir, "resume.pdf", b"attacker one").unwrap();
        let second = write_attachment(&dir, "resume.pdf", b"attacker two").unwrap();

        assert_eq!(std::fs::read(dir.join("resume.pdf")).unwrap(), b"original");
        assert_eq!(first, "resume (1).pdf");
        assert_eq!(second, "resume (2).pdf");
        assert_eq!(std::fs::read(dir.join(&first)).unwrap(), b"attacker one");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A pre-existing symlink at the target name must not be followed
    /// (`std::fs::write` would have written through it to its target).
    #[test]
    fn saving_an_attachment_never_writes_through_a_symlink() {
        let dir = scratch_dir("symlink");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"precious").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("evil.txt")).unwrap();
        std::os::unix::fs::symlink(dir.join("does-not-exist"), dir.join("dangling.txt")).unwrap();

        let saved = write_attachment(&dir, "evil.txt", b"payload").unwrap();
        let saved_dangling = write_attachment(&dir, "dangling.txt", b"payload").unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert!(!dir.join("does-not-exist").exists(), "wrote through a dangling symlink");
        assert_ne!(saved, "evil.txt");
        assert_ne!(saved_dangling, "dangling.txt");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn saved_attachments_are_owner_only_and_never_executable() {
        let dir = scratch_dir("mode");
        let name = write_attachment(&dir, "run-me.sh", b"#!/bin/sh\n").unwrap();
        let mode = std::fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A degenerate filename (empty, bare "..", or a trailing
    /// separator that leaves nothing after it) must still produce
    /// *something* writable, not silently vanish or panic.
    #[test]
    fn attachment_filename_degenerate_cases_fall_back_to_a_generic_name() {
        for payload in ["", "..", ".", "../", "/"] {
            let safe = sanitize_attachment_filename(payload);
            assert!(!safe.is_empty(), "payload {payload:?} produced an empty name");
            assert_ne!(safe, "..", "payload {payload:?} still resolved to ..");
        }
    }

    /// Guards the narrower, server-side sibling of the same bug: a
    /// folder name (trusted input in this project's threat model, but
    /// hardened anyway) that's exactly ".." would otherwise traverse
    /// the on-disk cache path up one level, since it contains no `/`
    /// or `\` for the flattening step to ever catch.
    #[test]
    fn folder_cache_path_traversal_payloads_are_neutralized() {
        for payload in ["..", ".", ""] {
            let safe = sanitize_folder(payload);
            assert_ne!(safe, "..", "payload {payload:?} still resolved to ..");
            assert_ne!(safe, ".", "payload {payload:?} still resolved to .");
            assert!(!safe.is_empty(), "payload {payload:?} produced an empty name");
        }
        // The common, legitimate case — a real IMAP hierarchy —
        // mustn't be broken by the hardening above.
        assert!(sanitize_folder("Work/2026").starts_with("Work_2026~"));
    }

    /// Distinct folders must get distinct directories. These all used
    /// to flatten to `Work_2026`.
    #[test]
    fn different_folders_never_share_a_cache_directory() {
        let names = ["Work/2026", "Work_2026", "Work\\2026", "work/2026", "Work.2026", "Work 2026", "Work/2026/", "", ".", ".."];
        let dirs: std::collections::HashSet<String> = names.iter().map(|n| sanitize_folder(n)).collect();
        assert_eq!(dirs.len(), names.len(), "two folders collided: {dirs:?}");
        // Same folder, same directory — or the cache could never be found again.
        assert_eq!(sanitize_folder("INBOX"), sanitize_folder("INBOX"));
    }

    /// Long and non-ASCII names stay within filesystem limits (255 bytes).
    #[test]
    fn a_long_or_non_ascii_folder_name_gives_a_short_directory() {
        for name in ["日本語".repeat(500), "A".repeat(10_000)] {
            assert!(sanitize_folder(&name).len() <= 80);
        }
    }
}

/// Adversarial-input tests — deliberately distinct from
/// `security_regression_tests` above. Those confirm a specific fix
/// produces the *correct* result; these confirm the sanitizers *fail
/// safely* against input that's malformed or actively hostile in ways
/// no legitimate sender or server would produce, which is still the
/// expected shape of real input per this project's zero-trust policy
/// (see `SECURITY.md`). The only requirement for a test in here is
/// "doesn't panic, and never produces a traversal-capable result" —
/// not a specific expected output string.
#[cfg(test)]
mod adversarial_input_tests {
    use super::*;

    #[test]
    fn attachment_filename_never_panics_or_escapes_regardless_of_input() {
        let cases = [
            String::new(),
            "\0".to_string(),
            "a\0/../../etc/passwd".to_string(),
            "/".repeat(500),
            "../".repeat(500),
            "A".repeat(10_000),
            "😀🔥💀".repeat(200),
            "\u{202E}gpj.exe".to_string(), // right-to-left override trick
            "   ".to_string(),
            "....".to_string(),
            "CON".to_string(), // Windows-reserved name; harmless on Linux, worth confirming no special-case panic
        ];
        for payload in cases {
            let safe = sanitize_attachment_filename(&payload);
            assert!(!safe.is_empty(), "payload {payload:?} produced an empty result");
            assert!(
                !std::path::Path::new(&safe).is_absolute(),
                "payload {payload:?} -> {safe:?} is still absolute"
            );
            // The real property that actually matters: joining onto
            // some directory and immediately asking for that joined
            // path's parent must land back on that same directory,
            // not anywhere else — this is what "can't escape
            // dest_dir" means in practice. A naive `!safe.contains("..")`
            // check used to sit here instead and was simply wrong: a
            // filename like "...." contains the substring ".." without
            // being a traversal at all (only "."/".." as a *complete*
            // path component is special to the filesystem — confirmed
            // empirically, not assumed, after this exact test failed
            // against genuinely safe production behavior).
            let base = std::path::Path::new("/tmp/candor-test-dest");
            let joined = base.join(&safe);
            assert_eq!(
                joined.parent(),
                Some(base),
                "payload {payload:?} -> {safe:?} joined outside dest_dir: {joined:?}"
            );
        }
    }

    #[test]
    fn folder_sanitization_never_panics_or_escapes_regardless_of_input() {
        let cases = [
            String::new(),
            "\0".to_string(),
            "/".repeat(500),
            "../../../".repeat(100),
            "A".repeat(10_000),
            "😀/🔥\\💀".repeat(100),
            "\u{202E}..\u{202E}".to_string(),
        ];
        for payload in cases {
            let safe = sanitize_folder(&payload);
            assert!(!safe.is_empty(), "payload {payload:?} produced an empty result");
            assert_ne!(safe, "..", "payload {payload:?} resolved to ..");
            assert_ne!(safe, ".", "payload {payload:?} resolved to .");
            assert!(
                !safe.contains('/') && !safe.contains('\\'),
                "payload {payload:?} -> {safe:?} still contains a path separator"
            );
        }
    }
}

#[cfg(test)]
mod reply_references_tests {
    use super::*;

    fn chain(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    /// A reply extends the parent's chain instead of replacing it.
    #[test]
    fn a_reply_extends_the_parents_chain() {
        assert_eq!(
            reply_references(&chain(&["a@x", "b@x"]), Some("<c@x>")).as_deref(),
            Some("<a@x> <b@x> <c@x>")
        );
        assert_eq!(reply_references(&[], Some("<only@x>")).as_deref(), Some("<only@x>"));
        assert_eq!(reply_references(&[], None), None);
    }

    /// The ids are the sender's text and become a header of our message.
    #[test]
    fn hostile_ids_cannot_inject_headers_or_bloat_the_header() {
        let hostile = chain(&[
            "ok@x", "evil@x>\r\nBcc: attacker@evil.example", "sp ace@x", "tab\t@x", "nul\0@x", "<<nested@x>>",
            &"a".repeat(256), "", "   ",
        ]);
        let refs = reply_references(&hostile, Some("<parent@x>")).unwrap();
        assert_eq!(refs, "<ok@x> <parent@x>");
        assert!(!refs.contains('\n') && !refs.contains('\r'));
    }

    #[test]
    fn duplicates_collapse_and_a_long_chain_keeps_root_and_latest() {
        assert_eq!(reply_references(&chain(&["a@x", "b@x", "a@x"]), Some("b@x")).as_deref(), Some("<a@x> <b@x>"));

        let long: Vec<String> = (0..100).map(|i| format!("m{i}@x")).collect();
        let refs = reply_references(&long, Some("<parent@x>")).unwrap();
        let ids: Vec<&str> = refs.split(' ').collect();
        assert_eq!(ids.len(), MAX_REFERENCES);
        assert_eq!(ids[0], "<m0@x>", "the thread root is kept");
        assert_eq!(*ids.last().unwrap(), "<parent@x>");
        assert_eq!(ids[1], "<m82@x>");
    }

    #[test]
    fn the_references_header_is_read_from_a_real_message() {
        let raw = b"From: a@x\r\nMessage-ID: <c@x>\r\nReferences: <a@x> <b@x>\r\nSubject: s\r\n\r\nbody";
        let parsed = mail_parser::MessageParser::default().parse(&raw[..]);
        assert_eq!(build_cached_message(parsed.as_ref()).references, chain(&["a@x", "b@x"]));
        let single = b"From: a@x\r\nReferences: <only@x>\r\n\r\nbody";
        let parsed = mail_parser::MessageParser::default().parse(&single[..]);
        assert_eq!(build_cached_message(parsed.as_ref()).references, chain(&["only@x"]));
    }
}

#[cfg(test)]
mod dkim_setting_tests {
    use super::*;
    use crate::config::AppConfig;

    #[test]
    fn dkim_lookups_need_an_explicit_opt_in_and_fail_closed() {
        assert!(!settings_allow_dkim(Ok(AppConfig::default())));
        assert!(!settings_allow_dkim(Err(anyhow::anyhow!("config file unreadable"))));

        let mut on = AppConfig::default();
        on.settings.verify_dkim_locally = true;
        assert!(settings_allow_dkim(Ok(on)));
    }
}

#[cfg(test)]
mod cache_retention_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn scratch_root(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "candor_cache_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(root.join("INBOX")).unwrap();
        root
    }

    fn write_aged(path: &Path, bytes: usize, age_days: u64) {
        let file = std::fs::File::create(path).unwrap();
        std::io::Write::write_all(&mut &file, &vec![b'x'; bytes]).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(age_days * 86_400)).unwrap();
    }

    /// Guards the missing age cap: the reading-pane cache only ever had
    /// a size cap (and none by default), so opened messages' full text
    /// and HTML stayed on disk forever. Both files of a message must go
    /// together.
    #[test]
    fn old_cached_messages_are_removed_as_a_pair_and_recent_ones_kept() {
        let root = scratch_root("age");
        write_aged(&root.join("INBOX/1.json"), 10, 200);
        write_aged(&root.join("INBOX/1.verdict.json"), 10, 5); // newer sibling must not save it
        write_aged(&root.join("INBOX/2.json"), 10, 5);
        write_aged(&root.join("INBOX/2.verdict.json"), 10, 5);

        let evicted = enforce_cache_age_in(&root, 90, SystemTime::now()).unwrap();

        assert_eq!(evicted, 1);
        assert!(!root.join("INBOX/1.json").exists() && !root.join("INBOX/1.verdict.json").exists());
        assert!(root.join("INBOX/2.json").exists() && root.join("INBOX/2.verdict.json").exists());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn size_cap_evicts_oldest_messages_first() {
        let root = scratch_root("size");
        write_aged(&root.join("INBOX/1.json"), 100, 30); // oldest
        write_aged(&root.join("INBOX/2.json"), 100, 20);
        write_aged(&root.join("INBOX/3.json"), 100, 10);

        let evicted = enforce_cache_size_cap_in(&root, 150).unwrap();

        assert_eq!(evicted, 2);
        assert!(!root.join("INBOX/1.json").exists() && !root.join("INBOX/2.json").exists());
        assert!(root.join("INBOX/3.json").exists());
        std::fs::remove_dir_all(&root).ok();
    }
}

#[cfg(test)]
mod display_text_tests {
    use super::*;

    #[test]
    fn display_text_is_one_clean_line() {
        assert_eq!(single_line_display_text("Re: hello\r\nFAKE LINE\tmore"), "Re: hello FAKE LINE more");
        assert_eq!(single_line_display_text("  a\u{200B}b\u{202E}c \u{0}d  "), "abc d");
        assert_eq!(single_line_display_text("\n\n"), "");
        assert_eq!(single_line_display_text("plain"), "plain");
    }

    /// Notification text must carry no markup tag — a `body-markup`
    /// server would otherwise let a subject style itself or add a link or
    /// image. The characters are removed, not escaped, so a plain-text
    /// server shows no literal `&lt;` either.
    #[test]
    fn notification_text_cannot_carry_markup() {
        let out = notification_plain_text("<b>URGENT</b> <a href=\"https://evil\">click</a>");
        // No angle brackets means no tag — a `body-markup` server can't
        // render styling, a link, or an image. Leftover text like
        // `href="…"` is harmless: it's plain text, not a link.
        assert!(!out.contains('<') && !out.contains('>'), "markup survived: {out}");
        // Ordinary punctuation, including `&`, is left intact.
        assert_eq!(notification_plain_text("Invoice #42 — Acme & Co."), "Invoice #42 — Acme & Co.");
        // The one-line cleaning still applies.
        assert_eq!(notification_plain_text("a\r\nb"), "a b");
    }
}

#[cfg(test)]
mod account_cache_purge_tests {
    use super::*;

    fn scratch_root(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "candor_purge_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        for account in ["gone", "kept", "stale"] {
            std::fs::create_dir_all(root.join(account).join("INBOX")).unwrap();
            std::fs::write(root.join(account).join("INBOX/1.json"), b"{}").unwrap();
        }
        root
    }

    #[test]
    fn the_startup_sweep_removes_only_unconfigured_account_directories() {
        let root = scratch_root("sweep");
        let removed = purge_unconfigured_in(&root, &["kept".to_string()]).unwrap();
        assert_eq!(removed, 2);
        assert!(root.join("kept/INBOX/1.json").exists());
        assert!(!root.join("gone").exists() && !root.join("stale").exists());
        std::fs::remove_dir_all(&root).ok();
    }

    /// `remove_dir_all` on a path built from an id is only safe if the id
    /// can't climb out of the cache directory.
    #[test]
    fn account_ids_that_could_escape_the_cache_directory_are_refused() {
        for bad in ["", ".", "..", "../../x", "a/b", "a\\b", "x y", "é"] {
            assert!(check_account_id_is_a_plain_name(bad).is_err(), "{bad:?} was accepted");
        }
        for good in ["someone_example_com", "a1", "X_9"] {
            assert!(check_account_id_is_a_plain_name(good).is_ok(), "{good:?} was refused");
        }
    }
}
