//! Account configuration.
//!
//! `AccountConfig` holds only non-secret connection details. Passwords and
//! tokens are never part of this struct and never written to the config
//! file on disk — they live in the OS secret service (keyring) and are
//! looked up at connect time via `CredentialStore`.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "candor";

/// The GUI's application id, which is also the well-known name it owns on
/// the session bus while it's running. Both the GUI (to register under it)
/// and the daemon (to tell whether a window is open) use this one
/// constant, so they can't drift apart.
pub const GUI_APP_ID: &str = "dev.candor.gui";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Security {
    ImplicitTls,
    StartTls,
}

/// One of a small, fixed set of preset colors a tab can be assigned —
/// deliberately a minimal picker, not a full color wheel: a handful of
/// clearly-distinct presets are faster to tell apart at a glance than
/// picking from a gradient would be. The actual hex/CSS mapping for
/// each preset belongs to `candor-gui`, not here — this crate just
/// stores which one was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TabColor {
    Blue,
    Green,
    Purple,
    Orange,
    Red,
    Teal,
    Pink,
    Yellow,
}

impl Default for TabColor {
    fn default() -> Self {
        TabColor::Blue
    }
}

/// How an account authenticates. `Password` (the default) covers every
/// provider that still accepts a plain password or a provider-issued
/// app-specific password — Gmail, Yahoo, iCloud, Fastmail, Zoho. Microsoft
/// is phasing out that kind of login for Outlook.com/Microsoft 365
/// entirely, so `OAuthMicrosoft` is the real OAuth2 Authorization Code +
/// PKCE flow for those accounts — see `oauth.rs`. Either way, the actual
/// secret lives in the keyring under the same key: a plain password
/// string for `Password`, or a JSON-serialized access/refresh token pair
/// for `OAuthMicrosoft`. `CredentialStore` itself doesn't need to know
/// which — only the code that uses the secret to authenticate does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AuthMethod {
    #[default]
    Password,
    OAuthMicrosoft,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountConfig {
    /// Local identifier used as the keyring lookup key, e.g. "personal".
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_security: Security,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_security: Security,
    /// Login identity for IMAP/SMTP auth, often the same as `email`.
    pub username: String,
    /// Whether this account's tab can send mail right now — new
    /// compose, reply, reply-all, and forward alike. Defaults to
    /// `true` (locked) for a newly-added account: starting locked
    /// doubles as organic onboarding for a safety feature a new user
    /// might otherwise never discover. Only ever flipped by an
    /// explicit user click on the lock control — never by the app
    /// itself, never on a timer, never any other automatic condition.
    /// Enforced in two places at once: the Send control is disabled/
    /// unfocusable in the GUI, *and* the daemon's own `send_message`
    /// handler refuses to send while this is `true`, so there's no
    /// path that bypasses it by only disabling one button.
    #[serde(default = "default_locked")]
    pub locked: bool,
    /// Whether this account's tab suppresses the sun/rays new-mail
    /// pulse and (for the default tab) real OS notifications — a
    /// deliberate "last resort" the user reaches for explicitly, not
    /// something the app ever sets on its own. Unlike `locked`, starts
    /// `false` (unmuted) for a newly-added account: there's no safety
    /// reason to default this one closed, and a brand-new account
    /// silently never notifying you would just look broken. Toggled
    /// from the tab strip's own notification icon, not Settings.
    #[serde(default)]
    pub muted: bool,
    /// Fixed tab position, assigned when the account is added and
    /// changed only through an explicit Settings action — never by
    /// live drag-reordering. Reordering live risks silently swapping
    /// which account is which mid-use, which defeats the entire point
    /// of a fixed position (instant recognition without having to
    /// think about which tab is which).
    #[serde(default)]
    pub tab_order: u32,
    /// One of `TabColor`'s small preset set, shown on this account's
    /// tab as one of the two primary "which account am I in" signals
    /// (alongside `tab_order`'s fixed position).
    #[serde(default)]
    pub color: TabColor,
    /// Short label shown on the tab for fast visual scanning —
    /// alphanumeric characters only, capped at 13 characters (the
    /// length of "entertainment"). Empty means none has been set yet;
    /// the GUI falls back to showing something else (e.g. the display
    /// name) in that case. Validation of the alphanumeric-only/length
    /// rule belongs to whatever sets this (the GUI's settings form),
    /// not this struct.
    #[serde(default)]
    pub short_name: String,
    /// Whether this is the account Candor opens to on launch,
    /// regardless of whatever tab was focused when it was last
    /// closed — deliberately not "restore last session." Exactly one
    /// account should have this set at a time; a caller with none set
    /// (e.g. right after the first account is ever added) should fall
    /// back to the lowest `tab_order`.
    #[serde(default)]
    pub is_default: bool,
    /// See `AuthMethod`'s own doc comment.
    #[serde(default)]
    pub auth_method: AuthMethod,
    /// Extra `Authentication-Results` server names to believe for this
    /// account, on top of the built-in table of well-known providers (see
    /// `inspect::AuthservTrust`). Empty for nearly everyone; only needed
    /// for a provider Candor doesn't know, and set by editing
    /// `accounts.toml` directly. Without a match, SPF/DMARC show as
    /// unknown rather than trusting a header anyone could have written.
    #[serde(default)]
    pub trusted_authserv_ids: Vec<String>,
    /// Whether Candor files a copy of each sent message in this account's
    /// Sent folder itself. `None` (the default) decides by provider — see
    /// `send::should_save_sent_copy`. Set it explicitly in `accounts.toml`
    /// if a provider's behavior isn't what that guesses: `false` if you
    /// see every sent message twice, `true` if Sent stays empty.
    #[serde(default)]
    pub save_sent_copy: Option<bool>,
}

fn default_locked() -> bool {
    true
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
    #[serde(default)]
    pub settings: AppSettings,
}

/// User-facing preferences. `bulk_select_threshold`/`signature` are
/// local UI behavior only — `candor-gui` reads and writes those
/// directly, no D-Bus round trip. The two `body_cache_*` retention
/// fields below are the exception: the daemon's background loop reads
/// those too, since it's what actually runs the retention sweep.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    /// Below this many selected messages, the inbox list shows a
    /// per-row quick-action pop-out for each one; at or above it, they
    /// collapse into one bulk-action bar. See `candor-gui`'s
    /// `BULK_SELECT_THRESHOLD`-derived behavior.
    #[serde(default = "default_bulk_select_threshold")]
    pub bulk_select_threshold: usize,
    /// Appended to new messages, replies, and forwards when composing —
    /// empty means no signature is added. Plain text only (same as the
    /// rest of this app's v1 compose scope).
    #[serde(default)]
    pub signature: String,
    /// Retention for the searchable body cache (`message_bodies` —
    /// see `store::evict_expired_bodies`): non-exempt cached bodies
    /// older than this many days (since the message's own date, not
    /// when it was cached) are evicted. `None` means the default
    /// (`DEFAULT_BODY_CACHE_MAX_AGE_DAYS`); `Some(0)` disables the cap.
    /// Also applies, by file age, to the reading-pane cache. Unlike `bulk_select_threshold`/`signature`, this one *is*
    /// read by the daemon (its background push loop runs the retention
    /// sweep), not GUI-only.
    #[serde(default)]
    pub body_cache_max_age_days: Option<u32>,
    /// Retention cap on total disk space used by the non-exempt body
    /// cache, in bytes — whichever non-exempt rows are oldest get
    /// evicted first once this is exceeded. `None` disables the
    /// size-based cap. Also read by the daemon, same as
    /// `body_cache_max_age_days`. Since the cache only ever stores
    /// extracted plain text (never attachments), this goes much
    /// further than the raw number suggests.
    #[serde(default)]
    pub body_cache_max_bytes: Option<u64>,
    /// How long `sync::run`'s IMAP IDLE wait goes before it gives up
    /// and does a full resync of every folder (see `sync.rs`'s
    /// `IDLE_TIMEOUT`) — this is the real "network polling interval"
    /// for anything that isn't INBOX (the only folder actually
    /// IDLE-watched for live push notifications; everything else only
    /// catches up on this cadence, or whenever an INBOX push happens to
    /// trigger a resync as a side effect). `None` uses the built-in
    /// default (25 minutes). Read by the daemon only.
    #[serde(default)]
    pub idle_timeout_minutes: Option<u32>,
    /// Retention cap, in bytes, on the reading-pane cache
    /// (`body::CachedMessage` — extracted display text/HTML/headers,
    /// never attachment content; see `body.rs`'s module doc for why
    /// attachment bytes are never cached at all). Separate from
    /// `body_cache_max_bytes` above: that one caps the *search* body
    /// cache (`message_bodies`, exempt-aware, keyed by message_id);
    /// this one caps the plain per-message display cache the reading
    /// pane reads from, which has no exemptions and is keyed by
    /// folder/uid. `None` disables the cap. Oldest-fetched evicted
    /// first once exceeded.
    #[serde(default)]
    pub reading_cache_max_bytes: Option<u64>,
    /// Whether clicking a system-level new-mail notification (only
    /// ever produced by the default-tab account) also marks that
    /// message read, on top of the flash-to-it-in-the-list behavior it
    /// always does. Default `false`: clicking a notification is
    /// deliberately never itself a "read" action anywhere else in this
    /// app (same as switching tabs or panes), so whether a passive
    /// notification click should be the one exception is left as an
    /// explicit user setting rather than assumed either way.
    #[serde(default)]
    pub mark_read_on_notification_click: bool,
    /// Whether opening a message may verify its DKIM signature locally.
    /// **Off by default, and it has to stay that way**: verification
    /// looks up `<selector>._domainkey.<domain>` in DNS, and both the
    /// selector and the domain are chosen by the sender — so a sender who
    /// runs their own DNS can sign every recipient's copy with a unique
    /// selector and learn exactly who opened it, and when. That is the
    /// same "tell the sender you read it" leak this app blocks for
    /// images, delivered over DNS instead, so it only ever happens as an
    /// explicit user choice.
    #[serde(default)]
    pub verify_dkim_locally: bool,
}

/// Defaults for the three local-cache bounds. A cache that grows without
/// limit isn't "bounded local data", so these apply unless the user says
/// otherwise — and `0` in Settings means "no limit" explicitly, which is
/// stored as `Some(0)`; an *absent* setting (`None`, including every
/// config file written before these defaults existed) means "use the
/// default", never "unlimited".
pub const DEFAULT_BODY_CACHE_MAX_AGE_DAYS: u32 = 90;
pub const DEFAULT_BODY_CACHE_MAX_BYTES: u64 = 500_000_000;
pub const DEFAULT_READING_CACHE_MAX_BYTES: u64 = 500_000_000;

fn effective_limit(setting: Option<u64>, default: u64) -> Option<u64> {
    match setting {
        None => Some(default),
        Some(0) => None,
        Some(n) => Some(n),
    }
}

impl AppSettings {
    /// What the retention sweep actually enforces: `None` only if the
    /// user explicitly chose "no limit".
    pub fn effective_body_cache_max_age_days(&self) -> Option<u32> {
        effective_limit(self.body_cache_max_age_days.map(u64::from), DEFAULT_BODY_CACHE_MAX_AGE_DAYS.into())
            .map(|v| v as u32)
    }

    pub fn effective_body_cache_max_bytes(&self) -> Option<u64> {
        effective_limit(self.body_cache_max_bytes, DEFAULT_BODY_CACHE_MAX_BYTES)
    }

    pub fn effective_reading_cache_max_bytes(&self) -> Option<u64> {
        effective_limit(self.reading_cache_max_bytes, DEFAULT_READING_CACHE_MAX_BYTES)
    }
}

fn default_bulk_select_threshold() -> usize {
    4
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            bulk_select_threshold: default_bulk_select_threshold(),
            signature: String::new(),
            body_cache_max_age_days: None,
            body_cache_max_bytes: None,
            idle_timeout_minutes: None,
            reading_cache_max_bytes: None,
            mark_read_on_notification_click: false,
            verify_dkim_locally: false,
        }
    }
}

/// Creates `dir` (and any missing parents) owner-only (`0700`) instead
/// of whatever the process's umask would otherwise leave (commonly
/// `0755`, world-readable and world-traversable). Everything Candor
/// stores locally under a directory like this — the message index,
/// cached bodies, account config — can hold real email content or
/// addresses, not just opaque data, so this isn't optional hardening
/// on a shared/multi-user system; it's the whole point of using the
/// OS keyring for credentials specifically while still caching
/// everything *else* locally.
pub(crate) fn create_private_dir_all(dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating directory {}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("setting permissions on {}", dir.display()))
}

/// Writes `contents` to `path` owner-only (`0600`) instead of whatever
/// the process's umask would otherwise leave (commonly `0644`,
/// world-readable). Same reasoning as `create_private_dir_all`.
pub(crate) fn write_private(path: &std::path::Path, contents: &[u8]) -> Result<()> {
    std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

pub fn config_dir() -> Result<PathBuf> {
    dirs::config_dir()
        .map(|p| p.join("candor"))
        .context("could not resolve XDG config directory")
}

pub fn config_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("accounts.toml"))
}

pub fn load() -> Result<AppConfig> {
    load_from(&config_path()?)
}

fn load_from(path: &Path) -> Result<AppConfig> {
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading config at {}", path.display()))?;
    toml::from_str(&raw).context("parsing accounts.toml")
}

/// The one way to change `accounts.toml`: re-reads it *under an exclusive
/// lock*, applies `f`, and writes the result back atomically. Both
/// processes (the GUI for display settings, the daemon for lock/mute and
/// account add/remove) change this file, and a bare load → modify → save
/// from two places lets one overwrite the other's change — losing, say, a
/// lock toggle, which is the one setting that has to be exactly what the
/// user last clicked. If `f` fails, nothing is written.
pub fn update<T>(f: impl FnOnce(&mut AppConfig) -> Result<T>) -> Result<T> {
    update_at(&config_path()?, f)
}

fn update_at<T>(path: &Path, f: impl FnOnce(&mut AppConfig) -> Result<T>) -> Result<T> {
    if let Some(dir) = path.parent() {
        create_private_dir_all(dir)?;
    }
    let lock_path = path.with_extension("toml.lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    // Blocks until any other holder (either process) is done; released
    // when `lock` is dropped, including on every early return below.
    lock.lock().with_context(|| format!("locking {}", lock_path.display()))?;

    let mut config = load_from(path)?;
    let result = f(&mut config)?;
    let raw = toml::to_string_pretty(&config).context("serializing accounts.toml")?;
    write_private_atomic(path, raw.as_bytes())?;
    Ok(result)
}

/// Writes `contents` to `path` via a temp file in the same directory and
/// a `rename` over the target, so a reader never observes a truncated or
/// empty file mid-write — which `load` would otherwise parse as "no
/// accounts configured". Owner-only (`0600`) from the moment it's
/// created, not tightened afterward.
fn write_private_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("config");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(contents).with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all().with_context(|| format!("syncing {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Looks up and stores account secrets (passwords, OAuth tokens) in the
/// platform secret service. Nothing here ever touches disk directly.
pub struct CredentialStore;

impl CredentialStore {
    /// Returns `Zeroizing<String>`, not a plain `String` — this is the
    /// single point every credential read in the app goes through
    /// (directly, or via `oauth::resolve_credential`), so wrapping it
    /// here is what actually makes the rest of the zeroizing chain
    /// meaningful: without it, every caller would need to immediately
    /// re-wrap a value that already leaked a plain, non-zeroizing copy
    /// into memory on the way out of this function.
    pub fn get_password(account_id: &str) -> Result<Zeroizing<String>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account_id)?;
        entry
            .get_password()
            .map(Zeroizing::new)
            .with_context(|| format!("no credential stored for account '{account_id}'"))
    }

    pub fn set_password(account_id: &str, password: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account_id)?;
        entry.set_password(password)?;
        Ok(())
    }

    pub fn delete_password(account_id: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account_id)?;
        entry.delete_credential()?;
        Ok(())
    }
}

/// Security regression suite for this file — see the project's
/// `SECURITY.md` for the methodology. These check the actual on-disk
/// permission bits after the fact, not just that the functions run
/// without error — a bug here is exactly the kind that "it compiled
/// and didn't panic" would never catch.
#[cfg(test)]
mod security_regression_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn scratch_path(label: &str) -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("candor_config_privacy_test_{label}_{n}"))
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Guards the local-file-permissions fix: before it, directories
    /// Candor creates for its own data were left at whatever the
    /// process umask produced (commonly `0755`, world-readable and
    /// world-traversable) — on a shared machine, any other local
    /// account could read into it.
    #[test]
    fn private_dir_is_actually_owner_only_on_disk() {
        let dir = scratch_path("dir");
        create_private_dir_all(&dir).unwrap();
        assert_eq!(mode_of(&dir), 0o700, "directory permissions were not tightened");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Same, for the files themselves (commonly `0644` by default).
    #[test]
    fn private_file_is_actually_owner_only_on_disk() {
        let path = scratch_path("file");
        write_private(&path, b"test content").unwrap();
        assert_eq!(mode_of(&path), 0o600, "file permissions were not tightened");
        std::fs::remove_file(&path).ok();
    }
}

#[cfg(test)]
mod privacy_default_tests {
    use super::*;

    /// The opt-in default is a privacy promise (see
    /// `AppSettings::verify_dkim_locally`), so it's pinned from both
    /// directions: a fresh config, and an existing config file written
    /// before the setting existed — which must not silently enable it.
    #[test]
    fn dkim_lookups_are_off_for_new_and_pre_existing_configs() {
        assert!(!AppSettings::default().verify_dkim_locally);
        assert!(!AppConfig::default().settings.verify_dkim_locally);

        let old_file: AppConfig = toml::from_str("[settings]\nbulk_select_threshold = 4\n").unwrap();
        assert!(!old_file.settings.verify_dkim_locally);
        let empty: AppConfig = toml::from_str("").unwrap();
        assert!(!empty.settings.verify_dkim_locally);
    }
}

#[cfg(test)]
mod write_safety_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    fn scratch_config_path(label: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "candor_cfg_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        dir.join("accounts.toml")
    }

    fn account(i: usize) -> AccountConfig {
        AccountConfig {
            id: format!("account_{i}"),
            email: format!("user{i}@example.com"),
            display_name: format!("User {i}"),
            imap_host: "imap.example.com".into(),
            imap_port: 993,
            imap_security: Security::ImplicitTls,
            smtp_host: "smtp.example.com".into(),
            smtp_port: 465,
            smtp_security: Security::ImplicitTls,
            username: format!("user{i}@example.com"),
            locked: true,
            muted: false,
            tab_order: i as u32,
            color: TabColor::Blue,
            short_name: String::new(),
            is_default: i == 0,
            auth_method: AuthMethod::Password,
            trusted_authserv_ids: Vec::new(),
            save_sent_copy: None,
        }
    }

    /// Guards the lost-update bug: two read-modify-write cycles that
    /// overlap used to silently drop one of the changes. Each thread
    /// opens its own file handle, so this exercises the same
    /// cross-process exclusion `flock` gives the GUI and the daemon.
    #[test]
    fn concurrent_updates_never_lose_a_change() {
        let path = Arc::new(scratch_config_path("lost_update"));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = Arc::clone(&path);
                std::thread::spawn(move || {
                    for _ in 0..40 {
                        update_at(&path, |cfg| {
                            cfg.settings.bulk_select_threshold += 1;
                            Ok(())
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let final_value = load_from(&path).unwrap().settings.bulk_select_threshold;
        assert_eq!(final_value, 4 + 8 * 40, "some updates were lost");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    /// Guards the "empty file means no accounts" hazard: `load` is
    /// deliberately unlocked (reads are frequent), so the *write* has
    /// to be atomic — a truncate-then-write is observable half-done.
    #[test]
    fn a_reader_never_sees_a_partial_or_empty_config() {
        let path = scratch_config_path("atomic");
        update_at(&path, |cfg| {
            cfg.accounts = (0..40).map(account).collect();
            Ok(())
        })
        .unwrap();

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (path, stop) = (path.clone(), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    update_at(&path, |cfg| {
                        cfg.settings.bulk_select_threshold += 1;
                        Ok(())
                    })
                    .unwrap();
                }
            })
        };

        for i in 0..3000 {
            let cfg = load_from(&path).unwrap_or_else(|e| panic!("read {i} saw a broken file: {e:#}"));
            assert_eq!(cfg.accounts.len(), 40, "read {i} saw a partial file");
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn a_failed_update_writes_nothing_and_leaves_no_temp_files() {
        let path = scratch_config_path("failed");
        update_at(&path, |cfg| {
            cfg.settings.signature = "kept".into();
            Ok(())
        })
        .unwrap();

        let result: Result<()> = update_at(&path, |cfg| {
            cfg.settings.signature = "should not be saved".into();
            anyhow::bail!("nope")
        });
        assert!(result.is_err());
        assert_eq!(load_from(&path).unwrap().settings.signature, "kept");

        let strays: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(strays.is_empty(), "temp files left behind: {strays:?}");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn config_and_lock_files_are_owner_only() {
        let path = scratch_config_path("mode");
        update_at(&path, |_| Ok(())).unwrap();
        for f in [path.clone(), path.with_extension("toml.lock")] {
            let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} has mode {mode:o}", f.display());
        }
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }
}

#[cfg(test)]
mod retention_default_tests {
    use super::*;

    /// Guards "local data is bounded": before this, an unset limit meant
    /// *unlimited* — the default state of every install was unbounded
    /// growth, contradicting the README.
    #[test]
    fn unset_limits_mean_the_defaults_not_unlimited() {
        let s = AppSettings::default();
        assert_eq!(s.effective_body_cache_max_age_days(), Some(DEFAULT_BODY_CACHE_MAX_AGE_DAYS));
        assert_eq!(s.effective_body_cache_max_bytes(), Some(DEFAULT_BODY_CACHE_MAX_BYTES));
        assert_eq!(s.effective_reading_cache_max_bytes(), Some(DEFAULT_READING_CACHE_MAX_BYTES));
    }

    /// A config file from before these defaults existed has no such
    /// fields at all; it must pick up the defaults too, not stay
    /// unlimited because it predates them.
    #[test]
    fn config_files_written_before_the_defaults_pick_them_up() {
        let old: AppConfig = toml::from_str("[settings]\nbulk_select_threshold = 4\n").unwrap();
        assert_eq!(old.settings.effective_body_cache_max_age_days(), Some(90));
        assert_eq!(old.settings.effective_reading_cache_max_bytes(), Some(500_000_000));
    }

    #[test]
    fn explicit_zero_means_no_limit_and_explicit_values_are_respected() {
        let s = AppSettings {
            body_cache_max_age_days: Some(0),
            body_cache_max_bytes: Some(0),
            reading_cache_max_bytes: Some(123),
            ..AppSettings::default()
        };
        assert_eq!(s.effective_body_cache_max_age_days(), None);
        assert_eq!(s.effective_body_cache_max_bytes(), None);
        assert_eq!(s.effective_reading_cache_max_bytes(), Some(123));
    }
}
