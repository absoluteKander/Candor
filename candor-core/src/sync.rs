//! Pulls message headers for every selectable folder into the local
//! SQLite index. Bodies are not fetched here — only what a message list
//! needs; a message's body is fetched on demand (see [`crate::body`]).
//!
//! [`run`] is the long-lived background loop: connect once, sync every
//! folder, then IMAP IDLE on INBOX for push notifications (most servers
//! only push notifications for the selected folder, so INBOX — the one
//! that matters most for responsiveness — is what stays watched between
//! full resyncs), reconnecting with backoff if the connection drops.
//! [`sync_all`] is a one-shot connect-sync-disconnect, for a manual
//! "sync now" trigger.

use std::collections::HashSet;
use std::net::TcpStream;
use std::time::Duration;

use anyhow::{Context, Result};
use mail_parser::MessageParser;
use native_tls::TlsStream;
use zeroize::Zeroizing;

use crate::body;
use crate::config::{AccountConfig, AuthMethod, Security};
use crate::oauth;
use crate::store::{self, FolderState, NewMessage};

const INBOX: &str = "INBOX";

/// How many of a folder's most recent *messages* (by arrival order —
/// IMAP sequence numbers, never UIDs) every sync makes sure are in the
/// local index, so the first sync of a large, years-old mailbox (or a
/// folder like Gmail's "All Mail") doesn't try to pull its entire
/// history. Older mail comes in on demand through [`fetch_older`]
/// ("Load more").
///
/// Counted in messages, not in a UID range: UIDs are only ever
/// increasing, never dense. On Gmail every label is a folder, and a
/// message that loses the Inbox label (archive) leaves a permanent hole
/// in INBOX's UID space — so for someone who archives everything, the
/// last 200 *UIDs* of INBOX can hold only a handful of messages still
/// actually in it. That was a real bug (an inbox of hundreds showing 8).
const RECENT_WINDOW: u32 = 200;

/// How many of a folder's most-recently-cached messages get their flags
/// re-checked on every sync (see `sync_once`'s flag-refresh pass).
/// Matches `candor-gui`'s own `MESSAGE_LIST_LIMIT` in spirit — no point
/// re-checking flags for messages the list view can't even show.
const FLAG_REFRESH_LIMIT: u32 = 100;

/// IMAP servers typically cap an IDLE session around 30 minutes; renew
/// comfortably before that regardless of whether a notification arrived.
const IDLE_TIMEOUT: Duration = Duration::from_secs(25 * 60);

pub(crate) type ImapSession = imap::Session<TlsStream<TcpStream>>;

/// How long to wait for a TCP connection to be established.
pub(crate) const IMAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Longest any single read or write on an IMAP socket may stall before
/// failing. Per operation, not per command — a large download that keeps
/// making progress never trips it. Without it, a half-open connection
/// (laptop sleep, Wi-Fi change, a server that stops answering) hangs a
/// blocking sync or push forever, because nothing ever errors.
pub(crate) const IMAP_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// An authenticated session plus a handle onto its underlying socket.
/// The handle exists because `imap`'s IDLE support clears the socket's
/// read timeout when a wait ends (`timed_wait` sets it back to `None`),
/// so a timeout set once at connect time would silently vanish after
/// the first IDLE cycle of a long-lived sync loop; `restore_io_timeout`
/// puts it back. Dereferences to the session, so every `session.select(..)`
/// style call elsewhere works unchanged.
pub(crate) struct ImapConn {
    session: ImapSession,
    io: TcpStream,
}

impl ImapConn {
    pub(crate) fn restore_io_timeout(&self) {
        apply_io_timeouts(&self.io, IMAP_IO_TIMEOUT);
    }
}

impl std::ops::Deref for ImapConn {
    type Target = ImapSession;
    fn deref(&self) -> &ImapSession {
        &self.session
    }
}

impl std::ops::DerefMut for ImapConn {
    fn deref_mut(&mut self) -> &mut ImapSession {
        &mut self.session
    }
}

fn apply_io_timeouts(stream: &TcpStream, timeout: Duration) {
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
}

/// How long a name lookup may take before giving up.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs a blocking lookup on its own thread and stops waiting for it
/// after `timeout`. `getaddrinfo` (what `to_socket_addrs` calls) can't be
/// interrupted and has no timeout of its own beyond whatever the system
/// resolver is configured with — which can be minutes with a dead DNS
/// server. The abandoned thread finishes (or fails) on its own, bounded by
/// that same system timeout, and its result is dropped; the caller just
/// isn't held hostage by it.
fn resolve_within<T: Send + 'static>(
    timeout: Duration,
    lookup: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(lookup());
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(e).context("name lookup failed"),
        Err(_) => anyhow::bail!("name lookup timed out after {}s", timeout.as_secs()),
    }
}

/// Resolves `host` (bounded by `RESOLVE_TIMEOUT`) and connects to the
/// first address that answers within `timeout`. Shared by every IMAP
/// connection and by autodiscovery's reachability probe.
pub(crate) fn tcp_connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let owned_host = host.to_string();
    let addrs = resolve_within(RESOLVE_TIMEOUT, move || {
        (owned_host.as_str(), port).to_socket_addrs().map(|iter| iter.collect::<Vec<_>>())
    })
    .with_context(|| format!("resolving {host}"))?;

    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }
    match last_error {
        Some(e) => Err(e).with_context(|| format!("connecting to {host}:{port}")),
        None => anyhow::bail!("{host} resolved to no addresses"),
    }
}

/// Connects (implicit TLS or STARTTLS) and reads the server greeting,
/// with the connect and per-operation I/O timeouts applied *before* any
/// handshake or greeting read — a server that accepts the connection and
/// then says nothing must fail, not hang. Returns the unauthenticated
/// client plus the socket handle `ImapConn` needs. Shared by account
/// verification and every sync/fetch/send path, so none can forget them.
pub(crate) fn connect_client(
    host: &str,
    port: u16,
    security: Security,
    tls: &native_tls::TlsConnector,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<(imap::Client<TlsStream<TcpStream>>, TcpStream)> {
    let tcp = tcp_connect(host, port, connect_timeout)?;
    apply_io_timeouts(&tcp, io_timeout);
    let control = tcp.try_clone().context("cloning IMAP socket handle")?;

    let client = match security {
        Security::ImplicitTls => {
            let stream = tls
                .connect(host, tcp)
                .map_err(|e| anyhow::anyhow!("IMAP TLS handshake failed: {e}"))?;
            let mut client = imap::Client::new(stream);
            client.read_greeting().map_err(|e| anyhow::anyhow!("IMAP greeting failed: {e}"))?;
            client
        }
        Security::StartTls => {
            let mut client = imap::Client::new(tcp);
            client.read_greeting().map_err(|e| anyhow::anyhow!("IMAP greeting failed: {e}"))?;
            // `secure` issues the STARTTLS command itself, then upgrades.
            client.secure(host, tls).map_err(|e| anyhow::anyhow!("IMAP STARTTLS failed: {e}"))?
        }
    };
    Ok((client, control))
}

#[derive(Debug, Default, Clone)]
pub struct SyncReport {
    pub new_or_updated: usize,
    /// True if the server's UIDVALIDITY changed, meaning previously cached
    /// messages (and any cached bodies) were wiped and this was
    /// effectively a fresh sync.
    pub resynced: bool,
    /// Newly-arrived messages from this sync that are still unread —
    /// the raw material for a desktop notification. Only ever populated
    /// for messages that just landed in the "genuinely new UID" loop in
    /// `sync_once`, never from the separate flag-refresh pass, so a
    /// message doesn't get notified about again just because its read
    /// state changed on another client.
    pub new_unseen: Vec<NewMailSummary>,
}

/// Enough about one newly-arrived, still-unread message to put in a
/// desktop notification — not the full `NewMessage`, since nothing past
/// this needs to reach `run`'s caller.
#[derive(Debug, Clone)]
pub struct NewMailSummary {
    pub subject: Option<String>,
    pub from_name: Option<String>,
    pub from_address: Option<String>,
}

/// How to stop a running `sync::run` *and* its blocking thread. Aborting
/// the async task isn't enough: the real work runs on a `spawn_blocking`
/// thread, which can't be cancelled, and sits inside a blocking read for
/// as long as the connection stays up (an IDLE wait is 25 minutes). So a
/// removed account kept an authenticated session open, with its
/// credential in memory, writing mail into the local database. `stop`
/// shuts the connection's socket down, which makes that blocked read fail
/// at once; the loop sees the flag and exits instead of reconnecting.
#[derive(Default)]
pub struct StopSignal {
    stopped: std::sync::atomic::AtomicBool,
    socket: std::sync::Mutex<Option<TcpStream>>,
    wake: tokio::sync::Notify,
}

impl StopSignal {
    pub fn stop(&self) {
        self.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(socket) = self.socket.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        self.wake.notify_waiters();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Hands over the live connection's socket so `stop` can reach it. If
    /// `stop` already happened (it can land between connecting and
    /// registering), the socket is shut down right away.
    fn register(&self, socket: TcpStream) {
        let mut slot = self.socket.lock().unwrap_or_else(|p| p.into_inner());
        if self.is_stopped() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        } else {
            *slot = Some(socket);
        }
    }

    /// Completes when `stop` has been called — for sleeping in a way that
    /// ends the moment the account is stopped.
    pub async fn stopped(&self) {
        loop {
            let notified = self.wake.notified();
            if self.is_stopped() {
                return;
            }
            notified.await;
        }
    }
}

/// What the long-lived sync loop reports to whoever started it —
/// `candor-core` knows nothing about D-Bus or notifications, so the
/// daemon decides what each of these turns into.
#[derive(Debug, Clone)]
pub enum SyncEvent {
    NewMail(Vec<NewMailSummary>),
    /// The account's saved sign-in isn't working: it couldn't be read
    /// (a revoked OAuth token, a missing keyring entry), or the server
    /// refused it (a changed password). Sent once per outage, not once per
    /// retry — see `OutageReporter`.
    CredentialProblem { reason: String },
}

/// The server refused the saved credentials (an IMAP `NO`/`BAD` to
/// LOGIN or AUTHENTICATE) — as opposed to a network failure while trying.
/// A distinct type so the sync loop can tell "your sign-in is dead, say so"
/// from "the connection dropped, just retry".
#[derive(Debug)]
pub struct AuthRejected(pub String);

impl std::fmt::Display for AuthRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for AuthRejected {}

fn is_auth_rejection(error: &anyhow::Error) -> bool {
    error.downcast_ref::<AuthRejected>().is_some()
}

/// Turns a stream of per-attempt "is the credential failing right now?"
/// observations into "tell the user" decisions: true only on the first
/// failure of an outage. The sync loop retries every few seconds to
/// minutes, and a dialog per retry would be unusable.
#[derive(Default)]
struct OutageReporter {
    reported: bool,
}

impl OutageReporter {
    fn should_report(&mut self, failing: bool) -> bool {
        if !failing {
            self.reported = false;
            return false;
        }
        !std::mem::replace(&mut self.reported, true)
    }
}

/// One-shot connect, sync every folder, disconnect. Used for a manual
/// trigger. Returns `(folder, report)` for each folder synced.
pub async fn sync_all(account: AccountConfig, password: Zeroizing<String>) -> Result<Vec<(String, SyncReport)>> {
    tokio::task::spawn_blocking(move || {
        let mut session = connect_and_login(&account, &password)?;
        let reports = sync_all_folders(&mut session, &account)?;
        let _ = session.logout();
        Ok(reports)
    })
    .await
    .context("sync task panicked")?
}

/// One-shot connect, sync just this one folder, disconnect — for when
/// only one folder's state actually needs to be current right now (e.g.
/// right after saving a draft, where the new message only shows up in
/// Drafts). A full `sync_all` would mean waiting on every *other*
/// folder's sync too — fine for an explicit "Sync now", but needless
/// latency when only one folder's change is actually what someone's
/// waiting to see.
pub async fn sync_one_folder(account: AccountConfig, password: Zeroizing<String>, folder: String) -> Result<SyncReport> {
    tokio::task::spawn_blocking(move || {
        let mut session = connect_and_login(&account, &password)?;
        // `None` here is fine, not a loss of the folder's SPECIAL-USE
        // tag — `sync_once` falls back to whatever was already stored
        // for it when not given one explicitly.
        let report = sync_once(&mut session, &account, &folder, None)?;
        let _ = session.logout();
        Ok(report)
    })
    .await
    .context("single-folder sync task panicked")?
}

/// Runs forever: connect, sync every folder, IDLE on INBOX for changes,
/// resync, repeat. Reconnects with exponential backoff if the connection
/// drops. Intended to be spawned once as a background task for the
/// lifetime of the daemon. Whenever a sync finds new unread mail in
/// INBOX, the summaries go out on `new_mail_tx` — the caller decides
/// what to do with them (candor-daemon turns them into a desktop
/// notification); `run` itself knows nothing about D-Bus or
/// notifications, same reasoning as every other candor-core/candor-
/// daemon split in this codebase.
/// Resolves its own credential fresh on every reconnect — deliberately
/// not handed one by the caller, since this loop can run for the
/// lifetime of the daemon process while an OAuth2 access token is only
/// good for about an hour. `oauth::resolve_credential` refreshes it
/// when needed and caches the result in the keyring, so most calls here
/// are cheap; only an actual refresh (near-hourly, for an OAuth2
/// account) does real network work.
pub async fn run(
    account: AccountConfig,
    events_tx: tokio::sync::mpsc::UnboundedSender<SyncEvent>,
    stop: std::sync::Arc<StopSignal>,
) {
    let mut backoff = Backoff::default();
    let mut outage = OutageReporter::default();
    loop {
        if stop.is_stopped() {
            return;
        }
        let acc = account.clone();
        let tx = events_tx.clone();

        let pw = match oauth::resolve_credential_async(&acc).await {
            Ok(pw) => pw,
            Err(e) => {
                tracing::warn!(error = %e, account = %acc.id, "could not resolve credential, retrying");
                if outage.should_report(true) {
                    let _ = events_tx.send(SyncEvent::CredentialProblem { reason: format!("{e:#}") });
                }
                tokio::select! {
                    _ = tokio::time::sleep(backoff.next_delay()) => {}
                    _ = stop.stopped() => return,
                }
                continue;
            }
        };

        let blocking_stop = std::sync::Arc::clone(&stop);
        let session_started = std::time::Instant::now();
        let result = tokio::task::spawn_blocking(move || run_blocking(&acc, &pw, &tx, &blocking_stop)).await;
        backoff.session_ended(session_started.elapsed());

        // The connection was shut down on purpose: not a failure to
        // report, and not something to reconnect.
        if stop.is_stopped() {
            return;
        }

        match result {
            Ok(Ok(())) => return,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "sync connection lost, reconnecting");
                let rejected = is_auth_rejection(&e);
                if outage.should_report(rejected) {
                    let _ = events_tx.send(SyncEvent::CredentialProblem { reason: format!("{e:#}") });
                }
            }
            Err(e) => tracing::warn!(error = %e, "sync task panicked, reconnecting"),
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff.next_delay()) => {}
            _ = stop.stopped() => return,
        }
    }
}

/// The wait before reconnecting: starts short, doubles per consecutive
/// failure up to a cap, and starts over once a connection has proved
/// healthy. Without the reset the delay only ever grew — after a few
/// laptop sleeps (each one drops the connection) every reconnect waited
/// the full five minutes, for the rest of the daemon's life.
struct Backoff {
    next: Duration,
}

impl Backoff {
    const START: Duration = Duration::from_secs(5);
    const MAX: Duration = Duration::from_secs(300);
    /// A session at least this long counts as having worked; a connection
    /// that drops within seconds of logging in is still a failure.
    const HEALTHY_SESSION: Duration = Duration::from_secs(60);

    /// The delay to wait now; the one after it doubles.
    fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = (self.next * 2).min(Self::MAX);
        delay
    }

    fn session_ended(&mut self, lasted: Duration) {
        if lasted >= Self::HEALTHY_SESSION {
            self.next = Self::START;
        }
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self { next: Self::START }
    }
}

/// Connects once, then loops sync+IDLE until the connection fails, or
/// `stop` is signalled (`Ok(())` — the one way this returns without an
/// error).
fn run_blocking(
    account: &AccountConfig,
    password: &str,
    events_tx: &tokio::sync::mpsc::UnboundedSender<SyncEvent>,
    stop: &StopSignal,
) -> Result<()> {
    let mut session = connect_and_login(account, password)?;
    stop.register(session.io.try_clone().context("cloning IMAP socket handle")?);

    loop {
        if stop.is_stopped() {
            return Ok(());
        }
        let reports = match sync_all_folders(&mut session, account) {
            Ok(reports) => reports,
            Err(_) if stop.is_stopped() => return Ok(()),
            Err(e) => return Err(e),
        };
        for (folder, report) in reports {
            if report.new_or_updated > 0 || report.resynced {
                tracing::info!(
                    folder = %folder,
                    new_or_updated = report.new_or_updated,
                    resynced = report.resynced,
                    "folder synced"
                );
            }
            // Only INBOX — the same reasoning `sync_once`'s doc comment
            // gives for IDLE-watching it specifically: it's the one
            // folder worth interrupting someone for. Notifying for
            // every new Junk/Trash/other-folder message landing would
            // be noise, not signal.
            if folder == INBOX && !report.new_unseen.is_empty() {
                let _ = events_tx.send(SyncEvent::NewMail(report.new_unseen));
            }
        }

        // IDLE watches whichever folder is currently selected; re-select
        // INBOX specifically since most servers only push notifications
        // for the selected mailbox and INBOX is the one worth watching
        // live between full resyncs.
        session
            .select(INBOX)
            .map_err(|e| anyhow::anyhow!("selecting INBOX failed: {e}"))?;

        let idle = session
            .idle()
            .map_err(|e| anyhow::anyhow!("entering IDLE failed: {e}"))?;
        let waited = idle.wait_with_timeout(idle_timeout());
        if stop.is_stopped() {
            return Ok(());
        }
        waited.map_err(|e| anyhow::anyhow!("IDLE wait failed: {e}"))?;
        // `imap` clears the socket read timeout when an IDLE wait ends.
        session.restore_io_timeout();
    }
}

/// `AppSettings::idle_timeout_minutes` if set, else `IDLE_TIMEOUT`'s
/// built-in default — re-read on every IDLE cycle (not cached once at
/// startup) so a change in Preferences takes effect on the very next
/// cycle without needing to restart the daemon, same as every other
/// settings field this app reads live. Falls back to the default on
/// any config-load failure rather than erroring the whole sync loop
/// over a settings file problem.
fn idle_timeout() -> Duration {
    crate::config::load()
        .ok()
        .and_then(|cfg| cfg.settings.idle_timeout_minutes)
        .map(|m| Duration::from_secs(m as u64 * 60))
        .unwrap_or(IDLE_TIMEOUT)
}

/// Pushes every locally-queued `pending_push` flag change (star,
/// mark-read, mark-unread — see `store::update_flags_pending`) to the
/// server, batched per folder per direction: at most four `STORE`
/// commands per folder no matter how many messages are queued, since
/// every UID headed the same direction on the same flag goes in one
/// `UID STORE` call. This is what makes those actions feel instant
/// from the GUI's side — it only ever writes locally; this is the
/// unhurried background piece that actually tells the server, on
/// whatever cadence `candor-daemon`'s background task calls it on.
/// Resolves its own credential fresh each call, same reasoning as
/// `run`'s doc comment — this is invoked repeatedly, on an interval,
/// for as long as the daemon runs.
pub async fn push_pending_flags(account: AccountConfig) -> Result<()> {
    tokio::task::spawn_blocking(move || push_pending_flags_blocking(&account))
        .await
        .context("pending-flag push task panicked")?
}

fn push_pending_flags_blocking(account: &AccountConfig) -> Result<()> {
    let db = store::open()?;
    let pending = store::pending_pushes(&db, &account.id)?;
    if pending.is_empty() {
        return Ok(());
    }
    // Only now, with real work to do: this runs every 20 s for every
    // account, and resolving a credential means a keyring round trip (a
    // possible unlock prompt on a locked keyring) plus, near expiry, a
    // network refresh — none of which an empty queue should cost.
    let password = oauth::resolve_credential(account).context("resolving credential")?;

    let mut folders: Vec<String> = pending.iter().map(|(f, ..)| f.clone()).collect();
    folders.sort();
    folders.dedup();

    let mut session = connect_and_login(account, &password)?;

    // Per folder, and fault-tolerant per folder: one folder that can't be
    // selected or pushed (gone from the server, a transient error) must not
    // starve every other folder's queued changes — which, since the folders
    // are processed in sorted order, is exactly what a `?` here used to do
    // (a jammed `Drafts` blocked `INBOX` and everything after it, forever).
    // A folder that fails is left queued and retried on the next pass; only
    // one that fully succeeds has its pending rows cleared.
    for folder in folders {
        if let Err(e) = push_one_folder_flags(&mut session, &db, account, &folder, &pending) {
            tracing::warn!(error = %e, account = %account.id, folder = %folder, "flag push for this folder failed; leaving it queued");
        }
    }

    let _ = session.logout();
    Ok(())
}

/// Pushes the queued flag changes for a single folder, clearing them only
/// on full success. Separated out so its caller can catch a failure and
/// move on to the next folder instead of abandoning the whole push.
fn push_one_folder_flags(
    session: &mut ImapConn,
    db: &rusqlite::Connection,
    account: &AccountConfig,
    folder: &str,
    pending: &[(String, u32, bool, bool)],
) -> Result<()> {
    let mailbox = session.select(folder).map_err(|e| anyhow::anyhow!("selecting {folder} failed: {e}"))?;
    // A renumbered folder's queued UIDs no longer mean what they did; the
    // next sync resets the folder (and clears its queue), so just skip it.
    if let Err(e) = ensure_folder_unchanged(db, &account.id, folder, &mailbox) {
        tracing::warn!(error = %e, "not pushing queued flag changes");
        return Ok(());
    }

    let items: Vec<&(String, u32, bool, bool)> = pending.iter().filter(|(f, ..)| f == folder).collect();

    let mut seen_true = Vec::new();
    let mut seen_false = Vec::new();
    let mut flagged_true = Vec::new();
    let mut flagged_false = Vec::new();
    let mut touched_uids = Vec::new();
    for (_, uid, seen, flagged) in &items {
        touched_uids.push(*uid);
        if *seen {
            seen_true.push(*uid)
        } else {
            seen_false.push(*uid)
        }
        if *flagged {
            flagged_true.push(*uid)
        } else {
            flagged_false.push(*uid)
        }
    }

    for (uids, query) in [
        (&seen_true, "+FLAGS (\\Seen)"),
        (&seen_false, "-FLAGS (\\Seen)"),
        (&flagged_true, "+FLAGS (\\Flagged)"),
        (&flagged_false, "-FLAGS (\\Flagged)"),
    ] {
        if uids.is_empty() {
            continue;
        }
        let uid_set = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        session
            .uid_store(&uid_set, query)
            .map_err(|e| anyhow::anyhow!("pushing pending flags for {folder} failed: {e}"))?;
    }

    store::clear_pending_push(db, &account.id, folder, &touched_uids)?;
    Ok(())
}

/// Runs a live IMAP `SEARCH` for `query` against `folder` (or every
/// selectable folder, when `None`) — the explicit "search the server
/// too" action a local search can broaden out to, since the local
/// cache only ever covers subject/from always and body text
/// opportunistically (see `store::search_messages`'s doc comment).
/// Anything found gets upserted into the local index exactly like a
/// normal sync would, so it's immediately visible to a follow-up local
/// search/`list_messages` call — there's no separate "server search
/// results" representation to maintain. Returns how many messages were
/// found/updated.
pub async fn search_server(
    account: AccountConfig,
    password: Zeroizing<String>,
    folder: Option<String>,
    query: String,
) -> Result<u32> {
    tokio::task::spawn_blocking(move || search_server_blocking(&account, &password, folder.as_deref(), &query))
        .await
        .context("server search task panicked")?
}

/// Builds the `TEXT "..."` criterion for `UID SEARCH` from the user's
/// query. Refuses any control character outright: IMAP is line-oriented,
/// and `imap::Session::uid_search` writes its argument onto the wire
/// verbatim (unlike `select`/`uid_mv`, which reject CR/LF themselves), so
/// a line break inside a quoted string still ends the command and starts
/// a new one on the same authenticated session — quoting and escaping
/// can't prevent that, only refusing the characters can. A genuine
/// search phrase never contains one.
fn build_text_search(query: &str) -> Result<String> {
    if query.chars().any(|c| c.is_control()) {
        anyhow::bail!("search text can't contain control characters or line breaks");
    }
    let escaped = query.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("TEXT \"{escaped}\""))
}

fn search_server_blocking(
    account: &AccountConfig,
    password: &str,
    folder: Option<&str>,
    query: &str,
) -> Result<u32> {
    let db = store::open()?;
    let folders: Vec<String> = match folder {
        Some(f) => vec![f.to_string()],
        None => store::list_folders(&db, &account.id)?.into_iter().map(|f| f.name).collect(),
    };

    let search_criteria = build_text_search(query)?;
    let mut session = connect_and_login(account, password)?;
    let parser = MessageParser::default();
    let mut total = 0u32;

    for folder in folders {
        // Skip a folder that can't be selected (gone from the server,
        // transient error) rather than failing the whole cross-folder
        // search — the other folders' results are still worth returning.
        if let Err(e) = session.select(&folder) {
            tracing::warn!(error = %e, folder = %folder, "skipping folder in server search");
            continue;
        }

        // `TEXT` matches subject/body/from/to, server-implementation
        // dependent — a deliberately broad "search
        // beyond what's cached" action, not meant to be precise.
        let uids = session
            .uid_search(&search_criteria)
            .map_err(|e| anyhow::anyhow!("UID SEARCH in {folder} failed: {e}"))?;
        if uids.is_empty() {
            continue;
        }

        let uid_set = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        let fetches = session
            .uid_fetch(&uid_set, "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])")
            .map_err(|e| anyhow::anyhow!("UID FETCH in {folder} failed: {e}"))?;

        // A hit that's queued to move out of this folder (archived or
        // deleted here, not yet pushed) must not be pulled back in —
        // see `uids_to_fetch`.
        let queued = store::pending_move_uids(&db, &account.id, &folder)?;
        for fetch in fetches.iter() {
            let Some(msg) = new_message_from_fetch(fetch, &parser) else { continue };
            if queued.contains(&msg.uid) {
                continue;
            }
            store::upsert_message(&db, &account.id, &folder, &msg)?;
            total += 1;
        }
    }

    let _ = session.logout();
    Ok(total)
}

/// Pushes every locally-queued archive/delete/move-to-folder (see
/// `store::queue_move`) to the server, batched per `(from_folder,
/// to_folder)` pair — one `UID MOVE` per pair, however many messages
/// are queued for it, rather than one per message. Same local-first
/// framing as `push_pending_flags`: these already vanished from the
/// GUI's view the moment they were queued, so there's no user waiting
/// on this to finish.
/// Same reasoning as `push_pending_flags` — resolves fresh each call.
pub async fn push_pending_moves(account: AccountConfig) -> Result<()> {
    tokio::task::spawn_blocking(move || push_pending_moves_blocking(&account))
        .await
        .context("pending-move push task panicked")?
}

fn push_pending_moves_blocking(account: &AccountConfig) -> Result<()> {
    let db = store::open()?;
    let pending = store::pending_moves(&db, &account.id)?;
    if pending.is_empty() {
        return Ok(());
    }

    let folders = store::list_folders(&db, &account.id)?;
    let (groups, unresolved) = group_pending_moves(&pending, &folders);
    for (from, uid, to) in &unresolved {
        tracing::warn!(from = %from, uid, to = %to, "queued move has no matching destination folder; skipping");
    }
    if groups.is_empty() {
        return Ok(());
    }

    let password = oauth::resolve_credential(account).context("resolving credential")?;
    let mut session = connect_and_login(account, &password)?;

    let failures = process_move_groups(groups, |group| {
        let mailbox = session
            .select(&group.from)
            .map_err(|e| anyhow::anyhow!("selecting {} failed: {e}", group.from))?;
        ensure_folder_unchanged(&db, &account.id, &group.from, &mailbox)?;
        let uid_set = group.uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        session
            .uid_mv(&uid_set, &group.to)
            .map_err(|e| anyhow::anyhow!("moving messages {uid_set} to {} failed: {e}", group.to))?;

        store::clear_pending_moves(&db, &account.id, &group.from, &group.uids)?;

        // The moved messages now exist in `group.to` under brand-new
        // UIDs the server just assigned — nothing else makes this
        // folder's local cache aware of them until its own turn comes
        // up in the main sync loop, which only runs on an INBOX IDLE
        // wake or every `IDLE_TIMEOUT` (25 minutes) regardless of
        // activity. Syncing it here, immediately, in the same session,
        // is what closes that gap for folders that rarely get new mail.
        if let Err(e) = sync_once(&mut session, account, &group.to, None) {
            tracing::warn!(error = %e, folder = %group.to, "failed to sync move target folder");
        }
        Ok(())
    });

    let _ = session.logout();
    if failures.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("{} queued move group(s) failed: {}", failures.len(), failures.join("; "))
    }
}

/// Whether UIDs remembered from an earlier sync still mean what they did.
/// A folder's UIDVALIDITY changing means the server renumbered its
/// messages: a remembered UID may now name a *different* message. Nothing
/// stored (never synced) means nothing remembered, so nothing stale; a
/// stored value the server no longer reports can't be vouched for.
fn uid_validity_unchanged(stored: Option<u32>, current: Option<u32>) -> bool {
    match stored {
        None => true,
        Some(stored) => current == Some(stored),
    }
}

/// Refuses to act on UIDs remembered from a sync if the folder has been
/// renumbered on the server since. A change is only *noticed* by a sync,
/// so a push or a message open that happens first would otherwise move,
/// flag or show whatever message holds that number now. The next sync
/// notices the change and resets the folder; until then, the action is
/// declined rather than aimed at the wrong message.
pub(crate) fn ensure_folder_unchanged(
    db: &rusqlite::Connection,
    account_id: &str,
    folder: &str,
    mailbox: &imap::types::Mailbox,
) -> Result<()> {
    let stored = store::folder_state(db, account_id, folder)?.and_then(|s| s.uid_validity);
    if uid_validity_unchanged(stored, mailbox.uid_validity) {
        return Ok(());
    }
    anyhow::bail!("{folder} was renumbered on the server; it will be re-read at the next sync")
}

/// One batch of queued moves headed the same direction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MoveGroup {
    from: String,
    to: String,
    uids: Vec<u32>,
}

/// Resolves every queued destination against the account's real folder
/// list and batches the rest into one group per `(from, to)` pair, in a
/// stable order. Resolving here (not only when a move is queued) is what
/// repairs rows queued by older versions with a literal `\\Trash` as
/// their destination. Rows whose destination matches nothing come back
/// separately instead of being grouped — sending them would just fail
/// against the server again.
fn group_pending_moves(
    pending: &[(String, u32, String)],
    folders: &[store::FolderInfo],
) -> (Vec<MoveGroup>, Vec<(String, u32, String)>) {
    let mut resolved: Vec<(String, String, u32)> = Vec::new();
    let mut unresolved = Vec::new();
    for (from, uid, to) in pending {
        match store::resolve_move_target(folders, to) {
            Some(target) => resolved.push((from.clone(), target.name, *uid)),
            None => unresolved.push((from.clone(), *uid, to.clone())),
        }
    }
    resolved.sort();

    let mut groups: Vec<MoveGroup> = Vec::new();
    for (from, to, uid) in resolved {
        match groups.last_mut() {
            Some(g) if g.from == from && g.to == to => g.uids.push(uid),
            _ => groups.push(MoveGroup { from, to, uids: vec![uid] }),
        }
    }
    (groups, unresolved)
}

/// Runs `push` over every group, never stopping at a failure: groups are
/// ordered by folder name, so a group that always fails used to starve
/// every group sorting after it — silently, since each move had already
/// vanished from the local list when it was queued. Returns one message
/// per failed group.
fn process_move_groups(groups: Vec<MoveGroup>, mut push: impl FnMut(&MoveGroup) -> Result<()>) -> Vec<String> {
    let mut failures = Vec::new();
    for group in groups {
        if let Err(e) = push(&group) {
            tracing::warn!(error = %e, from = %group.from, to = %group.to, "failed to push queued move group");
            failures.push(format!("{} -> {}: {e:#}", group.from, group.to));
        }
    }
    failures
}

/// `secret` is whatever `oauth::resolve_credential` returned for this
/// account — a plain password for `AuthMethod::Password`, or a live
/// Microsoft access token for `AuthMethod::OAuthMicrosoft`. Which one it
/// is, and so which SASL mechanism to use, comes from `account` itself.
/// A server `NO`/`BAD` to LOGIN/AUTHENTICATE *usually* means it refused the
/// credentials — but not always (see `is_transient_login_refusal`), and
/// anything else (I/O, TLS, parse) is a failed attempt, not a verdict on
/// the credentials.
fn login_error(what: &str, error: imap::Error) -> anyhow::Error {
    let refusal = match &error {
        imap::Error::No(text) | imap::Error::Bad(text) => Some(text.as_str()),
        _ => None,
    };
    match refusal {
        // A refusal the server itself marks temporary isn't a dead sign-in;
        // reporting it as one would tell the user to re-authenticate (or, for
        // a password account, remove and re-add — losing local data) over a
        // condition that clears on its own. Treat it as an ordinary failed
        // attempt, which just backs off and retries.
        Some(text) if is_transient_login_refusal(text) => anyhow::anyhow!("{what}: {error}"),
        Some(_) => anyhow::Error::new(AuthRejected(format!("{what}: {error}"))),
        None => anyhow::anyhow!("{what}: {error}"),
    }
}

/// Whether a `NO`/`BAD` to LOGIN/AUTHENTICATE names a temporary server
/// condition rather than a rejected credential. These are the RFC 5530
/// response codes a server uses for "try again later" — over quota, server
/// busy, too many connections, an internal bug, or a deliberate block that
/// needs an admin. A plain refusal with none of these codes is still taken
/// as a dead sign-in, as before.
fn is_transient_login_refusal(text: &str) -> bool {
    const TRANSIENT_CODES: &[&str] =
        &["[UNAVAILABLE]", "[INUSE]", "[LIMIT]", "[SERVERBUG]", "[CONTACTADMIN]", "[CANNOT]"];
    let upper = text.to_ascii_uppercase();
    TRANSIENT_CODES.iter().any(|code| upper.contains(code))
}

pub(crate) fn connect_and_login(account: &AccountConfig, secret: &str) -> Result<ImapConn> {
    let tls = native_tls::TlsConnector::builder()
        .build()
        .context("building TLS connector")?;

    let (client, io) = connect_client(
        &account.imap_host,
        account.imap_port,
        account.imap_security,
        &tls,
        IMAP_CONNECT_TIMEOUT,
        IMAP_IO_TIMEOUT,
    )?;

    let session = match account.auth_method {
        AuthMethod::Password => client
            .login(&account.username, secret)
            .map_err(|(e, _client)| login_error("IMAP login failed", e))?,
        AuthMethod::OAuthMicrosoft => {
            let auth = crate::oauth::XOAuth2 {
                user: account.username.clone(),
                access_token: Zeroizing::new(secret.to_string()),
            };
            client
                .authenticate("XOAUTH2", &auth)
                .map_err(|(e, _client)| login_error("IMAP XOAUTH2 failed", e))?
        }
    };
    Ok(ImapConn { session, io })
}

/// Lists every selectable folder (skips `\Noselect` entries, e.g. pure
/// hierarchy separators some servers expose).
/// `(name, special_use)` per folder — `special_use` is the raw RFC 6154
/// SPECIAL-USE attribute (e.g. `\Sent`), if the server tagged one.
fn list_folders(session: &mut ImapSession) -> Result<Vec<(String, Option<String>)>> {
    let names = session
        .list(None, Some("*"))
        .map_err(|e| anyhow::anyhow!("LIST failed: {e}"))?;

    const KNOWN_SPECIAL_USE: &[&str] = &[
        "\\All", "\\Archive", "\\Drafts", "\\Flagged", "\\Important", "\\Junk", "\\Sent", "\\Trash",
    ];

    Ok(names
        .iter()
        .filter(|n| !n.attributes().contains(&imap::types::NameAttribute::NoSelect))
        .map(|n| {
            let special_use = n.attributes().iter().find_map(|a| match a {
                imap::types::NameAttribute::Custom(raw) => KNOWN_SPECIAL_USE
                    .iter()
                    .find(|known| known.eq_ignore_ascii_case(raw))
                    .map(|known| known.to_string()),
                _ => None,
            });
            (n.name().to_string(), special_use)
        })
        .collect())
}

fn sync_all_folders(
    session: &mut ImapSession,
    account: &AccountConfig,
) -> Result<Vec<(String, SyncReport)>> {
    let folders = list_folders(session)?;

    // Forget folders the server no longer lists (renamed or deleted
    // elsewhere): left behind, each keeps offering itself as a move target
    // and search scope, and any flag change queued against it keeps failing
    // its SELECT. Only when the listing is non-empty — a server that
    // momentarily returns nothing must not wipe the local folder set.
    if !folders.is_empty()
        && let Err(e) = prune_missing_folders(account, &folders)
    {
        tracing::warn!(error = %e, account = %account.id, "could not prune folders the server dropped");
    }

    let mut reports = Vec::with_capacity(folders.len());
    for (folder, special_use) in folders {
        let report = sync_once(session, account, &folder, special_use.as_deref())?;
        reports.push((folder, report));
    }

    Ok(reports)
}

/// Deletes the local trace of every folder not in `present` — the index
/// rows, queued work, `folder_state`, and the on-disk reading-pane cache.
fn prune_missing_folders(account: &AccountConfig, present: &[(String, Option<String>)]) -> Result<()> {
    let db = store::open()?;
    let known = store::list_folders(&db, &account.id)?;
    for folder in known {
        if present.iter().any(|(name, _)| name == &folder.name) {
            continue;
        }
        tracing::info!(account = %account.id, folder = %folder.name, "forgetting folder the server no longer lists");
        store::forget_folder(&db, &account.id, &folder.name)?;
        if let Err(e) = crate::body::clear_cache(&account.id, &folder.name) {
            tracing::warn!(error = %e, folder = %folder.name, "could not clear cache for a dropped folder");
        }
    }
    Ok(())
}

/// Pulls the envelope fields the message list needs out of one
/// `(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])` fetch. `None` only when
/// the server returned no UID for it.
fn new_message_from_fetch(fetch: &imap::types::Fetch, parser: &MessageParser) -> Option<NewMessage> {
    let uid = fetch.uid?;
    let parsed = fetch.header().and_then(|h| parser.parse(h));
    let (message_id, subject, from_name, from_address, date) = match &parsed {
        Some(msg) => {
            let from = msg.from().and_then(|a| a.first());
            (
                msg.message_id().map(str::to_string),
                msg.subject().map(str::to_string),
                from.and_then(|a| a.name.as_ref()).map(|s| s.to_string()),
                from.and_then(|a| a.address.as_ref()).map(|s| s.to_string()),
                msg.date().map(|d| d.to_timestamp()),
            )
        }
        None => Default::default(),
    };
    let seen = fetch.flags().iter().any(|f| matches!(f, imap::types::Flag::Seen));
    let flagged = fetch.flags().iter().any(|f| matches!(f, imap::types::Flag::Flagged));
    Some(NewMessage { uid, message_id, subject, from_name, from_address, date, seen, flagged, size: fetch.size })
}

/// Of the `candidates` UIDs the server says are in `folder`, the ones
/// that still need their headers fetched: not already in the local
/// index, and not queued to move out of this folder. The second part
/// matters: `store::queue_move` drops the local row the moment a move
/// is queued, before the server has it — so until `push_pending_moves`
/// runs, the message is still in this folder server-side, and pulling
/// it back in would make an archived/deleted message reappear.
fn uids_to_fetch(missing_locally: &HashSet<u32>, queued_to_move: &HashSet<u32>, candidates: &[u32]) -> Vec<u32> {
    candidates
        .iter()
        .copied()
        .filter(|uid| missing_locally.contains(uid) && !queued_to_move.contains(uid))
        .collect()
}

/// Fetches headers for `uids` (by UID) and adds them to the local index.
/// Returns how many were stored and the highest UID among them. Never
/// treated as new mail — this is only ever backfill.
fn backfill_headers(
    session: &mut ImapSession,
    db: &rusqlite::Connection,
    account_id: &str,
    folder: &str,
    uids: &[u32],
) -> Result<(u32, u32)> {
    if uids.is_empty() {
        return Ok((0, 0));
    }
    let uid_set = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let fetches = session
        .uid_fetch(&uid_set, "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])")
        .map_err(|e| anyhow::anyhow!("UID FETCH (backfill) in {folder} failed: {e}"))?;
    let parser = MessageParser::default();
    let (mut stored, mut max_uid) = (0u32, 0u32);
    for fetch in fetches.iter() {
        let Some(msg) = new_message_from_fetch(fetch, &parser) else { continue };
        max_uid = max_uid.max(msg.uid);
        store::upsert_message(db, account_id, folder, &msg)?;
        stored += 1;
    }
    Ok((stored, max_uid))
}

/// Looks up the UIDs of the messages at sequence numbers `lo..=hi` in
/// the currently selected folder. Cheap: `(UID)` only, no headers.
fn uids_at_sequence(session: &mut ImapSession, lo: u32, hi: u32) -> Result<Vec<u32>> {
    let fetches = session
        .fetch(format!("{lo}:{hi}"), "(UID)")
        .map_err(|e| anyhow::anyhow!("FETCH (UID) failed: {e}"))?;
    Ok(fetches.iter().filter_map(|f| f.uid).collect())
}

/// Makes sure the `RECENT_WINDOW` most recently arrived messages in the
/// selected folder (`exists` is its message count from SELECT) are all
/// in the local index, fetching headers for any that aren't. Runs on
/// every sync, so it also repairs a folder an earlier version of this
/// code under-synced, with no migration step. Costs one `(UID)` fetch
/// of at most `RECENT_WINDOW` sequence numbers when nothing is missing.
fn fill_recent_window(
    session: &mut ImapSession,
    db: &rusqlite::Connection,
    account_id: &str,
    folder: &str,
    exists: u32,
) -> Result<(u32, u32)> {
    let Some((lo, hi)) = recent_window(exists) else { return Ok((0, 0)) };
    let window = uids_at_sequence(session, lo, hi)?;
    let missing = store::uids_not_cached(db, account_id, folder, &window)?;
    let queued = store::pending_move_uids(db, account_id, folder)?;
    let to_fetch = uids_to_fetch(&missing, &queued, &window);
    backfill_headers(session, db, account_id, folder, &to_fetch)
}

/// The sequence-number range (inclusive) of the `RECENT_WINDOW` most
/// recently arrived messages in a folder holding `exists` messages.
/// Sequence numbers are always dense (1..=exists), unlike UIDs, which is
/// the whole point — see `RECENT_WINDOW`.
fn recent_window(exists: u32) -> Option<(u32, u32)> {
    (exists >= 1).then(|| (exists.saturating_sub(RECENT_WINDOW - 1).max(1), exists))
}

/// The next older sequence-number range to page through, given the
/// sequence number just below what's already been looked at (`cursor`,
/// inclusive) and how many to take: `None` once nothing older is left.
fn older_page(cursor: u32, batch: u32) -> Option<(u32, u32)> {
    (cursor >= 1 && batch >= 1).then(|| (cursor.saturating_sub(batch - 1).max(1), cursor))
}

/// "Load more", server side: adds up to `count` messages older than the
/// oldest one already in the local index for `folder`. Returns how many
/// were added; `0` means the server has nothing older.
pub async fn fetch_older(
    account: AccountConfig,
    password: Zeroizing<String>,
    folder: String,
    count: u32,
) -> Result<u32> {
    tokio::task::spawn_blocking(move || {
        let mut session = connect_and_login(&account, &password)?;
        let added = fetch_older_blocking(&mut session, &account, &folder, count);
        let _ = session.logout();
        added
    })
    .await
    .context("fetch-older task panicked")?
}

fn fetch_older_blocking(session: &mut ImapSession, account: &AccountConfig, folder: &str, count: u32) -> Result<u32> {
    let mailbox = session
        .select(folder)
        .map_err(|e| anyhow::anyhow!("selecting {folder} failed: {e}"))?;
    let db = store::open()?;

    // Only page against UIDs from this same UIDVALIDITY epoch; if it
    // changed, the next regular sync resets the folder and refills the
    // recent window, which is the right first step anyway.
    let prior = store::folder_state(&db, &account.id, folder)?.unwrap_or_default();
    if !uid_validity_unchanged(prior.uid_validity, mailbox.uid_validity) {
        return Ok(0);
    }

    let Some(oldest) = store::oldest_uid(&db, &account.id, folder)? else {
        return Ok(fill_recent_window(session, &db, &account.id, folder, mailbox.exists)?.0);
    };

    // Sequence number of the oldest message held locally: one cheap
    // `UID FETCH` normally; if that message has since left the folder,
    // count what's below it instead (the sequence number of the newest
    // message under `oldest` is exactly how many there are).
    let fetched = session
        .uid_fetch(oldest.to_string(), "(UID)")
        .map_err(|e| anyhow::anyhow!("UID FETCH (position) in {folder} failed: {e}"))?;
    let mut cursor = match fetched.iter().find(|f| f.uid == Some(oldest)) {
        Some(f) => f.message.saturating_sub(1),
        None if oldest <= 1 => 0,
        None => session
            .uid_search(format!("UID 1:{}", oldest - 1))
            .map_err(|e| anyhow::anyhow!("UID SEARCH (position) in {folder} failed: {e}"))?
            .len() as u32,
    };

    let queued = store::pending_move_uids(&db, &account.id, folder)?;
    let mut added = 0u32;
    // Messages a server search already pulled in can sit below `oldest`'s
    // neighbours, so a page can come back partly cached — keep paging
    // until `count` genuinely new rows are in, or the folder runs out.
    while added < count {
        let Some((lo, hi)) = older_page(cursor, count - added) else { break };
        let page = uids_at_sequence(session, lo, hi)?;
        let missing = store::uids_not_cached(&db, &account.id, folder, &page)?;
        let to_fetch = uids_to_fetch(&missing, &queued, &page);
        added += backfill_headers(session, &db, &account.id, folder, &to_fetch)?.0;
        cursor = lo - 1;
    }
    Ok(added)
}

fn sync_once(
    session: &mut ImapSession,
    account: &AccountConfig,
    folder: &str,
    special_use: Option<&str>,
) -> Result<SyncReport> {
    let mailbox = session
        .select(folder)
        .map_err(|e| anyhow::anyhow!("selecting {folder} failed: {e}"))?;

    let db = store::open()?;
    let prior = store::folder_state(&db, &account.id, folder)?.unwrap_or_default();

    let uid_validity = mailbox.uid_validity;
    let uid_next = mailbox.uid_next.unwrap_or(1);

    let mut resynced = false;
    let mut last_uid = prior.last_uid;

    // A changed UIDVALIDITY means the server reassigned UIDs out from under
    // us — cached UIDs (and any cached bodies keyed by UID) no longer mean
    // anything, so start this folder over.
    if prior.uid_validity.is_some() && prior.uid_validity != uid_validity {
        store::clear_folder(&db, &account.id, folder)?;
        if let Err(e) = body::clear_cache(&account.id, folder) {
            tracing::warn!(error = %e, folder = %folder, "failed to clear stale body cache");
        }
        last_uid = 0;
        resynced = true;
    }

    // A folder's first-ever sync: a new account, or just reset above by
    // a UIDVALIDITY change.
    let is_initial_sync = last_uid == 0;

    let mut new_or_updated = 0;
    let mut new_unseen = Vec::new();

    // Genuinely new arrivals: everything past the highest UID already
    // seen. On a first sync there's nothing to be "past" — the recent-
    // window fill below does that job, by message count.
    let range_start = last_uid + 1;
    if !is_initial_sync && range_start < uid_next {
        let range_end = uid_next.saturating_sub(1).max(range_start);
        let uid_set = format!("{range_start}:{range_end}");

        let fetches = session
            .uid_fetch(&uid_set, "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])")
            .map_err(|e| anyhow::anyhow!("UID FETCH failed: {e}"))?;

        let parser = MessageParser::default();

        for fetch in fetches.iter() {
            let Some(msg) = new_message_from_fetch(fetch, &parser) else { continue };

            if !msg.seen {
                new_unseen.push(NewMailSummary {
                    subject: msg.subject.clone(),
                    from_name: msg.from_name.clone(),
                    from_address: msg.from_address.clone(),
                });
            }

            store::upsert_message(&db, &account.id, folder, &msg)?;

            last_uid = last_uid.max(msg.uid);
            new_or_updated += 1;
        }
    }

    // Backfill, never new mail (so never in `new_unseen`): on a first
    // sync this is the whole initial load — without that rule, adding
    // an account would fire a notification for every unread message
    // already sitting in the mailbox. After that it only fetches
    // anything the window is somehow missing.
    let (filled, filled_max_uid) = fill_recent_window(session, &db, &account.id, folder, mailbox.exists)?;
    new_or_updated += filled as usize;
    last_uid = last_uid.max(filled_max_uid);
    if is_initial_sync {
        // Everything below UIDNEXT existed at SELECT time and was either
        // just backfilled or is older than the window; mail arriving
        // after SELECT gets a UID >= UIDNEXT, so the next incremental
        // pass still sees it as new.
        last_uid = last_uid.max(uid_next.saturating_sub(1));
    }

    // The loop above only ever looks at UIDs it's never seen before, so
    // a `\Seen`/`\Flagged` change on a message it already has — from
    // this app's own mark-read/mark-unread/star actions, another
    // client, or webmail — would otherwise never make it back into the
    // local store no matter how many times this runs. Re-checking just
    // the flags (not a full header re-fetch) for the most recently
    // cached messages catches that, bounded to `FLAG_REFRESH_LIMIT` so
    // this stays cheap regardless of how large the folder's full
    // history has grown.
    let recent_uids = store::recent_uids(&db, &account.id, folder, FLAG_REFRESH_LIMIT)?;
    if !recent_uids.is_empty() {
        let uid_set = recent_uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        let flag_fetches = session
            .uid_fetch(&uid_set, "(UID FLAGS)")
            .map_err(|e| anyhow::anyhow!("UID FETCH (flags) failed: {e}"))?;

        let mut returned_uids = std::collections::HashSet::with_capacity(flag_fetches.len());
        for fetch in flag_fetches.iter() {
            let Some(uid) = fetch.uid else { continue };
            returned_uids.insert(uid);
            let seen = fetch.flags().iter().any(|f| matches!(f, imap::types::Flag::Seen));
            let flagged = fetch.flags().iter().any(|f| matches!(f, imap::types::Flag::Flagged));
            store::update_flags(&db, &account.id, folder, uid, seen, flagged)?;
        }

        // A UID we explicitly asked about that didn't come back no
        // longer exists in this folder — deleted, archived, or spam-
        // marked through Gmail's web UI or another client, not through
        // this app's own queued moves (which already clean up their
        // own local row). Left alone, it would just sit in the local
        // cache forever: a message the GUI shows that isn't actually
        // there anymore, crowding out genuinely-present messages in
        // the GUI's own top-`MESSAGE_LIST_LIMIT` view in the process.
        let gone: Vec<u32> = recent_uids.into_iter().filter(|uid| !returned_uids.contains(uid)).collect();
        if !gone.is_empty() {
            // A message confirmed gone from the server is gone for
            // real, regardless of why it left or whether it was ever
            // marked exempt (starred/sent) for permanent search
            // caching — that exemption is a promise about a message
            // that still exists, not about outliving the message
            // itself. Purge both caches before dropping the index row
            // (message_id_for needs that row to still be there).
            for &uid in &gone {
                if let Ok(Some(key)) = store::message_id_for(&db, &account.id, folder, uid) {
                    let _ = store::purge_message_body(&db, &account.id, &key.message_id, key.from_address.as_deref());
                }
                let _ = body::purge_cached_message(&account.id, folder, uid);
            }
            store::delete_messages(&db, &account.id, folder, &gone)?;
        }
    }

    store::set_folder_state(
        &db,
        &account.id,
        folder,
        FolderState {
            uid_validity,
            last_uid,
            // Fall back to whatever was already stored when the caller
            // doesn't have it handy (see `push_pending_moves_blocking`,
            // which syncs a single target folder right after a move and
            // has no reason to re-derive its SPECIAL-USE attribute) —
            // otherwise a `None` here would silently blank out a
            // folder's Archive/Trash/etc. identity on every such call.
            special_use: special_use.map(str::to_string).or(prior.special_use.clone()),
        },
    )?;

    Ok(SyncReport {
        new_or_updated,
        resynced,
        new_unseen,
    })
}

#[cfg(test)]
mod move_queue_tests {
    use super::*;

    fn folders() -> Vec<store::FolderInfo> {
        let f = |name: &str, su: Option<&str>| store::FolderInfo {
            name: name.to_string(),
            special_use: su.map(str::to_string),
            unread: 0,
        };
        vec![f("Drafts", Some("\\Drafts")), f("INBOX", None), f("Trash", Some("\\Trash"))]
    }

    /// Guards the jam itself, for users already stuck: rows queued
    /// before the daemon learned to resolve tokens still hold the
    /// literal `\Trash`, and must be repaired when pushed, not left to
    /// fail forever.
    #[test]
    fn already_queued_special_use_tokens_are_repaired_at_push_time() {
        let pending = vec![("Drafts".to_string(), 7, "\\Trash".to_string())];
        let (groups, unresolved) = group_pending_moves(&pending, &folders());
        assert!(unresolved.is_empty());
        assert_eq!(groups, vec![MoveGroup { from: "Drafts".into(), to: "Trash".into(), uids: vec![7] }]);
    }

    /// A destination that can't be resolved is set aside, never sent
    /// (it would only fail against the server again).
    #[test]
    fn unresolvable_destinations_are_set_aside_not_grouped() {
        let pending = vec![
            ("INBOX".to_string(), 1, "\\Junk".to_string()),
            ("INBOX".to_string(), 2, "Trash".to_string()),
        ];
        let (groups, unresolved) = group_pending_moves(&pending, &folders());
        assert_eq!(groups.len(), 1);
        assert_eq!(unresolved, vec![("INBOX".to_string(), 1, "\\Junk".to_string())]);
    }

    /// The jam's real mechanism: the push loop used to `?`-return on the
    /// first failing group, and groups sort alphabetically, so one bad
    /// group starved every group after it. One failure must not stop the
    /// rest.
    #[test]
    fn one_failing_group_does_not_stop_the_others() {
        let group = |from: &str| MoveGroup { from: from.into(), to: "Trash".into(), uids: vec![1] };
        let mut attempted = Vec::new();
        let failures = process_move_groups(vec![group("Drafts"), group("INBOX"), group("Sent")], |g| {
            attempted.push(g.from.clone());
            if g.from == "Drafts" { anyhow::bail!("boom") } else { Ok(()) }
        });
        assert_eq!(attempted, vec!["Drafts", "INBOX", "Sent"], "later groups were starved");
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("Drafts"));
    }
}

#[cfg(test)]
mod search_command_tests {
    use super::*;

    /// Guards the IMAP command-injection bug: `imap::Session::uid_search`
    /// writes its argument onto the wire verbatim (unlike `select`/
    /// `uid_mv`, which reject CR/LF), and the only escaping applied was
    /// for `\` and `"`. A query containing a line break therefore ended
    /// the `SEARCH` command and began a new, attacker-chosen one on the
    /// same authenticated session.
    #[test]
    fn a_query_can_never_inject_a_second_imap_command() {
        let payloads = [
            "x\" \r\nA1 UID STORE 1:* +FLAGS (\\Deleted)\r\nA2 EXPUNGE\r\n\"",
            "x\nA1 DELETE INBOX",
            "x\rA1 LOGOUT",
            "x\r\n",
            "x\0y",
            "tab\there",
            "bell\x07",
            "del\x7f",
        ];
        for payload in payloads {
            match build_text_search(payload) {
                Err(_) => {}
                Ok(cmd) => assert!(
                    !cmd.chars().any(|c| c.is_control()),
                    "payload {payload:?} produced a command with control characters: {cmd:?}"
                ),
            }
        }
    }

    #[test]
    fn ordinary_queries_still_work_and_quotes_are_escaped() {
        assert_eq!(build_text_search("invoice").unwrap(), "TEXT \"invoice\"");
        assert_eq!(build_text_search("say \"hi\"").unwrap(), "TEXT \"say \\\"hi\\\"\"");
        assert_eq!(build_text_search("a\\b").unwrap(), "TEXT \"a\\\\b\"");
        assert_eq!(build_text_search("café ☕").unwrap(), "TEXT \"café ☕\"", "non-ASCII is passed through");
    }
}

#[cfg(test)]
mod connection_timeout_tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// A server that accepts connections and then never says a word —
    /// the shape of a half-open connection, or a hung server.
    fn silent_server() -> (u16, std::thread::JoinHandle<()>, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let handle = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok((stream, _)) = listener.accept() {
                    held.push(stream); // keep it open, say nothing
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        (port, handle, stop)
    }

    /// Runs `connect_client` on its own thread and fails the test (rather
    /// than hanging it) if it hasn't returned within `limit` — without
    /// the timeouts under test, these calls block forever.
    fn connect_returns_within(security: Security, limit: Duration) -> bool {
        let (port, server, stop) = silent_server();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let tls = native_tls::TlsConnector::builder().build().unwrap();
            let result =
                connect_client("127.0.0.1", port, security, &tls, Duration::from_secs(2), Duration::from_millis(300));
            let _ = tx.send(result.is_err());
        });
        let outcome = rx.recv_timeout(limit);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().unwrap();
        matches!(outcome, Ok(true))
    }

    /// Guards the hang: nothing bounded how long a silent server could
    /// stall the TLS handshake or the greeting read, so a half-open
    /// connection pinned a blocking thread (and a credential in memory)
    /// forever.
    #[test]
    fn a_server_that_accepts_but_never_speaks_makes_implicit_tls_fail_fast() {
        assert!(connect_returns_within(Security::ImplicitTls, Duration::from_secs(10)));
    }

    #[test]
    fn a_server_that_accepts_but_never_speaks_makes_starttls_fail_fast() {
        assert!(connect_returns_within(Security::StartTls, Duration::from_secs(10)));
    }

    /// Guards the resolver hang: `getaddrinfo` has no timeout of its own,
    /// so a dead DNS server could hold a connect attempt for as long as
    /// the system resolver keeps retrying.
    #[test]
    fn a_name_lookup_that_never_returns_is_abandoned() {
        let started = std::time::Instant::now();
        let result: Result<()> = resolve_within(Duration::from_millis(300), || {
            std::thread::sleep(Duration::from_secs(5));
            Ok(())
        });
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2), "waited {:?} for a stuck lookup", started.elapsed());
    }

    #[test]
    fn a_name_lookup_that_answers_in_time_returns_its_result() {
        let value = resolve_within(Duration::from_secs(5), || Ok(42)).unwrap();
        assert_eq!(value, 42);
        let failure: Result<()> =
            resolve_within(Duration::from_secs(5), || Err(std::io::Error::other("no such host")));
        assert!(failure.is_err(), "a lookup error must come through, not be swallowed");
    }

    /// IDLE clears the socket's read timeout when a wait ends; the
    /// restore path has to put a real one back.
    #[test]
    fn io_timeouts_can_be_reapplied_after_being_cleared() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        stream.set_read_timeout(None).unwrap();
        apply_io_timeouts(&stream, IMAP_IO_TIMEOUT);
        assert_eq!(stream.read_timeout().unwrap(), Some(IMAP_IO_TIMEOUT));
        assert_eq!(stream.write_timeout().unwrap(), Some(IMAP_IO_TIMEOUT));
    }
}

#[cfg(test)]
mod credential_outage_tests {
    use super::*;

    /// The loop retries every few seconds to minutes; the user must hear
    /// about an outage once, and then again only after it has recovered
    /// and failed anew.
    #[test]
    fn an_outage_is_reported_once_not_on_every_retry() {
        let mut r = OutageReporter::default();
        assert!(r.should_report(true), "first failure is reported");
        assert!(!r.should_report(true), "retries of the same outage are not");
        assert!(!r.should_report(true));
        assert!(!r.should_report(false), "recovery reports nothing");
        assert!(r.should_report(true), "a new outage after recovery is reported again");
    }

    /// A dropped connection is not a credential problem — only a server
    /// that actually refused the login is, and that has to survive being
    /// wrapped in context on the way up.
    #[test]
    fn only_a_refused_login_counts_as_a_credential_problem() {
        let refused = login_error("IMAP login failed", imap::Error::No("[AUTHENTICATIONFAILED] bad".into()));
        assert!(is_auth_rejection(&refused));
        assert!(is_auth_rejection(&refused.context("while syncing")));

        let bad = login_error("IMAP login failed", imap::Error::Bad("nope".into()));
        assert!(is_auth_rejection(&bad));

        let dropped = login_error(
            "IMAP login failed",
            imap::Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset")),
        );
        assert!(!is_auth_rejection(&dropped));
        assert!(!is_auth_rejection(&anyhow::anyhow!("sync connection lost")));
    }

    /// A refusal the server marks temporary (over quota, busy, too many
    /// connections, an internal bug, an admin block) must NOT be reported as
    /// a dead sign-in — doing so tells the user to re-authenticate, or for a
    /// password account to remove and re-add (losing local data), over a
    /// condition that clears on its own. It's treated as an ordinary failed
    /// attempt that just retries.
    #[test]
    fn a_transient_server_refusal_is_not_a_credential_problem() {
        for text in [
            "[UNAVAILABLE] Temporary server problem, try later",
            "[INUSE] Mailbox is locked by another session",
            "[LIMIT] Too many simultaneous connections",
            "[SERVERBUG] internal error",
            "[CONTACTADMIN] account temporarily blocked",
            "[unavailable] lowercased code still counts",
        ] {
            let err = login_error("IMAP login failed", imap::Error::No(text.into()));
            assert!(!is_auth_rejection(&err), "{text:?} should be transient, not a dead sign-in");
        }
    }

    /// A genuine authentication failure — or a plain refusal with no
    /// response code at all — is still treated as a dead sign-in.
    #[test]
    fn a_real_or_codeless_refusal_is_still_a_dead_sign_in() {
        for text in [
            "[AUTHENTICATIONFAILED] Invalid credentials",
            "[AUTHORIZATIONFAILED] not permitted",
            "Authentication failed", // codeless
            "LOGIN failed",
        ] {
            let err = login_error("IMAP login failed", imap::Error::No(text.into()));
            assert!(is_auth_rejection(&err), "{text:?} should read as a dead sign-in");
        }
    }
}

#[cfg(test)]
mod stop_signal_tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    /// A connected pair: the client side stands in for a sync thread's
    /// IMAP socket, sitting in a blocking read while the server says
    /// nothing — exactly what an idle sync connection is.
    fn idle_connection() -> (TcpStream, TcpListener, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_side, _) = listener.accept().unwrap();
        (client, listener, server_side)
    }

    /// Guards the zombie-session bug: a blocked read on the sync thread
    /// has to end when the account is stopped, not whenever the
    /// connection next drops. The read timeout is only the test's safety
    /// net — without the shutdown the read runs the full 5 s.
    #[test]
    fn stopping_ends_a_blocked_read_at_once() {
        use std::io::Read;
        let (mut client, _listener, _server) = idle_connection();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let signal = std::sync::Arc::new(StopSignal::default());
        signal.register(client.try_clone().unwrap());

        let stopper = {
            let signal = signal.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                signal.stop();
            })
        };
        let started = Instant::now();
        let mut buf = [0u8; 1];
        let outcome = client.read(&mut buf);
        stopper.join().unwrap();

        assert!(matches!(outcome, Ok(0) | Err(_)), "the read should have ended: {outcome:?}");
        assert!(started.elapsed() < Duration::from_secs(2), "the read waited {:?}", started.elapsed());
    }

    /// `stop` can land between connecting and registering the socket; the
    /// connection must not be left running.
    #[test]
    fn a_connection_registered_after_stop_is_shut_down_immediately() {
        use std::io::Read;
        let (mut client, _listener, _server) = idle_connection();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let signal = StopSignal::default();
        signal.stop();
        signal.register(client.try_clone().unwrap());

        let started = Instant::now();
        let mut buf = [0u8; 1];
        let _ = client.read(&mut buf);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// The reconnect loop's sleeps (up to 5 minutes of backoff) must end
    /// when the account is stopped too.
    #[tokio::test]
    async fn a_waiting_loop_wakes_when_stopped() {
        let signal = std::sync::Arc::new(StopSignal::default());
        let waiter = {
            let signal = signal.clone();
            tokio::spawn(async move { signal.stopped().await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        signal.stop();
        tokio::time::timeout(Duration::from_secs(2), waiter).await.expect("never woke").unwrap();

        // And one that starts waiting after the stop returns immediately.
        tokio::time::timeout(Duration::from_secs(1), signal.stopped()).await.expect("late waiter hung");
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn consecutive_failures_double_up_to_the_cap() {
        let mut b = Backoff::default();
        let delays: Vec<_> = (0..8).map(|_| b.next_delay()).collect();
        assert_eq!(delays, [5, 10, 20, 40, 80, 160, 300, 300].map(secs));
    }

    /// After a connection that worked for a while, the next drop waits
    /// the starting delay again, not whatever the history had grown to.
    #[test]
    fn a_healthy_session_resets_the_delay() {
        let mut b = Backoff::default();
        for _ in 0..8 {
            b.next_delay();
        }
        b.session_ended(secs(3600));
        assert_eq!(b.next_delay(), secs(5));
    }

    /// A connection that logs in and drops straight away is flapping, not
    /// healthy; resetting for it would hammer the server.
    #[test]
    fn a_session_that_dies_quickly_does_not_reset_the_delay() {
        let mut b = Backoff::default();
        b.next_delay();
        b.next_delay();
        b.session_ended(secs(3));
        assert_eq!(b.next_delay(), secs(20));
    }
}

#[cfg(test)]
mod uid_validity_tests {
    use super::*;

        /// The bug this guards: the window used to be "the last 200 UIDs",
    /// which on a Gmail INBOX full of archive holes held only 8 messages.
    /// It has to be counted in messages (sequence numbers) instead.
    #[test]
    fn the_recent_window_counts_messages_not_uids() {
        assert_eq!(recent_window(0), None, "an empty folder has nothing to fetch");
        assert_eq!(recent_window(8), Some((1, 8)), "a small folder is fetched whole");
        assert_eq!(recent_window(RECENT_WINDOW), Some((1, RECENT_WINDOW)));
        let (lo, hi) = recent_window(61_000).unwrap();
        assert_eq!(hi, 61_000, "always ends at the newest message");
        assert_eq!(hi - lo + 1, RECENT_WINDOW, "exactly RECENT_WINDOW messages, however sparse the UIDs");
    }

    #[test]
    fn older_pages_walk_down_to_the_first_message_and_stop() {
        assert_eq!(older_page(0, 100), None, "nothing older than sequence 1");
        assert_eq!(older_page(300, 100), Some((201, 300)));
        assert_eq!(older_page(42, 100), Some((1, 42)), "a short last page, never below 1");
        assert_eq!(older_page(1, 1), Some((1, 1)));
        assert_eq!(older_page(5, 0), None, "a zero batch can't loop forever");
    }

    /// A message archived/deleted in Candor leaves the local index at
    /// once but stays in the folder server-side until the move is
    /// pushed. Backfill must not bring it back.
    #[test]
    fn backfill_skips_cached_and_queued_to_move_uids() {
        let missing: HashSet<u32> = [10, 11, 12].into_iter().collect();
        let queued: HashSet<u32> = [11].into_iter().collect();
        assert_eq!(uids_to_fetch(&missing, &queued, &[9, 10, 11, 12]), vec![10, 12]);
    }

    #[test]
    fn remembered_uids_are_trusted_only_while_uidvalidity_is_unchanged() {
        assert!(uid_validity_unchanged(None, Some(7)), "never synced: nothing stale to protect");
        assert!(uid_validity_unchanged(None, None));
        assert!(uid_validity_unchanged(Some(7), Some(7)));
        assert!(!uid_validity_unchanged(Some(7), Some(8)), "renumbered: remembered UIDs name other messages");
        assert!(!uid_validity_unchanged(Some(7), None), "can't be verified");
    }
}
