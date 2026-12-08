//! Local SQLite index of synced message metadata. The daemon is the sole
//! writer (WAL mode lets the GUI read concurrently without blocking it).
//! Message bodies are not stored here — only what's needed to render a
//! message list; bodies are fetched on demand when a message is opened.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

pub fn db_path() -> Result<PathBuf> {
    dirs::data_dir()
        .map(|p| p.join("candor").join("candor.db"))
        .context("could not resolve XDG data directory")
}

/// Opens the existing database for reading only — what the GUI uses.
/// The daemon is the sole writer, and "the GUI never writes the database"
/// is enforced here by SQLite itself (the connection is opened
/// `SQLITE_OPEN_READ_ONLY`, with `query_only` as a second layer), so a
/// stray write in GUI code fails at runtime however it's spelled, rather
/// than relying on anyone noticing it in review. Never creates the
/// database, its directory, or its schema: if the daemon hasn't made it
/// yet this returns an error, which callers already treat as "nothing to
/// show".
pub fn open_read_only() -> Result<Connection> {
    open_read_only_at(&db_path()?)
}

fn open_read_only_at(path: &std::path::Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening database at {}", path.display()))?;
    conn.pragma_update(None, "query_only", true).context("setting query_only")?;
    Ok(conn)
}

pub fn open() -> Result<Connection> {
    let path = db_path()?;
    if let Some(dir) = path.parent() {
        crate::config::create_private_dir_all(dir)?;
    }
    open_at(&path)
}

fn open_at(path: &std::path::Path) -> Result<Connection> {
    let conn = Connection::open(path)
        .with_context(|| format!("opening database at {}", path.display()))?;
    // Zero out the content of any row this connection deletes, instead of
    // just marking its page free with the bytes left in place. This holds
    // real email — subjects, senders, and full bodies of starred/sent mail
    // — so "deleted" (a trashed message, a removed account, an evicted
    // cache entry) must mean the text is actually gone from the file, not
    // merely unreachable through SQLite and still recoverable with `strings`.
    // Set before any delete runs on this connection.
    conn.pragma_update(None, "secure_delete", "ON").context("enabling secure_delete")?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .context("enabling WAL mode")?;

    apply_schema(&conn)?;

    // SQLite creates the main db file — and, in WAL mode, `-wal`/`-shm`
    // sibling files — using the process's own umask (commonly `0644`,
    // world-readable), with no way to ask it for anything stricter up
    // front. This database holds real cached email content (subjects,
    // senders, and — for starred/sent mail — full bodies), not just
    // opaque local state, so permissions are tightened explicitly here
    // rather than left at whatever the umask happened to produce.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", path.display()))?;
    for suffix in ["-wal", "-shm"] {
        let sibling = PathBuf::from(format!("{}{suffix}", path.display()));
        if sibling.exists() {
            let _ = std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o600));
        }
    }

    Ok(conn)
}

/// Flushes the write-ahead log back into the main database file and
/// truncates it. After a bulk delete, the deleted rows' pages have been
/// zeroed (`secure_delete`), but in WAL mode those zeroed pages live in the
/// `-wal` file until a checkpoint writes them over the originals in the
/// main file — so without this a `strings` of `candor.db` still turns up
/// what was "deleted". Best-effort: a checkpoint blocked by another open
/// connection still copies the committed (zeroed) pages across, which is
/// what matters; only the file shrink may wait. Never fails its caller.
fn reclaim_deleted_space(conn: &Connection) {
    if let Err(e) = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)") {
        tracing::warn!(error = %e, "could not checkpoint after purge; deleted content may linger in the WAL");
    }
}

/// Creates every table (if not already present) and applies best-effort
/// migrations — split out from `open()` so tests can apply the exact
/// same schema to an in-memory connection instead of a real on-disk
/// database. WAL mode is deliberately not part of this (it's
/// meaningless for a single in-process `:memory:` connection, and
/// `open()` already sets it up separately for the real on-disk case).
/// Bumped when a new one-time migration is added below. A database stamped
/// with this value has had every migration applied and skips them on open.
const SCHEMA_VERSION: i64 = 1;

fn apply_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS folder_state (
            account_id   TEXT NOT NULL,
            folder       TEXT NOT NULL,
            uid_validity INTEGER,
            last_uid     INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (account_id, folder)
        );

        CREATE TABLE IF NOT EXISTS messages (
            account_id   TEXT NOT NULL,
            folder       TEXT NOT NULL,
            uid          INTEGER NOT NULL,
            message_id   TEXT,
            subject      TEXT,
            from_name    TEXT,
            from_address TEXT,
            date         INTEGER,
            seen         INTEGER NOT NULL DEFAULT 0,
            flagged      INTEGER NOT NULL DEFAULT 0,
            size         INTEGER,
            pending_push   INTEGER NOT NULL DEFAULT 0,
            snoozed_until  INTEGER,
            PRIMARY KEY (account_id, folder, uid)
        );

        CREATE INDEX IF NOT EXISTS messages_by_date
            ON messages (account_id, folder, date DESC);

        CREATE TABLE IF NOT EXISTS pending_moves (
            account_id TEXT NOT NULL,
            folder     TEXT NOT NULL,
            uid        INTEGER NOT NULL,
            to_folder  TEXT NOT NULL,
            PRIMARY KEY (account_id, folder, uid)
        );

        -- Searchable plain-text body cache, keyed by `message_id` (not
        -- folder/uid — a move assigns a brand-new uid at the
        -- destination, but message_id survives unchanged; see
        -- `cache_message_body`'s doc comment). `date` is the message's
        -- own date (receipt date for incoming mail, send time for
        -- outgoing), used by `evict_expired_bodies` for age-based
        -- retention — not when the row was cached. `exempt` rows
        -- (starred mail, anything the user sent) are never evicted by
        -- `evict_expired_bodies` regardless of age/size settings.
        CREATE TABLE IF NOT EXISTS message_bodies (
            account_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            body       TEXT NOT NULL,
            from_address TEXT COLLATE NOCASE,
            date       INTEGER,
            exempt     INTEGER NOT NULL DEFAULT 0,
            cached_at  INTEGER NOT NULL,
            PRIMARY KEY (account_id, message_id)
        );

        -- Messages queued for lazy background body-caching after being
        -- starred (see `queue_body_cache`) — picked up by the same
        -- pending-push background loop that already pushes flag/move
        -- changes, never fetched synchronously from a flag-change
        -- D-Bus call itself.
        CREATE TABLE IF NOT EXISTS pending_body_cache (
            account_id TEXT NOT NULL,
            folder     TEXT NOT NULL,
            uid        INTEGER NOT NULL,
            PRIMARY KEY (account_id, folder, uid)
        );

        -- Contacts for compose autocomplete (Group 6) — `address` is
        -- the lookup key (case-insensitive: email addresses aren't
        -- meaningfully case-sensitive in practice). `source` is
        -- informational only ('sent'/'manual'/'csv'), not a ranking
        -- factor — see `upsert_contact`'s doc comment for why. Every
        -- write path (sent-mail auto-harvest, the reading pane's
        -- opt-in add button, CSV import) goes through the same
        -- `upsert_contact` function.
        CREATE TABLE IF NOT EXISTS contacts (
            account_id TEXT NOT NULL,
            address    TEXT NOT NULL COLLATE NOCASE,
            name       TEXT,
            source     TEXT NOT NULL,
            times_seen INTEGER NOT NULL DEFAULT 0,
            last_seen  INTEGER,
            PRIMARY KEY (account_id, address)
        );
        ",
    )
    .context("creating schema")?;

    // One-time migrations for databases an older version created, gated
    // behind `PRAGMA user_version` so they run once rather than on every
    // open. The daemon opens the database constantly, and the body-id
    // repair below is a whole-table scan of `message_bodies` inside a write
    // transaction — cheap on a small cache, but growing with it, and
    // pointless after the first run. `CREATE TABLE IF NOT EXISTS` above
    // stays unconditional: it's idempotent and cheap, and a brand-new
    // database needs it before anything here.
    let version: i64 =
        conn.query_row("PRAGMA user_version", [], |row| row.get(0)).context("reading schema version")?;
    if version < SCHEMA_VERSION {
        // SQLite has no "ADD COLUMN IF NOT EXISTS", so ignore the duplicate-
        // column error on a database that already has each one.
        let _ = conn.execute("ALTER TABLE folder_state ADD COLUMN special_use TEXT", []);
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN pending_push INTEGER NOT NULL DEFAULT 0", []);
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN snoozed_until INTEGER", []);
        let _ = conn.execute("ALTER TABLE message_bodies ADD COLUMN from_address TEXT COLLATE NOCASE", []);

        // Repairs sent-mail bodies cached before message ids were normalized
        // (see `normalize_message_id`): they were stored with angle brackets
        // and so never joined with the index. `OR IGNORE` skips any row whose
        // bare spelling already exists rather than failing the whole open.
        let _ = conn.execute(
            "UPDATE OR IGNORE message_bodies SET message_id = substr(message_id, 2, length(message_id) - 2)
             WHERE message_id LIKE '<%>'",
            [],
        );

        conn.pragma_update(None, "user_version", SCHEMA_VERSION).context("recording schema version")?;
    }

    Ok(())
}

#[cfg(test)]
fn test_conn() -> Connection {
    let conn = Connection::open_in_memory().expect("opening in-memory test database");
    apply_schema(&conn).expect("applying schema to in-memory test database");
    conn
}

#[derive(Debug, Clone, Default)]
pub struct FolderState {
    pub uid_validity: Option<u32>,
    pub last_uid: u32,
    /// The IMAP SPECIAL-USE attribute (RFC 6154), e.g. `\Sent`/`\Drafts`/
    /// `\Trash`, if the server tagged this folder with one. Used to label
    /// and order standard folders consistently regardless of what the
    /// provider actually named them (Gmail's "[Gmail]/Sent Mail" vs. a
    /// generic server's "Sent Items", etc.) — `None` for a folder with no
    /// recognized special use (a user-created label/folder).
    pub special_use: Option<String>,
}

pub fn folder_state(conn: &Connection, account_id: &str, folder: &str) -> Result<Option<FolderState>> {
    conn.query_row(
        "SELECT uid_validity, last_uid, special_use FROM folder_state WHERE account_id = ?1 AND folder = ?2",
        params![account_id, folder],
        |row| {
            Ok(FolderState {
                uid_validity: row.get(0)?,
                last_uid: row.get(1)?,
                special_use: row.get(2)?,
            })
        },
    )
    .optional()
    .context("reading folder state")
}

pub fn set_folder_state(
    conn: &Connection,
    account_id: &str,
    folder: &str,
    state: FolderState,
) -> Result<()> {
    conn.execute(
        "INSERT INTO folder_state (account_id, folder, uid_validity, last_uid, special_use)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(account_id, folder) DO UPDATE SET
            uid_validity = excluded.uid_validity,
            last_uid = excluded.last_uid,
            special_use = excluded.special_use",
        params![account_id, folder, state.uid_validity, state.last_uid, state.special_use],
    )
    .context("saving folder state")?;
    Ok(())
}

/// Every table that holds per-account data, found by asking the database
/// which tables have an `account_id` column rather than from a hardcoded
/// list — so a table added later is purged along with the rest instead of
/// quietly outliving the account it belongs to.
fn account_tables(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT m.name FROM sqlite_master m
             WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'
               AND EXISTS (SELECT 1 FROM pragma_table_info(m.name) WHERE name = 'account_id')",
        )
        .context("listing per-account tables")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0)).context("querying per-account tables")?;
    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading per-account table names")
}

/// Deletes everything the local index holds for one account — messages,
/// folder state, queued moves and body-cache jobs, cached message text
/// (including the "kept forever" starred/sent search text) and contacts —
/// in one transaction. Returns how many rows went. Removing an account
/// has to mean the account's mail is gone from this machine, not just
/// that the account stopped showing up.
pub fn purge_account(conn: &Connection, account_id: &str) -> Result<usize> {
    let tx = conn.unchecked_transaction().context("starting purge")?;
    let mut removed = 0;
    for table in account_tables(conn)? {
        removed += tx
            .execute(&format!("DELETE FROM \"{table}\" WHERE account_id = ?1"), params![account_id])
            .with_context(|| format!("purging {table}"))?;
    }
    tx.commit().context("committing purge")?;
    reclaim_deleted_space(conn);
    Ok(removed)
}

/// Deletes the data of every account *not* in `keep` — what's left behind
/// by accounts removed before `purge_account` existed, or by a write that
/// raced a removal. Callers must pass the full, freshly-read list of
/// configured accounts and never call this with an empty one (see the
/// daemon's startup sweep).
pub fn purge_accounts_not_in(conn: &Connection, keep: &[String]) -> Result<usize> {
    let tx = conn.unchecked_transaction().context("starting purge")?;
    let mut removed = 0;
    for table in account_tables(conn)? {
        let mut stmt = tx
            .prepare(&format!("SELECT DISTINCT account_id FROM \"{table}\""))
            .with_context(|| format!("listing accounts in {table}"))?;
        let present: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .with_context(|| format!("reading accounts in {table}"))?
            .collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        for account_id in present.into_iter().filter(|id| !keep.contains(id)) {
            removed += tx
                .execute(&format!("DELETE FROM \"{table}\" WHERE account_id = ?1"), params![account_id])
                .with_context(|| format!("purging {table}"))?;
        }
    }
    tx.commit().context("committing purge")?;
    reclaim_deleted_space(conn);
    Ok(removed)
}

/// Wipes everything remembered about a folder's messages — used when the
/// server's UIDVALIDITY changes, meaning previously cached UIDs no longer
/// mean anything. That includes work *queued* against those UIDs (moves,
/// background body-cache jobs), not just the index: left behind, a queued
/// move would later be pushed against the folder's new numbering and act
/// on whichever unrelated message now holds that UID. (Queued flag
/// changes live on the message rows themselves, so they go with them.)
pub fn clear_folder(conn: &Connection, account_id: &str, folder: &str) -> Result<()> {
    for sql in [
        "DELETE FROM messages WHERE account_id = ?1 AND folder = ?2",
        "DELETE FROM pending_moves WHERE account_id = ?1 AND folder = ?2",
        "DELETE FROM pending_body_cache WHERE account_id = ?1 AND folder = ?2",
    ] {
        conn.execute(sql, params![account_id, folder]).context("clearing folder")?;
    }
    Ok(())
}

/// Forgets a folder entirely: its messages and queued work (`clear_folder`)
/// *and* its `folder_state` row, so it no longer appears in `list_folders`.
/// Used when the server's own folder listing no longer includes it (renamed
/// or deleted elsewhere) — otherwise it would linger in the move-target
/// list and every folder-wide search forever, and any queued flag change
/// against it would keep failing its `SELECT`. The on-disk reading-pane
/// cache is a separate store; the caller clears that (`body::clear_cache`).
pub fn forget_folder(conn: &Connection, account_id: &str, folder: &str) -> Result<()> {
    let tx = conn.unchecked_transaction().context("starting folder forget")?;
    clear_folder(&tx, account_id, folder)?;
    tx.execute(
        "DELETE FROM folder_state WHERE account_id = ?1 AND folder = ?2",
        params![account_id, folder],
    )
    .context("deleting folder state")?;
    tx.commit().context("committing folder forget")?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct FolderInfo {
    pub name: String,
    pub special_use: Option<String>,
    pub unread: u32,
}

/// Every folder that has been synced at least once for this account, with
/// its SPECIAL-USE tag (if any) and unread count — in whatever order the
/// server reports them; callers normalize names/ordering for display.
pub fn list_folders(conn: &Connection, account_id: &str) -> Result<Vec<FolderInfo>> {
    let mut stmt = conn
        .prepare(
            "SELECT fs.folder, fs.special_use, COALESCE(u.unread, 0)
             FROM folder_state fs
             LEFT JOIN (
                 SELECT folder, COUNT(*) AS unread FROM messages
                 WHERE account_id = ?1 AND seen = 0
                     AND (snoozed_until IS NULL OR snoozed_until <= strftime('%s','now'))
                 GROUP BY folder
             ) u ON u.folder = fs.folder
             WHERE fs.account_id = ?1
             ORDER BY fs.folder",
        )
        .context("preparing folder list query")?;

    let rows = stmt
        .query_map(params![account_id], |row| {
            Ok(FolderInfo {
                name: row.get(0)?,
                special_use: row.get(1)?,
                unread: row.get(2)?,
            })
        })
        .context("querying folders")?;

    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading folder rows")
}

/// Where a requested move actually goes. See `resolve_move_target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveTarget {
    /// The real IMAP folder name to move into.
    pub name: String,
    /// Whether this destination is Trash or Junk — i.e. the message is
    /// leaving the mailbox for good, so its local caches should go too.
    pub leaves_mailbox: bool,
}

/// Turns a requested move destination into a real folder. `requested` is
/// either a SPECIAL-USE token (`\\Trash`, `\\Archive`...) or an actual
/// folder name, and the answer comes from the account's own synced
/// folder list — never from string-matching `requested` itself, since
/// the callers that pass an already-resolved name (`[Gmail]/Trash`,
/// `Deleted Items`) would never match a literal `\\Trash`. `None` if
/// nothing matches, so a bad destination is refused up front instead of
/// being queued and failing against the server forever. Archive falls
/// back to `\\All` for Gmail-style accounts, which tag nothing
/// `\\Archive`.
pub fn resolve_move_target(folders: &[FolderInfo], requested: &str) -> Option<MoveTarget> {
    let by_tag = |tag: &str| {
        folders.iter().find(|f| f.special_use.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(tag)))
    };
    let folder = if requested.starts_with('\\') {
        by_tag(requested)
            .or_else(|| requested.eq_ignore_ascii_case("\\Archive").then(|| by_tag("\\All")).flatten())
    } else {
        folders.iter().find(|f| f.name == requested)
    }?;
    let leaves_mailbox = folder
        .special_use
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case("\\Trash") || u.eq_ignore_ascii_case("\\Junk"));
    Some(MoveTarget { name: folder.name.clone(), leaves_mailbox })
}

#[derive(Debug, Clone, Default)]
pub struct NewMessage {
    pub uid: u32,
    pub message_id: Option<String>,
    pub subject: Option<String>,
    pub from_name: Option<String>,
    pub from_address: Option<String>,
    pub date: Option<i64>,
    pub seen: bool,
    pub flagged: bool,
    pub size: Option<u32>,
}

/// Every UID currently cached for this account+folder, most recently
/// *arrived* first (highest UID — never the `Date:` header, which the
/// sender controls and could use to pin the window) and capped at `limit` — used to re-check flags for messages
/// already synced (see `sync::sync_once`'s flag-refresh pass). Capped
/// rather than unbounded since re-fetching flags for a folder's entire
/// history on every sync would only get more expensive as the cache
/// grows, for UIDs that have long since scrolled out of what the GUI
/// even shows.
pub fn recent_uids(conn: &Connection, account_id: &str, folder: &str, limit: u32) -> Result<Vec<u32>> {
    let mut stmt = conn
        .prepare(
            "SELECT uid FROM messages WHERE account_id = ?1 AND folder = ?2
             ORDER BY uid DESC LIMIT ?3",
        )
        .context("preparing recent-UIDs query")?;
    let rows = stmt
        .query_map(params![account_id, folder, limit], |row| row.get::<_, u32>(0))
        .context("querying recent UIDs")?;
    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading UID rows")
}

/// Of `uids`, the ones with no row in the local index for this folder.
pub fn uids_not_cached(
    conn: &Connection,
    account_id: &str,
    folder: &str,
    uids: &[u32],
) -> Result<std::collections::HashSet<u32>> {
    let mut stmt = conn
        .prepare_cached("SELECT 1 FROM messages WHERE account_id = ?1 AND folder = ?2 AND uid = ?3")
        .context("preparing cached-UID lookup")?;
    let mut missing = std::collections::HashSet::new();
    for &uid in uids {
        if !stmt.exists(params![account_id, folder, uid]).context("looking up cached UID")? {
            missing.insert(uid);
        }
    }
    Ok(missing)
}

/// UIDs in `folder` with a move out of it queued but not yet pushed —
/// still in the folder server-side, already gone locally (see
/// `queue_move`), so no sync or search may re-add them.
pub fn pending_move_uids(conn: &Connection, account_id: &str, folder: &str) -> Result<std::collections::HashSet<u32>> {
    let mut stmt = conn
        .prepare("SELECT uid FROM pending_moves WHERE account_id = ?1 AND folder = ?2")
        .context("preparing pending-move UID query")?;
    let rows = stmt
        .query_map(params![account_id, folder], |row| row.get::<_, u32>(0))
        .context("querying pending-move UIDs")?;
    rows.collect::<rusqlite::Result<_>>().context("reading pending-move UIDs")
}

/// The lowest UID held locally for this folder — the earliest-arrived
/// message "Load more" pages back from (see `sync::fetch_older`).
pub fn oldest_uid(conn: &Connection, account_id: &str, folder: &str) -> Result<Option<u32>> {
    conn.query_row(
        "SELECT MIN(uid) FROM messages WHERE account_id = ?1 AND folder = ?2",
        params![account_id, folder],
        |row| row.get::<_, Option<u32>>(0),
    )
    .context("querying oldest cached UID")
}

/// Updates just the `\Seen`/`\Flagged` state for an already-cached
/// message — unlike `upsert_message`, this never touches subject/from/
/// date/etc., since a flags-only `UID FETCH ... (FLAGS)` (see
/// `sync::sync_once`) never has those values to begin with, and
/// overwriting them with nothing would blank out data a fuller fetch
/// already captured.
pub fn update_flags(
    conn: &Connection,
    account_id: &str,
    folder: &str,
    uid: u32,
    seen: bool,
    flagged: bool,
) -> Result<()> {
    // Never overwrite a row the GUI has queued a not-yet-pushed local
    // change for (`pending_push = 1`) — this is what a server-side
    // flag-refresh (see `sync::sync_once`) writes, and without this
    // guard it would silently revert an optimistic local star/read
    // toggle back to the stale pre-change server state for however
    // long it takes `push_pending_flags` to actually get around to
    // pushing it.
    conn.execute(
        "UPDATE messages SET seen = ?1, flagged = ?2
         WHERE account_id = ?3 AND folder = ?4 AND uid = ?5 AND pending_push = 0",
        params![seen as i64, flagged as i64, account_id, folder, uid],
    )
    .context("updating message flags")?;
    Ok(())
}

/// A single message's current `(seen, flagged)` — needed before queuing
/// a pending flag change for just *one* of the two (e.g. `mark_read`
/// only ever means to touch `\Seen`), since `update_flags_pending`
/// writes both columns and would otherwise clobber whichever one the
/// caller didn't mean to change.
pub fn get_flags(conn: &Connection, account_id: &str, folder: &str, uid: u32) -> Result<Option<(bool, bool)>> {
    conn.query_row(
        "SELECT seen, flagged FROM messages WHERE account_id = ?1 AND folder = ?2 AND uid = ?3",
        params![account_id, folder, uid],
        |row| Ok((row.get::<_, i64>(0)? != 0, row.get::<_, i64>(1)? != 0)),
    )
    .optional()
    .context("reading message flags")
}

/// Sets a message's `seen`/`flagged` state locally *and* marks it
/// `pending_push` — the optimistic-update half of the local-first flag
/// flow: the GUI sees this instantly (one local write, no network),
/// and `push_pending_flags` picks it up on its own unhurried schedule
/// to actually tell the server.
pub fn update_flags_pending(
    conn: &Connection,
    account_id: &str,
    folder: &str,
    uid: u32,
    seen: bool,
    flagged: bool,
) -> Result<()> {
    conn.execute(
        "UPDATE messages SET seen = ?1, flagged = ?2, pending_push = 1
         WHERE account_id = ?3 AND folder = ?4 AND uid = ?5",
        params![seen as i64, flagged as i64, account_id, folder, uid],
    )
    .context("queuing pending message flags")?;
    Ok(())
}

/// Every `(folder, uid, seen, flagged)` still waiting to be pushed to
/// the server for this account, across all folders.
pub fn pending_pushes(conn: &Connection, account_id: &str) -> Result<Vec<(String, u32, bool, bool)>> {
    let mut stmt = conn
        .prepare(
            "SELECT folder, uid, seen, flagged FROM messages
             WHERE account_id = ?1 AND pending_push = 1",
        )
        .context("preparing pending-pushes query")?;
    let rows = stmt
        .query_map(params![account_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, i64>(2)? != 0,
                row.get::<_, i64>(3)? != 0,
            ))
        })
        .context("querying pending pushes")?;
    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading pending-push rows")
}

/// Clears `pending_push` once `push_pending_flags` has confirmed the
/// server actually has the change — takes a UID set rather than one at
/// a time since a whole batch gets cleared together after one
/// successful `STORE`.
pub fn clear_pending_push(conn: &Connection, account_id: &str, folder: &str, uids: &[u32]) -> Result<()> {
    for uid in uids {
        conn.execute(
            "UPDATE messages SET pending_push = 0
             WHERE account_id = ?1 AND folder = ?2 AND uid = ?3",
            params![account_id, folder, uid],
        )
        .context("clearing pending_push")?;
    }
    Ok(())
}

/// Schedules a message to disappear from view until `wake_at` (unix
/// seconds), then resurface — "an alarm for email". Purely local: no
/// IMAP flag or folder corresponds to "snoozed", so this never touches
/// the network at all, in either direction. `list_messages`/
/// `list_folders`' unread count both already filter out anything whose
/// `snoozed_until` is still in the future, so setting this is enough
/// on its own to hide the message immediately.
pub fn snooze_message(conn: &Connection, account_id: &str, folder: &str, uid: u32, wake_at: i64) -> Result<()> {
    conn.execute(
        "UPDATE messages SET snoozed_until = ?1 WHERE account_id = ?2 AND folder = ?3 AND uid = ?4",
        params![wake_at, account_id, folder, uid],
    )
    .context("snoozing message")?;
    Ok(())
}

/// Cancels a pending snooze, making the message visible again right away.
pub fn unsnooze_message(conn: &Connection, account_id: &str, folder: &str, uid: u32) -> Result<()> {
    conn.execute(
        "UPDATE messages SET snoozed_until = NULL WHERE account_id = ?1 AND folder = ?2 AND uid = ?3",
        params![account_id, folder, uid],
    )
    .context("unsnoozing message")?;
    Ok(())
}

/// Clears `snoozed_until` for every message whose wake time has passed,
/// and marks each one unread again — the "alarm went off" moment: a
/// snoozed message resurfacing silently wouldn't actually draw any
/// attention back to it, which defeats the point. `list_messages`
/// already hides anything not-yet-due on its own (via a `snoozed_until
/// <= now` check in the query), so this isn't what makes a message
/// reappear — it's what makes it demand attention once it does.
/// Returns how many were woken, for logging.
pub fn wake_due_snoozes(conn: &Connection, account_id: &str) -> Result<usize> {
    let count = conn.execute(
        "UPDATE messages SET snoozed_until = NULL, seen = 0,
            pending_push = CASE WHEN seen = 1 THEN 1 ELSE pending_push END
         WHERE account_id = ?1 AND snoozed_until IS NOT NULL AND snoozed_until <= strftime('%s','now')",
        params![account_id],
    )
    .context("waking due snoozes")?;
    Ok(count)
}

/// A message currently waiting to wake up — the "Snoozed" view's whole
/// reason for existing is being able to see (and cancel) these before
/// they fire, since once a message is snoozed it's otherwise invisible
/// everywhere until it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnoozedMessage {
    /// The real folder the message actually lives in (a snooze spans
    /// every folder, not just one, so — unlike `list_messages`, which
    /// is already scoped to a single folder by its caller — each row
    /// here has to carry its own).
    pub folder: String,
    pub uid: u32,
    pub subject: Option<String>,
    pub wake_at: i64,
}

/// Every currently-snoozed message for this account, across every
/// folder, soonest-waking first.
pub fn list_snoozed(conn: &Connection, account_id: &str) -> Result<Vec<SnoozedMessage>> {
    let mut stmt = conn
        .prepare(
            "SELECT folder, uid, subject, snoozed_until FROM messages
             WHERE account_id = ?1 AND snoozed_until IS NOT NULL
             ORDER BY snoozed_until ASC",
        )
        .context("preparing snoozed-messages query")?;
    let rows = stmt
        .query_map(params![account_id], |row| {
            Ok(SnoozedMessage {
                folder: row.get(0)?,
                uid: row.get(1)?,
                subject: row.get(2)?,
                wake_at: row.get(3)?,
            })
        })
        .context("querying snoozed messages")?;
    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading snoozed-message rows")
}

pub fn upsert_message(
    conn: &Connection,
    account_id: &str,
    folder: &str,
    msg: &NewMessage,
) -> Result<()> {
    conn.execute(
        "INSERT INTO messages
            (account_id, folder, uid, message_id, subject, from_name, from_address, date, seen, flagged, size)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
         ON CONFLICT(account_id, folder, uid) DO UPDATE SET
            message_id = excluded.message_id,
            subject = excluded.subject,
            from_name = excluded.from_name,
            from_address = excluded.from_address,
            date = excluded.date,
            seen = CASE WHEN messages.pending_push = 1 THEN messages.seen ELSE excluded.seen END,
            flagged = CASE WHEN messages.pending_push = 1 THEN messages.flagged ELSE excluded.flagged END,
            size = excluded.size",
        params![
            account_id,
            folder,
            msg.uid,
            msg.message_id.as_deref().map(normalize_message_id),
            msg.subject,
            msg.from_name,
            msg.from_address,
            msg.date,
            msg.seen as i64,
            msg.flagged as i64,
            msg.size,
        ],
    )
    .context("upserting message")?;
    Ok(())
}

/// Queues a move to `to_folder` and removes the message from its
/// current folder's local cache immediately — the same local-first
/// trade as `update_flags_pending`: from the GUI's perspective the
/// message is just gone from this list right away (no waiting on a
/// live IMAP `MOVE`), and `push_pending_moves` does the actual network
/// work later. Safe to let the row simply vanish rather than also
/// inserting it into the target folder's cache: the target folder's
/// own next regular sync will pick it up on its own, the same way any
/// other new-to-that-folder message would.
pub fn queue_move(conn: &Connection, account_id: &str, folder: &str, uid: u32, to_folder: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO pending_moves (account_id, folder, uid, to_folder) VALUES (?1,?2,?3,?4)
         ON CONFLICT(account_id, folder, uid) DO UPDATE SET to_folder = excluded.to_folder",
        params![account_id, folder, uid, to_folder],
    )
    .context("queuing pending move")?;
    conn.execute(
        "DELETE FROM messages WHERE account_id = ?1 AND folder = ?2 AND uid = ?3",
        params![account_id, folder, uid],
    )
    .context("removing moved message from local cache")?;
    Ok(())
}

/// Every queued-but-not-yet-pushed move for this account:
/// `(from_folder, uid, to_folder)`.
pub fn pending_moves(conn: &Connection, account_id: &str) -> Result<Vec<(String, u32, String)>> {
    let mut stmt = conn
        .prepare("SELECT folder, uid, to_folder FROM pending_moves WHERE account_id = ?1")
        .context("preparing pending-moves query")?;
    let rows = stmt
        .query_map(params![account_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?, row.get::<_, String>(2)?))
        })
        .context("querying pending moves")?;
    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading pending-move rows")
}

/// Clears queued moves once `push_pending_moves` has confirmed the
/// server actually has them — a UID set per `(from_folder, to_folder)`
/// pair, since that's how they get pushed (one batched `UID MOVE` per
/// pair) and cleared together.
pub fn clear_pending_moves(
    conn: &Connection,
    account_id: &str,
    from_folder: &str,
    uids: &[u32],
) -> Result<()> {
    for uid in uids {
        conn.execute(
            "DELETE FROM pending_moves WHERE account_id = ?1 AND folder = ?2 AND uid = ?3",
            params![account_id, from_folder, uid],
        )
        .context("clearing pending move")?;
    }
    Ok(())
}

/// Removes specific messages from the local cache outright — used when
/// a sync confirms they no longer exist in the folder on the server
/// (deleted/archived/spam-marked through Gmail's web UI, another
/// client, anything other than this app's own queued moves, which
/// already remove the local row themselves). Without this, a message
/// gone from the server just sits in the local cache forever, showing
/// up as a message that "isn't really there."
pub fn delete_messages(conn: &Connection, account_id: &str, folder: &str, uids: &[u32]) -> Result<()> {
    for uid in uids {
        conn.execute(
            "DELETE FROM messages WHERE account_id = ?1 AND folder = ?2 AND uid = ?3",
            params![account_id, folder, uid],
        )
        .context("deleting stale cached message")?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSummary {
    pub uid: u32,
    pub subject: Option<String>,
    pub from_name: Option<String>,
    pub from_address: Option<String>,
    pub date: Option<i64>,
    pub seen: bool,
    pub flagged: bool,
}

/// What identifies a message's row in `message_bodies`: its `Message-ID`
/// (the key), and the sender it was received from. A `Message-ID` is chosen
/// by the sender, so anyone who knows one can send mail reusing it; the
/// sender is stored with the cached body so a *different* sender's copy can
/// neither replace that body nor purge it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyKey {
    pub message_id: String,
    pub date: Option<i64>,
    pub from_address: Option<String>,
}

/// A message's `message_id`/`date`/sender by `(folder, uid)` — the lookup
/// every body-caching call site uses to get the canonical join key for
/// `message_bodies`, rather than trusting a freshly re-parsed
/// `Message-ID` header from the GUI's own MIME parse. Those two don't
/// necessarily agree on formatting (e.g. whether it's wrapped in angle
/// brackets), so anything that writes into `message_bodies` reads the
/// key back from here instead. Returns `None` if the message isn't
/// cached, or has no `Message-ID` header at all (rare, but then there's
/// no stable key to cache its body under).
pub fn message_id_for(conn: &Connection, account_id: &str, folder: &str, uid: u32) -> Result<Option<BodyKey>> {
    conn.query_row(
        "SELECT message_id, date, from_address FROM messages
         WHERE account_id = ?1 AND folder = ?2 AND uid = ?3 AND message_id IS NOT NULL",
        params![account_id, folder, uid],
        |row| {
            Ok(BodyKey {
                message_id: row.get(0)?,
                date: row.get(1)?,
                from_address: row.get(2)?,
            })
        },
    )
    .optional()
    .context("reading message_id for body cache")
}

/// Caches a message's extracted plain-text body for search, keyed by
/// `message_id` so it survives an ordinary move (which assigns a new
/// uid at the destination folder — see the `message_bodies` schema
/// comment). `exempt` is sticky: once a row is marked exempt (cached via
/// starring or via the user's own sent/reply/reply-all mail), a later
/// call with `exempt = false` (e.g. caching the same message again via
/// the ordinary open-to-read path) never downgrades it back to
/// evictable — there's no case where the user asked for that, and
/// erring toward "stays searchable longer" is the safer default.
/// The one canonical spelling of a `Message-ID` used as a join key:
/// without the surrounding angle brackets, trimmed. The index stores
/// whatever `mail_parser` returns (bare), while the id this app generates
/// for its own outgoing mail (`send::generate_message_id`) is the
/// RFC 5322 form *with* brackets — the same message under two spellings
/// never joins, so every write and delete into `message_bodies`, and every
/// index insert, goes through this.
pub fn normalize_message_id(id: &str) -> &str {
    let id = id.trim();
    id.strip_prefix('<').and_then(|rest| rest.strip_suffix('>')).unwrap_or(id)
}

pub fn cache_message_body(
    conn: &Connection,
    account_id: &str,
    message_id: &str,
    body: &str,
    date: Option<i64>,
    exempt: bool,
    sender: Option<&str>,
) -> Result<()> {
    let message_id = normalize_message_id(message_id);
    let sender = sender.map(str::trim).filter(|s| !s.is_empty());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    conn.execute(
        "INSERT INTO message_bodies (account_id, message_id, body, date, exempt, cached_at, from_address)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(account_id, message_id) DO UPDATE SET
            body = excluded.body,
            date = excluded.date,
            exempt = exempt OR excluded.exempt,
            cached_at = excluded.cached_at,
            from_address = COALESCE(message_bodies.from_address, excluded.from_address)
         WHERE message_bodies.from_address IS NULL OR message_bodies.from_address IS excluded.from_address",
        params![account_id, message_id, body, date, exempt as i64, now, sender],
    )
    .context("caching message body")?;
    Ok(())
}

/// Removes a message's cached body (if any) — used when a message is
/// trashed or moved to Junk. Only if it was cached for the same `sender`
/// (or from before senders were recorded): deleting someone else's mail
/// that merely reuses the same `Message-ID` must not erase yours. A no-op if nothing was cached for it,
/// which is the common case (most messages never get opened, starred,
/// or sent).
pub fn purge_message_body(
    conn: &Connection,
    account_id: &str,
    message_id: &str,
    sender: Option<&str>,
) -> Result<()> {
    let message_id = normalize_message_id(message_id);
    let sender = sender.map(str::trim).filter(|s| !s.is_empty());
    conn.execute(
        "DELETE FROM message_bodies WHERE account_id = ?1 AND message_id = ?2
            AND (from_address IS NULL OR from_address IS ?3)",
        params![account_id, message_id, sender],
    )
    .context("purging message body")?;
    Ok(())
}

/// Queues `(folder, uid)` for lazy background body-caching — written
/// when a message is starred, picked up later by the same background
/// loop that pushes flag/move changes (`push_pending_flags`'s sibling;
/// see `candor-daemon`'s `PENDING_PUSH_INTERVAL` loop), never fetched
/// synchronously from the `mark_flagged` D-Bus call itself.
pub fn queue_body_cache(conn: &Connection, account_id: &str, folder: &str, uid: u32) -> Result<()> {
    conn.execute(
        "INSERT INTO pending_body_cache (account_id, folder, uid) VALUES (?1, ?2, ?3)
         ON CONFLICT(account_id, folder, uid) DO NOTHING",
        params![account_id, folder, uid],
    )
    .context("queuing body cache")?;
    Ok(())
}

/// Every `(folder, uid)` still waiting for its body to be cached.
pub fn pending_body_cache(conn: &Connection, account_id: &str) -> Result<Vec<(String, u32)>> {
    let mut stmt = conn
        .prepare("SELECT folder, uid FROM pending_body_cache WHERE account_id = ?1")
        .context("preparing pending-body-cache query")?;
    let rows = stmt
        .query_map(params![account_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
        })
        .context("querying pending body cache")?;
    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading pending-body-cache rows")
}

/// Clears one queued body-cache entry, whether or not the fetch actually
/// succeeded in caching anything — a message that's since been deleted,
/// moved to Junk, or otherwise vanished before the background loop got
/// to it just drops out of the queue rather than being retried forever.
pub fn clear_pending_body_cache(conn: &Connection, account_id: &str, folder: &str, uid: u32) -> Result<()> {
    conn.execute(
        "DELETE FROM pending_body_cache WHERE account_id = ?1 AND folder = ?2 AND uid = ?3",
        params![account_id, folder, uid],
    )
    .context("clearing pending body cache")?;
    Ok(())
}

/// A `LIKE` pattern matching `query` as a literal substring: `\`, `%` and
/// `_` are escaped (every `LIKE` using it must say `ESCAPE '\'`), so a
/// search for `100%` finds "100%" instead of everything.
fn like_pattern(query: &str) -> String {
    let mut out = String::with_capacity(query.len() + 2);
    out.push('%');
    for c in query.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// Local full-text-ish search (plain `LIKE`, not FTS5 — revisit only if
/// this is ever actually slow) over subject/from/body. `folder = None`
/// searches every folder for the account; `Some(folder)` scopes to just
/// that one — the user-facing breadth toggle. Matches on body only for
/// messages that happen to have a cached one (most won't — see
/// `message_bodies`'s caching policy); subject/from matching never
/// depends on caching at all. Capped at `limit`, newest first, same
/// shape as `list_messages`.
pub fn search_messages(
    conn: &Connection,
    account_id: &str,
    folder: Option<&str>,
    query: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>> {
    let pattern = like_pattern(query);
    let sql = "SELECT m.uid, m.subject, m.from_name, m.from_address, m.date, m.seen, m.flagged
         FROM messages m
         LEFT JOIN message_bodies b ON b.account_id = m.account_id AND b.message_id = m.message_id
         WHERE m.account_id = ?1
             AND (?2 IS NULL OR m.folder = ?2)
             AND (m.snoozed_until IS NULL OR m.snoozed_until <= strftime('%s','now'))
             AND (m.subject LIKE ?3 ESCAPE '\\' OR m.from_name LIKE ?3 ESCAPE '\\'
                  OR m.from_address LIKE ?3 ESCAPE '\\' OR b.body LIKE ?3 ESCAPE '\\')
         ORDER BY m.date DESC LIMIT ?4";

    let mut stmt = conn.prepare(sql).context("preparing search query")?;
    let rows = stmt
        .query_map(params![account_id, folder, pattern, limit], |row| {
            Ok(MessageSummary {
                uid: row.get(0)?,
                subject: row.get(1)?,
                from_name: row.get(2)?,
                from_address: row.get(3)?,
                date: row.get(4)?,
                seen: row.get::<_, i64>(5)? != 0,
                flagged: row.get::<_, i64>(6)? != 0,
            })
        })
        .context("querying search results")?;

    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading search rows")
}

/// Applies the retention sweep: deletes non-exempt cached bodies older
/// than `max_age_days` (by the message's own `date`, but never later than when it was
/// cached — a sender-chosen future `Date:` can't make a body immortal), then, if `max_size_bytes` is
/// set and the non-exempt total is still over it, deletes the oldest
/// (by `date`) non-exempt rows one at a time until it isn't. Either cap
/// left as `None` is simply skipped. Exempt rows (starred, sent) are
/// never touched by either pass. Returns the number of rows evicted.
pub fn evict_expired_bodies(
    conn: &Connection,
    account_id: &str,
    max_age_days: Option<u32>,
    max_size_bytes: Option<u64>,
) -> Result<usize> {
    let mut evicted = 0usize;

    if let Some(days) = max_age_days {
        let cutoff_secs = days as i64 * 86_400;
        evicted += conn
            .execute(
                "DELETE FROM message_bodies
                 WHERE account_id = ?1 AND exempt = 0
                     AND MIN(COALESCE(date, cached_at), cached_at) < (strftime('%s','now') - ?2)",
                params![account_id, cutoff_secs],
            )
            .context("evicting aged-out bodies")?;
    }

    if let Some(cap) = max_size_bytes {
        // One pass, not a loop. Newest-first, keep rows while their running
        // total stays within the cap and delete the rest — so the body
        // sizes are summed once, not re-summed for every row evicted. The
        // old loop recomputed `SUM(LENGTH(body))` over the whole table on
        // each iteration, making a large over-cap cache take time quadratic
        // in the number of rows removed (measured: ~23 s to trim a 40 MB
        // cache, quadrupling with each doubling) — and it ran on a worker
        // thread every sweep.
        evicted += conn
            .execute(
                "DELETE FROM message_bodies
                 WHERE account_id = ?1 AND exempt = 0 AND message_id IN (
                     SELECT message_id FROM (
                         SELECT message_id,
                             SUM(LENGTH(body)) OVER (
                                 ORDER BY MIN(COALESCE(date, cached_at), cached_at) DESC, message_id DESC
                                 ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                             ) AS running
                         FROM message_bodies
                         WHERE account_id = ?1 AND exempt = 0
                     ) WHERE running > ?2
                 )",
                params![account_id, cap as i64],
            )
            .context("evicting cached bodies past the size cap")?;
    }

    Ok(evicted)
}

pub fn list_messages(
    conn: &Connection,
    account_id: &str,
    folder: &str,
    limit: u32,
) -> Result<Vec<MessageSummary>> {
    let mut stmt = conn
        .prepare(
            "SELECT uid, subject, from_name, from_address, date, seen, flagged
             FROM messages WHERE account_id = ?1 AND folder = ?2
                 AND (snoozed_until IS NULL OR snoozed_until <= strftime('%s','now'))
             ORDER BY date DESC LIMIT ?3",
        )
        .context("preparing message list query")?;

    let rows = stmt
        .query_map(params![account_id, folder, limit], |row| {
            Ok(MessageSummary {
                uid: row.get(0)?,
                subject: row.get(1)?,
                from_name: row.get(2)?,
                from_address: row.get(3)?,
                date: row.get(4)?,
                seen: row.get::<_, i64>(5)? != 0,
                flagged: row.get::<_, i64>(6)? != 0,
            })
        })
        .context("querying messages")?;

    rows.collect::<rusqlite::Result<Vec<_>>>()
        .context("reading message rows")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub address: String,
    pub name: Option<String>,
    pub times_seen: u32,
}

/// Records that `address` was seen (sent to, explicitly added from the
/// reading pane, or imported from a CSV) — every contact-writing path
/// in this app goes through this one function. `source` is kept purely
/// as metadata (`'sent'`/`'manual'`/`'csv'`) and never affects ranking
/// or eviction: unlike the mark-read-vs-starred distinction in
/// `message_bodies`, there's no noisy-source problem left to solve
/// here, since the one noisy path (auto-harvesting Reply/Reply-All
/// recipients) was deliberately never built: replying to someone
/// doesn't mean you want them suggested forever, and every mailing
/// list or automated sender you've ever answered would end up in
/// contacts otherwise. `name` only overwrites the stored name when a
/// non-empty one is given, so a
/// later call that doesn't know the name (e.g. CSV rows with no name
/// column) never blanks out one already on file.
pub fn upsert_contact(
    conn: &Connection,
    account_id: &str,
    address: &str,
    name: Option<&str>,
    source: &str,
    seen_at: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO contacts (account_id, address, name, source, times_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, 1, ?5)
         ON CONFLICT(account_id, address) DO UPDATE SET
            name = COALESCE(NULLIF(excluded.name, ''), name),
            times_seen = times_seen + 1,
            last_seen = MAX(COALESCE(last_seen, 0), excluded.last_seen)",
        params![account_id, address, name, source, seen_at],
    )
    .context("upserting contact")?;
    Ok(())
}

/// Autocomplete lookup — matches `query` against either the address or
/// the name, ranked by how often/recently that contact's been seen
/// (regardless of which path put them there). Empty `query` returns
/// the account's most-contacted people, which is also a reasonable
/// thing to show the moment the To field gets focus, before any
/// typing.
pub fn search_contacts(conn: &Connection, account_id: &str, query: &str, limit: u32) -> Result<Vec<Contact>> {
    let pattern = like_pattern(query);
    let mut stmt = conn
        .prepare(
            "SELECT address, name, times_seen FROM contacts
             WHERE account_id = ?1 AND (?2 = '' OR address LIKE ?3 ESCAPE '\\' OR name LIKE ?3 ESCAPE '\\')
             ORDER BY times_seen DESC, last_seen DESC LIMIT ?4",
        )
        .context("preparing contact search query")?;
    let rows = stmt
        .query_map(params![account_id, query, pattern, limit], |row| {
            Ok(Contact {
                address: row.get(0)?,
                name: row.get(1)?,
                times_seen: row.get::<_, i64>(2)? as u32,
            })
        })
        .context("querying contacts")?;
    rows.collect::<rusqlite::Result<Vec<_>>>().context("reading contact rows")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "acct1";

    fn msg(uid: u32, subject: &str, date: i64) -> NewMessage {
        NewMessage {
            uid,
            message_id: Some(format!("<{uid}@example.com>")),
            subject: Some(subject.to_string()),
            from_name: Some("Someone".to_string()),
            from_address: Some("someone@example.com".to_string()),
            date: Some(date),
            seen: false,
            flagged: false,
            size: Some(100),
        }
    }

    #[test]
    fn folder_state_round_trips() {
        let conn = test_conn();
        assert!(folder_state(&conn, ACCOUNT, "INBOX").unwrap().is_none());

        set_folder_state(
            &conn,
            ACCOUNT,
            "INBOX",
            FolderState { uid_validity: Some(1), last_uid: 42, special_use: Some("\\Inbox".to_string()) },
        )
        .unwrap();
        let state = folder_state(&conn, ACCOUNT, "INBOX").unwrap().unwrap();
        assert_eq!(state.uid_validity, Some(1));
        assert_eq!(state.last_uid, 42);
        assert_eq!(state.special_use.as_deref(), Some("\\Inbox"));

        // Re-saving updates in place rather than erroring on the
        // existing primary key.
        set_folder_state(
            &conn,
            ACCOUNT,
            "INBOX",
            FolderState { uid_validity: Some(1), last_uid: 50, special_use: None },
        )
        .unwrap();
        assert_eq!(folder_state(&conn, ACCOUNT, "INBOX").unwrap().unwrap().last_uid, 50);
    }

    #[test]
    fn backfill_lookups_report_missing_queued_and_oldest_uids() {
        let conn = test_conn();
        assert_eq!(oldest_uid(&conn, ACCOUNT, "INBOX").unwrap(), None);
        for uid in [500, 120, 900] {
            upsert_message(&conn, ACCOUNT, "INBOX", &msg(uid, "s", 100)).unwrap();
        }
        upsert_message(&conn, ACCOUNT, "Other", &msg(7, "s", 100)).unwrap();
        upsert_message(&conn, "acct2", "INBOX", &msg(3, "s", 100)).unwrap();
        assert_eq!(oldest_uid(&conn, ACCOUNT, "INBOX").unwrap(), Some(120), "scoped to account+folder");

        let missing = uids_not_cached(&conn, ACCOUNT, "INBOX", &[3, 7, 120, 500, 501]).unwrap();
        assert_eq!(missing, [3, 7, 501].into_iter().collect());

        queue_move(&conn, ACCOUNT, "INBOX", 500, "Archive").unwrap();
        queue_move(&conn, ACCOUNT, "Other", 7, "Archive").unwrap();
        assert_eq!(pending_move_uids(&conn, ACCOUNT, "INBOX").unwrap(), [500].into_iter().collect());
        assert!(uids_not_cached(&conn, ACCOUNT, "INBOX", &[500]).unwrap().contains(&500), "queue_move drops the row");
    }

    #[test]
    fn upsert_message_inserts_then_updates() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "Hello", 1000)).unwrap();

        let messages = list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].subject.as_deref(), Some("Hello"));
        assert!(!messages[0].seen);

        // A second upsert for the same (account, folder, uid) updates
        // the existing row rather than inserting a duplicate.
        let mut updated = msg(1, "Hello (edited)", 1000);
        updated.seen = true;
        upsert_message(&conn, ACCOUNT, "INBOX", &updated).unwrap();

        let messages = list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].subject.as_deref(), Some("Hello (edited)"));
        assert!(messages[0].seen);
    }

    #[test]
    fn list_messages_orders_newest_first_and_respects_limit() {
        let conn = test_conn();
        for (uid, date) in [(1, 100), (2, 300), (3, 200)] {
            upsert_message(&conn, ACCOUNT, "INBOX", &msg(uid, "s", date)).unwrap();
        }

        let messages = list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap();
        assert_eq!(messages.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![2, 3, 1]);

        let limited = list_messages(&conn, ACCOUNT, "INBOX", 2).unwrap();
        assert_eq!(limited.len(), 2);
    }

    #[test]
    fn update_flags_pending_never_clobbered_by_a_plain_flag_refresh() {
        // This is the core local-first-instant guarantee: a server-side
        // flag refresh (`update_flags`) must never silently revert a
        // locally-queued, not-yet-pushed change (`update_flags_pending`)
        // back to the stale pre-change state.
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();

        update_flags_pending(&conn, ACCOUNT, "INBOX", 1, true, true).unwrap();
        assert_eq!(get_flags(&conn, ACCOUNT, "INBOX", 1).unwrap(), Some((true, true)));

        // A sync's flag-refresh pass reports the server still thinks
        // it's unseen/unflagged — this must be ignored while the local
        // change is still pending.
        update_flags(&conn, ACCOUNT, "INBOX", 1, false, false).unwrap();
        assert_eq!(
            get_flags(&conn, ACCOUNT, "INBOX", 1).unwrap(),
            Some((true, true)),
            "a plain flag refresh must not clobber a pending local change"
        );

        // Once pushed and cleared, a refresh is free to apply again.
        clear_pending_push(&conn, ACCOUNT, "INBOX", &[1]).unwrap();
        update_flags(&conn, ACCOUNT, "INBOX", 1, false, false).unwrap();
        assert_eq!(get_flags(&conn, ACCOUNT, "INBOX", 1).unwrap(), Some((false, false)));
    }

    #[test]
    fn pending_pushes_tracks_and_clears() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();
        assert!(pending_pushes(&conn, ACCOUNT).unwrap().is_empty());

        update_flags_pending(&conn, ACCOUNT, "INBOX", 1, true, false).unwrap();
        let pending = pending_pushes(&conn, ACCOUNT).unwrap();
        assert_eq!(pending, vec![("INBOX".to_string(), 1, true, false)]);

        clear_pending_push(&conn, ACCOUNT, "INBOX", &[1]).unwrap();
        assert!(pending_pushes(&conn, ACCOUNT).unwrap().is_empty());
    }

    #[test]
    fn queue_move_removes_row_immediately_and_tracks_pending() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();

        queue_move(&conn, ACCOUNT, "INBOX", 1, "Archive").unwrap();

        // Local-first: the row vanishes from its source folder right
        // away, before any network push has happened.
        assert!(list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap().is_empty());
        assert_eq!(
            pending_moves(&conn, ACCOUNT).unwrap(),
            vec![("INBOX".to_string(), 1, "Archive".to_string())]
        );

        clear_pending_moves(&conn, ACCOUNT, "INBOX", &[1]).unwrap();
        assert!(pending_moves(&conn, ACCOUNT).unwrap().is_empty());
    }

    #[test]
    fn delete_messages_removes_stale_rows() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(2, "s", 100)).unwrap();

        delete_messages(&conn, ACCOUNT, "INBOX", &[1]).unwrap();

        let remaining = list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap();
        assert_eq!(remaining.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![2]);
    }


    fn folder(name: &str, special_use: Option<&str>) -> FolderInfo {
        FolderInfo { name: name.to_string(), special_use: special_use.map(str::to_string), unread: 0 }
    }

    /// Guards the move-queue jam: the GUI used to pass the literal token
    /// `\Trash` as a destination, which got queued verbatim and then
    /// failed against the server forever (`UID MOVE ... "\Trash"`),
    /// taking every later move down with it.
    #[test]
    fn move_target_resolves_a_special_use_token_to_the_real_folder() {
        let folders = vec![folder("INBOX", None), folder("[Gmail]/Trash", Some("\\Trash")), folder("Deleted", None)];
        let target = resolve_move_target(&folders, "\\Trash").unwrap();
        assert_eq!(target, MoveTarget { name: "[Gmail]/Trash".to_string(), leaves_mailbox: true });
    }

    #[test]
    fn move_target_token_matching_is_case_insensitive_and_unknown_tokens_fail() {
        let folders = vec![folder("Trash", Some("\\trash"))];
        assert_eq!(resolve_move_target(&folders, "\\Trash").unwrap().name, "Trash");
        assert!(resolve_move_target(&folders, "\\Junk").is_none(), "no folder carries that tag");
    }

    /// Gmail tags nothing `\Archive`; "All Mail" (`\All`) is its
    /// equivalent, same fallback the GUI applies for archive actions.
    #[test]
    fn move_target_archive_falls_back_to_all_mail() {
        let folders = vec![folder("[Gmail]/All Mail", Some("\\All"))];
        let target = resolve_move_target(&folders, "\\Archive").unwrap();
        assert_eq!(target, MoveTarget { name: "[Gmail]/All Mail".to_string(), leaves_mailbox: false });
    }

    /// Guards the purge bug: whether a message is "leaving the mailbox"
    /// must come from the destination folder's SPECIAL-USE tag, not from
    /// string-matching the argument — real deletes pass the *resolved*
    /// name (`[Gmail]/Trash`, `Trash`...), which never equals `\Trash`.
    #[test]
    fn move_to_a_real_trash_or_junk_folder_name_leaves_the_mailbox() {
        let folders = vec![
            folder("Archive", Some("\\Archive")),
            folder("Bin", Some("\\Trash")),
            folder("Spam", Some("\\Junk")),
            folder("Receipts", None),
        ];
        assert!(resolve_move_target(&folders, "Bin").unwrap().leaves_mailbox);
        assert!(resolve_move_target(&folders, "Spam").unwrap().leaves_mailbox);
        assert!(!resolve_move_target(&folders, "Archive").unwrap().leaves_mailbox);
        assert!(!resolve_move_target(&folders, "Receipts").unwrap().leaves_mailbox);
    }

    #[test]
    fn move_to_an_unknown_real_folder_name_is_refused() {
        let folders = vec![folder("INBOX", None)];
        assert!(resolve_move_target(&folders, "NoSuchFolder").is_none());
    }


    /// Guards the sent-mail search bug: a sent message's body was cached
    /// under the bracketed id this app generated (`<n.pid@domain>`), but
    /// the same message syncs back into the index under the bare id the
    /// parser returns, so the join in `search_messages` never matched and
    /// "sent mail is permanently searchable" was false.
    #[test]
    fn sent_body_cached_with_brackets_is_found_once_the_message_syncs_back() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<123.456@example.com>", "mentions zanzibar somewhere", Some(100), true, None)
            .unwrap();

        let mut sent = msg(7, "Re: nothing about it in the subject", 100);
        sent.message_id = Some("123.456@example.com".to_string());
        upsert_message(&conn, ACCOUNT, "Sent", &sent).unwrap();

        let found = search_messages(&conn, ACCOUNT, None, "zanzibar", 10).unwrap();
        assert_eq!(found.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![7]);
    }

    #[test]
    fn purging_by_either_spelling_removes_the_cached_body() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<a@example.com>", "x", Some(1), false, None).unwrap();
        purge_message_body(&conn, ACCOUNT, "a@example.com", None).unwrap();
        assert!(!body_exists(&conn, "a@example.com"));

        cache_message_body(&conn, ACCOUNT, "b@example.com", "x", Some(1), false, None).unwrap();
        purge_message_body(&conn, ACCOUNT, "<b@example.com>", None).unwrap();
        assert!(!body_exists(&conn, "b@example.com"));
    }

    #[test]
    fn message_id_normalization_strips_one_pair_of_brackets_and_whitespace() {
        assert_eq!(normalize_message_id("<a@b>"), "a@b");
        assert_eq!(normalize_message_id("  <a@b> \n"), "a@b");
        assert_eq!(normalize_message_id("a@b"), "a@b");
        assert_eq!(normalize_message_id("<a@b"), "<a@b", "unbalanced is left alone");
        assert_eq!(normalize_message_id("<<a@b>>"), "<a@b>", "only one pair is stripped");
    }

    /// Rows cached under the bracketed spelling before this was fixed
    /// are unreachable by search; opening the database repairs them.
    #[test]
    fn existing_bracketed_rows_are_repaired_by_the_schema_migration() {
        let conn = test_conn();
        conn.execute(
            "INSERT INTO message_bodies (account_id, message_id, body, date, exempt, cached_at)
             VALUES (?1, '<legacy@example.com>', 'old sent mail', 1, 1, 1)",
            params![ACCOUNT],
        )
        .unwrap();
        // Simulate a database from before this migration existed: the
        // migration is version-gated (see `migrations_do_not_re_run_…`), so
        // reset the stamp to make `apply_schema` run it, as it would on the
        // first open of an old on-disk database.
        conn.pragma_update(None, "user_version", 0).unwrap();
        apply_schema(&conn).unwrap();
        assert!(body_exists(&conn, "legacy@example.com"));
        // Raw query, not `body_exists`: that helper normalizes its
        // argument, so it can't see a bracketed row at all.
        let bracketed: i64 = conn
            .query_row("SELECT COUNT(*) FROM message_bodies WHERE message_id LIKE '<%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(bracketed, 0, "a bracketed row survived the migration");
    }


    fn scratch_db(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "candor_ro_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("candor.db")
    }

    /// Guards the architecture claim at its root: the GUI's connection
    /// must be *unable* to write, not merely trusted not to. (The old
    /// check was a text scan of GUI source, which `use ...::{update_flags}`
    /// or an alias walks straight past, and which allowlisted `open` — a
    /// read-write connection.)
    #[test]
    fn a_read_only_connection_can_read_but_never_write() {
        let path = scratch_db("rw");
        {
            let conn = Connection::open(&path).unwrap();
            apply_schema(&conn).unwrap();
            upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "hello", 100)).unwrap();
        }

        let ro = open_read_only_at(&path).unwrap();
        assert_eq!(list_messages(&ro, ACCOUNT, "INBOX", 10).unwrap().len(), 1, "reads must still work");

        assert!(update_flags_pending(&ro, ACCOUNT, "INBOX", 1, true, false).is_err());
        assert!(queue_move(&ro, ACCOUNT, "INBOX", 1, "Trash").is_err());
        assert!(ro.execute("DELETE FROM messages", []).is_err());
        assert!(ro.execute("CREATE TABLE sneaky (x)", []).is_err());
        assert_eq!(list_messages(&ro, ACCOUNT, "INBOX", 10).unwrap().len(), 1, "nothing was changed");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn opening_read_only_never_creates_a_missing_database() {
        let path = scratch_db("missing");
        assert!(open_read_only_at(&path).is_err());
        assert!(!path.exists(), "a read-only open must not create the file");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }


    /// One row for `account` in every table that has an `account_id`.
    fn populate_every_table(conn: &Connection, account: &str) {
        upsert_message(conn, account, "INBOX", &msg(1, "s", 100)).unwrap();
        set_folder_state(conn, account, "INBOX", FolderState { uid_validity: Some(1), last_uid: 1, special_use: None })
            .unwrap();
        queue_move(conn, account, "INBOX", 2, "Trash").unwrap();
        queue_body_cache(conn, account, "INBOX", 3).unwrap();
        cache_message_body(conn, account, "m@example.com", "body", Some(1), true, None).unwrap();
        upsert_contact(conn, account, "c@example.com", Some("C"), "manual", 1).unwrap();
    }

    fn rows_for(conn: &Connection, account: &str) -> i64 {
        account_tables(conn)
            .unwrap()
            .iter()
            .map(|t| {
                conn.query_row(&format!("SELECT COUNT(*) FROM \"{t}\" WHERE account_id = ?1"), params![account], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
            })
            .sum()
    }

    /// Guards the data-outlives-the-account bug. Counts rows in *every*
    /// table found by schema (not a list this test shares with the code),
    /// so adding a table later without it being purged fails here.
    #[test]
    fn purging_an_account_removes_everything_of_it_and_nothing_of_others() {
        let conn = test_conn();
        populate_every_table(&conn, "gone");
        populate_every_table(&conn, "kept");
        let before = rows_for(&conn, "kept");
        assert!(rows_for(&conn, "gone") >= 6, "test setup should touch every table");
        assert_eq!(account_tables(&conn).unwrap().len(), 6, "a new per-account table needs a row in populate_every_table");

        let removed = purge_account(&conn, "gone").unwrap();

        assert!(removed >= 6);
        assert_eq!(rows_for(&conn, "gone"), 0, "rows survived the purge");
        assert_eq!(rows_for(&conn, "kept"), before, "another account's data was touched");
    }

    #[test]
    fn the_startup_sweep_removes_only_accounts_that_are_no_longer_configured() {
        let conn = test_conn();
        for a in ["old_removed", "also_gone", "kept"] {
            populate_every_table(&conn, a);
        }
        let before = rows_for(&conn, "kept");

        purge_accounts_not_in(&conn, &["kept".to_string()]).unwrap();

        assert_eq!(rows_for(&conn, "old_removed"), 0);
        assert_eq!(rows_for(&conn, "also_gone"), 0);
        assert_eq!(rows_for(&conn, "kept"), before);
    }


    /// Guards the wrong-message hazard: a UIDVALIDITY reset wipes a
    /// folder's index because every cached UID stopped meaning anything —
    /// but queued moves and body-cache jobs are *also* keyed by those
    /// UIDs, and used to survive the wipe. The next push would then move
    /// (to Trash, say) whichever unrelated messages now hold those numbers.
    #[test]
    fn resetting_a_folder_also_drops_work_queued_against_its_old_uids() {
        let conn = test_conn();
        for folder in ["INBOX", "Other"] {
            upsert_message(&conn, ACCOUNT, folder, &msg(1, "s", 100)).unwrap();
            queue_move(&conn, ACCOUNT, folder, 5, "Trash").unwrap();
            queue_body_cache(&conn, ACCOUNT, folder, 6).unwrap();
        }

        clear_folder(&conn, ACCOUNT, "INBOX").unwrap();

        let moves = pending_moves(&conn, ACCOUNT).unwrap();
        assert_eq!(moves.iter().map(|(f, ..)| f.as_str()).collect::<Vec<_>>(), vec!["Other"], "{moves:?}");
        let cache_jobs = pending_body_cache(&conn, ACCOUNT).unwrap();
        assert_eq!(cache_jobs, vec![("Other".to_string(), 6)]);
        assert_eq!(list_messages(&conn, ACCOUNT, "Other", 10).unwrap().len(), 1, "another folder was touched");
    }

    /// The one-time migrations are stamped with `PRAGMA user_version`
    /// and must not re-run once a database is current — otherwise the
    /// whole-table body-id repair scans `message_bodies` on every open, and
    /// the daemon opens the database constantly.
    #[test]
    fn migrations_do_not_re_run_on_an_already_current_database() {
        let conn = test_conn(); // applies the schema once; version now current
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION, "the first open should stamp the schema version");

        // A row the body-id repair *would* rewrite (angle brackets). Since
        // the migration is version-gated, a subsequent `apply_schema` must
        // leave it untouched — if it repaired it, the scan is still running
        // on every open.
        conn.execute(
            "INSERT INTO message_bodies (account_id, message_id, body, cached_at)
             VALUES ('acct', '<brackets@x>', 'body', 0)",
            [],
        )
        .unwrap();

        apply_schema(&conn).unwrap();

        let unchanged: String = conn
            .query_row("SELECT message_id FROM message_bodies WHERE account_id = 'acct'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(unchanged, "<brackets@x>", "a current-version open must not re-run the body-id repair");
    }

    /// A folder the server no longer lists is forgotten entirely — its
    /// messages, queued work *and* its `folder_state` row — so it stops
    /// appearing in `list_folders` (and thus as a move target / search
    /// scope). `clear_folder` alone left the `folder_state` row behind.
    #[test]
    fn forgetting_a_folder_removes_its_state_row_too() {
        let conn = test_conn();
        for folder in ["INBOX", "Old Project"] {
            set_folder_state(
                &conn,
                ACCOUNT,
                folder,
                FolderState { uid_validity: Some(1), last_uid: 1, special_use: None },
            )
            .unwrap();
            upsert_message(&conn, ACCOUNT, folder, &msg(1, "s", 100)).unwrap();
            queue_move(&conn, ACCOUNT, folder, 5, "Trash").unwrap();
        }
        assert_eq!(list_folders(&conn, ACCOUNT).unwrap().len(), 2);

        forget_folder(&conn, ACCOUNT, "Old Project").unwrap();

        let names: Vec<String> = list_folders(&conn, ACCOUNT).unwrap().into_iter().map(|f| f.name).collect();
        assert_eq!(names, vec!["INBOX".to_string()], "the dropped folder still shows up");
        assert!(folder_state(&conn, ACCOUNT, "Old Project").unwrap().is_none());
        assert!(pending_moves(&conn, ACCOUNT).unwrap().iter().all(|(f, ..)| f == "INBOX"));
        // The folder that still exists is untouched.
        assert_eq!(list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap().len(), 1);
    }

    #[test]
    fn snoozed_messages_are_hidden_until_due() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();

        let far_future = 4_102_444_800; // year 2100 — never due in this test
        snooze_message(&conn, ACCOUNT, "INBOX", 1, far_future).unwrap();

        assert!(list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap().is_empty());
        let snoozed = list_snoozed(&conn, ACCOUNT).unwrap();
        assert_eq!(snoozed.len(), 1);
        assert_eq!(snoozed[0].wake_at, far_future);

        unsnooze_message(&conn, ACCOUNT, "INBOX", 1).unwrap();
        assert_eq!(list_messages(&conn, ACCOUNT, "INBOX", 10).unwrap().len(), 1);
        assert!(list_snoozed(&conn, ACCOUNT).unwrap().is_empty());
    }

    #[test]
    fn wake_due_snoozes_only_wakes_the_past() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "due", 100)).unwrap();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(2, "not due", 100)).unwrap();

        snooze_message(&conn, ACCOUNT, "INBOX", 1, 1).unwrap(); // long past
        snooze_message(&conn, ACCOUNT, "INBOX", 2, 4_102_444_800).unwrap(); // year 2100

        let woken = wake_due_snoozes(&conn, ACCOUNT).unwrap();
        assert_eq!(woken, 1);

        let snoozed = list_snoozed(&conn, ACCOUNT).unwrap();
        assert_eq!(snoozed.len(), 1);
        assert_eq!(snoozed[0].uid, 2);
    }

    /// A server search that re-upserts a hit must not overwrite a
    /// local flag change that hasn't been pushed yet, or the push sends
    /// the server's old state back and the user's change is lost.
    #[test]
    fn upsert_never_clobbers_a_pending_local_flag_change() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();
        update_flags_pending(&conn, ACCOUNT, "INBOX", 1, true, true).unwrap();

        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap(); // server says unseen/unflagged
        assert_eq!(get_flags(&conn, ACCOUNT, "INBOX", 1).unwrap(), Some((true, true)));
        assert_eq!(pending_pushes(&conn, ACCOUNT).unwrap(), vec![("INBOX".to_string(), 1, true, true)]);

        // Once pushed, the server's state applies again.
        clear_pending_push(&conn, ACCOUNT, "INBOX", &[1]).unwrap();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();
        assert_eq!(get_flags(&conn, ACCOUNT, "INBOX", 1).unwrap(), Some((false, false)));
    }

    /// A woken snooze is unread locally, which the next flag refresh
    /// would revert to the server's \Seen unless the change is queued.
    #[test]
    fn a_woken_snooze_queues_its_unread_state_for_pushing() {
        let conn = test_conn();
        let mut m = msg(1, "was read", 100);
        m.seen = true;
        upsert_message(&conn, ACCOUNT, "INBOX", &m).unwrap();
        snooze_message(&conn, ACCOUNT, "INBOX", 1, 1).unwrap();

        assert_eq!(wake_due_snoozes(&conn, ACCOUNT).unwrap(), 1);
        assert_eq!(get_flags(&conn, ACCOUNT, "INBOX", 1).unwrap(), Some((false, false)));
        assert_eq!(pending_pushes(&conn, ACCOUNT).unwrap().len(), 1, "unread must be queued for the server");

        update_flags(&conn, ACCOUNT, "INBOX", 1, true, false).unwrap(); // refresh with the server's old \Seen
        assert_eq!(get_flags(&conn, ACCOUNT, "INBOX", 1).unwrap(), Some((false, false)));
    }

    /// An already-unread message needs no push when it wakes.
    #[test]
    fn waking_an_unread_snooze_queues_nothing() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "unread", 100)).unwrap();
        snooze_message(&conn, ACCOUNT, "INBOX", 1, 1).unwrap();
        wake_due_snoozes(&conn, ACCOUNT).unwrap();
        assert!(pending_pushes(&conn, ACCOUNT).unwrap().is_empty());
    }

    /// The flag-refresh / gone-detection window must not be choosable by
    /// senders. Messages dated far in the future must not crowd out real ones.
    #[test]
    fn recent_uids_ignores_the_sender_controlled_date() {
        let conn = test_conn();
        for uid in 1..=5 {
            upsert_message(&conn, ACCOUNT, "INBOX", &msg(uid, "real", 1000 + uid as i64)).unwrap();
        }
        for uid in 6..=8 {
            upsert_message(&conn, ACCOUNT, "INBOX", &msg(uid, "forged", 4_102_444_800)).unwrap();
        }
        // Newest by arrival (uid) wins, whatever the Date header claims.
        assert_eq!(recent_uids(&conn, ACCOUNT, "INBOX", 3).unwrap(), vec![8, 7, 6]);
        // The point: with a window of 5 the real messages 4 and 5 are still
        // in range of later arrivals, not displaced by header dates.
        let mut window = recent_uids(&conn, ACCOUNT, "INBOX", 5).unwrap();
        window.sort();
        assert_eq!(window, vec![4, 5, 6, 7, 8]);
    }

    /// Age-based eviction must not be defeated by a future `Date:`.
    #[test]
    fn a_future_dated_body_is_still_evicted_by_age() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<forged@x>", "body", Some(4_102_444_800), false, None).unwrap();
        conn.execute("UPDATE message_bodies SET cached_at = cached_at - 200 * 86400", []).unwrap();
        assert_eq!(evict_expired_bodies(&conn, ACCOUNT, Some(90), None).unwrap(), 1);
    }

    /// An undated body is evictable by age too, from when it was cached.
    #[test]
    fn an_undated_body_is_evicted_by_age_of_caching() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<nodate@x>", "body", None, false, None).unwrap();
        conn.execute("UPDATE message_bodies SET cached_at = cached_at - 200 * 86400", []).unwrap();
        assert_eq!(evict_expired_bodies(&conn, ACCOUNT, Some(90), None).unwrap(), 1);
    }

    /// `%` and `_` in a search are literal characters, not wildcards.
    #[test]
    fn search_treats_percent_and_underscore_literally() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "100% off", 100)).unwrap();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(2, "100 percent", 100)).unwrap();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(3, "a_b", 100)).unwrap();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(4, "aXb", 100)).unwrap();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(5, r"back\slash", 100)).unwrap();

        let uids = |q: &str| {
            let mut v: Vec<u32> =
                search_messages(&conn, ACCOUNT, None, q, 50).unwrap().iter().map(|m| m.uid).collect();
            v.sort();
            v
        };
        assert_eq!(uids("%"), vec![1], "a bare % must not match everything");
        assert_eq!(uids("a_b"), vec![3], "_ must not match any single character");
        assert_eq!(uids(r"\"), vec![5], "a backslash is literal");
    }

    #[test]
    fn contact_search_treats_wildcards_literally() {
        let conn = test_conn();
        conn.execute(
            "INSERT INTO contacts (account_id, address, name, source, times_seen, last_seen) VALUES
             (?1,'a_b@x.com','n','test',1,1), (?1,'aXb@x.com','n','test',1,1)",
            params![ACCOUNT],
        )
        .unwrap();
        let found = search_contacts(&conn, ACCOUNT, "a_b", 10).unwrap();
        assert_eq!(found.iter().map(|c| c.address.as_str()).collect::<Vec<_>>(), vec!["a_b@x.com"]);
    }

    fn body_of(conn: &Connection, id: &str) -> Option<String> {
        conn.query_row("SELECT body FROM message_bodies WHERE message_id = ?1", params![id], |r| r.get(0)).optional().unwrap()
    }

    /// A message from someone else that reuses a known Message-ID must
    /// not replace the cached text of the real one.
    #[test]
    fn another_senders_reused_message_id_cannot_overwrite_a_cached_body() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<t@x>", "the real text", Some(1), true, Some("alice@example.com")).unwrap();
        cache_message_body(&conn, ACCOUNT, "<t@x>", "attacker text", Some(1), false, Some("mallory@evil.example")).unwrap();
        assert_eq!(body_of(&conn, "t@x").as_deref(), Some("the real text"));

        // The same sender (any case) may refresh it.
        cache_message_body(&conn, ACCOUNT, "<t@x>", "edited", Some(1), false, Some("ALICE@example.com")).unwrap();
        assert_eq!(body_of(&conn, "t@x").as_deref(), Some("edited"));
    }

    /// Deleting the impostor's copy must not purge yours.
    #[test]
    fn purging_by_a_different_sender_leaves_the_cached_body() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<t@x>", "mine", Some(1), true, Some("alice@example.com")).unwrap();
        purge_message_body(&conn, ACCOUNT, "<t@x>", Some("mallory@evil.example")).unwrap();
        assert!(body_exists(&conn, "t@x"), "someone else's delete erased a starred body");
        purge_message_body(&conn, ACCOUNT, "<t@x>", None).unwrap();
        assert!(body_exists(&conn, "t@x"), "an unknown sender must not match a known one");
        purge_message_body(&conn, ACCOUNT, "<t@x>", Some("Alice@Example.com")).unwrap();
        assert!(!body_exists(&conn, "t@x"));
    }

    /// Rows cached before senders were recorded keep working: they can be
    /// refreshed and purged, and they adopt the sender they are next cached for.
    #[test]
    fn bodies_cached_before_senders_were_recorded_still_work() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<old@x>", "legacy", Some(1), false, None).unwrap();
        cache_message_body(&conn, ACCOUNT, "<old@x>", "refreshed", Some(1), false, Some("a@x.com")).unwrap();
        assert_eq!(body_of(&conn, "old@x").as_deref(), Some("refreshed"));
        cache_message_body(&conn, ACCOUNT, "<old@x>", "other", Some(1), false, Some("b@x.com")).unwrap();
        assert_eq!(body_of(&conn, "old@x").as_deref(), Some("refreshed"), "adopted sender must now be enforced");

        cache_message_body(&conn, ACCOUNT, "<old2@x>", "legacy", Some(1), false, None).unwrap();
        purge_message_body(&conn, ACCOUNT, "<old2@x>", Some("anyone@x.com")).unwrap();
        assert!(!body_exists(&conn, "old2@x"));
    }

    #[test]
    fn the_index_reports_the_sender_alongside_the_message_id() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "s", 100)).unwrap();
        let key = message_id_for(&conn, ACCOUNT, "INBOX", 1).unwrap().unwrap();
        assert_eq!(key.from_address.as_deref(), Some("someone@example.com"));
        assert_eq!(key.message_id, "1@example.com");
    }

    #[test]
    fn message_body_cache_upsert_is_sticky_exempt() {
        let conn = test_conn();
        cache_message_body(&conn, ACCOUNT, "<a@example.com>", "first body", Some(100), false, None).unwrap();
        cache_message_body(&conn, ACCOUNT, "<a@example.com>", "starred now", Some(100), true, None).unwrap();

        // A later non-exempt write (e.g. simply re-opening the message)
        // must never downgrade a row that's already exempt — see
        // `cache_message_body`'s doc comment.
        cache_message_body(&conn, ACCOUNT, "<a@example.com>", "re-opened", Some(100), false, None).unwrap();
        assert!(
            is_exempt(&conn, "<a@example.com>"),
            "a later non-exempt write must not clear an already-exempt row"
        );

        // Confirmed behaviorally too: a same-day age cap would evict
        // every non-exempt cached body, but this one survives.
        let evicted = evict_expired_bodies(&conn, ACCOUNT, Some(0), None).unwrap();
        assert_eq!(evicted, 0);
        assert!(body_exists(&conn, "<a@example.com>"));
    }

    fn is_exempt(conn: &Connection, message_id: &str) -> bool {
        conn.query_row(
            "SELECT exempt FROM message_bodies WHERE account_id = ?1 AND message_id = ?2",
            params![ACCOUNT, normalize_message_id(message_id)],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
            != 0
    }

    #[test]
    fn search_messages_matches_subject_from_and_cached_body() {
        let conn = test_conn();
        upsert_message(&conn, ACCOUNT, "INBOX", &msg(1, "Quarterly report", 100)).unwrap();
        upsert_message(&conn, ACCOUNT, "Archive", &msg(2, "Totally unrelated", 200)).unwrap();
        cache_message_body(&conn, ACCOUNT, "<2@example.com>", "mentions rollover somewhere", Some(200), false, None)
            .unwrap();

        // Subject match, no body cached for it.
        let by_subject = search_messages(&conn, ACCOUNT, None, "quarterly", 10).unwrap();
        assert_eq!(by_subject.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![1]);

        // Body-only match, via the message_bodies join.
        let by_body = search_messages(&conn, ACCOUNT, None, "rollover", 10).unwrap();
        assert_eq!(by_body.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![2]);

        // Folder-scoped search excludes a match in a different folder.
        let scoped = search_messages(&conn, ACCOUNT, Some("INBOX"), "rollover", 10).unwrap();
        assert!(scoped.is_empty());
    }

    #[test]
    fn evict_expired_bodies_respects_age_and_size_caps() {
        let conn = test_conn();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        cache_message_body(&conn, ACCOUNT, "<old@example.com>", "old", Some(now - 100 * 86_400), false, None).unwrap();
        cache_message_body(&conn, ACCOUNT, "<new@example.com>", "new", Some(now), false, None).unwrap();

        let evicted = evict_expired_bodies(&conn, ACCOUNT, Some(30), None).unwrap();
        assert_eq!(evicted, 1, "only the 100-day-old body should be evicted by a 30-day cap");

        // Size cap: two more bodies (`<new@example.com>` from above is
        // still cached, size 3), total over a tiny cap — the oldest by
        // date goes first.
        cache_message_body(&conn, ACCOUNT, "<a@example.com>", "aaaaaaaaaa", Some(now - 1000), false, None).unwrap();
        cache_message_body(&conn, ACCOUNT, "<b@example.com>", "bbbbbbbbbb", Some(now), false, None).unwrap();
        let evicted = evict_expired_bodies(&conn, ACCOUNT, None, Some(15)).unwrap();
        assert_eq!(evicted, 1, "evicting just the oldest row should be enough to get under a 15-byte cap");
        assert!(!body_exists(&conn, "<a@example.com>"), "the oldest (by date) row should be the one evicted");
        assert!(body_exists(&conn, "<new@example.com>"));
        assert!(body_exists(&conn, "<b@example.com>"));
    }

    /// The size cap removes every row past the cap in a single pass,
    /// newest kept, and does it without re-summing the table per row. Ten
    /// 100-byte bodies under a 250-byte cap keep the two newest and drop the
    /// other eight at once.
    #[test]
    fn size_cap_evicts_everything_past_the_cap_newest_kept() {
        let conn = test_conn();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        for i in 0..10 {
            // date = now - i, so m0 is newest, m9 oldest.
            cache_message_body(&conn, ACCOUNT, &format!("<m{i}@x>"), &"x".repeat(100), Some(now - i), false, None)
                .unwrap();
        }
        let evicted = evict_expired_bodies(&conn, ACCOUNT, None, Some(250)).unwrap();
        assert_eq!(evicted, 8, "all but the two newest should go");
        assert!(body_exists(&conn, "<m0@x>") && body_exists(&conn, "<m1@x>"));
        for i in 2..10 {
            assert!(!body_exists(&conn, &format!("<m{i}@x>")), "m{i} should have been evicted");
        }
    }

    /// Exempt (starred/sent) bodies are never counted or evicted by the
    /// size cap, however far over it they put the total.
    #[test]
    fn the_size_cap_never_touches_exempt_bodies() {
        let conn = test_conn();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        cache_message_body(&conn, ACCOUNT, "<keep@x>", &"x".repeat(1000), Some(now), true, None).unwrap();
        cache_message_body(&conn, ACCOUNT, "<drop@x>", &"y".repeat(1000), Some(now), false, None).unwrap();
        let evicted = evict_expired_bodies(&conn, ACCOUNT, None, Some(10)).unwrap();
        assert_eq!(evicted, 1);
        assert!(body_exists(&conn, "<keep@x>"), "an exempt body must survive the size cap");
        assert!(!body_exists(&conn, "<drop@x>"));
    }

    fn body_exists(conn: &Connection, message_id: &str) -> bool {
        conn.query_row(
            "SELECT 1 FROM message_bodies WHERE account_id = ?1 AND message_id = ?2",
            params![ACCOUNT, normalize_message_id(message_id)],
            |_| Ok(()),
        )
        .optional()
        .unwrap()
        .is_some()
    }

    #[test]
    fn pending_body_cache_queue_is_idempotent_and_clears() {
        let conn = test_conn();
        queue_body_cache(&conn, ACCOUNT, "INBOX", 1).unwrap();
        queue_body_cache(&conn, ACCOUNT, "INBOX", 1).unwrap(); // duplicate, no error
        queue_body_cache(&conn, ACCOUNT, "INBOX", 2).unwrap();

        let mut pending = pending_body_cache(&conn, ACCOUNT).unwrap();
        pending.sort_by_key(|(_, uid)| *uid);
        assert_eq!(pending, vec![("INBOX".to_string(), 1), ("INBOX".to_string(), 2)]);

        clear_pending_body_cache(&conn, ACCOUNT, "INBOX", 1).unwrap();
        let pending = pending_body_cache(&conn, ACCOUNT).unwrap();
        assert_eq!(pending, vec![("INBOX".to_string(), 2)]);
    }

    #[test]
    fn upsert_contact_increments_and_keeps_existing_name() {
        let conn = test_conn();
        upsert_contact(&conn, ACCOUNT, "a@example.com", Some("Alice"), "sent", 100).unwrap();
        upsert_contact(&conn, ACCOUNT, "a@example.com", None, "sent", 200).unwrap();

        let found = search_contacts(&conn, ACCOUNT, "alice", 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name.as_deref(), Some("Alice"), "a later call with no name must not blank it out");
        assert_eq!(found[0].times_seen, 2);
    }

    #[test]
    fn search_contacts_matches_address_or_name_case_insensitively() {
        let conn = test_conn();
        upsert_contact(&conn, ACCOUNT, "Bob@Example.com", Some("Bob Smith"), "manual", 100).unwrap();

        assert_eq!(search_contacts(&conn, ACCOUNT, "bob@example", 10).unwrap().len(), 1);
        assert_eq!(search_contacts(&conn, ACCOUNT, "SMITH", 10).unwrap().len(), 1);
        assert_eq!(search_contacts(&conn, ACCOUNT, "nobody", 10).unwrap().len(), 0);
    }

    #[test]
    fn contacts_are_scoped_per_account() {
        let conn = test_conn();
        upsert_contact(&conn, "acct1", "shared@example.com", None, "sent", 100).unwrap();
        upsert_contact(&conn, "acct2", "shared@example.com", None, "sent", 100).unwrap();

        assert_eq!(search_contacts(&conn, "acct1", "", 10).unwrap().len(), 1);
        assert_eq!(search_contacts(&conn, "acct2", "", 10).unwrap().len(), 1);
    }
}

/// "deleted" has to mean the text is gone from the database file, not
/// just unreachable through SQLite. These use a real on-disk database
/// (`open_at`) and read the raw bytes, because the property is about what
/// `strings candor.db` would find — something an in-memory connection
/// can't show.
#[cfg(test)]
mod secure_delete_tests {
    use super::*;

    fn scratch_db() -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "candor_securedelete_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("candor.db")
    }

    fn file_contains(path: &std::path::Path, needle: &[u8]) -> bool {
        // Check the main file and the WAL/SHM siblings.
        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", path.display()));
            if let Ok(bytes) = std::fs::read(&p)
                && bytes.windows(needle.len()).any(|w| w == needle)
            {
                return true;
            }
        }
        false
    }

    #[test]
    fn purging_an_account_leaves_no_trace_of_its_mail_in_the_database_file() {
        let path = scratch_db();
        let marker = b"SECRET-BODY-MARKER-leaves-no-trace";
        // The connection stays open across the whole test, as the daemon's
        // does: dropping it would auto-checkpoint the WAL and hide whether
        // the purge itself flushed the zeroed pages (the real scenario is a
        // long-running process where it hasn't been closed).
        let db = open_at(&path).unwrap();
        for i in 0..60 {
            let body = format!("{} {}", String::from_utf8_lossy(marker), "pad ".repeat(200));
            // Exempt (starred) — the "kept forever" class removal must still erase.
            cache_message_body(&db, "gone", &format!("<m{i}@x>"), &body, Some(1), true, Some("a@x.com")).unwrap();
        }
        cache_message_body(&db, "kept", "<k@x>", "unrelated kept account body", Some(1), false, None).unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        assert!(file_contains(&path, marker), "precondition: the marker should be in the file before purge");

        let removed = purge_account(&db, "gone").unwrap();
        assert_eq!(removed, 60);

        assert!(
            !file_contains(&path, marker),
            "the purged account's body text is still recoverable from the database file (needs secure_delete + a checkpoint)"
        );
        // The account that wasn't removed is untouched.
        assert!(
            db.query_row("SELECT 1 FROM message_bodies WHERE account_id='kept'", [], |_| Ok(())).is_ok(),
            "the other account's data must survive"
        );

        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
