//! Plain-text message sending via SMTP, and saving that same message as
//! an IMAP draft instead (or as well, when replacing an
//! already-in-progress one — see `save_draft`). Matches v1 scope: no
//! rich formatting — just compose/reply/forward with a quoted plain
//! text body and, optionally, file attachments.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use lettre::message::{Attachment, Mailbox, Mailboxes, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use zeroize::Zeroizing;

use crate::config::{AccountConfig, AuthMethod, Security};
use crate::sync::connect_and_login;

pub struct OutgoingMessage {
    /// Comma-separated recipient addresses, as typed by the user. May be
    /// empty when building a draft — unlike an actual send, a draft
    /// doesn't need a recipient filled in yet.
    pub to: String,
    pub subject: String,
    pub body: String,
    /// The original message's `Message-ID`, when replying.
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
    /// Local file paths picked by the user to attach — read and attached
    /// as-is, never persisted anywhere beyond the outgoing message itself.
    pub attachments: Vec<PathBuf>,
    /// This outgoing message's own `Message-ID` — generated once by the
    /// caller (`generate_message_id`) *before* calling `send`/
    /// `save_draft`, rather than inside `build_message` as before. The
    /// caller needs this exact string back to cache the sent body for
    /// search under the same key the message will later be found under
    /// (see `candor-gui`'s send-success path) — there was previously no
    /// way to recover it after the fact, since nothing outside
    /// `build_message` ever saw the value it generated internally.
    pub message_id: String,
}

/// Builds the actual MIME message — shared by `send` and `save_draft`,
/// since a draft is just this same message headed to IMAP `APPEND`
/// instead of an SMTP transport. `require_recipient` is the only real
/// difference between the two call sites: an actual send has to bail
/// without one, but a draft is allowed to sit there half-finished with
/// no "To" filled in yet.
async fn build_message(account: &AccountConfig, msg: OutgoingMessage, require_recipient: bool) -> Result<Message> {
    let bare_from: Mailbox = account.email.parse().context("invalid From address in account config")?;
    // Attach the account's own display name to the From header (e.g.
    // "Jane Doe <you@gmail.com>") so recipients see a name, not
    // a bare address — `display_name` was captured at account-setup
    // time but never actually used for this until now. Empty is left
    // as no name at all, same as before this existed, rather than
    // showing an empty `"" <you@gmail.com>`.
    let name = (!account.display_name.trim().is_empty()).then(|| account.display_name.clone());
    let from = Mailbox::new(name, bare_from.email);

    let mut builder = Message::builder()
        .from(from.clone())
        .subject(msg.subject)
        .message_id(Some(msg.message_id));

    let mut has_recipient = false;
    if !msg.to.trim().is_empty() {
        let recipients: Mailboxes =
            msg.to.parse().context("couldn't parse the recipient address(es)")?;
        for mailbox in recipients {
            has_recipient = true;
            builder = builder.to(mailbox);
        }
    }
    if require_recipient && !has_recipient {
        bail!("no recipients");
    }
    if !has_recipient {
        // `lettre::Message` is fundamentally built around "this will be
        // transported", so it always derives (or demands) a real SMTP
        // envelope — even for a draft, which is never actually
        // transported; it's only ever `.formatted()` into bytes for an
        // IMAP `APPEND`. Since nothing ever sends this particular
        // `Message`, an explicit envelope that just points back at our
        // own address satisfies that structural requirement without
        // adding any visible "To" header — `.envelope(...)` bypasses
        // deriving one from headers entirely, so this never leaks into
        // the saved draft's actual content.
        builder = builder.envelope(
            lettre::address::Envelope::new(Some(from.email.clone()), vec![from.email])
                .context("building placeholder envelope for a recipient-less draft")?,
        );
    }
    if let Some(id) = msg.in_reply_to {
        builder = builder.in_reply_to(id);
    }
    if let Some(refs) = msg.references {
        builder = builder.references(refs);
    }

    if msg.attachments.is_empty() {
        builder.body(msg.body).context("building outgoing message")
    } else {
        let mut multipart = MultiPart::mixed().singlepart(SinglePart::plain(msg.body));
        for path in &msg.attachments {
            let bytes = tokio::fs::read(path)
                .await
                .with_context(|| format!("reading attachment {}", path.display()))?;
            let filename = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "attachment".to_string());
            let mime = infer::get(&bytes).map(|k| k.mime_type()).unwrap_or("application/octet-stream");
            let content_type = lettre::message::header::ContentType::parse(mime)
                .unwrap_or_else(|_| lettre::message::header::ContentType::TEXT_PLAIN);
            multipart = multipart.singlepart(Attachment::new(filename).body(bytes, content_type));
        }
        builder.multipart(multipart).context("building outgoing message")
    }
}

/// Whether this app should file its own copy of a sent message in the
/// account's Sent folder. SMTP only *delivers* mail; a copy in Sent exists
/// only if something puts it there. Some providers do that themselves for
/// anything submitted through their SMTP server (Gmail and Microsoft —
/// appending there too would show every message twice); most others
/// leave it to the client, and without it the message exists nowhere on
/// your side — not in Sent, not in search. So: default to saving a copy
/// unless the provider is known to, and let the account override either
/// way (`AccountConfig::save_sent_copy`).
pub fn should_save_sent_copy(account: &AccountConfig) -> bool {
    if let Some(explicit) = account.save_sent_copy {
        return explicit;
    }
    let host = account.smtp_host.trim_end_matches('.').to_ascii_lowercase();
    let on = |domain: &str| crate::discover::host_in_domain(&host, domain);
    let provider_files_it_itself = on("gmail.com")
        || on("googlemail.com")
        || on("office365.com")
        || on("outlook.com")
        || on("hotmail.com");
    !provider_files_it_itself
}

/// What happened to the Sent-folder copy of a message that was sent.
#[derive(Debug, PartialEq, Eq)]
pub enum SentCopy {
    /// Not requested — the provider files its own, or there was no Sent
    /// folder to put one in.
    NotSaved,
    Saved,
    /// The message *was* sent, but filing the copy failed.
    Failed(String),
}

/// `secret` is whatever `oauth::resolve_credential` returned for this
/// account — a plain password for `AuthMethod::Password`, or a live
/// Microsoft access token for `AuthMethod::OAuthMicrosoft`. If
/// `sent_folder` is given, a copy is appended there (marked read) after
/// the message goes out; that never turns a successful send into an error
/// — the mail is gone either way — it's reported in the return value.
pub async fn send(
    account: &AccountConfig,
    secret: &str,
    msg: OutgoingMessage,
    sent_folder: Option<&str>,
) -> Result<SentCopy> {
    let email = build_message(account, msg, true).await?;
    let copy_bytes = sent_folder.map(|_| email.formatted());

    let creds = Credentials::new(account.username.clone(), secret.to_string());
    let mut transport_builder = match account.smtp_security {
        Security::ImplicitTls => AsyncSmtpTransport::<Tokio1Executor>::relay(&account.smtp_host),
        Security::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&account.smtp_host),
    }
    .with_context(|| format!("building SMTP transport for {}", account.smtp_host))?;

    if account.auth_method == AuthMethod::OAuthMicrosoft {
        transport_builder = transport_builder.authentication(vec![Mechanism::Xoauth2]);
    }

    let transport: AsyncSmtpTransport<Tokio1Executor> =
        transport_builder.port(account.smtp_port).credentials(creds).build();

    transport.send(email).await.context("sending message")?;

    let (Some(folder), Some(bytes)) = (sent_folder, copy_bytes) else {
        return Ok(SentCopy::NotSaved);
    };
    Ok(match append_sent_copy(account, secret, folder, bytes).await {
        Ok(()) => SentCopy::Saved,
        Err(e) => SentCopy::Failed(format!("{e:#}")),
    })
}

/// A draft is filed `\Draft` (so other clients list it as one, not as
/// received mail) and `\Seen` (an unfinished message of your own isn't
/// "unread"). A bare `APPEND` sets neither.
const DRAFT_FLAGS: &[imap::types::Flag<'static>] = &[imap::types::Flag::Draft, imap::types::Flag::Seen];

async fn append_sent_copy(account: &AccountConfig, secret: &str, folder: &str, bytes: Vec<u8>) -> Result<()> {
    let account = account.clone();
    let secret = Zeroizing::new(secret.to_string());
    let folder = folder.to_string();
    tokio::task::spawn_blocking(move || {
        let mut session = connect_and_login(&account, &secret)?;
        session
            .append_with_flags(&folder, &bytes, &[imap::types::Flag::Seen])
            .map_err(|e| anyhow::anyhow!("saving a copy to {folder} failed: {e}"))?;
        let _ = session.logout();
        Ok(())
    })
    .await
    .context("sent-copy task panicked")?
}

/// Saves a message to the given folder (the account's `\Drafts` folder,
/// resolved by the caller from the locally-synced SPECIAL-USE
/// attributes) via IMAP `APPEND` rather than sending it — this is what
/// actually makes "write something, back out, come back to it" work,
/// the same way every other mail client treats an in-progress compose.
/// Connects fresh, the same one-shot pattern as everything else in
/// `sync.rs` that isn't the long-lived background loop.
pub async fn save_draft(account: &AccountConfig, password: &str, drafts_folder: &str, msg: OutgoingMessage) -> Result<()> {
    let email = build_message(account, msg, false).await?;
    let bytes = email.formatted();

    let account = account.clone();
    let password = Zeroizing::new(password.to_string());
    let drafts_folder = drafts_folder.to_string();
    tokio::task::spawn_blocking(move || {
        let mut session = connect_and_login(&account, &password)?;
        session
            .append_with_flags(&drafts_folder, &bytes, DRAFT_FLAGS)
            .map_err(|e| anyhow::anyhow!("saving draft to {drafts_folder} failed: {e}"))?;
        let _ = session.logout();
        Ok(())
    })
    .await
    .context("draft save task panicked")?
}

/// A fresh `Message-ID`: 128 bits from the OS CSPRNG, hex, at the sender's
/// domain.
/// It used to be the nanosecond clock and the process id, which handed
/// every recipient the sender's process id and a precise clock reading;
/// random bits are unique just the same and reveal nothing.
/// Public because the
/// caller (`candor-gui`) now generates this once, before calling
/// `send`/`save_draft`, so it has the exact same value back to key the
/// sent-mail body cache under — see `OutgoingMessage::message_id`'s doc
/// comment.
pub fn generate_message_id(from_email: &str) -> String {
    let domain = from_email.rsplit_once('@').map(|(_, d)| d).unwrap_or("localhost");
    let mut bytes = [0u8; 16];
    random_128_bits(&mut bytes);
    let hi = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let lo = u64::from_le_bytes(bytes[8..].try_into().unwrap());
    format!("<{hi:016x}{lo:016x}@{domain}>")
}

/// Fills `bytes` with 128 bits from the OS CSPRNG (`getrandom`), so the
/// "random bits" claim above is a cryptographic guarantee, not merely the
/// standard library's `RandomState` seeding (which is unpredictable in
/// practice but a CSPRNG by neither contract nor construction). If the OS
/// entropy source is somehow unavailable — not expected on a supported
/// platform — fall back to `RandomState` so a `Message-ID` is still
/// produced rather than failing the send; the id only has to be unique and
/// non-identifying, and that path still is.
fn random_128_bits(bytes: &mut [u8; 16]) {
    if getrandom::fill(bytes).is_ok() {
        return;
    }
    bytes[..8].copy_from_slice(&random_u64().to_le_bytes());
    bytes[8..].copy_from_slice(&random_u64().to_le_bytes());
}

fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

#[cfg(test)]
mod sent_copy_tests {
    use super::*;
    use crate::config::{AuthMethod, Security, TabColor};

    fn account(smtp_host: &str, save_sent_copy: Option<bool>) -> AccountConfig {
        AccountConfig {
            id: "a".into(),
            email: "a@example.com".into(),
            display_name: String::new(),
            imap_host: "imap.example.com".into(),
            imap_port: 993,
            imap_security: Security::ImplicitTls,
            smtp_host: smtp_host.into(),
            smtp_port: 465,
            smtp_security: Security::ImplicitTls,
            username: "a@example.com".into(),
            locked: true,
            muted: false,
            tab_order: 0,
            color: TabColor::Blue,
            short_name: String::new(),
            is_default: true,
            auth_method: AuthMethod::Password,
            trusted_authserv_ids: Vec::new(),
            save_sent_copy,
        }
    }

    /// Guards both failure directions: filing a copy where the provider
    /// already does shows every sent message twice; *not* filing one where
    /// nothing else does leaves the message in no folder and no search.
    #[test]
    fn copies_are_saved_except_where_the_provider_already_files_them() {
        for host in ["smtp.gmail.com", "smtp-mail.outlook.com", "smtp.office365.com", "SMTP.GMAIL.COM."] {
            assert!(!should_save_sent_copy(&account(host, None)), "{host} files its own copy");
        }
        for host in ["smtp.mail.me.com", "smtp.zoho.com", "mail.example.org", "smtp.fastmail.com"] {
            assert!(should_save_sent_copy(&account(host, None)), "{host} should get a client-side copy");
        }
        // Whole-label matching: a lookalike host isn't Gmail.
        assert!(should_save_sent_copy(&account("smtp.notgmail.com", None)));
        assert!(should_save_sent_copy(&account("smtp.gmail.com.evil.net", None)));
    }

    /// The copy filed in Sent is the bytes of the message actually built
    /// for sending, so it syncs back carrying the same Message-ID the
    /// sent body was cached under (see `store::normalize_message_id`) —
    /// that match is what makes sent mail searchable.
    #[tokio::test]
    async fn the_filed_copy_carries_the_id_the_body_was_cached_under() {
        let generated = generate_message_id("a@example.com");
        let msg = OutgoingMessage {
            to: "b@example.com".into(),
            subject: "hello".into(),
            body: "needle-body".into(),
            in_reply_to: None,
            references: None,
            attachments: Vec::new(),
            message_id: generated.clone(),
        };
        let bytes = build_message(&account("smtp.example.com", None), msg, true).await.unwrap().formatted();

        let parsed = mail_parser::MessageParser::default().parse(&bytes).unwrap();
        assert_eq!(parsed.message_id(), Some(crate::store::normalize_message_id(&generated)));
        assert_eq!(parsed.subject(), Some("hello"));
    }

    /// The id must be unique, 128 bits of lowercase hex, and
    /// reveal nothing about the sender's process or clock. The bits now
    /// come from the OS CSPRNG (`getrandom`); that swap isn't observable in
    /// the output (`RandomState` was also random), so what this pins is the
    /// contract plus a stuck-source guard: across the corpus every one of
    /// the 128 bit positions must take both values, which a zeroed or
    /// jammed entropy source would fail.
    #[test]
    fn message_ids_are_random_and_leak_nothing() {
        let ids: std::collections::HashSet<String> = (0..2000).map(|_| generate_message_id("a@example.com")).collect();
        assert_eq!(ids.len(), 2000, "ids collided");
        let mut seen_zero = [false; 128];
        let mut seen_one = [false; 128];
        for id in &ids {
            let local = id.strip_prefix('<').and_then(|r| r.strip_suffix("@example.com>")).expect(id);
            assert!(
                local.len() == 32 && local.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{id}"
            );
            let bytes = (0..16).map(|i| u8::from_str_radix(&local[i * 2..i * 2 + 2], 16).unwrap());
            for (byte_idx, byte) in bytes.enumerate() {
                for bit in 0..8 {
                    let pos = byte_idx * 8 + bit;
                    if byte & (1 << bit) == 0 { seen_zero[pos] = true } else { seen_one[pos] = true }
                }
            }
        }
        assert!(
            seen_zero.iter().all(|&b| b) && seen_one.iter().all(|&b| b),
            "a bit position never varied — the entropy source looks stuck"
        );
    }

    /// Drafts are filed as drafts, not as unread received mail.
    #[test]
    fn drafts_are_filed_flagged_draft_and_seen() {
        use imap::types::Flag;
        assert!(DRAFT_FLAGS.contains(&Flag::Draft) && DRAFT_FLAGS.contains(&Flag::Seen));
    }

    #[test]
    fn an_explicit_setting_overrides_the_provider_guess_either_way() {
        assert!(should_save_sent_copy(&account("smtp.gmail.com", Some(true))));
        assert!(!should_save_sent_copy(&account("smtp.zoho.com", Some(false))));
    }
}
