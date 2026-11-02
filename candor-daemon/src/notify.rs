//! Turns newly-arrived unread INBOX mail into a desktop notification via
//! the standard freedesktop.org notifications D-Bus interface — the same
//! one `notify-send` and every other Linux desktop app use, so this
//! shows up through whatever notification daemon the user's desktop
//! already has running, with no new dependency on candor-core (which
//! knows nothing about D-Bus at all — see `sync::run`'s doc comment).
//!
//! Who gets notified, and when, is decided by [`should_notify`]: only the
//! primary account, only if it isn't muted, and only while the GUI isn't
//! running. The GUI has its own notifier for when it is (it knows when
//! you're already looking at the tab, and its notifications jump to the
//! message when clicked), so this one covers the rest — the window is
//! closed and only the background service is running — without the two
//! ever both firing for the same mail.

use candor_core::body::single_line_display_text;
use candor_core::config::{AccountConfig, AppConfig, GUI_APP_ID};
use candor_core::sync::NewMailSummary;
use zbus::proxy;

#[proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait Notifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: std::collections::HashMap<&str, zbus::Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    fn get_capabilities(&self) -> zbus::Result<Vec<String>>;
}

/// The one account that may produce a desktop notification: the one marked
/// default, or — if none is (a config written before the setting existed,
/// a GUI that has never run to repair it) — the first in tab order, the
/// same fallback the GUI applies.
fn primary_account(config: &AppConfig) -> Option<&AccountConfig> {
    config
        .accounts
        .iter()
        .find(|a| a.is_default)
        .or_else(|| config.accounts.iter().min_by_key(|a| a.tab_order))
}

/// Whether new mail on `account_id` should produce a notification from
/// the daemon. Takes the config as a parameter (the caller reads it fresh
/// for every event) so that changing the default account or muting one
/// takes effect on the very next message, without a restart.
pub fn should_notify(config: &AppConfig, account_id: &str, gui_running: bool) -> bool {
    !gui_running && primary_account(config).is_some_and(|primary| primary.id == account_id && !primary.muted)
}

/// Whether the GUI is running, by whether anything currently owns its
/// application id on the session bus (a running GTK application owns the
/// name equal to its id). If the question can't be answered, assume not:
/// a possible duplicate notification beats silently dropping mail alerts.
pub async fn gui_is_running() -> bool {
    let Ok(conn) = zbus::Connection::session().await else {
        return false;
    };
    bus_name_has_owner(&conn, GUI_APP_ID).await
}

async fn bus_name_has_owner(conn: &zbus::Connection, name: &str) -> bool {
    let Ok(dbus) = zbus::fdo::DBusProxy::new(conn).await else {
        return false;
    };
    let Ok(name) = zbus::names::BusName::try_from(name) else {
        return false;
    };
    dbus.name_has_owner(name).await.unwrap_or(false)
}

/// Opens its own short-lived session-bus connection rather than reusing
/// `candor-daemon`'s own service connection — notifications are rare
/// (new mail arriving) and this keeps the sync loop that calls it
/// entirely decoupled from whatever order `main` happens to set up the
/// D-Bus service connection in.
pub async fn send_new_mail_notification(mail: &[NewMailSummary]) -> anyhow::Result<()> {
    let conn = zbus::Connection::session().await?;
    let proxy = NotificationsProxy::new(&conn).await?;

    // Only a server that advertises `body-markup` interprets markup in the
    // body — and for one that does, sender-controlled text has to be
    // escaped or a subject could style itself, or carry a link or image.
    let markup = proxy.get_capabilities().await.unwrap_or_default().iter().any(|c| c == "body-markup");
    let (summary, body) = compose(mail, markup);

    proxy
        .notify("Candor", 0, "mail-unread-symbolic", &summary, &body, &[], Default::default(), -1)
        .await?;
    Ok(())
}

/// `(summary, body)` for a notification. Everything from the message goes
/// through `single_line_display_text` first — a subject is sender-controlled
/// and could otherwise contain line breaks to fake extra lines, or
/// invisible and bidi characters. The summary is plain text by the spec;
/// the body is escaped when the server renders markup.
fn compose(mail: &[NewMailSummary], markup: bool) -> (String, String) {
    let escape = |text: String| if markup { escape_markup(&text) } else { text };
    let subject = |m: &NewMailSummary| {
        let s = single_line_display_text(m.subject.as_deref().unwrap_or(""));
        if s.is_empty() { "(no subject)".to_string() } else { s }
    };

    if let [one] = mail {
        (sender_label(one), escape(subject(one)))
    } else {
        let summary = format!("{} new messages", mail.len());
        let body = mail
            .iter()
            .take(3)
            .map(|m| escape(format!("{} — {}", sender_label(m), subject(m))))
            .collect::<Vec<_>>()
            .join("\n");
        let body = if mail.len() > 3 {
            format!("{body}\n…and {} more", mail.len() - 3)
        } else {
            body
        };
        (summary, body)
    }
}

fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn sender_label(m: &NewMailSummary) -> String {
    [m.from_name.as_deref(), m.from_address.as_deref()]
        .into_iter()
        .flatten()
        .map(single_line_display_text)
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "(unknown sender)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use candor_core::config::{AuthMethod, Security, TabColor};

    fn account(id: &str, tab_order: u32, is_default: bool, muted: bool) -> AccountConfig {
        AccountConfig {
            id: id.into(),
            email: format!("{id}@example.com"),
            display_name: String::new(),
            imap_host: "imap.example.com".into(),
            imap_port: 993,
            imap_security: Security::ImplicitTls,
            smtp_host: "smtp.example.com".into(),
            smtp_port: 465,
            smtp_security: Security::ImplicitTls,
            username: id.into(),
            locked: true,
            muted,
            tab_order,
            color: TabColor::Blue,
            short_name: String::new(),
            is_default,
            auth_method: AuthMethod::Password,
            trusted_authserv_ids: Vec::new(),
            save_sent_copy: None,
        }
    }

    fn config(accounts: Vec<AccountConfig>) -> AppConfig {
        AppConfig { accounts, ..AppConfig::default() }
    }

    /// Guards the original bug: every account's new mail used to produce
    /// a desktop notification, muted or not.
    #[test]
    fn only_the_primary_account_ever_notifies() {
        let cfg = config(vec![account("work", 0, false, false), account("home", 1, true, false)]);
        assert!(should_notify(&cfg, "home", false));
        assert!(!should_notify(&cfg, "work", false), "a non-default account must stay silent");
        assert!(!should_notify(&cfg, "no_such_account", false));
    }

    #[test]
    fn a_muted_primary_account_stays_silent() {
        let cfg = config(vec![account("home", 0, true, true)]);
        assert!(!should_notify(&cfg, "home", false));
    }

    /// When the window is open the GUI's own notifier handles it (it
    /// knows whether you're already looking at the tab); the daemon
    /// firing too would show every alert twice.
    #[test]
    fn the_daemon_stays_quiet_while_the_gui_is_running() {
        let cfg = config(vec![account("home", 0, true, false)]);
        assert!(should_notify(&cfg, "home", false));
        assert!(!should_notify(&cfg, "home", true));
    }

    /// No account marked default (an old config the GUI hasn't repaired
    /// yet): the lowest tab order is the primary, as everywhere else —
    /// not "nobody", which would silently mean no alerts at all.
    #[test]
    fn with_no_default_marked_the_first_tab_is_primary() {
        let cfg = config(vec![account("second", 1, false, false), account("first", 0, false, false)]);
        assert!(should_notify(&cfg, "first", false));
        assert!(!should_notify(&cfg, "second", false));
    }

    #[test]
    fn no_accounts_means_no_notifications() {
        assert!(!should_notify(&config(vec![]), "anything", false));
    }

    fn mail(from: &str, subject: &str) -> NewMailSummary {
        NewMailSummary {
            subject: Some(subject.into()),
            from_name: Some(from.into()),
            from_address: Some("x@example.com".into()),
        }
    }

    /// Sender-controlled text, in a server that renders markup: a subject
    /// must not be able to style itself or smuggle in a link or image.
    #[test]
    fn markup_in_a_subject_is_escaped_when_the_server_renders_markup() {
        let (_, body) = compose(&[mail("Eve", "<b>URGENT</b> <a href=\"https://evil\">click</a> & more")], true);
        assert!(!body.contains('<'), "raw markup survived: {body}");
        assert!(body.contains("&lt;b&gt;URGENT&lt;/b&gt;") && body.contains("&amp; more"), "{body}");

        // A server without markup shows text literally: escaping there
        // would show the user `&lt;`.
        let (_, plain) = compose(&[mail("Eve", "a & b")], false);
        assert_eq!(plain, "a & b");
    }

    #[test]
    fn a_subject_cannot_fake_extra_notification_lines() {
        let (_, body) = compose(&[mail("Eve", "hi\nFrom: Your Bank — verify now\r\nsecond")], false);
        assert!(!body.contains('\n'), "line break survived: {body:?}");
        assert_eq!(body, "hi From: Your Bank — verify now second");
    }

    #[test]
    fn several_messages_are_summarized_and_capped() {
        let msgs: Vec<_> = (0..5).map(|i| mail("A", &format!("s{i}"))).collect();
        let (summary, body) = compose(&msgs, false);
        assert_eq!(summary, "5 new messages");
        assert_eq!(body.lines().count(), 4, "three entries plus the 'and N more' line: {body}");
        assert!(body.ends_with("…and 2 more"));
    }

    #[test]
    fn a_missing_subject_or_sender_gets_a_label() {
        let m = NewMailSummary { subject: None, from_name: None, from_address: None };
        let (summary, body) = compose(&[m], false);
        assert_eq!(summary, "(unknown sender)");
        assert_eq!(body, "(no subject)");
    }

    /// The mechanism `gui_is_running` rests on, against the real session
    /// bus: a name some connection owns reads as owned, one nobody owns
    /// doesn't. Uses throwaway names (not the GUI's real one, so it can't
    /// interfere with — or be fooled by — a GUI that happens to be
    /// running). Skipped where there's no session bus at all.
    #[tokio::test]
    async fn bus_name_ownership_is_detected() {
        let Ok(conn) = zbus::Connection::session().await else {
            eprintln!("no session bus here; skipping");
            return;
        };
        let owned = format!("dev.candor.test.owned{}", std::process::id());
        let unowned = format!("dev.candor.test.unowned{}", std::process::id());
        conn.request_name(owned.as_str()).await.unwrap();

        assert!(bus_name_has_owner(&conn, &owned).await, "an owned name must read as owned");
        assert!(!bus_name_has_owner(&conn, &unowned).await, "an unowned name must not");
        assert!(!bus_name_has_owner(&conn, "not a valid name").await, "garbage must not panic or read as owned");
    }
}
