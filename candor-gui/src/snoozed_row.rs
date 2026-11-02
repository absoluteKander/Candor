use candor_core::store::SnoozedMessage;
use relm4::adw;
use relm4::adw::prelude::*;
use relm4::factory::{DynamicIndex, FactoryComponent, FactorySender};
use relm4::gtk;

/// One row in the "Snoozed" view — the only interaction it offers is
/// canceling the snooze; actually *reading* a snoozed message isn't
/// wired up here (that would mean teaching `open_message` and every
/// row-action method to resolve a per-row folder instead of assuming
/// `self.selected_folder`, which every other action in this app still
/// assumes). This view exists so a snooze can be seen and undone
/// before it fires, not as a second inbox.
#[derive(Debug)]
pub enum SnoozedRowOutput {
    Unschedule { folder: String, uid: u32 },
}

#[derive(Debug)]
pub struct SnoozedRow {
    /// The raw folder name — what `Unschedule` reports back, so it must
    /// not be altered. Display text goes through `folder_label` instead.
    pub folder: String,
    pub uid: u32,
    subject: String,
    folder_label: String,
    wake_label: String,
}

#[relm4::factory(pub)]
impl FactoryComponent for SnoozedRow {
    type Init = SnoozedMessage;
    type Input = ();
    type Output = SnoozedRowOutput;
    type CommandOutput = ();
    type ParentWidget = gtk::ListBox;

    view! {
        root = adw::ActionRow {
            // `AdwActionRow` interprets its title and subtitle as Pango
            // markup by default (confirmed, not assumed), and both come
            // from the sender (the subject) or the server (the folder
            // name). Left on, a subject like `<span foreground="green">
            // Verified</span>` renders as styled text, an `<a href>`
            // becomes a live link that opens without Candor's link
            // confirmation, and a bare `&` blanks the whole row.
            set_use_markup: false,
            set_title: &self.subject,
            set_subtitle: &format!("{} — {}", self.folder_label, self.wake_label),

            add_suffix = &gtk::Button {
                set_icon_name: "edit-undo-symbolic",
                set_tooltip_text: Some("Cancel schedule"),
                add_css_class: "flat",
                connect_clicked[sender, folder = self.folder.clone(), uid = self.uid] => move |_| {
                    sender.output(SnoozedRowOutput::Unschedule { folder: folder.clone(), uid }).ok();
                },
            },
        }
    }

    fn init_model(msg: Self::Init, _index: &DynamicIndex, _sender: FactorySender<Self>) -> Self {
        Self {
            // Same invisible-character pass every other header-derived
            // string gets (see `richtext::collapse_whitespace`).
            subject: display_text(msg.subject.as_deref().unwrap_or("(no subject)")),
            folder_label: display_text(&msg.folder),
            folder: msg.folder,
            uid: msg.uid,
            wake_label: format!("wakes {}", format_wake_time(msg.wake_at)),
        }
    }
}

fn display_text(raw: &str) -> String {
    crate::richtext::collapse_whitespace(raw)
}

fn format_wake_time(ts: i64) -> String {
    let Some(utc_dt) = chrono::DateTime::from_timestamp(ts, 0) else {
        return String::new();
    };
    let dt = chrono::DateTime::<chrono::Local>::from(utc_dt);
    let now = chrono::Local::now();
    let days_ahead = (dt.date_naive() - now.date_naive()).num_days();

    if days_ahead == 0 {
        format!("today {}", dt.format("%-I:%M %p"))
    } else if days_ahead == 1 {
        format!("tomorrow {}", dt.format("%-I:%M %p"))
    } else {
        dt.format("%b %-d, %-I:%M %p").to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_text_drops_invisible_padding_that_can_hang_text_shaping() {
        assert_eq!(display_text("a\u{200C}\u{200C}\u{200C}b"), "ab");
        assert_eq!(display_text("  spaced \n out "), " spaced out ");
    }

    /// There's no way to build a real `AdwActionRow` in a unit test
    /// here (GTK can only be initialized once per test process, and the
    /// one slot is already used by `body_view`'s test), so this is a
    /// tripwire on the source rather than a behavioral test — the
    /// behavior itself (`AdwActionRow` defaults to markup on; turning it
    /// off stops `<b>`/`<a>`/`&` being interpreted). If this row ever stops disabling markup,
    /// sender-controlled subjects can inject styling and live links.
    #[test]
    fn row_keeps_markup_disabled() {
        let src = include_str!("snoozed_row.rs");
        let code: String = src
            .lines()
            .map(|l| l.split("//").next().unwrap_or(l))
            .take_while(|l| !l.contains("mod tests"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(code.contains("set_use_markup: false"), "snoozed rows must not interpret markup");
    }
}
