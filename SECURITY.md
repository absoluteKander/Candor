# Security methodology

This document describes how Candor's security and privacy claims are
checked, not just made. It exists because this project found — more than
once — that a comment or a README sentence can describe something that was
true when it was written and silently stop being true as the code changed
around it. See [README.md](README.md)'s Security section for what Candor
actually promises; this document is about how those promises get verified,
and kept verified, over time.

## The core rule: check the code, not the comment

A doc comment, a README sentence, or this very document can all be wrong —
not from carelessness, but because code changes and prose doesn't always
change with it. Concretely, this project has already found real bugs that
looked exactly like this: a comment stating "we trust the topmost header"
next to code that, verified empirically against the actual parsing
library, did the opposite. Before relying on a claim about what the code
does — your own claim, a past claim, or a claim in a comment you're
reading for the first time — check it against the current source. If
there's any way to check it empirically (write a throwaway test, run it
against the real dependency, read the actual library source instead of
trusting its documentation when the two might disagree) rather than reason
about it abstractly, do that instead.

## Zero-trust toward email content

Every field of an incoming email is attacker-controlled by default,
regardless of whether it follows a standard format. "It's a valid
RFC 5322/MIME field" is not evidence of safety — it describes the format,
and the format is exactly what a crafted attack rides inside. This applies
to anything derived from a message that gets used for more than inert
display text: file paths, trust/verification decisions, input to any other
system. Treat it as hostile input first, and prove otherwise. This isn't
hypothetical — the attachment-filename path-traversal bug (below) was
exactly this: a sender-controlled field, trusted because its *shape*
looked like an ordinary filename.

## The regression suite

Every fix for a real security or validation bug gets a permanent test, not
just a fix. These live alongside the code they guard, in modules named
`security_regression_tests` or `architecture_regression_tests` (confirms a
specific fix produces the *correct* result) and `adversarial_input_tests`
(confirms the system *fails safely* against hostile or malformed input —
see below):

- `candor-core/src/inspect.rs`:
  - `mod tests` — the `Authentication-Results` header-selection bug
    (trusts the first/topmost header, not the last) and the
    clause-parsing hardening for SPF/DMARC result extraction.
  - `mod adversarial_input_tests` — garbage/truncated/invalid-UTF-8 raw
    messages, pathologically deep MIME nesting, and hostile
    `Authentication-Results` header text, all asserted to never panic.
  - `mod pipeline_adversarial_tests` — hostile messages through the *whole*
    inspection pipeline, asserting a correct answer **and** bounded time
    (50,000 pixels/links, huge attributes, unterminated markup, absurd
    filenames, thousands of attachments, invalid UTF-8, hostile sender
    fields). This is the module that caught the per-call regex
    compilation (190 s for one message); a pure "doesn't panic" test
    would have passed.
- `candor-core/src/body.rs`:
  - `mod security_regression_tests` — the attachment-filename
    path-traversal fix (including the Windows-separator edge case found
    by the test itself, not anticipated in advance) and the folder-name
    cache-path traversal fix.
  - `mod adversarial_input_tests` — null bytes, bidi-override
    characters, multi-kilobyte names, and other malformed filenames/
    folder names fed to both sanitizers, asserted to never panic and
    never produce a result capable of escaping the directory it's
    joined into (checked by actually joining and comparing
    `.parent()`, not by a textual heuristic — see "Test validation"
    below for why that distinction mattered in practice).
  - the save-path tests in the same `security_regression_tests` module
    exercise the real write path (`write_attachment`) against a scratch
    directory: an existing file's *contents* survive a same-name save,
    a symlink at the target name is never written through, and saved
    files are `0600`.
- `candor-core/src/store.rs` (`mod tests`) and `candor-core/src/sync.rs`
  (`mod move_queue_tests`) — move-destination resolution and the
  pending-move push: special-use tokens resolve to real folders, a real
  Trash/Junk name is recognized as leaving the mailbox (drives the cache
  purge), unknown destinations are refused, previously-queued bad rows
  are repaired at push time, and one failing group can't starve the rest.
- DKIM verification is opt-in (a DNS lookup of a sender-chosen name tells
  the sender a message was opened). Guarded in four places, each
  mutation-tested: `config.rs` `mod privacy_default_tests` (off for new
  *and* pre-existing config files), `body.rs` `mod dkim_setting_tests`
  (an unreadable config fails closed to off), `inspect.rs`
  `mod dkim_opt_in_tests` (no verification attempted when off — checked
  via a flag set *before* any DNS work, so it can't pass by accident when
  the lookup would have failed anyway — and at most 3 signatures
  verified), and `candor-gui/src/account_tab.rs` `mod security_badge_tests`
  ("not checked" is never shown as if it were "no signature").
- `candor-core/src/config.rs` (`mod write_safety_tests`, `mod
  retention_default_tests`) — `accounts.toml` is only changed through
  `config::update` (exclusive lock + atomic rename; tested for lost
  updates and for partial reads) and local caches are bounded by default
  (an unset limit is the default, never "unlimited").
- `candor-core/src/sync.rs` (`mod connection_timeout_tests`,
  `mod move_queue_tests`), `oauth.rs` (`mod network_safety_tests`),
  `discover.rs` (`mod trust_tests`), `account_tab.rs` (`mod
  network_tests`) — nothing waits forever on a silent server (each test
  *hangs without the fix*, so it fails by timeout), OAuth traffic is
  HTTPS-only, refresh locks are per account, SRV targets must be in the
  account's own domain, and autoconfig is HTTPS-only.
- `candor-core/src/sync.rs` (`mod credential_outage_tests`) and
  `candor-daemon/src/main.rs` (`mod signal_tests`) — a dead saved sign-in
  is reported once per outage (not per retry), only a *refused* login
  counts as one (not a dropped connection), and the `CredentialProblem`
  signal has the exact shape the GUI listens for (checked on a private
  peer-to-peer D-Bus connection).
- `candor-core/src/store.rs` (`resetting_a_folder_also_drops_*`) and
  `sync.rs` (`mod uid_validity_tests`) — a folder renumbered by the server
  discards queued work against its old UIDs, and pushes/opens refuse to
  act on remembered UIDs once the folder has changed.
- `candor-core/src/store.rs` / `body.rs` (`purging_an_account_*`,
  `mod account_cache_purge_tests`), `sync.rs` (`mod stop_signal_tests`),
  `candor-daemon/src/main.rs` (`mod runtime_tests`) — removing an account
  stops its sync thread (the socket is shut down; removal *waits* for it),
  then deletes every row of it in every per-account table (found from the
  schema, so new tables are covered) and its on-disk cache; account ids
  are validated before anything is deleted from a path built from one.
- `candor-daemon/src/notify.rs` (`mod tests`) — desktop notifications come
  only from the primary, unmuted account and only while the GUI isn't
  running (never both notifiers at once), and text from a message is
  shown as a single plain line (escaped when the server renders markup).
- `candor-core/src/send.rs` (`mod sent_copy_tests`) — a copy of sent mail
  is filed unless the provider does it (duplicates the other way), the
  override works, and the copy carries the Message-ID sent mail is
  searched by.
- `candor-core/src/inspect.rs` (`mod auth_results_trust_tests`) — an
  `Authentication-Results` header is believed only if its authserv-id is
  the account's provider's.
- `candor-core/src/store.rs` (`a_read_only_connection_can_read_but_never_write`,
  the message-id tests) and `candor-gui/src/main.rs`
  (`architecture_regression_tests`) — the GUI's database connection is
  read-only at the SQLite level (the source scan is only a second
  tripwire, and has a self-test); message ids have one canonical spelling.
- `candor-core/src/account.rs` (`mod tests`) — re-signing-in can't
  overwrite a password account's stored password.
- `candor-core/src/sync.rs` (`mod search_command_tests`) — server-search
  command construction: control characters (CR/LF in particular) are
  refused, since `imap::Session::uid_search` writes its argument to the
  wire verbatim and a line break would start a second command.
- `candor-gui/src/snoozed_row.rs` (`mod tests`) — markup stays disabled
  on rows showing sender/server-controlled text (a source tripwire; the
  behavior itself is a live check, see the note in that module).
- `candor-core/src/html_nesting.rs` — `mod tests` — the pre-parse nesting
  guard (HTML parse time is quadratic in depth). Each case targets one
  way a scanner that disagrees with the real HTML tokenizer could be made
  to under-count depth, and was mutation-tested to fail without its fix.
- `candor-gui/src/richtext.rs` — `mod tests` — the guard's wiring
  (`pathologically_deep_nesting_is_cut_before_it_reaches_the_parser`,
  a *time* bound) and the walk's separate stack-overflow cap
  (`walk_depth_cap_prevents_stack_overflow_on_its_own`).
- `candor-core/src/store.rs` — `mod tests` — a
  search hit never overwrites a pending local flag change; a woken snooze
  queues its unread state; the flag-refresh window is ordered by arrival
  (UID), not the sender's `Date:`; body-cache age uses the earlier of the
  `Date:` and the caching time; `%`/`_`/`\` in a search are literal.
- `candor-core/src/store.rs` — the `another_senders_reused_message_id_…`,
  `purging_by_a_different_sender_…` and legacy-row tests — a reused
  `Message-ID` from a different sender can neither overwrite nor purge a
  cached body.
- `candor-core/src/inspect.rs` — `mod lows_tests` — IP-literal link targets,
  case-insensitive `xn--`, the dangerous-extension list and "no dot means no
  extension", `TempError` is "couldn't check" rather than a DKIM fail, and
  the sanitizer's scheme allowlist (`http`/`https`/`mailto`) and relative-link
  denial, each mutation-tested.
- `candor-core/src/public_http.rs` — `mod tests` — the address classifier,
  and an end-to-end check that the image agent never connects to a loopback
  listener (by IP literal, `localhost`, or `[::1]`).
- `candor-core/src/oauth.rs` — `mod redirect_tests` — real loopback sockets:
  a silent connection, a stray request, a forged `state`, an oversized line,
  and the deadline, against the sign-in redirect listener.
- `candor-core/src/body.rs` — `different_folders_never_share_a_cache_directory`
  (cache-directory collisions) and `mod reply_references_tests` (sender-
  supplied `References` ids, including header injection and bloat).
- `candor-core/src/sync.rs` — `mod backoff_tests`, `candor-core/src/send.rs`
  — random, non-identifying `Message-ID`s and draft flags.
- `candor-gui/src/body_view.rs` — `only_web_and_mail_links_are_openable`, the
  second lock at the one place a message's link reaches `xdg-open`.
- `candor-core/src/config.rs` — `mod security_regression_tests` — local
  file/directory permissions, checked against the actual on-disk mode
  bits, not just that the code runs without error.
- `candor-gui/src/account_tab.rs` — `mod security_badge_tests` — the
  `dkim_aligned`-computed-but-never-read bug (a cryptographically valid
  DKIM signature from an unrelated domain used to show as "all clear").
- `candor-gui/src/main.rs` — `mod architecture_regression_tests` — an
  allowlist-based scan of the GUI crate's own source, enforcing "the GUI
  never writes to the local database directly" as a checked invariant
  instead of a claim nobody re-verifies.

Run the whole suite with `cargo test --workspace` before any push or
release. A failure here means a security or architecture promise this
project has made is no longer true — treat it accordingly, not as routine
test noise to silence.

## Test validation: a passing test has to prove it can fail

A test that would still pass with its fix reverted isn't testing anything
— it's decoration. Before trusting a new regression test (your own or one
you're reviewing), confirm it actually catches the failure it claims to
guard:

- Best: temporarily revert the fix and confirm the test fails, then
  restore the fix. This project's `architecture_regression_tests` suite
  was validated exactly this way — a fake write-function reference was
  injected to confirm the scan actually flags it, then removed.
- Also valuable, and how most of this suite's tests were actually
  *discovered* rather than just confirmed: write the test against the
  suspected-broken behavior *first*. If it fails against the real,
  current code, you've found a live bug, not just written a test for an
  already-fixed one.
- Watch for a test that's quietly stopped exercising what it claims to.
  Code changes around a test more often than the test itself does; a
  passing test suite doesn't mean "nothing changed," only "nothing this
  specific set of assertions happens to catch."
- The flip side of the same discipline: a test's *assertion* can itself
  be wrong, not just the code it's checking. This project's
  `attachment_filename_never_panics_or_escapes_regardless_of_input` test
  originally asserted the sanitized filename must never contain the
  substring `".."` — and failed against the payload `"...."` (four
  literal dots), which contains that substring without being a
  traversal at all. Confirmed empirically (joined the path and checked
  its parent directory matched) that the *production code* was already
  correct; the test was checking a textual property that doesn't
  actually correspond to the real security guarantee. Fixed the
  assertion, not the code. A failing test is exactly as likely to be
  revealing a bad assertion as a bad implementation — check which one
  before "fixing" either.

## Tests are supposed to find failures, not just confirm successes

A suite that only tests inputs expected to succeed is checking half the
story, and the less important half for anything that parses untrusted
input. Per the zero-trust-toward-email-content policy above, real email
*will* eventually be malformed, truncated, oversized, or deliberately
adversarial — the question worth testing isn't just "does this produce
the right answer for well-formed input," it's "does this fail safely
(return an error, return `None`, skip gracefully) instead of panicking,
hanging, or doing something undefined" for input that's actively hostile.
`adversarial_input_tests` modules (`inspect.rs`, `body.rs`) exist
specifically for this and are deliberately organized separately from the
`security_regression_tests`/`mod tests` modules that confirm a specific
fix produces a *correct* result — these confirm the system *fails safely*
against input nothing legitimate would ever produce: empty/truncated raw
messages, invalid UTF-8, thousands of levels of MIME nesting, null bytes
and bidi-override characters in filenames, multi-kilobyte header values.
None of these tests assert a specific expected output; they assert the
code returns or errors instead of panicking, and (for the path-handling
functions) that the result can never actually escape the directory it's
being joined into.

## Never weaken security for testability

If making something easier to test would mean loosening an actual
protection — a bypass flag, a "test mode" that skips real verification, a
mock that diverges from what production actually does — that trade is
backwards, full stop. The fix for hard-to-test security-critical code is
almost always to extract the *pure, deterministic logic* into its own
function and test that in isolation (exactly what happened with
`sanitize_attachment_filename` and `sanitize_folder`, both originally
inline and untestable on their own), not to add a lever that weakens the
real path.

**A known, real tension, flagged rather than worked around**: DKIM
verification (`inspect_dkim`) does genuine cryptographic verification
against a live DNS lookup for the signer's public key — by design, since
that's what makes it independent verification rather than a header
reading. That also makes it slow and network-dependent to exercise in a
fast unit-test loop, the exact kind of pressure that tempts a "just add a
flag to skip the real DNS lookup in tests" shortcut. That has not been
done, and should not be: a flag capable of disabling real DKIM
verification is also capable of being accidentally reachable outside
tests. The actual coverage this project has instead: the pure logic
around DKIM — `domain_aligns`'s alignment check, `extract_auth_result`'s
header parsing, and `security_is_ok`/`summarize_verdict`'s combination of
`dkim_verified`/`dkim_aligned` into what the user actually sees — is all
unit-tested directly, with the real cryptographic verification itself
left to integration-level testing against a real account rather than
mocked. If broader automated DKIM coverage is ever wanted, the right tool
is a local test IMAP/DNS fixture the verification code talks to for
real, not a bypass inside the verification code itself.

## Per-major-release audit

Beyond the regression suite (which only re-checks what's already been
found), do a full top-down pass before each major release: go through
every security and validation claim this project makes — starting with
the README's Security section — and verify each one directly against the
current code, the same way this file's methodology describes. Not just
the pieces that changed since the last release; the whole surface, since
a claim that was true at the last audit can stop being true from a change
made somewhere else entirely (the `dkim_aligned` bug was not introduced by
a change to the DKIM code itself).

## Audit log

Dated entries for each full top-down pass, newest first. Each entry is a
summary; see commit history for full detail on specific
fixes.

- **2026-10-31** — First full pass. Covered: credential storage and
  zeroization lifecycle, TLS enforcement across every network path, the
  OAuth2 flow (PKCE, CSRF, redirect handling, SSRF hardening, refresh
  concurrency), SQL injection surface, path traversal (attachment
  filenames and cache folder names), local file permissions, D-Bus
  exposure, and the DKIM/SPF/DMARC verification pipeline specifically.
  Found and fixed: OAuth2 SSRF gap (undisabled HTTP redirects), an
  unbounded hang on an abandoned sign-in, three places that silently
  recreated plaintext credential copies the earlier zeroize work had
  closed elsewhere, a refresh-token race between two independent
  background loops, an `Authentication-Results` header-selection bug
  (trusted the last occurrence of a repeated header instead of the
  first), a `dkim_aligned` field that was computed but never actually
  read anywhere, substring-confusable SPF/DMARC parsing, path traversal
  via attachment filenames, world-readable local data files, and one
  README overstatement (crash-dump protection that zeroizing doesn't
  actually provide). This methodology document and the regression suite
  it describes were both written as a direct result of this pass.
  Same-day follow-up: added `adversarial_input_tests` coverage (garbage/
  malformed/pathological input fed directly at the parsing and
  sanitization code, asserting safe failure rather than a specific
  output) and, in the process, found and fixed an incorrect assertion in
  one of the path-traversal tests itself — a case of the test being
  wrong, not the code (see "Test validation" above).
