//! Microsoft OAuth2 — the Authorization Code + PKCE flow for accounts
//! that can no longer rely on a plain password. Microsoft is phasing out
//! Basic authentication (plain password IMAP/SMTP login) for Outlook.com
//! and Microsoft 365 entirely; this is the real replacement, not a
//! workaround. Every other provider this app supports (Gmail, Yahoo,
//! iCloud, Fastmail, Zoho) still accepts a plain password or a
//! provider-issued app-specific password, so this flow is Microsoft-only
//! — see [`crate::config::AuthMethod`].
//!
//! The wire mechanism, once a token is in hand, is `XOAUTH2` — the SASL
//! mechanism Google originated and Microsoft later adopted for Exchange
//! Online. [`XOAuth2`] implements it for IMAP (via `imap::Authenticator`,
//! used from `sync::connect_and_login`); the SMTP side just sets
//! `lettre`'s existing `Mechanism::Xoauth2` and passes the access token
//! as the password (`send::send`).
//!
//! `CLIENT_ID` below is Candor's own registered app. This is a "public
//! client" (native/desktop) registration, so it has no secret to
//! protect — it only identifies the application, not a user. A fork
//! needs its own registration at <https://portal.azure.com> ("App
//! registrations" -> "New registration", supported account types
//! "Accounts in any organizational directory and personal Microsoft
//! accounts", platform "Mobile and desktop applications" with redirect
//! URI `http://localhost`) and to replace the ID.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv6Addr, TcpListener, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use oauth2::basic::BasicClient;
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, CsrfToken, PkceCodeChallenge, RedirectUrl,
    RefreshToken, Scope, TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{AccountConfig, AuthMethod, CredentialStore};

/// Candor's own registered app (Entra ID, "Any Entra ID Tenant +
/// Personal Microsoft accounts", public client, redirect URI
/// `http://localhost`) — see this module's doc comment.
pub const CLIENT_ID: &str = "3c69bdb8-0e9f-48d3-910d-6537e46472ac";

const AUTH_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
const TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";

/// `offline_access` is what actually gets a refresh token back from the
/// v2 endpoint — without it, only a short-lived access token (about an
/// hour) would be issued, and the account would stop working the moment
/// it expired with no way back in short of signing in again.
///
/// Requested under the `outlook.office.com` resource — the actual
/// Exchange Online audience the IMAP/SMTP servers validate tokens
/// against. (A `graph.microsoft.com`-scoped attempt was tried first,
/// since that's where this tenant's app permissions ended up
/// registered; it produced an opaque, non-JWT access token Exchange's
/// IMAP server couldn't recognize at all. Microsoft does expose the
/// same `IMAP.AccessAsUser.All`/`SMTP.Send` *names* under both Graph
/// and the legacy "Office 365 Exchange Online" API, but only a token
/// actually minted for the Exchange resource is one Exchange's IMAP
/// server can use.)
const SCOPES: &[&str] = &[
    "offline_access",
    "https://outlook.office.com/IMAP.AccessAsUser.All",
    "https://outlook.office.com/SMTP.Send",
];

/// Refresh a little before actual expiry (seconds) rather than racing a
/// token that's about to lapse mid-request.
const REFRESH_SKEW_SECS: i64 = 60;

/// How long `interactive_sign_in` waits for the browser redirect before
/// giving up. A plain blocking `accept()` has no timeout at all — if
/// the user closes the tab, switches away, or the browser just never
/// gets around to it, that call (and the `spawn_blocking` task, and the
/// GUI's own "Signing in…" state awaiting it) would otherwise hang
/// forever with no way to retry short of restarting the app.
const SIGN_IN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// The `imap::Authenticator` implementation for XOAUTH2 — IMAP's half of
/// the OAuth2 wire protocol.
pub struct XOAuth2 {
    pub user: String,
    pub access_token: Zeroizing<String>,
}

impl imap::Authenticator for XOAuth2 {
    type Response = String;

    /// XOAUTH2 isn't a real multi-round challenge/response mechanism —
    /// the first call (empty `challenge`) sends the one real SASL-IR
    /// credential string. But on failure, the server doesn't go
    /// straight to a tagged error: it sends a `+` continuation carrying
    /// a base64 JSON diagnostic as `challenge`, and the exchange isn't
    /// considered over until the client replies to *that* with an empty
    /// string — only then does the real tagged `NO`/`BAD` (with the
    /// actual diagnostic) come back. Replying with the credential again
    /// here, instead of empty, leaves the exchange in a broken state and
    /// surfaces only a generic "AUTHENTICATE failed" with none of the
    /// detail that would explain why.
    fn process(&self, challenge: &[u8]) -> Self::Response {
        if challenge.is_empty() {
            format!("user={}\x01auth=Bearer {}\x01\x01", self.user, self.access_token.as_str())
        } else {
            // The server's error continuation carries a JSON diagnostic
            // (status/schemes/scope) explaining why XOAUTH2 was
            // rejected — otherwise invisible, since the final tagged
            // response this exchange produces after replying empty is
            // often just a generic "AUTHENTICATE failed" with none of
            // that detail. Logged, not propagated: `Authenticator`
            // doesn't have a way to fail outright, only to answer.
            tracing::warn!(diagnostic = %String::from_utf8_lossy(challenge), "XOAUTH2 rejected");
            String::new()
        }
    }
}

/// What's actually stored in the keyring for an `OAuthMicrosoft` account
/// — serialized to JSON in place of a plain password string.
/// `CredentialStore` itself stays password-shaped and unaware of this;
/// it just stores whatever string it's handed.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredOAuthToken {
    access_token: String,
    refresh_token: String,
    /// Unix seconds.
    expires_at: i64,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Serializes the actual refresh (not every call — see `resolve_credential`'s
/// double-checked read below) across every account. `sync::run`'s
/// background loop and the daemon's periodic push loop each poll
/// independently, so without this, both can decide at once that a
/// token needs refreshing and race to redeem the same refresh token —
/// which can fail outright if Microsoft rotates it on first use and the
/// loser tries to redeem one that's already been superseded. One global
/// lock rather than a per-account registry: refreshes are rare (roughly
/// hourly per account) and fast, so serializing unrelated accounts'
/// refreshes against each other costs nothing worth avoiding the extra
/// bookkeeping for.
///
/// Per account, not global: the refresh holds its lock across a network
/// call, so one account's slow or stalled token endpoint must not block
/// every other account's refresh behind it.
static REFRESH_LOCKS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, std::sync::Arc<std::sync::Mutex<()>>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn refresh_lock_for(account_id: &str) -> std::sync::Arc<std::sync::Mutex<()>> {
    let mut locks = REFRESH_LOCKS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.entry(account_id.to_string()).or_default().clone()
}

/// Resolves whatever secret an account actually needs right now, ready
/// to hand straight to `connect_and_login`/`send` — the one function
/// every call site in `candor-daemon` uses instead of reading the
/// keyring directly, so the "refresh before it expires" logic lives in
/// exactly one place rather than being duplicated at every call site.
pub fn resolve_credential(account: &AccountConfig) -> Result<Zeroizing<String>> {
    match account.auth_method {
        AuthMethod::Password => CredentialStore::get_password(&account.id),
        AuthMethod::OAuthMicrosoft => {
            let raw = CredentialStore::get_password(&account.id)
                .context("no OAuth token stored for this account")?;
            let token: StoredOAuthToken =
                serde_json::from_str(&raw).context("stored OAuth token was not valid JSON")?;

            if token.expires_at - now_unix() >= REFRESH_SKEW_SECS {
                return Ok(Zeroizing::new(token.access_token));
            }

            // Needs a refresh — take the lock, then re-read and
            // re-check before actually calling out to Microsoft. If
            // another caller won this race while we were waiting for
            // the lock, the keyring already holds their fresh token by
            // the time we get it, and we just use that instead of
            // redeeming a refresh token that may already be stale.
            let lock = refresh_lock_for(&account.id);
            let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let raw = CredentialStore::get_password(&account.id)
                .context("no OAuth token stored for this account")?;
            let mut token: StoredOAuthToken =
                serde_json::from_str(&raw).context("stored OAuth token was not valid JSON")?;

            if token.expires_at - now_unix() < REFRESH_SKEW_SECS {
                token = refresh(&token.refresh_token)?;
                store_token(&account.id, &token)?;
            }

            // `StoredOAuthToken` itself stays plain-`String`-shaped (it
            // round-trips through `serde_json`, which `Zeroizing<T>`
            // doesn't support directly) — wrapped here, at the moment
            // it actually leaves this function as the live credential
            // callers hold onto.
            Ok(Zeroizing::new(token.access_token))
        }
    }
}

/// `resolve_credential` for async callers. It does blocking work — a
/// keyring round trip over D-Bus, and for an expiring OAuth token a
/// network refresh — which must never run directly on an async worker
/// thread: a few slow ones would starve the whole runtime, including the
/// daemon's D-Bus interface.
pub async fn resolve_credential_async(account: &AccountConfig) -> Result<Zeroizing<String>> {
    let account = account.clone();
    tokio::task::spawn_blocking(move || resolve_credential(&account))
        .await
        .context("credential lookup task panicked")?
}

fn store_token(account_id: &str, token: &StoredOAuthToken) -> Result<()> {
    let serialized = serde_json::to_string(token).context("serializing OAuth token")?;
    CredentialStore::set_password(account_id, &serialized).context("storing OAuth token")
}

/// Persists the first token pair from a completed interactive sign-in —
/// called once, right after [`complete_interactive_sign_in`] succeeds,
/// by the same account-creation path `CredentialStore::set_password`
/// would otherwise be called from directly for a password account.
pub fn store_initial_token(
    account_id: &str,
    access_token: &str,
    refresh_token: &str,
    expires_at: i64,
) -> Result<()> {
    store_token(
        account_id,
        &StoredOAuthToken {
            access_token: access_token.to_string(),
            refresh_token: refresh_token.to_string(),
            expires_at,
        },
    )
}

fn refresh(refresh_token: &str) -> Result<StoredOAuthToken> {
    let client = BasicClient::new(ClientId::new(CLIENT_ID.to_string()))
        .set_token_uri(TokenUrl::new(TOKEN_URL.to_string()).context("building token URL")?);

    let token_result = client
        .exchange_refresh_token(&RefreshToken::new(refresh_token.to_string()))
        .request(&ureq_http_client)
        .map_err(|e| anyhow!("Microsoft token refresh failed: {e}"))?;

    let access_token = token_result.access_token().secret().clone();
    // Microsoft rotates refresh tokens on some grants but not every one
    // — fall back to the token that was just used if a new one wasn't
    // issued this time.
    let refresh_token = token_result
        .refresh_token()
        .map(|t| t.secret().clone())
        .unwrap_or_else(|| refresh_token.to_string());
    let expires_at = now_unix() + token_result.expires_in().map(|d| d.as_secs() as i64).unwrap_or(3600);

    Ok(StoredOAuthToken {
        access_token,
        refresh_token,
        expires_at,
    })
}

/// The result of a completed interactive sign-in, ready to verify
/// against the real server and then persist — mirrors what a typed
/// password is for the ordinary account-creation path.
pub struct FreshToken {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Zeroizing<String>,
    pub expires_at: i64,
}

/// Runs the whole interactive dance, blocking until it's done: opens the
/// system browser to Microsoft's consent page, listens on a one-shot
/// local HTTP server for the redirect, and exchanges the resulting code
/// for the first token pair. Call this from a background thread (e.g.
/// `tokio::task::spawn_blocking`), never from the GUI's own event loop —
/// it blocks for as long as the user takes to actually sign in.
pub fn interactive_sign_in() -> Result<FreshToken> {
    let listeners = bind_loopback_listeners()?;
    let port = listeners[0].local_addr().context("reading local listener port")?.port();
    let redirect_uri = format!("http://localhost:{port}");

    let client = BasicClient::new(ClientId::new(CLIENT_ID.to_string()))
        .set_auth_uri(AuthUrl::new(AUTH_URL.to_string()).context("building auth URL")?)
        .set_token_uri(TokenUrl::new(TOKEN_URL.to_string()).context("building token URL")?)
        .set_redirect_uri(RedirectUrl::new(redirect_uri.clone()).context("building redirect URL")?);

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let mut auth_request = client.authorize_url(CsrfToken::new_random).set_pkce_challenge(pkce_challenge);
    for scope in SCOPES {
        auth_request = auth_request.add_scope(Scope::new(scope.to_string()));
    }
    let (auth_url, csrf_token) = auth_request.url();

    std::process::Command::new("xdg-open")
        .arg(auth_url.to_string())
        .spawn()
        .context("opening system browser for Microsoft sign-in")?;

    let code = await_redirect(&listeners, SIGN_IN_TIMEOUT, REDIRECT_READ_TIMEOUT, csrf_token.secret())?;

    let token_result = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(pkce_verifier)
        .request(&ureq_http_client)
        .map_err(|e| anyhow!("Microsoft token exchange failed: {e}"))?;

    let access_token = Zeroizing::new(token_result.access_token().secret().clone());
    let refresh_token = Zeroizing::new(
        token_result
            .refresh_token()
            .context("Microsoft did not return a refresh token (missing offline_access scope?)")?
            .secret()
            .clone(),
    );
    let expires_at = now_unix() + token_result.expires_in().map(|d| d.as_secs() as i64).unwrap_or(3600);

    Ok(FreshToken {
        access_token,
        refresh_token,
        expires_at,
    })
}

/// Binds the loopback redirect listeners: `127.0.0.1` and, when the host
/// has IPv6 loopback, `[::1]` on the *same* port.
///
/// The redirect URI we hand Microsoft is `http://localhost:{port}`, and a
/// browser is free to resolve `localhost` to either loopback family. If we
/// bound only `127.0.0.1`, a browser that tried `::1` first would never
/// reach us — and a *different* local process could sit on `[::1]:{port}`
/// and receive the authorization code instead. PKCE already makes a stolen
/// code useless without this process's verifier, but binding both families
/// removes the resolution ambiguity and the gap outright. The v4 bind is
/// the one that must succeed (it is what has always worked); a host with no
/// IPv6 loopback, or something already holding `[::1]:{port}`, just falls
/// back to v4 alone.
fn bind_loopback_listeners() -> Result<Vec<TcpListener>> {
    let v4 = TcpListener::bind("127.0.0.1:0").context("binding local OAuth redirect listener")?;
    let port = v4.local_addr().context("reading local listener port")?.port();
    let mut listeners = vec![v4];
    match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
        Ok(v6) => listeners.push(v6),
        Err(e) => tracing::debug!(error = %e, "no IPv6 loopback redirect listener; using IPv4 only"),
    }
    Ok(listeners)
}

/// How long one connection may take to send its request line. A browser
/// preconnect (or any local process) that connects and says nothing must
/// not be able to hold the sign-in hostage.
const REDIRECT_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The request line of a redirect is short; this bounds what is buffered
/// for a client that sends an endless line.
const MAX_REQUEST_LINE: u64 = 8 * 1024;

/// What one connection to the redirect listener amounted to.
#[derive(Debug, PartialEq, Eq)]
enum RedirectOutcome {
    /// Not the redirect we are waiting for (wrong or missing `state`,
    /// unreadable, favicon, preconnect…): answered and ignored.
    Ignored,
    /// The provider reported that sign-in did not complete.
    Denied(String),
    Code(String),
}

/// Waits until the browser delivers the real redirect — a request whose
/// `state` is the one we sent — or `timeout` passes. Anything else that
/// reaches the port (a browser preconnect, a favicon request, a local
/// process poking at it) is answered and skipped, not treated as the
/// answer: the first connection used to win, so any of those could end or
/// hang the sign-in. Without the right `state` a stray request can't
/// influence the result.
fn await_redirect(
    listeners: &[TcpListener],
    timeout: std::time::Duration,
    read_timeout: std::time::Duration,
    expected_state: &str,
) -> Result<String> {
    for listener in listeners {
        listener.set_nonblocking(true).context("setting redirect listener non-blocking")?;
    }
    let deadline = std::time::Instant::now() + timeout;

    loop {
        // Check the deadline at the top of every pass, not only when a poll
        // would block: a flood of local connections that each send a
        // (wrong-`state`) request keeps `accept` returning `Ok`, so a
        // WouldBlock-only check would never fire and the sign-in could be
        // stretched well past its deadline (a same-user nuisance, but a real
        // one). Now the wall-clock bound holds regardless of volume.
        if std::time::Instant::now() >= deadline {
            bail!(
                "timed out after {}s waiting for the Microsoft sign-in to complete — \
                 the browser tab may have been closed before finishing",
                timeout.as_secs()
            );
        }

        let mut idled = true;
        for listener in listeners {
            match listener.accept() {
                Ok((stream, _)) => {
                    idled = false;
                    // Accepted connections don't reliably inherit the
                    // listener's non-blocking mode across platforms.
                    stream.set_nonblocking(false).context("resetting accepted stream to blocking")?;
                    match handle_redirect_connection(stream, read_timeout, expected_state) {
                        RedirectOutcome::Code(code) => return Ok(code),
                        RedirectOutcome::Denied(why) => bail!("Microsoft sign-in was not completed: {why}"),
                        RedirectOutcome::Ignored => {}
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e).context("waiting for the Microsoft sign-in redirect"),
            }
        }
        if idled {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

/// Reads one raw HTTP request line (bounded in time and length), judges it
/// against `expected_state`, and always writes back a minimal response so
/// the browser tab doesn't hang. There's no real HTTP server here — a
/// loopback redirect is a one-shot request, not a service to build out.
fn handle_redirect_connection(
    stream: TcpStream,
    read_timeout: std::time::Duration,
    expected_state: &str,
) -> RedirectOutcome {
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(read_timeout));

    let mut request_line = String::new();
    let read = BufReader::new((&stream).take(MAX_REQUEST_LINE)).read_line(&mut request_line);

    let respond = |status: &str, message: &str| {
        let body = format!("<html><body>{message}</body></html>");
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = (&stream).write_all(response.as_bytes());
    };

    if read.is_err() || !request_line.ends_with('\n') {
        respond("400 Bad Request", "Candor could not read this request.");
        return RedirectOutcome::Ignored;
    }

    let query = request_line
        .split_whitespace()
        .nth(1)
        .and_then(|path| path.split_once('?'))
        .map(|(_, q)| q)
        .unwrap_or("");
    let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();

    if params.get("state").map(String::as_str) != Some(expected_state) {
        respond("400 Bad Request", "This is not the sign-in Candor is waiting for.");
        return RedirectOutcome::Ignored;
    }

    if let Some(err) = params.get("error") {
        // `error` alone (e.g. "access_denied") is ambiguous — it covers
        // both "you declined consent yourself" and "your tenant's admin
        // policy blocks consenting to this app at all." Microsoft's own
        // `error_description` distinguishes the two (look for an
        // AADSTS code in it), which otherwise gets silently dropped.
        let detail = params.get("error_description").map(String::as_str).unwrap_or("no further detail given");
        respond("200 OK", "Sign-in was not completed. You can close this tab and return to Candor.");
        return RedirectOutcome::Denied(format!("{err} — {detail}"));
    }

    match params.get("code") {
        Some(code) => {
            respond("200 OK", "Signed in. You can close this tab and return to Candor.");
            RedirectOutcome::Code(code.clone())
        }
        None => {
            respond("400 Bad Request", "No authorization code in this request.");
            RedirectOutcome::Ignored
        }
    }
}

/// Bridges `oauth2`'s transport-agnostic HTTP requests onto `ureq`
/// (already a dependency for `discover.rs`'s autoconfig fetch) instead
/// of pulling in `reqwest` just for this. The `oauth2` crate's own docs
/// are explicit that a custom HTTP client must not follow redirects
/// automatically (SSRF hardening — a malicious or compromised endpoint
/// could otherwise redirect the request, code/PKCE verifier or refresh
/// token included, somewhere else entirely). `ureq` *does* follow
/// redirects by default (up to 10, for any method) unless told not to
/// — `max_redirects(0)` below is that explicit opt-out, not a no-op.
fn ureq_http_client(request: oauth2::HttpRequest) -> Result<oauth2::HttpResponse, OAuthTransportError> {
    ureq_http_client_with(request, OAUTH_HTTP_TIMEOUT)
}

/// Whole-request budget for a token exchange or refresh. `ureq`'s default
/// is no timeout at all, and a refresh runs under a per-account lock — a
/// stalled endpoint would otherwise hold it, and a thread, forever.
const OAUTH_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn ureq_http_client_with(
    request: oauth2::HttpRequest,
    timeout: std::time::Duration,
) -> Result<oauth2::HttpResponse, OAuthTransportError> {
    let uri = request.uri().to_string();
    if request.method() != oauth2::http::Method::POST {
        return Err(OAuthTransportError(format!(
            "unsupported HTTP method {}",
            request.method()
        )));
    }

    let mut builder = ureq::post(&uri)
        .config()
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(true)
        .timeout_global(Some(timeout))
        .build();
    for (name, value) in request.headers() {
        if let Ok(v) = value.to_str() {
            builder = builder.header(name.as_str(), v);
        }
    }

    let mut response = builder
        .send(request.body().clone())
        .map_err(|e| OAuthTransportError(e.to_string()))?;

    let status = response.status();
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .read_to_end(&mut body)
        .map_err(|e| OAuthTransportError(e.to_string()))?;

    let mut out = oauth2::http::Response::builder().status(status);
    for (name, value) in response.headers() {
        out = out.header(name, value);
    }
    out.body(body).map_err(|e| OAuthTransportError(e.to_string()))
}

#[derive(Debug)]
struct OAuthTransportError(String);

impl std::fmt::Display for OAuthTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for OAuthTransportError {}

#[cfg(test)]
mod network_safety_tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Duration;

    fn post_to(url: &str) -> oauth2::HttpRequest {
        oauth2::http::Request::builder()
            .method(oauth2::http::Method::POST)
            .uri(url)
            .body(Vec::new())
            .unwrap()
    }

    /// Guards the unbounded wait: a token endpoint that accepts the
    /// connection and never answers used to block this call (and the
    /// refresh lock held around it) forever.
    #[test]
    fn a_token_endpoint_that_never_answers_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepter = std::thread::spawn(move || listener.accept().map(|(s, _)| s));

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = ureq_http_client_with(post_to(&format!("https://127.0.0.1:{port}/token")), Duration::from_millis(400));
            let _ = tx.send(result.is_err());
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(true), "the request hung instead of timing out");
        drop(accepter);
    }

    /// Tokens and refresh tokens must never be sent over plain HTTP, even
    /// if some caller built a URL that way.
    #[test]
    fn plain_http_is_refused_before_any_connection_is_made() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let result = ureq_http_client_with(post_to(&format!("http://127.0.0.1:{port}/token")), Duration::from_secs(5));

        assert!(result.is_err());
        assert!(listener.accept().is_err(), "a connection was made to a plain-http URL");
    }

    /// One account's stuck refresh must not block another's.
    #[test]
    fn refresh_locks_are_per_account() {
        let a = refresh_lock_for("lock_test_a");
        let _held = a.lock().unwrap();
        assert!(std::sync::Arc::ptr_eq(&a, &refresh_lock_for("lock_test_a")), "same account must share one lock");
        assert!(
            refresh_lock_for("lock_test_b").try_lock().is_ok(),
            "a different account was blocked by another account's refresh"
        );
    }
}

#[cfg(test)]
mod redirect_tests {
    use super::*;
    use std::time::Duration;

    fn listener() -> (TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    }

    /// Sends `line` to the port and returns whatever the server answered.
    fn request(port: u16, line: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(line.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    fn wait(l: &TcpListener, timeout_ms: u64, read_ms: u64) -> Result<String> {
        await_redirect(std::slice::from_ref(l), Duration::from_millis(timeout_ms), Duration::from_millis(read_ms), "GOOD")
    }

    #[test]
    fn the_real_redirect_is_accepted_and_answered() {
        let (l, port) = listener();
        let t = std::thread::spawn(move || request(port, "GET /?code=abc&state=GOOD HTTP/1.1\r\n\r\n"));
        assert_eq!(wait(&l, 5000, 2000).unwrap(), "abc");
        assert!(t.join().unwrap().contains("Signed in"));
    }

    /// A connection that says nothing must not hang the sign-in (no
    /// read timeout), and the first connection must not be the only one heard.
    #[test]
    fn a_silent_connection_does_not_block_the_real_redirect() {
        let (l, port) = listener();
        let _silent = TcpStream::connect(("127.0.0.1", port)).unwrap(); // connects, never sends
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            request(port, "GET /?code=abc&state=GOOD HTTP/1.1\r\n\r\n")
        });
        assert_eq!(wait(&l, 10_000, 300).unwrap(), "abc");
        t.join().unwrap();
    }

    /// A stray request (favicon, preconnect with a path, a local process
    /// guessing) neither ends the sign-in nor is believed.
    #[test]
    fn requests_without_the_right_state_are_answered_and_ignored() {
        let (l, port) = listener();
        let t = std::thread::spawn(move || {
            let a = request(port, "GET /favicon.ico HTTP/1.1\r\n\r\n");
            let b = request(port, "GET /?code=EVIL&state=WRONG HTTP/1.1\r\n\r\n");
            let c = request(port, "GET /?error=access_denied&state=WRONG HTTP/1.1\r\n\r\n");
            let d = request(port, "GET /?code=abc&state=GOOD HTTP/1.1\r\n\r\n");
            (a, b, c, d)
        });
        assert_eq!(wait(&l, 10_000, 2000).unwrap(), "abc", "the forged code must not be returned");
        let (a, b, c, d) = t.join().unwrap();
        for stray in [a, b, c] {
            assert!(stray.starts_with("HTTP/1.1 400"), "a stray request got no answer: {stray:?}");
        }
        assert!(d.starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn a_denial_with_the_right_state_ends_the_sign_in_with_the_reason() {
        let (l, port) = listener();
        let t = std::thread::spawn(move || {
            request(port, "GET /?error=access_denied&error_description=AADSTS65001+blocked&state=GOOD HTTP/1.1\r\n\r\n")
        });
        let err = wait(&l, 5000, 2000).unwrap_err().to_string();
        assert!(err.contains("access_denied") && err.contains("AADSTS65001 blocked"), "{err}");
        t.join().unwrap();
    }

    /// An endless request line is cut off, not buffered.
    #[test]
    fn an_oversized_request_line_is_refused() {
        let (l, port) = listener();
        let t = std::thread::spawn(move || {
            let big = format!("GET /?code=abc&state=GOOD&pad={} HTTP/1.1\r\n\r\n", "x".repeat(100_000));
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let _ = s.write_all(big.as_bytes());
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        });
        let result = wait(&l, 1500, 500);
        assert!(result.is_err(), "an oversized line was accepted");
        let _ = t.join();
    }

    #[test]
    fn it_gives_up_at_the_deadline() {
        let (l, _port) = listener();
        let started = std::time::Instant::now();
        assert!(wait(&l, 400, 200).unwrap_err().to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// V15a: the redirect URI is `http://localhost:{port}`, so a browser may
    /// deliver the code to either loopback family. `await_redirect` must
    /// hear whichever listener gets it, not just the first — the old
    /// single-listener form could not have accepted this at all.
    #[test]
    fn a_redirect_to_any_bound_listener_is_heard() {
        let (l1, _p1) = listener();
        let (l2, p2) = listener();
        let t = std::thread::spawn(move || request(p2, "GET /?code=abc&state=GOOD HTTP/1.1\r\n\r\n"));
        let got = await_redirect(
            &[l1, l2],
            Duration::from_millis(5000),
            Duration::from_millis(2000),
            "GOOD",
        )
        .unwrap();
        assert_eq!(got, "abc");
        assert!(t.join().unwrap().contains("Signed in"));
    }

    /// V15a: whatever families bind, they share one port and are all
    /// loopback — that shared port is what makes a single
    /// `http://localhost:{port}` redirect reach either of them.
    #[test]
    fn loopback_listeners_share_a_port_and_stay_on_loopback() {
        let listeners = bind_loopback_listeners().unwrap();
        assert!(!listeners.is_empty());
        let port = listeners[0].local_addr().unwrap().port();
        for l in &listeners {
            let addr = l.local_addr().unwrap();
            assert!(addr.ip().is_loopback(), "{addr} is not loopback");
            assert_eq!(addr.port(), port, "listeners landed on different ports");
        }
    }

    /// V15b: the deadline is checked at the top of every poll pass, not only
    /// when a poll finds nothing waiting. Six silent connections are queued
    /// in the backlog *before* the wait starts; each costs one `read_timeout`
    /// (200 ms) to handle, so the accept loop never idles while draining them
    /// — 1.2 s of back-to-back work. With the deadline (250 ms) enforced only
    /// on an idle pass (the old behavior) the wait would run that whole span;
    /// the fix makes it give up about one `read_timeout` past the deadline,
    /// well under the bound below. Deterministic: no timing race, because the
    /// silent connections each block for exactly the read timeout.
    #[test]
    fn queued_connections_cannot_push_the_wait_past_its_deadline() {
        let (l, port) = listener();
        // Held open and silent for the duration, so each sits in the backlog
        // and makes `handle_redirect_connection` block the full read timeout.
        let _queued: Vec<TcpStream> = (0..6).map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap()).collect();

        let started = std::time::Instant::now();
        let err = wait(&l, 250, 200).unwrap_err().to_string();
        let elapsed = started.elapsed();

        assert!(err.contains("timed out"), "{err}");
        assert!(
            elapsed < Duration::from_millis(700),
            "the deadline was not enforced while connections were queued: {elapsed:?}"
        );
    }
}
