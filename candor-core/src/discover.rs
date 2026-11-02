//! Server-settings autodiscovery for a new account's email domain.
//!
//! Deliberately does **not** query any third-party aggregator (e.g.
//! Mozilla's central ISPDB at autoconfig.thunderbird.net) — every lookup
//! here is tied to a source the user already trusts by using that email
//! address: a local table of well-known providers, the provider's own
//! self-hosted autoconfig endpoint, and DNS SRV records for the user's own
//! domain. Falls back to common hostname guesses, which are verified by an
//! actual TCP probe before being offered.
//!
//! No step here ever returns a plaintext (no-TLS) configuration — if a
//! source recommends one, that source's result is discarded rather than
//! downgraded.


use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use quick_xml::de::from_str as xml_from_str;
use serde::Deserialize;

use crate::config::Security;

#[derive(Debug, Clone)]
pub struct ServerSettings {
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_security: Security,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_security: Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryMethod {
    WellKnown,
    ProviderAutoconfig,
    DnsSrv,
    Guessed,
}

#[derive(Debug, Clone)]
pub struct Discovery {
    pub settings: ServerSettings,
    pub method: DiscoveryMethod,
}

pub async fn discover(domain: &str) -> Option<Discovery> {
    if let Some(settings) = well_known(domain) {
        return Some(Discovery {
            settings,
            method: DiscoveryMethod::WellKnown,
        });
    }
    if let Some(settings) = provider_autoconfig(domain).await {
        return Some(Discovery {
            settings,
            method: DiscoveryMethod::ProviderAutoconfig,
        });
    }
    if let Some(settings) = dns_srv(domain).await {
        return Some(Discovery {
            settings,
            method: DiscoveryMethod::DnsSrv,
        });
    }
    if let Some(settings) = guess_and_probe(domain).await {
        return Some(Discovery {
            settings,
            method: DiscoveryMethod::Guessed,
        });
    }
    None
}

struct WellKnownProvider {
    domains: &'static [&'static str],
    imap_host: &'static str,
    imap_port: u16,
    imap_security: Security,
    smtp_host: &'static str,
    smtp_port: u16,
    smtp_security: Security,
}

static WELL_KNOWN: &[WellKnownProvider] = &[
    WellKnownProvider {
        domains: &["gmail.com", "googlemail.com"],
        imap_host: "imap.gmail.com",
        imap_port: 993,
        imap_security: Security::ImplicitTls,
        smtp_host: "smtp.gmail.com",
        smtp_port: 465,
        smtp_security: Security::ImplicitTls,
    },
    WellKnownProvider {
        // Per Microsoft's own current consumer help page (verified
        // 2026-10-31): the SMTP host for a personal Outlook.com/
        // Hotmail/Live/MSN account is `smtp-mail.outlook.com`, NOT
        // `smtp.office365.com` — that one's the Microsoft 365
        // organizational (work/school) endpoint. Using the wrong one
        // here was a real, live-discovered bug: IMAP against
        // `outlook.office365.com` succeeded, but SMTP against the
        // org-tenant hostname produced a confusing auth rejection
        // for a genuine personal account.
        domains: &["outlook.com", "hotmail.com", "live.com", "msn.com"],
        imap_host: "outlook.office365.com",
        imap_port: 993,
        imap_security: Security::ImplicitTls,
        smtp_host: "smtp-mail.outlook.com",
        smtp_port: 587,
        smtp_security: Security::StartTls,
    },
    WellKnownProvider {
        domains: &["yahoo.com", "yahoo.co.uk", "ymail.com"],
        imap_host: "imap.mail.yahoo.com",
        imap_port: 993,
        imap_security: Security::ImplicitTls,
        smtp_host: "smtp.mail.yahoo.com",
        smtp_port: 465,
        smtp_security: Security::ImplicitTls,
    },
    WellKnownProvider {
        domains: &["fastmail.com", "fastmail.fm"],
        imap_host: "imap.fastmail.com",
        imap_port: 993,
        imap_security: Security::ImplicitTls,
        smtp_host: "smtp.fastmail.com",
        smtp_port: 465,
        smtp_security: Security::ImplicitTls,
    },
    WellKnownProvider {
        domains: &["icloud.com", "me.com", "mac.com"],
        imap_host: "imap.mail.me.com",
        imap_port: 993,
        imap_security: Security::ImplicitTls,
        smtp_host: "smtp.mail.me.com",
        smtp_port: 587,
        smtp_security: Security::StartTls,
    },
    WellKnownProvider {
        domains: &["zoho.com"],
        imap_host: "imap.zoho.com",
        imap_port: 993,
        imap_security: Security::ImplicitTls,
        smtp_host: "smtp.zoho.com",
        smtp_port: 465,
        smtp_security: Security::ImplicitTls,
    },
];

fn well_known(domain: &str) -> Option<ServerSettings> {
    let domain = domain.to_ascii_lowercase();
    WELL_KNOWN
        .iter()
        .find(|p| p.domains.contains(&domain.as_str()))
        .map(|p| ServerSettings {
            imap_host: p.imap_host.to_string(),
            imap_port: p.imap_port,
            imap_security: p.imap_security,
            smtp_host: p.smtp_host.to_string(),
            smtp_port: p.smtp_port,
            smtp_security: p.smtp_security,
        })
}

#[derive(Debug, Deserialize)]
struct ClientConfig {
    #[serde(rename = "emailProvider")]
    email_provider: EmailProvider,
}

#[derive(Debug, Deserialize)]
struct EmailProvider {
    #[serde(rename = "incomingServer", default)]
    incoming_server: Vec<XmlServer>,
    #[serde(rename = "outgoingServer", default)]
    outgoing_server: Vec<XmlServer>,
}

#[derive(Debug, Deserialize)]
struct XmlServer {
    #[serde(rename = "@type")]
    kind: String,
    hostname: String,
    port: u16,
    #[serde(rename = "socketType")]
    socket_type: String,
}

async fn provider_autoconfig(domain: &str) -> Option<ServerSettings> {
    let domain = domain.to_string();
    tokio::task::spawn_blocking(move || fetch_provider_autoconfig(&domain))
        .await
        .ok()
        .flatten()
}

const AUTOCONFIG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn fetch_provider_autoconfig(domain: &str) -> Option<ServerSettings> {
    let urls = [
        format!("https://autoconfig.{domain}/mail/config-v1.1.xml"),
        format!("https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml"),
    ];
    urls.iter()
        .filter_map(|url| fetch_autoconfig_body(url, AUTOCONFIG_TIMEOUT))
        .find_map(|body| parse_autoconfig_xml(&body))
}

/// HTTPS only, and no more than two redirects. The response decides where
/// your password gets sent, so it has to come from someone who holds a
/// valid certificate for the account's own domain — which is exactly
/// what TLS verification proves, and what a plain-HTTP fetch (or a
/// redirect down to one) throws away, letting anyone on the network
/// substitute their own server settings. The timeout bounds a server that
/// accepts the connection and then goes quiet; `ureq`'s default is none.
fn fetch_autoconfig_body(url: &str, timeout: std::time::Duration) -> Option<String> {
    let mut response = ureq::get(url)
        .config()
        .https_only(true)
        .max_redirects(2)
        .timeout_global(Some(timeout))
        .build()
        .call()
        .ok()?;
    response.body_mut().read_to_string().ok()
}

fn parse_autoconfig_xml(xml: &str) -> Option<ServerSettings> {
    let config: ClientConfig = xml_from_str(xml).ok()?;
    let incoming = config
        .email_provider
        .incoming_server
        .into_iter()
        .find(|s| s.kind == "imap")?;
    let outgoing = config
        .email_provider
        .outgoing_server
        .into_iter()
        .find(|s| s.kind == "smtp")?;

    Some(ServerSettings {
        imap_host: incoming.hostname,
        imap_port: incoming.port,
        imap_security: socket_type_to_security(&incoming.socket_type)?,
        smtp_host: outgoing.hostname,
        smtp_port: outgoing.port,
        smtp_security: socket_type_to_security(&outgoing.socket_type)?,
    })
}

/// Rejects anything that isn't TLS outright — an autoconfig entry
/// recommending "plain" is discarded, never downgraded-to.
fn socket_type_to_security(socket_type: &str) -> Option<Security> {
    match socket_type.to_ascii_uppercase().as_str() {
        "SSL" => Some(Security::ImplicitTls),
        "STARTTLS" => Some(Security::StartTls),
        _ => None,
    }
}

async fn dns_srv(domain: &str) -> Option<ServerSettings> {
    let resolver = TokioResolver::builder_tokio().ok()?.build().ok()?;

    let imap = match srv_lookup(&resolver, &format!("_imaps._tcp.{domain}."), domain).await {
        Some((host, port)) => Some((host, port, Security::ImplicitTls)),
        None => srv_lookup(&resolver, &format!("_imap._tcp.{domain}."), domain)
            .await
            .map(|(host, port)| (host, port, Security::StartTls)),
    }?;

    let smtp = match srv_lookup(&resolver, &format!("_submissions._tcp.{domain}."), domain).await {
        Some((host, port)) => Some((host, port, Security::ImplicitTls)),
        None => srv_lookup(&resolver, &format!("_submission._tcp.{domain}."), domain)
            .await
            .map(|(host, port)| (host, port, Security::StartTls)),
    }?;

    Some(ServerSettings {
        imap_host: imap.0,
        imap_port: imap.1,
        imap_security: imap.2,
        smtp_host: smtp.0,
        smtp_port: smtp.1,
        smtp_security: smtp.2,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SrvAnswer {
    priority: u16,
    weight: u16,
    host: String,
    port: u16,
}

/// Whether `host` is `domain` itself or a subdomain of it. Compared on
/// whole labels: `evil-example.com` and `example.com.evil.net` are not
/// in `example.com`, though a bare suffix test would accept the first.
pub(crate) fn host_in_domain(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Picks the record RFC 2782 says to try first (lowest priority, then
/// highest weight) — but only among targets inside the account's own
/// domain. SRV answers arrive over unauthenticated DNS, so anyone able to
/// forge one could name *their* server, which would present a perfectly
/// valid certificate for its own name, and then receive the user's
/// password at login. A legitimate setup that hosts mail elsewhere has
/// another way in (the provider's HTTPS autoconfig, the built-in table,
/// or entering the settings by hand); an unverifiable DNS answer is not
/// trusted to redirect credentials.
fn best_in_domain_srv(answers: Vec<SrvAnswer>, domain: &str) -> Option<(String, u16)> {
    answers
        .into_iter()
        .filter(|a| host_in_domain(&a.host, domain))
        .min_by_key(|a| (a.priority, std::cmp::Reverse(a.weight)))
        .map(|a| (a.host, a.port))
}

async fn srv_lookup(resolver: &TokioResolver, name: &str, domain: &str) -> Option<(String, u16)> {
    let lookup = resolver.lookup(name, RecordType::SRV).await.ok()?;
    let answers = lookup
        .answers()
        .iter()
        .filter_map(|record| {
            let RData::SRV(srv) = &record.data else {
                return None;
            };
            let host = srv.target.to_string().trim_end_matches('.').to_string();
            if host.is_empty() {
                // A target of "." means the service is explicitly unavailable.
                return None;
            }
            Some(SrvAnswer { priority: srv.priority, weight: srv.weight, host, port: srv.port })
        })
        .collect();
    best_in_domain_srv(answers, domain)
}

async fn guess_and_probe(domain: &str) -> Option<ServerSettings> {
    let imap_host = format!("imap.{domain}");
    let smtp_host = format!("smtp.{domain}");

    let (imap_ok, smtp_ok) = tokio::join!(
        probe_tcp(imap_host.clone(), 993),
        probe_tcp(smtp_host.clone(), 465),
    );

    if imap_ok && smtp_ok {
        Some(ServerSettings {
            imap_host,
            imap_port: 993,
            imap_security: Security::ImplicitTls,
            smtp_host,
            smtp_port: 465,
            smtp_security: Security::ImplicitTls,
        })
    } else {
        None
    }
}

async fn probe_tcp(host: String, port: u16) -> bool {
    // Bounded: an unreachable or filtered host would otherwise hold this
    // probe (and so account setup) for the OS's full connect timeout.
    tokio::task::spawn_blocking(move || {
        crate::sync::tcp_connect(&host, port, std::time::Duration::from_secs(5)).is_ok()
    })
        .await
        .unwrap_or(false)
}

#[cfg(test)]
mod trust_tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn host_membership_is_checked_on_whole_labels() {
        assert!(host_in_domain("imap.example.com", "example.com"));
        assert!(host_in_domain("example.com", "example.com"));
        assert!(host_in_domain("IMAP.Example.COM.", "example.com"), "case and trailing dot are ignored");
        assert!(!host_in_domain("evil-example.com", "example.com"), "bare suffix match");
        assert!(!host_in_domain("example.com.evil.net", "example.com"));
        assert!(!host_in_domain("imap.attacker.net", "example.com"));
        assert!(!host_in_domain("com", "example.com"));
    }

    fn answer(priority: u16, weight: u16, host: &str) -> SrvAnswer {
        SrvAnswer { priority, weight, host: host.to_string(), port: 993 }
    }

    /// Guards the credential-redirect bug: the first SRV answer used to
    /// win regardless of where it pointed, and the password went there.
    #[test]
    fn srv_targets_outside_the_accounts_domain_are_never_used() {
        let only_foreign = vec![answer(0, 100, "imap.attacker.net")];
        assert_eq!(best_in_domain_srv(only_foreign, "example.com"), None);

        // Even a better priority can't pull the choice off-domain.
        let mixed = vec![answer(0, 100, "imap.attacker.net"), answer(10, 0, "imap.example.com")];
        assert_eq!(best_in_domain_srv(mixed, "example.com"), Some(("imap.example.com".to_string(), 993)));
    }

    #[test]
    fn srv_priority_and_weight_are_honored() {
        let answers = vec![
            answer(20, 50, "backup.example.com"),
            answer(10, 10, "low-weight.example.com"),
            answer(10, 60, "preferred.example.com"),
        ];
        assert_eq!(best_in_domain_srv(answers, "example.com").unwrap().0, "preferred.example.com");
    }

    /// Autoconfig decides where the password goes, so it must not be
    /// fetchable over plain HTTP — checked by pointing it at a local
    /// server that would happily serve a valid-looking file.
    #[test]
    fn autoconfig_is_never_fetched_over_plain_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let body = fetch_autoconfig_body(
            &format!("http://127.0.0.1:{port}/mail/config-v1.1.xml"),
            std::time::Duration::from_secs(5),
        );

        assert!(body.is_none());
        assert!(listener.accept().is_err(), "a connection was made over plain http");
    }

    #[test]
    fn autoconfig_fetch_times_out_on_a_server_that_never_answers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _accepter = std::thread::spawn(move || listener.accept().map(|(s, _)| s));

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let body = fetch_autoconfig_body(
                &format!("https://127.0.0.1:{port}/mail/config-v1.1.xml"),
                std::time::Duration::from_millis(400),
            );
            let _ = tx.send(body.is_none());
        });
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)), Ok(true), "the fetch hung");
    }
}
