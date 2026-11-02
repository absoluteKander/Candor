//! An HTTP agent for fetching a URL a *message* chose — a remote image the
//! user clicked on — which must only ever reach the public internet.
//!
//! A sender picks the URL, so without this a clicked placeholder could be a
//! GET to `http://192.168.1.1/reboot` or `http://127.0.0.1:631/…`: a
//! request forged from the user's own machine against whatever listens on
//! their LAN or loopback. Refusing is done where names become addresses —
//! in the resolver — rather than by inspecting the URL first, so it holds
//! for a hostname that resolves to a private address, for every redirect
//! hop, and for a name that changes its answer between a check and a
//! connect (DNS rebinding): the connection can only be made to an address
//! this module has just approved.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// A browser-typical User-Agent. The default (`ureq/3.x`) names this
/// program, which tells the sender — and anyone watching the connection —
/// that the reader is a Candor user.
const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";

/// Whether `ip` is an ordinary public address: not loopback, private,
/// link-local, shared (CGNAT), unspecified, multicast, broadcast, or
/// documentation space. IPv4 addresses wrapped in IPv6 are judged as IPv4.
pub fn is_public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10, carrier-grade NAT
        || a >= 240) // reserved
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local())
}

/// The system resolver, minus every non-public answer. A name with only
/// private answers fails as "host not found".
#[derive(Debug)]
struct PublicOnlyResolver;

impl Resolver for PublicOnlyResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let all = DefaultResolver::default().resolve(uri, config, timeout)?;
        let mut public = self.empty();
        for addr in all.iter().filter(|a| is_public_address(a.ip())) {
            public.push(*addr);
        }
        if public.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(public)
    }
}

/// An agent for message-chosen URLs: public addresses only (every hop),
/// the given whole-request `timeout`, at most `max_redirects`, and a
/// generic User-Agent.
pub fn agent(timeout: Duration, max_redirects: u32) -> ureq::Agent {
    let config = ureq::config::Config::builder()
        .timeout_global(Some(timeout))
        .max_redirects(max_redirects)
        .user_agent(USER_AGENT)
        // No proxy, even if `HTTP(S)_PROXY`/`ALL_PROXY` is set in the
        // environment (ureq honours those by default). Through a proxy it is
        // the *proxy's* address this agent resolves and vets, while the proxy
        // resolves the message-chosen host itself — so the loopback/LAN guard
        // below would be bypassed, and a proxy on localhost would make every
        // image fail with no explanation. A clicked image goes straight out.
        .proxy(None)
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::default(), PublicOnlyResolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_loopback_and_special_addresses_are_refused() {
        for s in [
            "127.0.0.1", "127.8.9.10", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
            "169.254.169.254", "0.0.0.0", "0.1.2.3", "100.64.0.1", "100.127.255.255", "255.255.255.255",
            "224.0.0.1", "192.0.2.1", "240.0.0.1", "::1", "::", "fc00::1", "fd12:3456::1", "fe80::1",
            "ff02::1", "::ffff:127.0.0.1", "::ffff:192.168.0.1", "::ffff:10.1.2.3",
        ] {
            assert!(!is_public_address(ip(s)), "{s} must not be treated as public");
        }
    }

    #[test]
    fn ordinary_public_addresses_are_allowed() {
        for s in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "100.63.255.255", "100.128.0.1", "172.32.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(is_public_address(ip(s)), "{s} should be public");
        }
    }

    /// The property that matters, end to end: a real request to a listener
    /// on loopback never connects, and — by name, not just by literal —
    /// neither does `localhost`.
    #[test]
    fn the_agent_never_connects_to_loopback() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        for host in ["127.0.0.1", "localhost", "[::1]"] {
            let result = agent(Duration::from_secs(5), 5).get(&format!("http://{host}:{port}/")).call();
            assert!(result.is_err(), "{host} must be refused");
        }
        assert!(listener.accept().is_err(), "something connected to the loopback listener");
    }

    /// ureq honours `HTTP(S)_PROXY`/`ALL_PROXY` by default, and through
    /// a proxy it is the proxy's address this agent vets while the proxy
    /// resolves the message-chosen host — bypassing the loopback/LAN guard.
    /// The agent must carry no proxy, whatever the environment says.
    /// (Asserted on the built config rather than via env vars, which are
    /// process-global and unsafe to mutate under test parallelism.)
    #[test]
    fn the_agent_uses_no_proxy() {
        assert!(
            agent(Duration::from_secs(5), 5).config().proxy().is_none(),
            "a proxy would resolve the image host itself, defeating the public-address check"
        );
    }
}
