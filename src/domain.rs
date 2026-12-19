//! Domain normalisation, cookie scoping, and blocklist rules.

use url::Url;

/// Normalise a user-supplied domain or URL to a lowercase host.
///
/// Accepts `example.com`, `.example.com`, and `https://example.com/path`.
/// Ports, paths, and schemes are discarded; bare hostnames only after that.
pub fn normalize_domain(input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    let host = if input.contains("://") {
        Url::parse(input).ok()?.host_str()?.to_owned()
    } else {
        input.trim_matches('.').to_owned()
    };
    let host = host.trim_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.contains('/')
        || host.contains(' ')
        || host.contains('@')
        || host.contains(':')
    {
        return None;
    }
    if host.split('.').any(|part| {
        part.is_empty()
            || part.len() > 63
            || part.starts_with('-')
            || part.ends_with('-')
            || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) || url::Host::parse(&host).ok()?.to_string() != host
    {
        return None;
    }
    Some(host)
}

/// True when `cookie_domain` is `requested` or one of its parent domains.
///
/// This intentionally does not include subdomains of `requested`: asking for
/// `github.com` must not pull `api.github.com` cookies, but asking for
/// `api.github.com` may pull `.github.com` cookies because the browser would
/// send them there.
pub fn cookie_domain_matches(cookie_domain: &str, requested: &str) -> bool {
    let domain = cookie_domain
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    let requested = requested.trim_matches('.').to_ascii_lowercase();
    !domain.is_empty()
        && (domain == requested
            || (cookie_domain.trim().starts_with('.')
                && requested.ends_with(&format!(".{domain}"))))
}

/// True when `domain` is listed, or is a subdomain of a listed domain.
pub fn is_blocked(domain: &str, blocked: &[String]) -> bool {
    let domain = domain.trim_start_matches('.').to_ascii_lowercase();
    blocked.iter().any(|entry| {
        let entry = entry.trim_start_matches('.').to_ascii_lowercase();
        !entry.is_empty() && (domain == entry || domain.ends_with(&format!(".{entry}")))
    })
}

/// The default hard blocklist. These are never exported, even if requested.
pub const HARD_BLOCKED: &[&str] = &["1password.com", "1passwordusercontent.com", "agilebits.com"];

pub(crate) fn local_endpoint(value: &str, schemes: &[&str]) -> anyhow::Result<Url> {
    let url = Url::parse(value)?;
    let local = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain("localhost")) => true,
        _ => false,
    };
    anyhow::ensure!(
        local
            && schemes.contains(&url.scheme())
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "expected a loopback endpoint without credentials"
    );
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_endpoints() {
        for value in ["http://localhost:9222", "http://127.0.0.1", "http://[::1]"] {
            assert!(local_endpoint(value, &["http"]).is_ok());
        }
        for value in [
            "http://example.com",
            "http://localhost@example.org",
            "http://user@localhost",
            "file:///tmp/x",
            "ws://127.0.0.1",
        ] {
            assert!(local_endpoint(value, &["http"]).is_err());
        }
    }

    #[test]
    fn normalises_hosts_and_urls() {
        assert_eq!(
            normalize_domain("Example.COM").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain(".example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain("https://Example.com:8443/a/b").as_deref(),
            Some("example.com")
        );
        assert_eq!(normalize_domain("127.0.0.1").as_deref(), Some("127.0.0.1"));
        assert_eq!(normalize_domain("example.com:8080"), None);
        assert_eq!(normalize_domain("https://"), None);
        assert_eq!(normalize_domain(" "), None);
    }

    #[test]
    fn matches_parent_cookie_domains_only() {
        assert!(cookie_domain_matches(".github.com", "github.com"));
        assert!(cookie_domain_matches("github.com", "github.com"));
        assert!(cookie_domain_matches(".github.com", "api.github.com"));
        assert!(!cookie_domain_matches("github.com", "api.github.com"));
        assert!(!cookie_domain_matches("api.github.com", "github.com"));
        assert!(!cookie_domain_matches("example.com", "notexample.com"));
    }

    #[test]
    fn blocklist_covers_subdomains() {
        let blocked = vec!["1password.com".to_string()];
        assert!(is_blocked("1password.com", &blocked));
        assert!(is_blocked("my.1password.com", &blocked));
        assert!(!is_blocked("example.com", &blocked));
        assert!(!is_blocked("not1password.com", &blocked));
    }
}
