use std::net::IpAddr;

/// The one header the caller trusts to carry the client IP.
///
/// Every proxy header is client-controlled and trivially spoofable unless the app
/// sits behind the proxy that sets it, and that proxy overwrites or appends the
/// header on every request. Pick the source that matches your deployment; there is
/// no fallback to other headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIpSource<'a> {
    /// A single-value header such as `cf-connecting-ip` or `x-real-ip`.
    Header(&'a str),
    /// `x-forwarded-for`, taking the entry `hops` positions from the right
    /// (0 = rightmost, the address appended by the nearest proxy).
    XForwardedFor { hops: usize },
}

/// Extract the client IP from `source` via a caller-supplied header getter.
///
/// Returns `None` when the header is absent, the `x-forwarded-for` list is shorter
/// than `hops + 1`, or the selected value is not an IP address. Does no proxy-trust
/// validation: choosing a `source` that only your trusted proxy can set is the
/// caller's responsibility.
pub fn client_ip<'h, F>(source: ClientIpSource<'_>, get: F) -> Option<IpAddr>
where
    F: Fn(&str) -> Option<&'h str>,
{
    let value = match source {
        ClientIpSource::Header(name) => get(name)?,
        ClientIpSource::XForwardedFor { hops } => get("x-forwarded-for")?.rsplit(',').nth(hops)?,
    };
    value.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    fn headers(name: &str) -> Option<&'static str> {
        match name {
            "x-forwarded-for" => Some("198.51.100.9, 203.0.113.7, 10.0.0.1"),
            "cf-connecting-ip" => Some(" 192.0.2.4 "),
            _ => None,
        }
    }

    #[test]
    fn single_value_header() {
        assert_eq!(
            client_ip(ClientIpSource::Header("cf-connecting-ip"), headers),
            ip("192.0.2.4")
        );
    }

    #[test]
    fn named_header_has_no_fallback() {
        assert_eq!(
            client_ip(ClientIpSource::Header("x-real-ip"), headers),
            None
        );
    }

    #[test]
    fn forwarded_for_counts_from_the_right() {
        let src = |hops| ClientIpSource::XForwardedFor { hops };
        assert_eq!(client_ip(src(0), headers), ip("10.0.0.1"));
        assert_eq!(client_ip(src(1), headers), ip("203.0.113.7"));
        assert_eq!(client_ip(src(2), headers), ip("198.51.100.9"));
        assert_eq!(client_ip(src(3), headers), None);
    }

    #[test]
    fn none_when_no_headers() {
        assert_eq!(
            client_ip(ClientIpSource::XForwardedFor { hops: 0 }, |_| None),
            None
        );
    }

    #[test]
    fn rejects_non_ip_value() {
        let get = |_: &str| Some("unknown");
        assert_eq!(client_ip(ClientIpSource::Header("x-real-ip"), get), None);
    }
}
