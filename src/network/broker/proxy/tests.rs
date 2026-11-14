use super::*;

#[test]
fn connect_targets_need_a_valid_host_and_port() {
    assert_eq!(
        parse_target("PyPI.org.:443"),
        Some(("pypi.org".to_string(), 443))
    );
    assert_eq!(
        parse_target("10.1.2.3:8443"),
        Some(("10.1.2.3".to_string(), 8443))
    );
    for bad in [
        "pypi.org",
        "pypi.org:",
        "pypi.org:0",
        "pypi.org:65536",
        "pypi.org:x",
        ":443",
        "[::1]:443",
        "a/b:443",
        "user@pypi.org:443",
    ] {
        assert_eq!(parse_target(bad), None, "{bad:?}");
    }
}

#[test]
fn only_public_addresses_are_tunnelled() {
    for ok in [
        "1.1.1.1",
        "151.101.0.223",
        "2606:4700::1111",
        "::ffff:8.8.8.8",
    ] {
        assert!(is_public(ok.parse().unwrap()), "{ok}");
    }
    for bad in [
        "127.0.0.1",
        "10.200.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "169.254.169.253",
        "100.64.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "192.0.0.8",
        "198.18.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::10.0.0.1",
        "fd00:ec2::254",
        "fe80::1",
        "ff02::1",
        "64:ff9b::a00:1",
        "2002:a00:1::1",
        "2001:db8::1",
    ] {
        assert!(!is_public(bad.parse().unwrap()), "{bad}");
    }
}

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(*k, v.parse().unwrap());
    }
    h
}

#[test]
fn the_token_comes_from_the_proxy_url_or_the_token_header() {
    use base64::Engine;
    let basic = |s: &str| {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(s)
        )
    };
    let ok = |pairs: &[(&'static str, &str)]| proxy_authorized(Some("tok"), &headers(pairs));
    assert!(ok(&[("proxy-authorization", &basic("qontain:tok"))]));
    assert!(ok(&[("proxy-authorization", &basic("tok:"))]));
    assert!(ok(&[("proxy-authorization", "bearer tok")]));
    assert!(ok(&[(auth::TOKEN_HEADER, "tok")]));
    assert!(!ok(&[("proxy-authorization", &basic("tok:wrong"))]));
    assert!(!ok(&[("proxy-authorization", "Basic !!!")]));
    assert!(!ok(&[("proxy-authorization", "Digest tok")]));
    assert!(!ok(&[("authorization", "Bearer tok")]));
    assert!(!ok(&[]));
    assert!(proxy_authorized(None, &HeaderMap::new()));
}
