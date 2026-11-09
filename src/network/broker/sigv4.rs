//! AWS Signature Version 4 for requests the broker sends with a broker-held
//! AWS credential (Bedrock). The agent's own signature covers the broker's
//! host and the `/egress/...` path, so it can never verify upstream: the
//! broker drops it and signs the request it actually sends.
//!
//! The broker has the whole request body before sending (it is buffered
//! within the body limit for admission), so the payload is hashed and
//! signed rather than sent as `UNSIGNED-PAYLOAD`. The signed headers are
//! `host`, `x-amz-date` and, with temporary credentials,
//! `x-amz-security-token`.

use axum::http::{HeaderMap, HeaderValue};
use ring::{digest, hmac};

/// AWS access keys. The secret parts never appear in `Debug` output.
#[derive(Clone)]
pub struct AwsKeys {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for AwsKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKeys")
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
}

/// RFC 3986 percent-encoding of everything but unreserved characters (and
/// `/` when `keep_slash`), as SigV4 specifies.
fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(Ok(v)) = bytes
                .get(i + 1..i + 3)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| std::str::from_utf8(h).ok())
                .map(|h| u8::from_str_radix(h, 16))
        {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The canonical query string: each name and value decoded, encoded
/// strictly, then sorted.
fn canonical_query(query: Option<&str>) -> String {
    let mut pairs: Vec<(String, String)> = query
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                uri_encode(&percent_decode(name), false),
                uri_encode(&percent_decode(value), false),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// What a request is signed for.
pub struct Scope<'a> {
    pub region: &'a str,
    pub service: &'a str,
    /// Seconds since the epoch.
    pub time: u64,
}

/// Sign a request about to be sent to `url`: set `x-amz-date`, the session
/// token if any, and `authorization` in `headers`.
pub fn sign(
    keys: &AwsKeys,
    scope: &Scope,
    method: &str,
    url: &reqwest::Url,
    headers: &mut HeaderMap,
    body: &[u8],
) {
    let amz_date = crate::state::clock::basic_timestamp(scope.time);
    let date = &amz_date[..8];
    let host = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    let mut signed: Vec<(&str, String)> = vec![("host", host), ("x-amz-date", amz_date.clone())];
    if let Some(token) = &keys.session_token {
        signed.push(("x-amz-security-token", token.clone()));
    }
    let canonical_headers: String = signed
        .iter()
        .map(|(n, v)| format!("{n}:{}\n", v.trim()))
        .collect();
    let signed_names = signed.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_names}\n{}",
        method.to_ascii_uppercase(),
        uri_encode(url.path(), true),
        canonical_query(url.query()),
        sha256_hex(body),
    );
    let credential_scope = format!("{date}/{}/{}/aws4_request", scope.region, scope.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", keys.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac_sha256(k_date.as_ref(), scope.region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), scope.service.as_bytes());
    let k_signing = hmac_sha256(k_service.as_ref(), b"aws4_request");
    let signature = hex(hmac_sha256(k_signing.as_ref(), string_to_sign.as_bytes()).as_ref());
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_names}, \
         Signature={signature}",
        keys.access_key_id
    );
    for (name, value) in signed.into_iter().skip(1) {
        if let Ok(mut value) = HeaderValue::from_str(&value) {
            value.set_sensitive(name == "x-amz-security-token");
            headers.insert(name, value);
        }
    }
    if let Ok(mut value) = HeaderValue::from_str(&authorization) {
        value.set_sensitive(true);
        headers.insert(axum::http::header::AUTHORIZATION, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    /// 2015-08-30T12:36:00Z, the AWS SigV4 test suite's time.
    const TIME: u64 = 1_440_938_160;

    fn keys(token: Option<&str>) -> AwsKeys {
        AwsKeys {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: SECRET.into(),
            session_token: token.map(String::from),
        }
    }

    fn signed(
        keys: &AwsKeys,
        region: &str,
        service: &str,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let scope = Scope {
            region,
            service,
            time: TIME,
        };
        sign(
            keys,
            &scope,
            method,
            &reqwest::Url::parse(url).unwrap(),
            &mut headers,
            body,
        );
        headers
    }

    fn signature(headers: &HeaderMap) -> &str {
        let auth = headers["authorization"].to_str().unwrap();
        auth.rsplit_once("Signature=").unwrap().1
    }

    #[test]
    fn the_aws_test_suite_get_vanilla_vector() {
        let h = signed(
            &keys(None),
            "us-east-1",
            "service",
            "GET",
            "https://example.amazonaws.com/",
            b"",
        );
        assert_eq!(
            h["authorization"],
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert_eq!(h["x-amz-date"], "20150830T123600Z");
        assert!(h["authorization"].is_sensitive());
    }

    /// Signatures computed by botocore's SigV4Auth for the same requests at
    /// the same time.
    #[test]
    fn signatures_match_an_independent_implementation() {
        let h = signed(
            &keys(None),
            "us-east-1",
            "service",
            "GET",
            "https://example.amazonaws.com/?Param2=value2&Param1=value1",
            b"",
        );
        assert_eq!(
            signature(&h),
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
        );

        let h = signed(
            &keys(Some("SESSIONTOKEN")),
            "us-east-1",
            "bedrock",
            "POST",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-haiku-20240307-v1:0/converse",
            br#"{"messages":[]}"#,
        );
        assert_eq!(
            signature(&h),
            "05bed3a48249c0dfc939c292afd2ef12ff273b791626a71c7af8db76498ab313"
        );
        assert!(
            h["authorization"]
                .to_str()
                .unwrap()
                .contains("SignedHeaders=host;x-amz-date;x-amz-security-token,")
        );
        assert_eq!(h["x-amz-security-token"], "SESSIONTOKEN");

        let h = signed(
            &keys(None),
            "eu-west-1",
            "bedrock",
            "post",
            "http://127.0.0.1:8080/model/a%3Ab/invoke?b=2&a=1%202",
            b"x",
        );
        assert_eq!(
            signature(&h),
            "0df64991c5fd6f7e741863312c3b3889e37d9f4e7b151670163369c50be8fdb0"
        );
    }

    #[test]
    fn keys_never_show_in_debug() {
        let shown = format!("{:?}", keys(Some("SESSIONTOKEN")));
        assert!(!shown.contains("AKIDEXAMPLE") && !shown.contains(SECRET));
        assert!(!shown.contains("SESSIONTOKEN"));
    }
}
