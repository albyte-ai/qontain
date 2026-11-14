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
