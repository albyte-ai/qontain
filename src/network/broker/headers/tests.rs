use super::*;

fn map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(*k, v.parse().unwrap());
    }
    h
}

#[test]
fn hop_by_hop_and_connection_listed_headers_never_cross() {
    let inbound = map(&[
        ("connection", "keep-alive, X-Secret-Hop"),
        ("x-secret-hop", "1"),
        ("keep-alive", "timeout=5"),
        ("te", "trailers"),
        ("trailer", "x-t"),
        ("upgrade", "websocket"),
        ("proxy-authorization", "Basic abc"),
        ("proxy-connection", "keep-alive"),
        ("transfer-encoding", "chunked"),
        ("x-forwarded-for", "1.2.3.4"),
        ("forwarded", "for=1.2.3.4"),
        ("x-real-ip", "1.2.3.4"),
        ("x-qontain-token", "tok"),
        ("accept-encoding", "gzip"),
        ("x-api-key", "k"),
        ("authorization", "Bearer sk"),
    ]);
    let out = upstream_request(&inbound, false, None);
    let names: Vec<_> = out.keys().map(|k| k.as_str()).collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert_eq!(out["x-api-key"], "k");
    assert_eq!(out["authorization"], "Bearer sk");
    assert_eq!(out["accept-encoding"], "identity");

    assert!(!upstream_request(&inbound, true, None).contains_key("authorization"));

    let response = agent_response(&map(&[
        ("connection", "x-up"),
        ("x-up", "1"),
        ("proxy-authenticate", "Basic"),
        ("content-length", "5"),
        ("content-type", "application/json"),
    ]));
    assert_eq!(response.len(), 1);
    assert_eq!(response["content-type"], "application/json");
}

#[test]
fn a_held_credential_replaces_every_agent_credential() {
    let inbound = map(&[
        ("authorization", "Bearer sk-attacker"),
        ("x-api-key", "sk-attacker"),
        ("api-key", "sk-attacker"),
        ("x-goog-api-key", "sk-attacker"),
        ("x-custom-key", "sk-attacker"),
        ("content-type", "application/json"),
    ]);
    let credential = Credential::new("h", "x-custom-key", "sk-operator").unwrap();
    let out = upstream_request(&inbound, false, Some(&credential));
    let values: Vec<_> = out.values().map(|v| v.to_str().unwrap()).collect();
    assert!(!values.iter().any(|v| v.contains("sk-attacker")), "{out:?}");
    assert_eq!(out.get_all("x-custom-key").iter().count(), 1);
    assert_eq!(out["x-custom-key"], "sk-operator");
    assert_eq!(out["content-type"], "application/json");

    let bearer = Credential::new("h", "authorization", "Bearer sk-operator").unwrap();
    let out = upstream_request(&inbound, false, Some(&bearer));
    assert_eq!(out["authorization"], "Bearer sk-operator");
    assert!(!out.contains_key("x-api-key"));
}

#[test]
fn api_key_query_parameters_are_dropped_only_with_a_held_credential() {
    let credential = Credential::new("h", "x-goog-api-key", "k").unwrap();
    assert_eq!(
        upstream_query(Some("alt=sse&key=attacker&KEY=x"), Some(&credential)).as_deref(),
        Some("alt=sse")
    );
    assert_eq!(
        upstream_query(Some("key=attacker"), Some(&credential)),
        None
    );
    assert_eq!(
        upstream_query(Some("alt=sse&key=mine"), None).as_deref(),
        Some("alt=sse&key=mine")
    );
    assert_eq!(upstream_query(None, Some(&credential)), None);
}

#[test]
fn an_api_key_parameter_with_a_percent_encoded_name_is_dropped_too() {
    let credential = Credential::new("h", "x-goog-api-key", "sk-operator").unwrap();
    assert_eq!(
        upstream_query(
            Some("alt=sse&k%65y=sk-attacker&api%5Fkey=sk-attacker&%4B%45%59=sk-attacker"),
            Some(&credential)
        )
        .as_deref(),
        Some("alt=sse")
    );
    assert_eq!(
        recorded_query(Some("k%65y=sk-agent&alt=sse")).as_deref(),
        Some("alt=sse"),
        "the flight recorder never keeps an encoded key either"
    );
    assert_eq!(
        without_key_params("x%2Damz-security-token=t&a=1", true).as_deref(),
        Some("a=1"),
        "an encoded AWS parameter is dropped for a SigV4 credential"
    );
}
