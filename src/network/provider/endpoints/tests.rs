use super::*;

fn metered(host: &str, path: &str) -> Option<String> {
    match classify(host, "POST", path) {
        Endpoint::Metered { model, .. } => model,
        other => panic!("{host}/{path}: {other:?}"),
    }
}

fn is_unmetered(host: &str, method: &str, path: &str) -> bool {
    matches!(classify(host, method, path), Endpoint::Unmetered { .. })
}

fn is_safe(host: &str, method: &str, path: &str) -> bool {
    matches!(classify(host, method, path), Endpoint::Safe { .. })
}

#[test]
fn anthropic_and_openai_generations_are_metered_and_batches_are_not() {
    assert_eq!(metered("api.anthropic.com", "v1/messages"), None);
    assert_eq!(metered("api.anthropic.com:443", "/v1/messages"), None);
    assert!(is_safe(
        "api.anthropic.com",
        "POST",
        "v1/messages/count_tokens"
    ));
    assert!(is_safe("api.anthropic.com", "GET", "v1/models"));
    assert!(is_safe(
        "api.anthropic.com",
        "GET",
        "v1/messages/batches/b1/results"
    ));
    assert_eq!(
        classify("api.anthropic.com", "POST", "v1/messages/batches"),
        Endpoint::Unmetered {
            provider: "anthropic",
            what: BATCH
        }
    );
    assert!(is_unmetered("api.anthropic.com", "POST", "v1/files"));
    assert!(is_unmetered("api.anthropic.com", "POST", "v2/messages"));
    assert!(is_unmetered("api.anthropic.com", "GET", ""));

    for path in [
        "v1/chat/completions",
        "v1/completions",
        "v1/responses",
        "v1/embeddings",
    ] {
        assert_eq!(metered("api.openai.com", path), None);
    }
    assert!(is_safe("api.openai.com", "GET", "v1/models/gpt-5"));
    assert!(is_safe("api.openai.com", "POST", "v1/moderations"));
    assert!(is_unmetered("api.openai.com", "POST", "v1/batches"));
    assert!(is_unmetered("api.openai.com", "POST", "v1/files"));
    assert!(is_unmetered(
        "api.openai.com",
        "POST",
        "v1/images/generations"
    ));
    assert!(is_safe("api.openai.com", "GET", "v1/batches/b1"));
}

#[test]
fn non_canonical_paths_never_match_a_listed_endpoint() {
    for path in [
        "v1/models/../messages",
        "v1//messages",
        "v1/./messages",
        "v1/messages/",
    ] {
        assert!(is_unmetered("api.anthropic.com", "POST", path), "{path}");
        assert!(is_unmetered("api.anthropic.com", "GET", path), "{path}");
    }
}

#[rstest::rstest]
#[case::encoded_dot_dot("v1/messages/batches/%2e%2e/%2e%2e/%2e%2e/v1/messages")]
#[case::mixed_case_encoding("v1/messages/batches/%2E./.%2e/x")]
#[case::encoded_dot("v1/messages/batches/%2e/x")]
#[case::backslash("v1/messages/batches/x\\..\\..\\..\\v1")]
fn a_path_the_upstream_url_rewrites_is_never_a_free_endpoint(#[case] path: &str) {
    assert!(is_unmetered("api.anthropic.com", "GET", path), "{path}");
}

#[rstest::rstest]
#[case(".", true)]
#[case("..", true)]
#[case("%2e", true)]
#[case("%2E%2e", true)]
#[case(".%2E", true)]
#[case("%2e.", true)]
#[case("a\\b", true)]
#[case("...", false)]
#[case("%2e%2e%2e", false)]
#[case("%252e", false)]
#[case("v1", false)]
#[case("", false)]
fn dot_segments_in_any_encoding_and_backslashes_are_rewritten(
    #[case] segment: &str,
    #[case] rewritten: bool,
) {
    assert_eq!(is_rewritten_segment(segment), rewritten);
}

#[rstest::rstest]
#[case("v1/batches/%2e%2e/files", "/v1/files")]
#[case("v1\\messages", "/v1/messages")]
#[case("v1/%2E/x", "/v1/x")]
fn the_upstream_url_does_rewrite_those_paths(#[case] path: &str, #[case] sent: &str) {
    let mut url = reqwest::Url::parse("https://api.anthropic.com/").unwrap();
    url.set_path(path);
    assert_eq!(url.path(), sent);
}

#[test]
fn models_named_in_the_url_are_extracted() {
    assert_eq!(
        metered(
            "bedrock-runtime.us-east-1.amazonaws.com",
            "model/anthropic.claude-sonnet-4-5-20250929-v1:0/invoke"
        )
        .as_deref(),
        Some("anthropic.claude-sonnet-4-5-20250929-v1:0")
    );
    assert_eq!(
        metered(
            "bedrock-runtime-fips.us-east-1.amazonaws.com",
            "model/arn:aws:bedrock:us-east-1:1:inference-profile/us.anthropic.claude-haiku-4-5-v1:0/converse-stream"
        )
        .as_deref(),
        Some("arn:aws:bedrock:us-east-1:1:inference-profile/us.anthropic.claude-haiku-4-5-v1:0")
    );
    assert!(is_safe(
        "bedrock-runtime.us-east-1.amazonaws.com",
        "POST",
        "model/m/count-tokens"
    ));
    assert!(is_unmetered(
        "bedrock-runtime.us-east-1.amazonaws.com",
        "POST",
        "async-invoke"
    ));
    assert!(is_unmetered(
        "bedrock.us-east-1.amazonaws.com",
        "POST",
        "model-invocation-job"
    ));
    assert!(is_safe(
        "bedrock.us-east-1.amazonaws.com",
        "GET",
        "foundation-models"
    ));
    assert!(is_unmetered(
        "bedrock-agent-runtime.us-east-1.amazonaws.com",
        "POST",
        "agents/a/agentAliases/b/sessions/c/text"
    ));

    let gemini = "generativelanguage.googleapis.com";
    assert_eq!(
        metered(gemini, "v1beta/models/gemini-2.5-flash:generateContent").as_deref(),
        Some("gemini-2.5-flash")
    );
    assert_eq!(
        metered(gemini, "v1/models/gemini-2.5-pro:streamGenerateContent").as_deref(),
        Some("gemini-2.5-pro")
    );
    assert_eq!(metered(gemini, "v1beta/openai/chat/completions"), None);
    assert!(is_safe(
        gemini,
        "POST",
        "v1beta/models/gemini-2.5-pro:countTokens"
    ));
    assert!(is_safe(gemini, "GET", "v1beta/models"));
    assert!(is_unmetered(
        gemini,
        "POST",
        "v1beta/models/gemini-2.5-pro:batchGenerateContent"
    ));
    assert!(is_unmetered(gemini, "POST", "v1beta/cachedContents"));
    assert!(is_unmetered(gemini, "POST", "v2/models/m:generateContent"));

    assert_eq!(
        metered(
            "us-central1-aiplatform.googleapis.com",
            "v1/projects/p/locations/us-central1/publishers/anthropic/models/claude-sonnet-4-5@20250929:rawPredict"
        )
        .as_deref(),
        Some("claude-sonnet-4-5@20250929")
    );
    assert!(is_unmetered(
        "aiplatform.googleapis.com",
        "POST",
        "v1/projects/p/locations/l/batchPredictionJobs"
    ));

    let azure = "my-resource.openai.azure.com";
    assert_eq!(
        metered(azure, "openai/deployments/prod-gpt4o/chat/completions").as_deref(),
        Some("prod-gpt4o")
    );
    assert_eq!(metered(azure, "openai/v1/responses"), None);
    assert_eq!(
        metered("r.services.ai.azure.com", "models/chat/completions"),
        None
    );
    assert!(is_unmetered(azure, "POST", "openai/batches"));
    assert!(is_unmetered(azure, "POST", "openai/v1/files"));
    assert!(is_safe(azure, "GET", "openai/models"));
    assert!(is_unmetered(
        azure,
        "POST",
        "openai/deployments/d/images/generations"
    ));
}

#[test]
fn other_hosts_are_not_providers() {
    for host in [
        "example.com",
        "openai.com",
        "evil-api.anthropic.com.example",
        "bedrock.example.com",
    ] {
        assert_eq!(
            classify(host, "POST", "v1/messages"),
            Endpoint::NotProvider,
            "{host}"
        );
    }
    assert_eq!(Endpoint::NotProvider.provider(), None);
    assert_eq!(
        classify("api.openai.com", "post", "v1/responses").provider(),
        Some("openai")
    );
}
