use super::*;
use rstest::rstest;

const ANTHROPIC: &str = "api.anthropic.com";
const OPENAI: &str = "api.openai.com";
const GEMINI: &str = "generativelanguage.googleapis.com";
const VERTEX: &str = "us-central1-aiplatform.googleapis.com";
const VERTEX_GLOBAL: &str = "aiplatform.googleapis.com";
const BEDROCK_RUNTIME: &str = "bedrock-runtime.us-east-1.amazonaws.com";
const BEDROCK_RUNTIME_FIPS: &str = "bedrock-runtime-fips.us-east-1.amazonaws.com";
const BEDROCK_CONTROL: &str = "bedrock.us-east-1.amazonaws.com";
const BEDROCK_AGENT_RUNTIME: &str = "bedrock-agent-runtime.us-east-1.amazonaws.com";
const AZURE_OPENAI: &str = "my-resource.openai.azure.com";
const AZURE_COGNITIVE: &str = "my-resource.cognitiveservices.azure.com";
const AZURE_AI: &str = "my-resource.services.ai.azure.com";
const VERTEX_MODELS: &str = "v1/projects/p/locations/us-central1/publishers/anthropic/models";
const VERTEX_OPENAPI: &str = "v1/projects/p/locations/us-central1/endpoints/openapi";

fn metered(provider: &'static str, model: Option<&str>) -> Endpoint {
    Endpoint::Metered {
        provider,
        model: model.map(str::to_string),
    }
}

#[rstest]
#[case::anthropic_messages(ANTHROPIC, "v1/messages", "anthropic", None)]
#[case::anthropic_with_a_port_and_a_leading_slash(
    "api.anthropic.com:443",
    "/v1/messages",
    "anthropic",
    None
)]
#[case::anthropic_text_completions(ANTHROPIC, "v1/complete", "anthropic", None)]
#[case::openai_chat_completions(OPENAI, "v1/chat/completions", "openai", None)]
#[case::openai_completions(OPENAI, "v1/completions", "openai", None)]
#[case::openai_responses(OPENAI, "v1/responses", "openai", None)]
#[case::openai_embeddings(OPENAI, "v1/embeddings", "openai", None)]
#[case::gemini_generate_content(
    GEMINI,
    "v1beta/models/gemini-2.5-flash:generateContent",
    "gemini",
    Some("gemini-2.5-flash")
)]
#[case::gemini_stream_generate_content(
    GEMINI,
    "v1/models/gemini-2.5-pro:streamGenerateContent",
    "gemini",
    Some("gemini-2.5-pro")
)]
#[case::gemini_embed_content(
    GEMINI,
    "v1alpha/models/text-embedding-004:embedContent",
    "gemini",
    Some("text-embedding-004")
)]
#[case::gemini_batch_embed_contents(
    GEMINI,
    "v1beta/models/text-embedding-004:batchEmbedContents",
    "gemini",
    Some("text-embedding-004")
)]
#[case::gemini_tuned_model(
    GEMINI,
    "v1beta/tunedModels/mine:generateContent",
    "gemini",
    Some("mine")
)]
#[case::gemini_openai_compatible(GEMINI, "v1beta/openai/chat/completions", "gemini", None)]
#[case::vertex_raw_predict(
    VERTEX,
    "v1/projects/p/locations/us-central1/publishers/anthropic/models/claude-sonnet-4-5@20250929:rawPredict",
    "vertex",
    Some("claude-sonnet-4-5@20250929")
)]
#[case::vertex_stream_raw_predict(VERTEX_GLOBAL, &format!("{VERTEX_MODELS}/claude-haiku-4-5:streamRawPredict"), "vertex", Some("claude-haiku-4-5"))]
#[case::vertex_predict(VERTEX, &format!("{VERTEX_MODELS}/m:predict"), "vertex", Some("m"))]
#[case::vertex_openai_compatible(VERTEX, &format!("{VERTEX_OPENAPI}/chat/completions"), "vertex", None)]
#[case::bedrock_invoke(
    BEDROCK_RUNTIME,
    "model/anthropic.claude-sonnet-4-5-20250929-v1:0/invoke",
    "bedrock",
    Some("anthropic.claude-sonnet-4-5-20250929-v1:0")
)]
#[case::bedrock_invoke_with_response_stream(
    BEDROCK_RUNTIME,
    "model/m/invoke-with-response-stream",
    "bedrock",
    Some("m")
)]
#[case::bedrock_converse(BEDROCK_RUNTIME, "model/m/converse", "bedrock", Some("m"))]
#[case::bedrock_an_inference_profile_arn_spanning_segments(
    BEDROCK_RUNTIME_FIPS,
    "model/arn:aws:bedrock:us-east-1:1:inference-profile/us.anthropic.claude-haiku-4-5-v1:0/converse-stream",
    "bedrock",
    Some("arn:aws:bedrock:us-east-1:1:inference-profile/us.anthropic.claude-haiku-4-5-v1:0")
)]
#[case::azure_a_deployment(
    AZURE_OPENAI,
    "openai/deployments/prod-gpt4o/chat/completions",
    "azure",
    Some("prod-gpt4o")
)]
#[case::azure_a_deployment_with_extensions(
    AZURE_OPENAI,
    "openai/deployments/d/extensions/chat/completions",
    "azure",
    Some("d")
)]
#[case::azure_v1(AZURE_OPENAI, "openai/v1/responses", "azure", None)]
#[case::azure_unversioned(AZURE_COGNITIVE, "openai/embeddings", "azure", None)]
#[case::azure_ai_models(AZURE_AI, "models/chat/completions", "azure", None)]
fn a_generation_is_metered_at_the_model_its_url_names(
    #[case] host: &str,
    #[case] path: &str,
    #[case] provider: &'static str,
    #[case] model: Option<&str>,
) {
    assert_eq!(classify(host, "POST", path), metered(provider, model));
}

#[rstest]
#[case::anthropic_token_counting(ANTHROPIC, "POST", "v1/messages/count_tokens", "anthropic")]
#[case::anthropic_models(ANTHROPIC, "GET", "v1/models", "anthropic")]
#[case::anthropic_a_model(ANTHROPIC, "GET", "v1/models/claude-opus-4-1", "anthropic")]
#[case::anthropic_batch_results(ANTHROPIC, "GET", "v1/messages/batches/b1/results", "anthropic")]
#[case::anthropic_a_file(ANTHROPIC, "GET", "v1/files/f1", "anthropic")]
#[case::openai_moderations(OPENAI, "POST", "v1/moderations", "openai")]
#[case::openai_models(OPENAI, "GET", "v1/models", "openai")]
#[case::openai_a_model(OPENAI, "get", "v1/models/gpt-5", "openai")]
#[case::openai_a_batch(OPENAI, "GET", "v1/batches/b1", "openai")]
#[case::openai_a_file(OPENAI, "GET", "v1/files/f1/content", "openai")]
#[case::gemini_models(GEMINI, "GET", "v1beta/models", "gemini")]
#[case::gemini_a_model(GEMINI, "GET", "v1beta/models/gemini-2.5-pro", "gemini")]
#[case::gemini_token_counting(GEMINI, "POST", "v1beta/models/gemini-2.5-pro:countTokens", "gemini")]
#[case::gemini_openai_models(GEMINI, "GET", "v1beta/openai/models/m", "gemini")]
#[case::vertex_a_model(VERTEX, "GET", &format!("{VERTEX_MODELS}/claude-haiku-4-5"), "vertex")]
#[case::vertex_token_counting(VERTEX, "POST", &format!("{VERTEX_MODELS}/m:countTokens"), "vertex")]
#[case::bedrock_token_counting(BEDROCK_RUNTIME, "POST", "model/m/count-tokens", "bedrock")]
#[case::bedrock_foundation_models(BEDROCK_CONTROL, "GET", "foundation-models", "bedrock")]
#[case::bedrock_a_foundation_model(BEDROCK_CONTROL, "GET", "foundation-models/m", "bedrock")]
#[case::bedrock_inference_profiles(BEDROCK_CONTROL, "GET", "inference-profiles", "bedrock")]
#[case::bedrock_an_inference_profile(BEDROCK_CONTROL, "GET", "inference-profiles/p", "bedrock")]
#[case::azure_models(AZURE_OPENAI, "GET", "openai/models", "azure")]
#[case::azure_v1_models(AZURE_OPENAI, "GET", "openai/v1/models/m", "azure")]
#[case::azure_deployments(AZURE_OPENAI, "GET", "openai/deployments", "azure")]
fn an_endpoint_known_not_to_bill_per_token_is_safe(
    #[case] host: &str,
    #[case] method: &str,
    #[case] path: &str,
    #[case] provider: &'static str,
) {
    assert_eq!(classify(host, method, path), Endpoint::Safe { provider });
}

#[rstest]
#[case::anthropic_creating_a_batch(ANTHROPIC, "POST", "v1/messages/batches", "anthropic", BATCH)]
#[case::anthropic_cancelling_a_batch(
    ANTHROPIC,
    "POST",
    "v1/messages/batches/b1/cancel",
    "anthropic",
    BATCH
)]
#[case::anthropic_uploading_a_file(ANTHROPIC, "POST", "v1/files", "anthropic", FILES)]
#[case::anthropic_deleting_a_file(ANTHROPIC, "DELETE", "v1/files/f1", "anthropic", FILES)]
#[case::anthropic_another_version(ANTHROPIC, "POST", "v2/messages", "anthropic", OTHER)]
#[case::anthropic_messages_read(ANTHROPIC, "GET", "v1/messages", "anthropic", OTHER)]
#[case::anthropic_the_root(ANTHROPIC, "GET", "", "anthropic", OTHER)]
#[case::openai_creating_a_batch(OPENAI, "POST", "v1/batches", "openai", BATCH)]
#[case::openai_uploading_a_file(OPENAI, "POST", "v1/files", "openai", FILES)]
#[case::openai_an_upload(OPENAI, "POST", "v1/uploads/u1/parts", "openai", FILES)]
#[case::openai_images(OPENAI, "POST", "v1/images/generations", "openai", OTHER)]
#[case::openai_a_generation_read(OPENAI, "GET", "v1/responses", "openai", OTHER)]
#[case::gemini_another_version(GEMINI, "POST", "v2/models/m:generateContent", "gemini", OTHER)]
#[case::gemini_a_batch_generation(
    GEMINI,
    "POST",
    "v1beta/models/gemini-2.5-pro:batchGenerateContent",
    "gemini",
    BATCH
)]
#[case::gemini_an_async_batch_embedding(
    GEMINI,
    "POST",
    "v1beta/models/m:asyncBatchEmbedContent",
    "gemini",
    BATCH
)]
#[case::gemini_a_generation_read(
    GEMINI,
    "GET",
    "v1beta/tunedModels/m:generateContent",
    "gemini",
    OTHER
)]
#[case::gemini_an_unknown_action(GEMINI, "POST", "v1beta/models/m:train", "gemini", OTHER)]
#[case::gemini_a_model_without_an_action(
    GEMINI,
    "POST",
    "v1beta/models/gemini-2.5-pro",
    "gemini",
    OTHER
)]
#[case::gemini_an_action_without_a_model(
    GEMINI,
    "POST",
    "v1beta/models/:generateContent",
    "gemini",
    OTHER
)]
#[case::gemini_a_model_with_an_empty_action(GEMINI, "POST", "v1beta/models/m:", "gemini", OTHER)]
#[case::gemini_openai_images(GEMINI, "POST", "v1beta/openai/images/generations", "gemini", OTHER)]
#[case::gemini_batches(GEMINI, "POST", "v1beta/batches/b1:cancel", "gemini", BATCH)]
#[case::gemini_files(GEMINI, "POST", "v1beta/files", "gemini", FILES)]
#[case::gemini_cached_contents(GEMINI, "POST", "v1beta/cachedContents", "gemini", OTHER)]
#[case::vertex_a_batch_prediction_job(
    VERTEX_GLOBAL,
    "POST",
    "v1/projects/p/locations/l/batchPredictionJobs",
    "vertex",
    BATCH
)]
#[case::vertex_a_model_without_an_action(VERTEX, "POST", &format!("{VERTEX_MODELS}/m"), "vertex", OTHER)]
#[case::vertex_openai_compatible_read(VERTEX, "GET", &format!("{VERTEX_OPENAPI}/chat/completions"), "vertex", OTHER)]
#[case::vertex_openai_compatible_images(VERTEX, "POST", &format!("{VERTEX_OPENAPI}/images"), "vertex", OTHER)]
#[case::vertex_another_path(VERTEX, "POST", "v1/projects/p/locations/l/datasets", "vertex", OTHER)]
#[case::bedrock_an_async_invocation(BEDROCK_RUNTIME, "POST", "async-invoke", "bedrock", BATCH)]
#[case::bedrock_an_invocation_read(BEDROCK_RUNTIME, "GET", "model/m/invoke", "bedrock", OTHER)]
#[case::bedrock_an_unknown_action(BEDROCK_RUNTIME, "POST", "model/m/train", "bedrock", OTHER)]
#[case::bedrock_an_action_without_a_model(
    BEDROCK_RUNTIME,
    "POST",
    "model/invoke",
    "bedrock",
    OTHER
)]
#[case::bedrock_another_runtime_path(
    BEDROCK_RUNTIME,
    "POST",
    "guardrail/g/apply",
    "bedrock",
    OTHER
)]
#[case::bedrock_an_invocation_job(
    BEDROCK_CONTROL,
    "POST",
    "model-invocation-job",
    "bedrock",
    BATCH
)]
#[case::bedrock_listing_invocation_jobs(
    BEDROCK_CONTROL,
    "GET",
    "model-invocation-jobs",
    "bedrock",
    BATCH
)]
#[case::bedrock_a_control_write(BEDROCK_CONTROL, "POST", "foundation-models", "bedrock", OTHER)]
#[case::bedrock_agents(
    BEDROCK_AGENT_RUNTIME,
    "POST",
    "agents/a/agentAliases/b/sessions/c/text",
    "bedrock",
    OTHER
)]
#[case::azure_batches(AZURE_OPENAI, "POST", "openai/batches", "azure", BATCH)]
#[case::azure_v1_batches(AZURE_OPENAI, "POST", "openai/v1/batches", "azure", BATCH)]
#[case::azure_files(AZURE_OPENAI, "POST", "openai/files", "azure", FILES)]
#[case::azure_v1_files(AZURE_OPENAI, "POST", "openai/v1/files", "azure", FILES)]
#[case::azure_deployment_images(
    AZURE_OPENAI,
    "POST",
    "openai/deployments/d/images/generations",
    "azure",
    OTHER
)]
#[case::azure_v1_images(AZURE_OPENAI, "POST", "openai/v1/images/generations", "azure", OTHER)]
#[case::azure_models_images(AZURE_AI, "POST", "models/images/generations", "azure", OTHER)]
#[case::azure_a_generation_read(AZURE_OPENAI, "GET", "openai/v1/responses", "azure", OTHER)]
fn an_endpoint_the_broker_cannot_meter_is_unmetered_with_its_reason(
    #[case] host: &str,
    #[case] method: &str,
    #[case] path: &str,
    #[case] provider: &'static str,
    #[case] what: &'static str,
) {
    assert_eq!(
        classify(host, method, path),
        Endpoint::Unmetered { provider, what }
    );
}

#[rstest]
#[case::another_host("example.com")]
#[case::a_provider_domain_without_the_api_host("openai.com")]
#[case::a_provider_host_inside_another_domain("api.anthropic.com.example")]
#[case::a_lookalike_bedrock_host("bedrock.example.com")]
#[case::another_aws_service("s3.us-east-1.amazonaws.com")]
#[case::another_azure_service("my-resource.blob.core.windows.net")]
#[case::another_google_api("storage.googleapis.com")]
fn a_host_that_is_not_a_known_provider_is_not_a_provider(#[case] host: &str) {
    assert_eq!(classify(host, "POST", "v1/messages"), Endpoint::NotProvider);
    assert_eq!(provider_of(host), None);
}

#[rstest]
#[case(ANTHROPIC, "anthropic")]
#[case("api.openai.com:8443", "openai")]
#[case(GEMINI, "gemini")]
#[case(VERTEX, "vertex")]
#[case(BEDROCK_CONTROL, "bedrock")]
#[case(AZURE_AI, "azure")]
fn a_provider_host_names_its_provider_whatever_the_port(
    #[case] host: &str,
    #[case] provider: &'static str,
) {
    assert_eq!(provider_of(host), Some(provider));
    assert_eq!(classify(host, "PATCH", "x").provider(), Some(provider));
}

#[test]
fn an_endpoint_on_a_provider_host_names_its_provider_and_others_none() {
    assert_eq!(Endpoint::NotProvider.provider(), None);
    assert_eq!(metered("openai", None).provider(), Some("openai"));
    assert_eq!(
        Endpoint::Safe { provider: "gemini" }.provider(),
        Some("gemini")
    );
    assert_eq!(
        Endpoint::Unmetered {
            provider: "azure",
            what: OTHER
        }
        .provider(),
        Some("azure")
    );
}

#[rstest]
#[case::a_dot_dot_segment("v1/models/../messages")]
#[case::an_empty_segment("v1//messages")]
#[case::a_dot_segment("v1/./messages")]
#[case::a_trailing_slash("v1/messages/")]
fn a_non_canonical_path_never_matches_a_listed_endpoint(
    #[case] path: &str,
    #[values("GET", "POST")] method: &str,
) {
    assert_eq!(
        classify(ANTHROPIC, method, path),
        Endpoint::Unmetered {
            provider: "anthropic",
            what: OTHER
        }
    );
}

#[rstest]
#[case::encoded_dot_dot("v1/messages/batches/%2e%2e/%2e%2e/%2e%2e/v1/messages")]
#[case::mixed_case_encoding("v1/messages/batches/%2E./.%2e/x")]
#[case::encoded_dot("v1/messages/batches/%2e/x")]
#[case::backslash("v1/messages/batches/x\\..\\..\\..\\v1")]
fn a_path_the_upstream_url_rewrites_is_never_a_free_endpoint(#[case] path: &str) {
    assert_eq!(
        classify(ANTHROPIC, "GET", path),
        Endpoint::Unmetered {
            provider: "anthropic",
            what: OTHER
        }
    );
}

#[rstest]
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

#[rstest]
#[case("v1/batches/%2e%2e/files", "/v1/files")]
#[case("v1\\messages", "/v1/messages")]
#[case("v1/%2E/x", "/v1/x")]
fn the_upstream_url_does_rewrite_those_paths(#[case] path: &str, #[case] sent: &str) {
    let mut url = reqwest::Url::parse("https://api.anthropic.com/").expect("a URL");
    url.set_path(path);
    assert_eq!(url.path(), sent);
}
