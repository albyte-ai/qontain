//! Which requests to a known LLM provider cost money, and whether the
//! broker can meter them.
//!
//! For every known provider host the registry lists the metered endpoints
//! (generations, whose responses report usage, with where the model is
//! named) and the endpoints known not to bill per token (model listings,
//! token counting). Anything else on a provider host, including every batch
//! API, is [`Endpoint::Unmetered`]: the broker cannot count what it costs,
//! so under a token or cost budget it is refused unless the agent's spec
//! allows it explicitly. Hosts that are not known providers are
//! [`Endpoint::NotProvider`] and keep the generic treatment (metered when
//! the response reports usage).
//!
//! Paths are matched exactly, segment by segment. A path with an empty
//! segment, or one the upstream URL rewrites (see [`is_rewritten_segment`]),
//! never matches a listed endpoint, so a path the upstream would normalize
//! onto a billed endpoint cannot pass as a free one.

/// How the broker treats one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Not a known provider host.
    NotProvider,
    /// A billed endpoint the broker meters. `model` is the model the URL
    /// names (Bedrock, Gemini, Vertex, Azure deployments); `None` means the
    /// request body names it.
    Metered {
        provider: &'static str,
        model: Option<String>,
    },
    /// Known not to bill per token.
    Safe { provider: &'static str },
    /// On a provider host, but neither metered nor known to be free.
    Unmetered {
        provider: &'static str,
        what: &'static str,
    },
}

impl Endpoint {
    /// The provider the host belongs to; none for other hosts.
    pub fn provider(&self) -> Option<&'static str> {
        match self {
            Endpoint::NotProvider => None,
            Endpoint::Metered { provider, .. }
            | Endpoint::Safe { provider }
            | Endpoint::Unmetered { provider, .. } => Some(provider),
        }
    }
}

const OTHER: &str = "endpoint the broker cannot meter";
const BATCH: &str = "batch endpoint";
const FILES: &str = "file upload";

/// Classify a request: `host` in `egress_host` form (a port is ignored),
/// `method` as sent, `path` without the leading slash.
pub fn classify(host: &str, method: &str, path: &str) -> Endpoint {
    let host = host.rsplit_once(':').map_or(host, |(name, _)| name);
    let Some((provider, rules)) = provider_for(host) else {
        return Endpoint::NotProvider;
    };
    let path = path.strip_prefix('/').unwrap_or(path);
    let segments: Vec<&str> = path.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || is_rewritten_segment(s))
    {
        return Endpoint::Unmetered {
            provider,
            what: OTHER,
        };
    }
    let method = method.to_ascii_uppercase();
    rules(&method, &segments).into_endpoint(provider)
}

/// A dot written as a percent escape, which URL parsers decode in dot
/// segments.
const ENCODED_DOT: &str = "%2e";

/// Whether the upstream URL does not keep `segment` as written: a dot
/// segment (`.` or `..`, with any dot written as `%2e`), which it resolves
/// away, or one holding a backslash, which it reads as `/`.
pub fn is_rewritten_segment(segment: &str) -> bool {
    let dots = segment.to_ascii_lowercase().replace(ENCODED_DOT, ".");
    dots == "." || dots == ".." || segment.contains('\\')
}

/// The known provider `host` (in `egress_host` form; a port is ignored)
/// belongs to, if any.
pub fn provider_of(host: &str) -> Option<&'static str> {
    let host = host.rsplit_once(':').map_or(host, |(name, _)| name);
    provider_for(host).map(|(provider, _)| provider)
}

/// What a provider's rules say about a request.
enum Rule {
    Metered(Option<String>),
    Safe,
    Unmetered(&'static str),
}

impl Rule {
    fn into_endpoint(self, provider: &'static str) -> Endpoint {
        match self {
            Rule::Metered(model) => Endpoint::Metered { provider, model },
            Rule::Safe => Endpoint::Safe { provider },
            Rule::Unmetered(what) => Endpoint::Unmetered { provider, what },
        }
    }
}

type Rules = fn(&str, &[&str]) -> Rule;

fn provider_for(host: &str) -> Option<(&'static str, Rules)> {
    let first_label = host.split('.').next().unwrap_or_default();
    Some(match host {
        "api.anthropic.com" => ("anthropic", anthropic),
        "api.openai.com" => ("openai", openai),
        "generativelanguage.googleapis.com" => ("gemini", gemini),
        h if h == "aiplatform.googleapis.com" || h.ends_with("-aiplatform.googleapis.com") => {
            ("vertex", vertex)
        }
        h if h.ends_with(".amazonaws.com") && first_label.starts_with("bedrock") => {
            if first_label.starts_with("bedrock-runtime") {
                ("bedrock", bedrock_runtime)
            } else {
                ("bedrock", bedrock_control)
            }
        }
        h if [
            ".openai.azure.com",
            ".cognitiveservices.azure.com",
            ".services.ai.azure.com",
        ]
        .iter()
        .any(|suffix| h.ends_with(suffix)) =>
        {
            ("azure", azure)
        }
        _ => return None,
    })
}

fn anthropic(method: &str, path: &[&str]) -> Rule {
    match (method, path) {
        ("POST", ["v1", "messages"] | ["v1", "complete"]) => Rule::Metered(None),
        ("POST", ["v1", "messages", "count_tokens"]) => Rule::Safe,
        ("GET", ["v1", "models"] | ["v1", "models", _]) => Rule::Safe,
        // Reading a batch's status or results; creating one is the spend.
        ("GET", ["v1", "messages", "batches", ..]) => Rule::Safe,
        (_, ["v1", "messages", "batches", ..]) => Rule::Unmetered(BATCH),
        (_, ["v1", "files", ..]) if method != "GET" => Rule::Unmetered(FILES),
        ("GET", ["v1", "files", ..]) => Rule::Safe,
        _ => Rule::Unmetered(OTHER),
    }
}

/// OpenAI-shaped generation paths, after any version or deployment prefix.
fn openai_generation(path: &[&str]) -> bool {
    matches!(
        path,
        ["chat", "completions"] | ["completions"] | ["responses"] | ["embeddings"]
    )
}

fn openai(method: &str, path: &[&str]) -> Rule {
    match (method, path) {
        ("POST", ["v1", rest @ ..]) if openai_generation(rest) => Rule::Metered(None),
        ("POST", ["v1", "moderations"]) => Rule::Safe,
        ("GET", ["v1", "models"] | ["v1", "models", _]) => Rule::Safe,
        ("GET", ["v1", "batches", ..] | ["v1", "files", ..]) => Rule::Safe,
        (_, ["v1", "batches", ..]) => Rule::Unmetered(BATCH),
        (_, ["v1", "files" | "uploads", ..]) => Rule::Unmetered(FILES),
        _ => Rule::Unmetered(OTHER),
    }
}

/// A `{model}:{action}` segment as (model, action).
fn model_action(segment: &str) -> Option<(&str, &str)> {
    segment
        .rsplit_once(':')
        .filter(|(model, action)| !model.is_empty() && !action.is_empty())
}

/// What a Gemini or Vertex `{model}:{action}` call is.
fn google_action(method: &str, model: &str, action: &str) -> Rule {
    match (method, action) {
        (
            "POST",
            "generateContent"
            | "streamGenerateContent"
            | "embedContent"
            | "batchEmbedContents"
            | "predict"
            | "rawPredict"
            | "streamRawPredict",
        ) => Rule::Metered(Some(model.to_string())),
        ("POST", "countTokens") => Rule::Safe,
        (_, "batchGenerateContent" | "asyncBatchEmbedContent") => Rule::Unmetered(BATCH),
        _ => Rule::Unmetered(OTHER),
    }
}

fn gemini(method: &str, path: &[&str]) -> Rule {
    let [version, rest @ ..] = path else {
        return Rule::Unmetered(OTHER);
    };
    if !matches!(*version, "v1" | "v1beta" | "v1alpha") {
        return Rule::Unmetered(OTHER);
    }
    match (method, rest) {
        ("GET", ["models"] | ["models", _]) => Rule::Safe,
        (_, ["models" | "tunedModels", segment]) => match model_action(segment) {
            Some((model, action)) => google_action(method, model, action),
            None => Rule::Unmetered(OTHER),
        },
        ("POST", ["openai", rest @ ..]) if openai_generation(rest) => Rule::Metered(None),
        ("GET", ["openai", "models", ..]) => Rule::Safe,
        (_, ["batches", ..]) => Rule::Unmetered(BATCH),
        (_, ["files", ..]) => Rule::Unmetered(FILES),
        _ => Rule::Unmetered(OTHER),
    }
}

fn vertex(method: &str, path: &[&str]) -> Rule {
    match path {
        [
            _version,
            "projects",
            _,
            "locations",
            _,
            "publishers",
            _,
            "models",
            segment,
        ] => match model_action(segment) {
            Some((model, action)) => google_action(method, model, action),
            None if method == "GET" => Rule::Safe,
            None => Rule::Unmetered(OTHER),
        },
        [
            _version,
            "projects",
            _,
            "locations",
            _,
            "endpoints",
            "openapi",
            rest @ ..,
        ] if method == "POST" && openai_generation(rest) => Rule::Metered(None),
        [
            _version,
            "projects",
            _,
            "locations",
            _,
            "batchPredictionJobs",
            ..,
        ] => Rule::Unmetered(BATCH),
        _ => Rule::Unmetered(OTHER),
    }
}

fn bedrock_runtime(method: &str, path: &[&str]) -> Rule {
    // `model/{modelId}/{action}`. A model ARN (an inference profile, a
    // provisioned model) arrives percent-decoded and so may span segments.
    match path {
        ["model", model @ .., action] if !model.is_empty() => {
            let model = model.join("/");
            match (method, *action) {
                (
                    "POST",
                    "invoke" | "invoke-with-response-stream" | "converse" | "converse-stream",
                ) => Rule::Metered(Some(model)),
                ("POST", "count-tokens") => Rule::Safe,
                _ => Rule::Unmetered(OTHER),
            }
        }
        ["async-invoke", ..] => Rule::Unmetered(BATCH),
        _ => Rule::Unmetered(OTHER),
    }
}

fn bedrock_control(method: &str, path: &[&str]) -> Rule {
    match (method, path) {
        (
            "GET",
            ["foundation-models"]
            | ["foundation-models", _]
            | ["inference-profiles"]
            | ["inference-profiles", _],
        ) => Rule::Safe,
        (_, ["model-invocation-job" | "model-invocation-jobs", ..]) => Rule::Unmetered(BATCH),
        _ => Rule::Unmetered(OTHER),
    }
}

fn azure(method: &str, path: &[&str]) -> Rule {
    match (method, path) {
        ("POST", ["openai", "deployments", deployment, rest @ ..])
            if openai_generation(rest) || rest == ["extensions", "chat", "completions"] =>
        {
            Rule::Metered(Some(deployment.to_string()))
        }
        ("POST", ["openai", "v1", rest @ ..] | ["openai", rest @ ..] | ["models", rest @ ..])
            if openai_generation(rest) =>
        {
            Rule::Metered(None)
        }
        (
            "GET",
            ["openai", "models", ..] | ["openai", "v1", "models", ..] | ["openai", "deployments"],
        ) => Rule::Safe,
        (_, ["openai", "batches", ..] | ["openai", "v1", "batches", ..]) => Rule::Unmetered(BATCH),
        (_, ["openai", "files", ..] | ["openai", "v1", "files", ..]) => Rule::Unmetered(FILES),
        _ => Rule::Unmetered(OTHER),
    }
}

#[cfg(test)]
mod tests;
