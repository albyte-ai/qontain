//! Qontainfile, compose and broker config parsing, and the agent spec an
//! image carries: never panic, and an image never grants host access.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qontain::spec::agent::looks_like_secret;
use qontain::spec::broker::BrokerConfig;
use qontain::spec::{AgentSpec, ComposeSpec};

fuzz_target!(|data: &[u8]| {
    if let Ok(spec) = AgentSpec::from_image_config("fuzz:latest", data) {
        assert!(spec.volumes.is_empty(), "an image spec kept its volumes");
        assert!(spec.permissions.network.direct.is_empty());
        assert!(spec.permissions.network.credentials.is_empty());
        assert!(spec.permissions.network.unmetered.is_empty());
        assert!(!spec.env.keys().any(|k| looks_like_secret(k)));
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(spec) = AgentSpec::parse(text) {
        let _ = spec.validate_runnable();
        let _ = spec.runtime.resources.memory_mb();
    }
    if let Ok(spec) = ComposeSpec::parse(text) {
        let _ = spec.startup_order();
    }
    let _ = BrokerConfig::parse(text);
});
