use qontain::runtime::isolation::{IsolationBackend, parse_memory};
use qontain::spec::AgentSpec;

#[test]
fn parse_memory_megabytes() {
    assert_eq!(parse_memory("512m").unwrap(), 512);
    assert_eq!(parse_memory("1024m").unwrap(), 1024);
    assert_eq!(parse_memory("256M").unwrap(), 256);
}

#[test]
fn parse_memory_gigabytes() {
    assert_eq!(parse_memory("1g").unwrap(), 1024);
    assert_eq!(parse_memory("2g").unwrap(), 2048);
    assert_eq!(parse_memory("4G").unwrap(), 4096);
}

#[test]
fn parse_memory_raw_number() {
    assert_eq!(parse_memory("512").unwrap(), 512);
}

#[test]
fn parse_memory_with_whitespace() {
    assert_eq!(parse_memory("  512m  ").unwrap(), 512);
}

#[test]
fn parse_memory_invalid() {
    assert!(parse_memory("abc").is_err());
    assert!(parse_memory("").is_err());
    assert!(parse_memory("m").is_err());
}

#[test]
fn isolation_backend_from_microvm_spec() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
  isolation: microvm
  resources:
    memory: 1g
    cpus: 2.0
model: test-model
entrypoint: agent.py
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    let backend = IsolationBackend::from_spec(&spec).unwrap();

    match backend {
        IsolationBackend::MicroVM(vm) => {
            assert_eq!(vm.memory_mb, 1024);
            assert_eq!(vm.vcpus, 2);
        }
        _ => panic!("Expected MicroVM backend"),
    }
}

#[test]
fn isolation_backend_from_container_spec() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
  isolation: container
model: test-model
entrypoint: agent.py
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    let backend = IsolationBackend::from_spec(&spec).unwrap();

    match backend {
        IsolationBackend::Container(c) => {
            assert_eq!(c.memory_mb, 512);
            assert_eq!(c.cpus, 1.0);
        }
        _ => panic!("Expected Container backend"),
    }
}

#[test]
fn isolation_backend_from_wasm_spec() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
  isolation: wasm
model: test-model
entrypoint: agent.py
"#;
    // Specs refuse `isolation: wasm`; the backend mapping is tested on an
    // unvalidated spec.
    assert!(AgentSpec::parse(yaml).is_err());
    let spec: AgentSpec = serde_yaml::from_str(yaml).unwrap();
    let backend = IsolationBackend::from_spec(&spec).unwrap();

    assert!(matches!(backend, IsolationBackend::Wasm));
}

#[test]
fn fractional_cpus_rounded_up_to_minimum_1() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
  resources:
    cpus: 0.5
model: test-model
entrypoint: agent.py
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    let backend = IsolationBackend::from_spec(&spec).unwrap();

    match backend {
        IsolationBackend::MicroVM(vm) => {
            assert_eq!(vm.vcpus, 1, "Fractional CPUs must round up to at least 1");
        }
        _ => panic!("Expected MicroVM backend"),
    }
}

#[test]
fn cpus_1_5_rounds_to_2() {
    let yaml = r#"
name: test-agent
version: "1.0"
runtime:
  base: python:3.12
  resources:
    cpus: 1.5
model: test-model
entrypoint: agent.py
"#;
    let spec = AgentSpec::parse(yaml).unwrap();
    let backend = IsolationBackend::from_spec(&spec).unwrap();

    match backend {
        IsolationBackend::MicroVM(vm) => {
            assert_eq!(vm.vcpus, 2);
        }
        _ => panic!("Expected MicroVM backend"),
    }
}

#[test]
fn parse_memory_rejects_zero() {
    for zero in ["0", "0m", "0g", "0G"] {
        let err = parse_memory(zero).unwrap_err().to_string();
        assert!(err.contains("greater than zero"), "{zero}: {err}");
    }
}

#[test]
fn parse_memory_rejects_overflow_instead_of_wrapping() {
    // 4194304g * 1024 = 2^32 MiB: wrapped to 0 in u32 arithmetic.
    for huge in ["4194304g", "4294967296m", "18446744073709551615g"] {
        let err = parse_memory(huge).unwrap_err().to_string();
        assert!(err.contains("too large"), "{huge}: {err}");
    }
    assert_eq!(parse_memory("4194303g").unwrap(), 4_294_966_272);
}

#[test]
fn parse_memory_large_value() {
    assert_eq!(parse_memory("65536m").unwrap(), 65536);
}
