//! The resources an isolation gives an agent (`src/runtime/isolation.rs`).

use qontain::runtime::isolation::IsolationBackend;
use qontain::spec::AgentSpec;
use qontain::spec::agent::IsolationType;
use rstest::rstest;

fn spec(isolation: &str, resources: &str) -> AgentSpec {
    AgentSpec::parse(&format!(
        "name: test-agent\nversion: \"1.0\"\nruntime:\n  base: python:3.12\n  isolation: {isolation}\n\
         {resources}model: test-model\nentrypoint: agent.py\n"
    ))
    .unwrap()
}

/// A spec whose memory is set after parsing, which would refuse it.
fn with_memory(memory: &str) -> AgentSpec {
    let mut spec = spec("microvm", "");
    spec.runtime.resources.memory = memory.into();
    spec
}

#[rstest]
#[case::whole_cpus("1g", 2.0, 1024, 2)]
#[case::fractional_cpus_round_up("512m", 1.5, 512, 2)]
#[case::at_least_one_vcpu("512m", 0.5, 512, 1)]
fn a_microvm_gets_its_memory_and_whole_vcpus(
    #[case] memory: &str,
    #[case] cpus: f32,
    #[case] memory_mb: u32,
    #[case] vcpus: u32,
) {
    let spec = spec(
        "microvm",
        &format!("  resources:\n    memory: {memory}\n    cpus: {cpus}\n"),
    );
    let IsolationBackend::MicroVM(vm) = IsolationBackend::from_spec(&spec).unwrap() else {
        panic!("not a microVM");
    };
    assert_eq!((vm.memory_mb, vm.vcpus), (memory_mb, vcpus));
}

#[test]
fn a_container_gets_its_memory_and_fractional_cpus() {
    let spec = spec("container", "  resources:\n    cpus: 0.5\n");
    let IsolationBackend::Container(c) = IsolationBackend::from_spec(&spec).unwrap() else {
        panic!("not a container");
    };
    assert_eq!(c.memory_mb, 512, "the default");
    assert_eq!(c.cpus, 0.5);
}

#[test]
fn a_spec_without_an_isolation_runs_as_a_microvm() {
    let spec = AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime:\n  base: python:3.12\nmodel: m\nentrypoint: a\n",
    )
    .unwrap();
    assert!(matches!(
        IsolationBackend::from_spec(&spec).unwrap(),
        IsolationBackend::MicroVM(_)
    ));
}

#[test]
fn wasm_is_refused() {
    let mut spec = spec("container", "");
    spec.runtime.isolation = IsolationType::Wasm;
    let err = IsolationBackend::from_spec(&spec).err().unwrap();
    assert!(err.to_string().contains("wasm"), "{err}");
}

#[rstest]
#[case::zero("0", "greater than 0")]
#[case::zero_megabytes("0m", "greater than 0")]
#[case::zero_gigabytes("0G", "greater than 0")]
#[case::wraps_to_zero_in_u32("4194304g", "too large")]
#[case::over_u32_megabytes("4294967296m", "too large")]
#[case::over_u64("18446744073709551615g", "too large")]
fn a_memory_size_that_is_zero_or_does_not_fit_is_refused(
    #[case] memory: &str,
    #[case] message: &str,
) {
    let err = IsolationBackend::from_spec(&with_memory(memory))
        .err()
        .unwrap();
    assert!(err.to_string().contains(message), "{memory}: {err}");
}

#[rstest]
#[case::the_largest("4194303g", 4_294_966_272)]
#[case::megabytes("65536m", 65536)]
fn the_largest_memory_that_fits_is_accepted(#[case] memory: &str, #[case] memory_mb: u32) {
    let IsolationBackend::MicroVM(vm) = IsolationBackend::from_spec(&with_memory(memory)).unwrap()
    else {
        panic!("not a microVM");
    };
    assert_eq!(vm.memory_mb, memory_mb);
}
