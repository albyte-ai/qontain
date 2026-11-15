use super::*;
use rstest::rstest;

const NONE: Capabilities = Capabilities {
    docker: false,
    vsock_vm: false,
    native: false,
    tsi_vm: false,
};
const NATIVE_ONLY: Capabilities = Capabilities {
    native: true,
    ..NONE
};
const WITH_DOCKER: Capabilities = Capabilities {
    docker: true,
    ..NATIVE_ONLY
};
const WITH_TSI: Capabilities = Capabilities {
    tsi_vm: true,
    ..NATIVE_ONLY
};
const WITH_VSOCK: Capabilities = Capabilities {
    vsock_vm: true,
    ..WITH_TSI
};
const DOCKER_ONLY: Capabilities = Capabilities {
    docker: true,
    ..NONE
};

fn native(vm: bool) -> Option<(Backend, bool)> {
    Some((Backend::Native { vm }, false))
}

#[rstest]
#[case::containers_prefer_docker(IsolationType::Container, WITH_DOCKER, false, Some((Backend::Docker, false)))]
#[case::containers_without_docker_are_native(
    IsolationType::Container,
    NATIVE_ONLY,
    false,
    native(false)
)]
#[case::containers_on_docker_only(IsolationType::Container, DOCKER_ONLY, false, Some((Backend::Docker, false)))]
#[case::microvms_prefer_vsock_when_selected(IsolationType::MicroVM, WITH_VSOCK, false, Some((Backend::VsockVm, false)))]
#[case::microvms_boot_inside_the_native_sandbox(
    IsolationType::MicroVM,
    WITH_TSI,
    false,
    native(true)
)]
#[case::tsi_needs_the_native_sandbox(IsolationType::MicroVM, Capabilities { tsi_vm: true, ..NONE }, true, None)]
#[case::an_explicit_downgrade_is_reported(IsolationType::MicroVM, NATIVE_ONLY, true, Some((Backend::Native { vm: false }, true)))]
#[case::a_downgrade_needs_the_native_sandbox(IsolationType::MicroVM, DOCKER_ONLY, true, None)]
#[case::nothing_built_in(IsolationType::Container, NONE, true, None)]
#[case::wasm_is_never_run(IsolationType::Wasm, WITH_VSOCK, true, None)]
fn the_backend_follows_the_isolation_and_what_the_host_can_run(
    #[case] isolation: IsolationType,
    #[case] caps: Capabilities,
    #[case] allow_downgrade: bool,
    #[case] expected: Option<(Backend, bool)>,
) {
    let choice = choose(&isolation, caps, allow_downgrade)
        .ok()
        .map(|c| (c.backend, c.downgraded));
    assert_eq!(choice, expected);
}

#[test]
fn a_microvm_is_never_silently_downgraded() {
    let err = choose(&IsolationType::MicroVM, NATIVE_ONLY, false).unwrap_err();
    assert!(err.to_string().contains(ALLOW_DOWNGRADE_ENV), "{err}");
}

#[test]
fn a_build_without_a_backend_says_what_it_needs() {
    for (isolation, caps) in [
        (IsolationType::Container, NONE),
        (IsolationType::MicroVM, DOCKER_ONLY),
    ] {
        let err = choose(&isolation, caps, false).unwrap_err().to_string();
        assert!(err.contains("--features docker"), "{err}");
        assert!(
            !err.contains(ALLOW_DOWNGRADE_ENV),
            "a downgrade is offered where there is no sandbox to downgrade to: {err}"
        );
    }
}

#[cfg(native_sandbox)]
#[rstest]
#[case::agent_only(512, false, 512 * 1024 * 1024)]
#[case::with_its_vmm(512, true, (512 + u64::from(VMM_MEMORY_OVERHEAD_MB)) * 1024 * 1024)]
#[case::the_largest_memory_does_not_overflow(u32::MAX, true, (u64::from(u32::MAX) + u64::from(VMM_MEMORY_OVERHEAD_MB)) * 1024 * 1024)]
fn a_sandbox_holding_a_vmm_gets_its_overhead_on_top(
    #[case] memory_mb: u32,
    #[case] holds_vmm: bool,
    #[case] bytes: u64,
) {
    assert_eq!(sandbox_memory_bytes(memory_mb, holds_vmm), bytes);
}

#[test]
fn preflight_refuses_what_this_host_cannot_start() {
    let mut spec = crate::spec::agent::AgentSpec::parse(
        "name: a\nversion: \"1\"\nruntime:\n  base: busybox\n  isolation: container\n\
         model: none\nentrypoint: a\n",
    )
    .unwrap();
    assert!(preflight(&spec).is_ok());
    spec.runtime.isolation = IsolationType::Wasm;
    assert!(preflight(&spec).is_err());
}
