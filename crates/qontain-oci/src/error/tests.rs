use super::*;
use anyhow::Context;

#[test]
fn the_kind_is_found_under_added_context() {
    let err = Err::<(), _>(OciError::NotFound("blob x".into()))
        .context("pulling alpine")
        .context("starting agent")
        .unwrap_err();
    assert_eq!(
        OciError::find(&err),
        Some(&OciError::NotFound("blob x".into()))
    );
    assert_eq!(format!("{err:#}"), "starting agent: pulling alpine: blob x");
}

#[test]
fn an_error_without_a_kind_has_none() {
    let err = anyhow::anyhow!("plain");
    assert_eq!(OciError::find(&err), None);
    assert!(!OciError::is_transport(&err));
}

#[test]
fn only_transport_errors_are_worth_a_retry() {
    let transport: anyhow::Error = OciError::Transport("timed out".into()).into();
    assert!(OciError::is_transport(&transport.context("pulling")));
    for other in [invalid("bad"), integrity("corrupt")] {
        assert!(!OciError::is_transport(&other), "{other}");
    }
}

#[test]
fn the_helpers_attach_their_kind() {
    assert_eq!(
        OciError::find(&invalid("bad")),
        Some(&OciError::Invalid("bad".into()))
    );
    assert_eq!(
        OciError::find(&integrity("corrupt")),
        Some(&OciError::Integrity("corrupt".into()))
    );
}
