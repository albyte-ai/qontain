use super::*;
use rstest::rstest;

fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

/// A valid agent manifest with `change` applied.
fn manifest(change: impl FnOnce(&mut AgentManifest)) -> AgentManifest {
    let mut manifest = AgentManifest {
        schema_version: 2,
        media_type: OCI_MANIFEST.into(),
        artifact_type: ARTIFACT_TYPE.into(),
        config: descriptor(CONFIG_MEDIA_TYPE, digest('a'), 2),
        layers: vec![descriptor(LAYER_MEDIA_TYPE, digest('b'), 3)],
    };
    change(&mut manifest);
    manifest
}

#[test]
fn a_qontain_agent_manifest_is_valid() {
    assert!(manifest(|_| {}).validate().is_ok());
}

#[rstest]
#[case::other_artifact(manifest(|m| m.artifact_type = "application/vnd.example".into()), "not a qontain agent image")]
#[case::other_config_type(manifest(|m| m.config.media_type = "application/json".into()), "not a qontain agent image")]
#[case::no_layers(manifest(|m| m.layers.clear()), "a qontain agent image has exactly one")]
#[case::two_layers(manifest(|m| m.layers.push(m.layers[0].clone())), "a qontain agent image has exactly one")]
#[case::other_layer_type(manifest(|m| m.layers[0].media_type = "application/x-tar".into()), "a qontain agent image has exactly one")]
#[case::config_too_big(manifest(|m| m.config.size = MAX_CONFIG_BYTES + 1), "agent config is 4194305 bytes")]
#[case::bad_config_digest(manifest(|m| m.config.digest = "sha256:x".into()), "Invalid digest")]
#[case::bad_layer_digest(manifest(|m| m.layers[0].digest = "sha256:../x".into()), "Invalid digest")]
fn manifests_that_are_not_qontain_agent_images_are_invalid(
    #[case] manifest: AgentManifest,
    #[case] reason: &str,
) {
    let err = manifest.validate().unwrap_err();
    assert!(matches!(
        crate::OciError::find(&err),
        Some(crate::OciError::Invalid(_))
    ));
    assert!(err.to_string().starts_with(reason), "{err}");
}

#[rstest]
#[case::star_in_name(b"*.pyc", b"a.pyc", true)]
#[case::star_stops_at_slash(b"*.pyc", b"d/a.pyc", false)]
#[case::double_star_crosses_slashes(b"**/*.pyc", b"d/e/a.pyc", true)]
#[case::double_star_matches_nothing(b"**/*.pyc", b"a.pyc", true)]
#[case::trailing_double_star(b"data/**", b"data/x/y", true)]
#[case::question_mark(b"te?t", b"test", true)]
#[case::question_mark_not_slash(b"te?t", b"te/t", false)]
#[case::question_mark_needs_a_char(b"te?", b"te", false)]
#[case::literal(b"abc", b"abc", true)]
#[case::literal_mismatch(b"abc", b"abd", false)]
#[case::longer_text(b"ab", b"abc", false)]
fn globs_match_like_gitignore(#[case] pattern: &[u8], #[case] text: &[u8], #[case] matched: bool) {
    assert_eq!(glob(pattern, text), matched);
}

fn rules() -> Ignore {
    Ignore::parse(DEFAULT_IGNORES.iter().copied().chain([
        "# comment",
        "",
        "*.log",
        "build/",
        "/docs/*.md",
        "!keep.log",
        "/",
    ]))
}

#[rstest]
#[case::default_git(".git", true, true)]
#[case::default_env(".env", false, true)]
#[case::defaults_are_anchored("lib/.env", false, false)]
#[case::defaults_are_anchored_for_dirs("lib/target", true, false)]
#[case::unanchored_at_any_depth("x/y.log", false, true)]
#[case::negation_reincludes("keep.log", false, false)]
#[case::dir_only_matches_a_dir("build", true, true)]
#[case::dir_only_skips_a_file("build", false, false)]
#[case::anchored_with_slash("docs/a.md", false, true)]
#[case::anchored_not_deeper("x/docs/a.md", false, false)]
#[case::not_listed("src/main.rs", false, false)]
fn ignore_rules_apply_gitignore_semantics(
    #[case] path: &str,
    #[case] is_dir: bool,
    #[case] ignored: bool,
) {
    assert_eq!(rules().ignored(Path::new(path), is_dir), ignored);
}

#[test]
fn comments_blank_lines_and_bare_slashes_are_not_rules() {
    let ignore = Ignore::parse(["# x", "", "   ", "/", "!/"].into_iter());
    assert!(ignore.rules.is_empty());
}

#[test]
fn a_default_can_be_reincluded() {
    let reinclude = Ignore::parse(DEFAULT_IGNORES.iter().copied().chain(["!/.env"]));
    assert!(!reinclude.ignored(Path::new(".env"), false));
}

#[test]
fn an_ignore_file_that_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(IGNORE_FILE)).unwrap();
    let err = Ignore::load(dir.path()).err().unwrap();
    assert_eq!(err.to_string(), IGNORE_FILE);
}
