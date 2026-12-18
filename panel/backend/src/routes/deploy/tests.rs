use super::*;
use serde_json::json;

#[test]
fn rust_build_accepts_a_boolean_not_a_caller_supplied_policy() {
    let body = json!({"repo_url":"https://example.test/a", "rust_build":{"cpu_quota":800}});
    assert!(serde_json::from_value::<SetDeployRequest>(body).is_err());
}

#[test]
fn legacy_put_keeps_rust_build_off() {
    let body: SetDeployRequest =
        serde_json::from_value(json!({"repo_url":"https://example.test/a"})).unwrap();
    assert!(!body.rust_build);
    assert_eq!(body.rust_bin, None);
}

#[test]
fn only_the_configured_branch_push_triggers_rust() {
    let mut headers = HeaderMap::new();
    let push = br#"{"ref":"refs/heads/team/main"}"#;
    assert!(rust_build::matches_push(&headers, push, "team/main"));
    for (header, event) in [
        ("x-github-event", "push"),
        ("x-gitlab-event", "Push Hook"),
        ("x-gitea-event", "push"),
    ] {
        headers.insert(header, event.parse().unwrap());
        assert!(rust_build::matches_push(&headers, push, "team/main"));
        headers.append(header, "ping".parse().unwrap());
        assert!(!rust_build::matches_push(&headers, push, "team/main"));
        headers.clear();
    }
    for body in [
        "",
        "bad JSON",
        "{}",
        r#"{"ref":"refs/heads/main"}"#,
        r#"{"ref":"refs/tags/team/main"}"#,
        r#"{"ref":"team/main"}"#,
        r#"{"ref":"refs/heads/team/main","deleted":true}"#,
        r#"{"ref":"refs/heads/team/main","after":"0000000000000000000000000000000000000000"}"#,
        r#"{"ref":"refs/heads/team/main","object_kind":"merge_request"}"#,
        r#"{"ref":"refs/heads/team/main","event_name":"tag_push"}"#,
        r#"{"ref":"refs/heads/team/main","event_type":"pull_request"}"#,
        r#"{"ref":"refs/heads/team/main","checkout_sha":null}"#,
    ] {
        assert!(
            !rust_build::matches_push(&headers, body.as_bytes(), "team/main"),
            "{body}"
        );
    }
}

#[test]
fn build_mode_never_accepts_scripts_or_in_place_deploys() {
    assert!(rust_build::validate_mode(true, "", false, "main").is_ok());
    assert!(rust_build::validate_mode(false, "", false, "main").is_err());
    assert!(rust_build::validate_mode(true, "", true, "main").is_err());
    assert!(rust_build::validate_mode(true, "cargo build", false, "main").is_err());
    assert!(rust_build::validate_mode(true, "", false, "").is_err());
}
