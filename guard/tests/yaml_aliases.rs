use cfn_guard::{run_checks, Error, ValidateInput};
use std::path::PathBuf;
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/yaml_aliases")
        .join(name)
}

#[test]
fn validate_command_materializes_aliases_and_merge_keys() {
    let output = Command::new(env!("CARGO_BIN_EXE_cfn-guard"))
        .args([
            "validate",
            "--data",
            fixture("data.yaml").to_str().unwrap(),
            "--rules",
            fixture("rules.guard").to_str().unwrap(),
            "--show-summary",
            "none",
        ])
        .output()
        .expect("cfn-guard validate must start");

    assert!(
        output.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn run_checks_materializes_the_same_aliases_and_merge_keys() {
    let data = std::fs::read_to_string(fixture("data.yaml")).unwrap();
    let rules = std::fs::read_to_string(fixture("rules.guard")).unwrap();
    let output = run_checks(
        ValidateInput {
            content: &data,
            file_name: "data.yaml",
        },
        ValidateInput {
            content: &rules,
            file_name: "rules.guard",
        },
        true,
    )
    .unwrap();

    let report: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(report["container"]["FileCheck"]["status"], "PASS");
}

#[test]
fn custom_validate_and_run_checks_reject_duplicate_anchors_before_evaluation() {
    let data_path = fixture("duplicate-anchor.yaml");
    let rules_path = fixture("duplicate-anchor.guard");
    let data = std::fs::read_to_string(&data_path).unwrap();
    let rules = std::fs::read_to_string(&rules_path).unwrap();
    let duplicate = "duplicate YAML anchor '&resource' at L:3,C:8; first defined at L:0,C:7; Guard requires anchor names to be unique";
    let diagnostic = format!("Parser Error when parsing `{duplicate}`");

    let error = run_checks(
        ValidateInput {
            content: &data,
            file_name: "duplicate-anchor.yaml",
        },
        ValidateInput {
            content: &rules,
            file_name: "duplicate-anchor.guard",
        },
        false,
    )
    .unwrap_err();
    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(error.to_string(), diagnostic);

    let output = Command::new(env!("CARGO_BIN_EXE_cfn-guard"))
        .args([
            "validate",
            "--data",
            data_path.to_str().unwrap(),
            "--rules",
            rules_path.to_str().unwrap(),
            "--show-summary",
            "none",
        ])
        .output()
        .expect("cfn-guard validate must start");
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("PASS"));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(duplicate),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn run_checks_propagates_preflight_as_public_parse_error() {
    let error = run_checks(
        ValidateInput {
            content: "value: *missing\n",
            file_name: "unknown.yaml",
        },
        ValidateInput {
            content: "rule check { this exists }\n",
            file_name: "rules.guard",
        },
        false,
    )
    .unwrap_err();

    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(
        error.to_string(),
        "Parser Error when parsing `YAML alias '*missing' at L:0,C:7 references an unknown or forward anchor`"
    );
}

#[test]
fn run_checks_preserves_malformed_non_preflight_yaml_errors() {
    let error = run_checks(
        ValidateInput {
            content: "value: [1,\n",
            file_name: "malformed.yaml",
        },
        ValidateInput {
            content: "rule check { this exists }\n",
            file_name: "rules.guard",
        },
        false,
    )
    .unwrap_err();

    assert!(matches!(error, Error::YamlError(_)));
    assert!(error.to_string().contains("line"));
    assert!(error.to_string().contains("column"));
}

#[test]
fn public_paths_reject_tagged_merge_operands() {
    for name in ["tagged-map.yaml", "tagged-sequence.yaml"] {
        let data = std::fs::read_to_string(fixture(name)).unwrap();
        let error = run_checks(
            ValidateInput {
                content: &data,
                file_name: name,
            },
            ValidateInput {
                content: "rule check { this exists }\n",
                file_name: "rules.guard",
            },
            false,
        )
        .unwrap_err();
        assert!(matches!(error, Error::ParseError(_)));
        assert!(
            error.to_string().contains("YAML merge"),
            "unexpected error: {}",
            error
        );

        let output = Command::new(env!("CARGO_BIN_EXE_cfn-guard"))
            .args([
                "validate",
                "--data",
                fixture(name).to_str().unwrap(),
                "--rules",
                fixture("rules.guard").to_str().unwrap(),
                "--show-summary",
                "none",
            ])
            .output()
            .expect("cfn-guard validate must start");
        assert!(!output.status.success());
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains("YAML merge"), "{}", diagnostic);
        assert!(diagnostic.contains("L:"), "{}", diagnostic);
    }
}

#[test]
fn validate_command_reports_merged_value_definition_location() {
    let output = Command::new(env!("CARGO_BIN_EXE_cfn-guard"))
        .args([
            "validate",
            "--data",
            fixture("locations.yaml").to_str().unwrap(),
            "--rules",
            fixture("locations.guard").to_str().unwrap(),
            "--output-format",
            "json",
        ])
        .output()
        .expect("cfn-guard validate must start");

    assert!(!output.status.success());
    let diagnostic = String::from_utf8_lossy(&output.stdout);
    assert!(
        diagnostic.contains("/before/imported[L:1,C:12]"),
        "{}",
        diagnostic
    );
}

#[test]
fn validate_command_preserves_yaml_preflight_error_details() {
    let data = fixture("unknown.yaml");
    let output = Command::new(env!("CARGO_BIN_EXE_cfn-guard"))
        .args([
            "validate",
            "--data",
            data.to_str().unwrap(),
            "--rules",
            fixture("rules.guard").to_str().unwrap(),
            "--show-summary",
            "none",
        ])
        .output()
        .expect("cfn-guard validate must start");

    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    let canonical_data = data
        .canonicalize()
        .expect("failed to canonicalize unknown-alias fixture");
    assert_eq!(
        error.trim(),
        format!(
            "Error occurred Parser Error when parsing `Error encountered while parsing data file: {}: YAML alias '*missing' at L:0,C:7 references an unknown or forward anchor`",
            canonical_data.display()
        )
    );
}
