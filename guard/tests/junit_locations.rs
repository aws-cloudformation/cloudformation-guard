// SPDX-License-Identifier: Apache-2.0
use std::collections::BTreeMap;
use std::path::PathBuf;

use cfn_guard::commands::CfnGuard;
use cfn_guard::utils::reader::Reader;
use cfn_guard::utils::writer::{WriteBuffer::Vec as WBVec, Writer};
use clap::Parser;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader as XmlReader;

const SUCCESS_STATUS: i32 = 0;
const VALIDATION_ERROR_STATUS: i32 = 19;

fn fixture(path: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources/validate/junit-locations")
        .join(path)
        .canonicalize()
        .expect("failed to canonicalize JUnit fixture path")
        .display()
        .to_string()
}

fn resource(path: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("resources")
        .join(path)
        .display()
        .to_string()
}

#[derive(Debug)]
struct JunitElement {
    attributes: BTreeMap<String, String>,
    text: String,
}

fn run_command(arguments: Vec<String>) -> (i32, String) {
    let mut reader = Reader::default();
    let mut writer = Writer::new(WBVec(vec![])).expect("failed to create writer");
    let mut command_line = vec!["cfn-guard-test".to_string()];
    command_line.extend(arguments);
    let command = CfnGuard::parse_from(command_line);
    let status = command
        .execute(&mut writer, &mut reader)
        .expect("command returned an internal error");
    let output = writer.stripped().expect("failed to read JUnit output");
    (status, output)
}

fn run_validate(data: String, rules: String) -> (i32, String) {
    run_command(vec![
        "validate".to_string(),
        "--data".to_string(),
        data,
        "--rules".to_string(),
        rules,
        "--structured".to_string(),
        "--output-format".to_string(),
        "junit".to_string(),
        "--show-summary".to_string(),
        "none".to_string(),
    ])
}

fn run_test(test_data: String, rules: String) -> (i32, String) {
    run_command(vec![
        "test".to_string(),
        "--test-data".to_string(),
        test_data,
        "--rules-file".to_string(),
        rules,
        "--output-format".to_string(),
        "junit".to_string(),
    ])
}

fn decoded_attributes(tag: &BytesStart<'_>) -> BTreeMap<String, String> {
    tag.attributes()
        .map(|attribute| {
            let attribute = attribute.expect("invalid XML attribute");
            let name = String::from_utf8(attribute.key.as_ref().to_vec())
                .expect("attribute name was not UTF-8");
            let value = attribute
                .unescape_value()
                .expect("invalid escaped attribute")
                .into_owned();
            (name, value)
        })
        .collect()
}

fn elements(xml: &str, element_name: &str) -> Vec<JunitElement> {
    let mut reader = XmlReader::from_str(xml);
    reader.trim_text(false);
    let mut current = None;
    let mut found = vec![];

    loop {
        match reader.read_event().expect("invalid JUnit XML") {
            Event::Start(tag) if tag.name().as_ref() == element_name.as_bytes() => {
                current = Some(JunitElement {
                    attributes: decoded_attributes(&tag),
                    text: String::new(),
                });
            }
            Event::Empty(tag) if tag.name().as_ref() == element_name.as_bytes() => {
                found.push(JunitElement {
                    attributes: decoded_attributes(&tag),
                    text: String::new(),
                });
            }
            Event::Text(text) => {
                if let Some(element) = &mut current {
                    let decoded = text.unescape().expect("invalid escaped element text");
                    element.text.push_str(&decoded);
                }
            }
            Event::End(tag) if tag.name().as_ref() == element_name.as_bytes() => {
                found.push(current.take().expect("element end without start"));
            }
            Event::Eof => break,
            _ => {}
        }
    }

    found
}

fn attribute<'element>(element: &'element JunitElement, name: &str) -> &'element str {
    element
        .attributes
        .get(name)
        .unwrap_or_else(|| panic!("missing {} attribute on {:?}", name, element))
}

#[test]
fn validate_junit_empty_rule_file_keeps_suite_file_metadata() {
    let data = fixture("data/first & source.yaml");
    let (status, xml) = run_validate(data.clone(), resource("validate/blank-rule.guard"));

    assert_eq!(SUCCESS_STATUS, status);
    let report = &elements(&xml, "testsuites")[0];
    assert_eq!("0", attribute(report, "tests"));
    let suite = &elements(&xml, "testsuite")[0];
    assert_eq!(data, attribute(suite, "name"));
    assert_eq!(data, attribute(suite, "file"));
    assert!(elements(&xml, "testcase").is_empty());
}

#[test]
fn validate_junit_reports_each_logical_failure_with_its_source_location() {
    let data = fixture("data/first & source.yaml");
    let rules = fixture("rules/locations & rules.guard");
    let (status, xml) = run_validate(data.clone(), rules);

    assert_eq!(VALIDATION_ERROR_STATUS, status);

    let report = &elements(&xml, "testsuites")[0];
    assert_eq!("1", attribute(report, "tests"));
    assert_eq!("1", attribute(report, "failures"));
    assert_eq!("0", attribute(report, "errors"));

    let suite = &elements(&xml, "testsuite")[0];
    assert_eq!(data, attribute(suite, "name"));
    assert_eq!(data, attribute(suite, "file"));
    assert_eq!("1", attribute(suite, "failures"));

    let test_case = &elements(&xml, "testcase")[0];
    assert_eq!("locations & rules.guard", attribute(test_case, "name"));
    assert_eq!(data, attribute(test_case, "file"));
    assert_eq!("1", attribute(test_case, "line"));
    assert_eq!("8", attribute(test_case, "column"));

    let failures = elements(&xml, "failure");
    assert_eq!(3, failures.len());
    assert_eq!(
        "Check was not compliant as variable in context [ %absent not EMPTY  ] was not empty",
        failures[0].text
    );
    assert!(!failures[0].attributes.contains_key("line"));
    assert!(!failures[0].attributes.contains_key("column"));
    assert_eq!(
        "custom <tag> & \"quoted\"Check was not compliant as property value [Path=/First[L:0,C:7] Value=false] not equal to value [Path=[L:0,C:0] Value=true].",
        failures[1].text
    );
    assert_eq!("1", attribute(&failures[1], "line"));
    assert_eq!("8", attribute(&failures[1], "column"));
    assert_eq!(
        "missing <tag> & \"quoted\"Check was not compliant as property [Missing] is missing. Value traversed to [Path=/Container[L:3,C:2] Value={\"Present\":\"value\"}].",
        failures[2].text
    );
    assert_eq!("4", attribute(&failures[2], "line"));
    assert_eq!("3", attribute(&failures[2], "column"));

    for failure in failures {
        assert_eq!("XML_RULE", attribute(&failure, "message"));
        assert_eq!("FAIL", attribute(&failure, "type"));
        assert_eq!(data, attribute(&failure, "file"));
    }
}

#[test]
fn validate_junit_uses_each_validated_data_filename() {
    let data_directory = fixture("data");
    let rules_directory = fixture("rules");
    let (status, xml) = run_validate(data_directory, rules_directory);

    assert_eq!(VALIDATION_ERROR_STATUS, status);

    let expected_files = [
        fixture("data/first & source.yaml"),
        fixture("data/second source.yaml"),
    ];
    let suites = elements(&xml, "testsuite");
    let test_cases = elements(&xml, "testcase");
    let failures = elements(&xml, "failure");

    assert_eq!(2, suites.len());
    assert_eq!(2, test_cases.len());
    assert_eq!(6, failures.len());
    for (index, expected_file) in expected_files.iter().enumerate() {
        assert_eq!(expected_file, attribute(&suites[index], "name"));
        assert_eq!(expected_file, attribute(&suites[index], "file"));
        assert_eq!(expected_file, attribute(&test_cases[index], "file"));
        for failure in &failures[index * 3..index * 3 + 3] {
            assert_eq!(expected_file, attribute(failure, "file"));
        }
    }
}

#[test]
fn validate_junit_uses_value_from_for_resolved_unary_failures() {
    let data = fixture("data/first & source.yaml");
    let rules = fixture("unary.guard");
    let (status, xml) = run_validate(data, rules);

    assert_eq!(VALIDATION_ERROR_STATUS, status);

    let test_case = &elements(&xml, "testcase")[0];
    let failure = &elements(&xml, "failure")[0];
    assert_eq!("2", attribute(test_case, "line"));
    assert_eq!("9", attribute(test_case, "column"));
    assert_eq!("2", attribute(failure, "line"));
    assert_eq!("9", attribute(failure, "column"));
}

#[test]
fn validate_junit_keeps_each_failure_associated_with_its_named_rule() {
    let data = fixture("data/first & source.yaml");
    let rules = fixture("named-rules.guard");
    let (status, xml) = run_validate(data, rules);

    assert_eq!(VALIDATION_ERROR_STATUS, status);

    let failures = elements(&xml, "failure");
    assert_eq!(2, failures.len());
    assert_eq!("FIRST_RULE", attribute(&failures[0], "message"));
    assert_eq!("SECOND_RULE", attribute(&failures[1], "message"));
}

#[test]
fn validate_junit_treats_zero_zero_as_a_valid_location() {
    let data = fixture("data/first & source.yaml");
    let rules = fixture("root-missing.guard");
    let (status, xml) = run_validate(data, rules);

    assert_eq!(VALIDATION_ERROR_STATUS, status);

    let test_case = &elements(&xml, "testcase")[0];
    let failure = &elements(&xml, "failure")[0];
    assert_eq!("1", attribute(test_case, "line"));
    assert_eq!("1", attribute(test_case, "column"));
    assert_eq!("1", attribute(failure, "line"));
    assert_eq!("1", attribute(failure, "column"));
}

#[test]
fn validate_junit_adds_file_attributes_without_changing_pass_or_skip() {
    let data = fixture("data/first & source.yaml");

    let (pass_status, pass_xml) = run_validate(data.clone(), fixture("pass.guard"));
    assert_eq!(SUCCESS_STATUS, pass_status);
    let pass_suite = &elements(&pass_xml, "testsuite")[0];
    let pass_case = &elements(&pass_xml, "testcase")[0];
    assert_eq!(data, attribute(pass_suite, "file"));
    assert_eq!(data, attribute(pass_case, "file"));
    assert_eq!("pass", attribute(pass_case, "status"));
    assert!(elements(&pass_xml, "failure").is_empty());

    let (skip_status, skip_xml) = run_validate(data.clone(), fixture("skip.guard"));
    assert_eq!(SUCCESS_STATUS, skip_status);
    let skip_suite = &elements(&skip_xml, "testsuite")[0];
    let skip_case = &elements(&skip_xml, "testcase")[0];
    assert_eq!(data, attribute(skip_suite, "file"));
    assert_eq!(data, attribute(skip_case, "file"));
    assert_eq!("skip", attribute(skip_case, "status"));
    assert!(elements(&skip_xml, "failure").is_empty());
}

#[test]
fn test_command_junit_error_does_not_gain_validate_file_attributes() {
    let rules = resource("test-command/rule-dir/invalid_rule.guard");
    let test_data = resource("test-command/data-dir/failing_test.yaml");
    let (status, xml) = run_test(test_data, rules);

    assert_eq!(SUCCESS_STATUS, status);
    let suite = &elements(&xml, "testsuite")[0];
    let test_case = &elements(&xml, "testcase")[0];
    assert_eq!("1", attribute(suite, "errors"));
    assert_eq!("error", attribute(test_case, "status"));
    assert!(!suite.attributes.contains_key("file"));
    assert!(!test_case.attributes.contains_key("file"));
    assert_eq!(1, elements(&xml, "error").len());
}
