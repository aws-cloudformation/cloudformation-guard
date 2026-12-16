use cfn_guard::commands::reporters::{JunitReport, TestSuite};
use cfn_guard::utils::writer::{WriteBuffer::Vec as VecBuffer, Writer};

#[test]
fn base_test_suite_literal_and_default_serialization_remain_compatible() {
    let suite = TestSuite {
        name: "public suite".to_string(),
        test_cases: vec![],
        time: 0,
        errors: 0,
        failures: 0,
    };
    let report = JunitReport {
        name: "public report",
        test_suites: vec![suite],
        failures: 0,
        errors: 0,
        tests: 0,
        duration: 0,
    };
    let mut writer = Writer::new(VecBuffer(vec![])).expect("failed to create JUnit writer");

    report
        .serialize(&mut writer)
        .expect("failed to serialize public JUnit report");

    let output = writer.stripped().expect("failed to read JUnit output");
    assert!(output.contains("<testsuite name=\"public suite\""));
    assert!(!output.contains(" file="));
}
