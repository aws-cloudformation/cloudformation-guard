pub mod test;
pub mod validate;

use std::{
    fmt::Display,
    io::{BufWriter, Write},
    rc::Rc,
    time::Instant,
};

use quick_xml::{
    events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event},
    Writer,
};
use serde::{Deserialize, Serialize};

use crate::{
    commands::{
        reporters::test::structured::TestResult, validate::DataFile, ERROR_STATUS_CODE,
        FAILURE_STATUS_CODE,
    },
    rules::{
        eval::eval_rules_file,
        eval_context::{
            root_scope, simplified_json_from_root, ClauseReport, Messages, ValueComparisons,
        },
        exprs::RulesFile,
        path_value::Location,
        Status,
    },
};

pub struct JunitReport<'report> {
    pub name: &'report str,
    pub test_suites: Vec<TestSuite<'report>>,
    pub failures: usize,
    pub errors: usize,
    pub tests: usize,
    pub duration: u128,
}

impl<'report> From<&'report Vec<TestResult>> for JunitReport<'report> {
    fn from(value: &'report Vec<TestResult>) -> Self {
        let mut errors = 0;
        let mut failures = 0;
        let mut tests = 0;
        let mut time = 0;

        let test_suites = value.iter().fold(vec![], |mut acc, result| {
            let suite = result.build_test_suite();

            time += suite.time;
            errors += suite.errors;
            failures += suite.failures;
            tests += suite.test_cases.len();

            acc.push(suite);
            acc
        });

        JunitReport {
            name: "cfn-guard test report",
            test_suites,
            failures,
            errors,
            tests,
            duration: time,
        }
    }
}

#[derive(Clone, Copy)]
enum JunitSerializationMode {
    Public,
    Validation,
}

impl<'report> JunitReport<'report> {
    pub fn serialize(
        &self,
        writer: &'report mut crate::utils::writer::Writer,
    ) -> crate::rules::Result<()> {
        self.serialize_with_mode(writer, JunitSerializationMode::Public)
    }

    fn serialize_validation(
        &self,
        writer: &'report mut crate::utils::writer::Writer,
    ) -> crate::rules::Result<()> {
        self.serialize_with_mode(writer, JunitSerializationMode::Validation)
    }

    fn serialize_with_mode(
        &self,
        writer: &'report mut crate::utils::writer::Writer,
        mode: JunitSerializationMode,
    ) -> crate::rules::Result<()> {
        let mut buffered_writer = BufWriter::new(writer);
        {
            let mut xml_writer = quick_xml::Writer::new_with_indent(&mut buffered_writer, b' ', 4);
            let decl = BytesDecl::new("1.0", Some("UTF-8"), None);

            xml_writer.write_event(Event::Decl(decl))?;
            let suites = EventType::TestSuites(TestSuites {
                name: self.name,
                tests: self.tests,
                failures: self.failures,
                errors: self.errors,
                time: self.duration,
                test_suites: &self.test_suites,
            });

            suites.serialize(&mut xml_writer, mode)?;
            xml_writer.write_indent()?;
        }
        Ok(buffered_writer.flush()?)
    }
}

struct JunitReporter<'reporter> {
    rules: Vec<(RulesFile<'reporter>, &'reporter str)>,
    data: Vec<DataFile>,
    writer: &'reporter mut crate::utils::writer::Writer,
    exit_code: i32,
}

impl<'reporter> JunitReporter<'reporter> {
    /// Update exit code only if code takes more precedence than current exit code
    fn update_exit_code(&mut self, code: i32) {
        if code == ERROR_STATUS_CODE
            || code == FAILURE_STATUS_CODE && self.exit_code != ERROR_STATUS_CODE
        {
            self.exit_code = code;
        }
    }
}

fn messages_with_locations(report: &ClauseReport<'_>) -> Vec<LocatedMessage> {
    match report {
        ClauseReport::Rule(rule) => rule
            .checks
            .iter()
            .flat_map(messages_with_locations)
            .collect(),
        ClauseReport::Disjunctions(disjunctions) => disjunctions
            .checks
            .iter()
            .flat_map(messages_with_locations)
            .collect(),
        ClauseReport::Block(_) | ClauseReport::Clause(_) => {
            let location = report.value_from().map(|value| value.self_path().1);
            report
                .get_message()
                .into_iter()
                .map(|message| LocatedMessage {
                    name: None,
                    message,
                    location,
                })
                .collect()
        }
    }
}

fn get_test_case<'rule>(
    data: &DataFile,
    rule: &RulesFile<'_>,
    name: &'rule str,
) -> crate::rules::Result<TestCase<'rule>> {
    let now = Instant::now();
    let mut root_scope = root_scope(rule, Rc::new(data.path_value.clone()));
    let status = eval_rules_file(rule, &mut root_scope, Some(&data.name))?;
    let root_record = root_scope.reset_recorder().extract();
    let time = now.elapsed().as_millis();

    let tc = match simplified_json_from_root(&root_record) {
        Ok(report) => match status {
            Status::FAIL => {
                let status = report.not_compliant.iter().fold(
                    FailingTestCase {
                        name: None,
                        messages: vec![],
                    },
                    |mut test_case, failure| {
                        let mut messages = messages_with_locations(failure);
                        if let ClauseReport::Rule(rule) = failure {
                            let name = rule
                                .name
                                .split_once(".guard/")
                                .map_or(rule.name, |(_, name)| name)
                                .to_string();
                            for message in &mut messages {
                                message.name = Some(name.clone());
                            }
                        }
                        test_case.messages.extend(messages);
                        test_case
                    },
                );

                TestCase {
                    id: None,
                    name,
                    file: Some(data.name.clone()),
                    time,
                    status: TestCaseStatus::Fail(status),
                }
            }
            _ => TestCase {
                id: None,
                name,
                file: Some(data.name.clone()),
                time,
                status: match status {
                    Status::PASS => TestCaseStatus::Pass,
                    // The evaluator records why a rule did not apply; carry those reasons through so
                    // junit says as much as the console does. Without this a skipped run reports
                    // `status="skip"` and nothing else, which is indistinguishable from a rule that
                    // was simply not selected.
                    Status::SKIP => TestCaseStatus::Skip {
                        reasons: report
                            .not_applicable_reasons
                            .iter()
                            .map(|(rule, reason)| format!("{}: {}", rule, reason))
                            .collect(),
                    },
                    _ => unreachable!(),
                },
            },
        },

        Err(error) => TestCase {
            id: None,
            name,
            file: Some(data.name.clone()),
            time,
            status: TestCaseStatus::Error {
                error: error.to_string(),
            },
        },
    };

    Ok(tc)
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct TestCase<'test> {
    pub id: Option<&'test str>,
    pub name: &'test str,
    pub file: Option<String>,
    pub time: u128,
    pub(crate) status: TestCaseStatus,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub(crate) enum TestCaseStatus {
    Pass,
    /// `reasons` holds one `rule: why` line per inapplicable rule that the evaluator could explain,
    /// and is empty when it could not explain any -- which is the shape every consumer saw before,
    /// since a skip previously carried nothing at all.
    Skip {
        reasons: Vec<String>,
    },
    Fail(FailingTestCase),
    Error {
        error: String,
    },
}

#[derive(Debug, Clone)]
pub struct TestSuite<'suite> {
    pub name: String,
    pub test_cases: Vec<TestCase<'suite>>,
    pub time: u128,
    pub errors: usize,
    pub failures: usize,
}

impl<'suite> TestSuite<'suite> {
    pub fn new(
        name: String,
        test_cases: Vec<TestCase<'suite>>,
        time: u128,
        errors: usize,
        failures: usize,
    ) -> Self {
        Self {
            name,
            test_cases,
            time,
            errors,
            failures,
        }
    }
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub(crate) struct FailingTestCase {
    pub(crate) name: Option<String>,
    pub(crate) messages: Vec<LocatedMessage>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub(crate) struct LocatedMessage {
    name: Option<String>,
    message: Messages,
    location: Option<Location>,
}

#[derive(Default, Debug)]
struct Failure<'report> {
    name: Option<&'report String>,
    file: Option<&'report str>,
    location: Option<Location>,
    messages: Vec<&'report String>,
}

fn extend_location_attributes(tag: &mut BytesStart<'_>, location: Location) {
    let line = location.line.saturating_add(1).to_string();
    let column = location.col.saturating_add(1).to_string();
    tag.extend_attributes([("line", line.as_str()), ("column", column.as_str())]);
}

#[derive(Default, Debug)]
pub struct TestSuites<'report, 'se: 'report> {
    pub name: &'report str,
    pub tests: usize,
    pub failures: usize,
    pub errors: usize,
    pub time: u128,
    pub test_suites: &'se [TestSuite<'report>],
}

#[derive(Debug)]
enum EventType<'report, 'se: 'report> {
    Failure(Failure<'report>),
    /// The `<skipped>` child of a test case, carrying one line per rule that did not apply.
    Skipped(&'report [String]),
    Error(&'report str),
    TestCase(&'se TestCase<'report>),
    TestSuite(&'se TestSuite<'report>),
    TestSuites(TestSuites<'report, 'se>),
}

impl<'report, 'se: 'report> EventType<'report, 'se> {
    fn serialize_start_event(
        &self,
        writer: &mut Writer<impl std::io::Write>,
        tag: BytesStart<'_>,
    ) -> crate::rules::Result<()> {
        Ok(writer.write_event(Event::Start(tag))?)
    }
    fn start_tag(&self) -> BytesStart<'_> {
        BytesStart::new(self.to_string())
    }
    fn serialize_end_event(
        &self,
        writer: &mut Writer<impl std::io::Write>,
    ) -> crate::rules::Result<()> {
        Ok(writer.write_event(Event::End(BytesEnd::new(self.to_string())))?)
    }
    fn extend_attributes(&self, tag: &mut BytesStart<'_>, mode: JunitSerializationMode) {
        match self {
            EventType::Failure(failure) => {
                if let Some(name) = &failure.name {
                    tag.push_attribute(("message", name.as_str()));
                }
                if let Some(file) = failure.file {
                    tag.extend_attributes([("type", "FAIL"), ("file", file)]);
                    if let Some(location) = failure.location {
                        extend_location_attributes(tag, location);
                    }
                }
            }
            // The reasons go in the element body rather than a `message` attribute, because there is
            // one per inapplicable rule and an attribute holds a single value.
            EventType::Skipped(..) => {}
            EventType::TestCase(test_case) => {
                if let Some(id) = test_case.id {
                    tag.push_attribute(("id", id));
                }
                tag.extend_attributes([
                    ("name", test_case.name),
                    ("time", format!("{:.3}", test_case.time).as_str()),
                ]);
                if let Some(file) = &test_case.file {
                    tag.push_attribute(("file", file.as_str()));
                }
                match &test_case.status {
                    TestCaseStatus::Fail(failure) => {
                        if let Some(location) =
                            failure.messages.iter().find_map(|message| message.location)
                        {
                            extend_location_attributes(tag, location);
                        }
                    }
                    status => {
                        let status = match status {
                            TestCaseStatus::Skip { .. } => "skip",
                            TestCaseStatus::Pass => "pass",
                            TestCaseStatus::Error { .. } => "error",
                            _ => unreachable!(),
                        };
                        tag.extend_attributes([("status", status)]);
                    }
                }
            }
            EventType::TestSuite(test_suite) => {
                tag.push_attribute(("name", test_suite.name.as_str()));
                if matches!(mode, JunitSerializationMode::Validation) {
                    tag.push_attribute(("file", test_suite.name.as_str()));
                }
                tag.extend_attributes([
                    ("errors", test_suite.errors.to_string().as_str()),
                    ("failures", test_suite.failures.to_string().as_str()),
                    ("time", format!("{:.3}", test_suite.time).as_str()),
                ]);
            }
            EventType::Error(..) => {}
            EventType::TestSuites(suites) => {
                tag.extend_attributes([
                    ("name", suites.name),
                    ("tests", suites.tests.to_string().as_str()),
                    ("failures", suites.failures.to_string().as_str()),
                    ("errors", suites.errors.to_string().as_str()),
                    ("time", format!("{:.3}", suites.time).as_str()),
                ]);
            }
        }
    }

    fn serialize(
        &self,
        writer: &mut Writer<impl std::io::Write>,
        mode: JunitSerializationMode,
    ) -> crate::rules::Result<()> {
        let mut tag = self.start_tag();
        self.extend_attributes(&mut tag, mode);
        match self {
            EventType::Failure(failure) => {
                if !failure.messages.is_empty() {
                    self.serialize_start_event(writer, tag)?;
                    self.serialize_text_events(writer)?;
                    self.serialize_end_event(writer)?;
                } else {
                    writer.write_event(Event::Empty(tag))?;
                }
            }
            EventType::TestCase(test_case) => match &test_case.status {
                TestCaseStatus::Fail(failure) => {
                    self.serialize_start_event(writer, tag)?;
                    let name = failure.name.as_ref();
                    let file = test_case.file.as_deref();
                    if failure.messages.is_empty() {
                        EventType::Failure(Failure {
                            name,
                            file,
                            location: None,
                            messages: vec![],
                        })
                        .serialize(writer, mode)?;
                    } else {
                        for located_message in &failure.messages {
                            let mut messages = vec![];
                            if let Some(custom_message) = &located_message.message.custom_message {
                                messages.push(custom_message);
                            }
                            if let Some(error_message) = &located_message.message.error_message {
                                messages.push(error_message);
                            }
                            EventType::Failure(Failure {
                                name: located_message.name.as_ref().or(name),
                                file,
                                location: located_message.location,
                                messages,
                            })
                            .serialize(writer, mode)?;
                        }
                    }
                    self.serialize_end_event(writer)?;
                }
                TestCaseStatus::Error { ref error } => {
                    self.serialize_start_event(writer, tag)?;
                    EventType::Error(error).serialize(writer, mode)?;
                    self.serialize_end_event(writer)?;
                }
                // An unexplained skip stays an empty element, so output only grows where there is
                // something to say.
                TestCaseStatus::Skip { reasons } if !reasons.is_empty() => {
                    self.serialize_start_event(writer, tag)?;
                    EventType::Skipped(reasons).serialize(writer, mode)?;
                    self.serialize_end_event(writer)?;
                }
                _ => {
                    writer.write_event(Event::Empty(tag))?;
                }
            },
            EventType::Skipped(..) | EventType::Error(..) => {
                self.serialize_start_event(writer, tag)?;
                self.serialize_text_events(writer)?;
                self.serialize_end_event(writer)?;
            }
            EventType::TestSuite(test_suite) => {
                self.serialize_start_event(writer, tag)?;

                for test_case in &test_suite.test_cases {
                    EventType::TestCase(test_case).serialize(writer, mode)?;
                }

                self.serialize_end_event(writer)?;
            }
            EventType::TestSuites(suites) => {
                self.serialize_start_event(writer, tag)?;
                for test_suite in suites.test_suites {
                    EventType::TestSuite(test_suite).serialize(writer, mode)?;
                }

                self.serialize_end_event(writer)?;
                writer.write_event(Event::Eof)?;
            }
        }

        Ok(())
    }

    fn serialize_text_events(
        &self,
        writer: &mut Writer<impl std::io::Write>,
    ) -> crate::rules::Result<()> {
        match self {
            EventType::Failure(Failure { messages, .. }) => {
                for message in messages {
                    writer.write_event(Event::Text(BytesText::new(message)))?;
                }
            }
            EventType::Skipped(reasons) => {
                // One text event with explicit separators, not one event per reason. Adjacent text
                // events are concatenated with nothing between them, so two rules came out as
                // `...nothing to checkb: no AWS::S3::Bucket...` and the second reason was unreadable.
                // Some reasons happen to end in whitespace, which hid this in the fixtures that had
                // only one rule to explain.
                writer.write_event(Event::Text(BytesText::new(&reasons.join("\n"))))?;
            }
            EventType::Error(err) => {
                writer.write_event(Event::Text(BytesText::new(err)))?;
            }
            _ => unreachable!(),
        }

        Ok(())
    }
}

impl<'report, 'se: 'report> Display for EventType<'report, 'se> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            EventType::Failure(..) => "failure",
            EventType::Skipped(..) => "skipped",
            EventType::Error(..) => "error",
            EventType::TestCase(..) => "testcase",
            EventType::TestSuite(..) => "testsuite",
            EventType::TestSuites(..) => "testsuites",
        };

        f.write_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_suite_file_does_not_require_a_testcase() {
        let suite = TestSuite {
            name: "data & name.yaml".to_string(),
            test_cases: vec![],
            time: 0,
            errors: 0,
            failures: 0,
        };
        let mut writer = Writer::new(Vec::new());

        EventType::TestSuite(&suite)
            .serialize(&mut writer, JunitSerializationMode::Validation)
            .expect("failed to serialize validation suite");

        let output = String::from_utf8(writer.into_inner()).expect("JUnit output was not UTF-8");
        assert_eq!(
            "<testsuite name=\"data &amp; name.yaml\" file=\"data &amp; name.yaml\" errors=\"0\" failures=\"0\" time=\"0\"></testsuite>",
            output
        );
    }

    #[test]
    fn zero_message_validate_failure_stays_an_empty_failure_element() {
        let test_case = TestCase {
            id: None,
            name: "rules & name.guard",
            file: Some("data & name.yaml".to_string()),
            time: 0,
            status: TestCaseStatus::Fail(FailingTestCase {
                name: Some("RULE <&>".to_string()),
                messages: vec![],
            }),
        };
        let mut writer = Writer::new(Vec::new());

        EventType::TestCase(&test_case)
            .serialize(&mut writer, JunitSerializationMode::Validation)
            .expect("failed to serialize test case");

        let output = String::from_utf8(writer.into_inner()).expect("JUnit output was not UTF-8");
        assert_eq!(
            "<testcase name=\"rules &amp; name.guard\" time=\"0\" file=\"data &amp; name.yaml\"><failure message=\"RULE &lt;&amp;&gt;\" type=\"FAIL\" file=\"data &amp; name.yaml\"/></testcase>",
            output
        );
    }
}
