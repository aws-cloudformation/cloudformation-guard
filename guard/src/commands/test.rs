use crate::commands::reporters::test::generic::GenericReporter;
use crate::commands::reporters::test::structured::{
    ContextAwareRule, Err, StructuredTestReporter, TestResult,
};
use crate::commands::reporters::test::{
    unmatched_test_file_message, write_diagnostics, Diagnostics,
};
use crate::commands::reporters::JunitReport;
use crate::commands::{
    Executable, SUCCESS_STATUS_CODE, TEST_ERROR_STATUS_CODE, TEST_FAILURE_STATUS_CODE,
};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::DirEntry;

use validate::validate_path;

use crate::commands::files::{
    alphabetical, get_files_with_filter, last_modified, read_file_content, regular_ordering,
};
use crate::commands::validate::{OutputFormatType, OUTPUT_FORMAT_HELP};
use crate::commands::{
    validate, ALPHABETICAL, DIRECTORY, DIRECTORY_ONLY, LAST_MODIFIED, RULES_AND_TEST_FILE,
    RULES_FILE, TEST_DATA,
};
use crate::rules::errors::Error;
use crate::rules::Result;
use crate::utils::reader::Reader;
use crate::utils::writer::Writer;

const ABOUT: &str = r#"Built in unit testing capability to validate a Guard rules file against
unit tests specified in YAML format to determine each individual rule's success
or failure testing.
"#;
const RULES_HELP: &str = "Provide a rules file";
const TEST_DATA_HELP: &str = "Provide a file or dir for data files in JSON or YAML";
const DIRECTORY_HELP: &str = "Provide the root directory for rules";
const ALPHABETICAL_HELP: &str = "Sort alphabetically inside a directory";
const LAST_MODIFIED_HELP: &str = "Sort by last modified times within a directory";
const VERBOSE_HELP: &str = "Verbose logging";

#[derive(Debug, Clone, Eq, PartialEq, Args)]
#[clap(about=ABOUT)]
#[clap(
    group=clap::ArgGroup::new(RULES_AND_TEST_FILE)
    .requires_all([RULES_FILE.0, TEST_DATA.0])
    .conflicts_with(DIRECTORY_ONLY))
]
#[clap(
    group=clap::ArgGroup::new(DIRECTORY_ONLY).args([DIRECTORY.0])
    .requires_all([DIRECTORY.0])
    .conflicts_with(RULES_AND_TEST_FILE))
]
#[clap(arg_required_else_help = true)]
/// .
/// The test command evaluates rules against data files to determine success or failure based on
/// pre-defined expected outcomes
pub struct Test {
    /// the path to a rules file that a data file will have access to
    /// default None
    /// conflicts with directory attribute
    #[arg(name="rules-file", short, long, help=RULES_HELP)]
    pub(crate) rules: Option<String>,
    /// the path to the test-data file
    /// default None
    /// conflicts with directory attribute
    #[arg(name="test-data", short, long, help=TEST_DATA_HELP)]
    pub(crate) test_data: Option<String>,
    /// the path to the directory that includes rule files, and a subdirectory labeled tests that
    /// includes test-data files
    /// default None
    /// conflicts with rules, and test_data attributes
    #[arg(name=DIRECTORY.0, short, long=DIRECTORY.0, help=DIRECTORY_HELP)]
    pub(crate) directory: Option<String>,
    /// Sort alphabetically inside a directory
    /// default false
    /// conflicts with last_modified attribute
    #[arg(short, long, help=ALPHABETICAL_HELP, conflicts_with=LAST_MODIFIED.0)]
    pub(crate) alphabetical: bool,
    /// Sort by last modified times within a directory
    /// default false
    /// conflicts with last_modified attribute
    #[arg(name="last-modified", short=LAST_MODIFIED.1, long=LAST_MODIFIED.0, help=LAST_MODIFIED_HELP, conflicts_with=ALPHABETICAL.0)]
    pub(crate) last_modified: bool,
    /// Output verbose logging, conflicts with output_format when not using single-line-summary
    /// when set to true
    /// default is false
    #[arg(short, long, help=VERBOSE_HELP)]
    pub(crate) verbose: bool,
    /// Specify the format in which the output should be displayed
    /// default is single-line-summary
    /// if junit, json or yaml are chosen, will conflict with verbose logging if set to true
    #[arg(short, long, help=OUTPUT_FORMAT_HELP, value_enum, default_value_t=OutputFormatType::SingleLineSummary)]
    pub(crate) output_format: OutputFormatType,
}

#[derive(Debug)]
pub(crate) struct GuardFile {
    prefix: String,
    file: DirEntry,
    test_files: Vec<DirEntry>,
}

impl GuardFile {
    fn get_test_files(&self) -> Vec<PathBuf> {
        self.test_files
            .iter()
            .map(|de| de.path().to_path_buf())
            .collect::<Vec<PathBuf>>()
    }
}

impl Executable for Test {
    /// .
    /// test rules against provided data inputs, comparing expected outcomes to what's evaluated
    ///
    /// This function will return an error if
    /// - conflicting attributes have been set
    /// - any of the specified paths do not exist
    /// - parse errors occur in the rule file
    /// - illegal json or yaml syntax present in any of the data input files
    fn execute(&self, writer: &mut Writer, _: &mut Reader) -> Result<i32> {
        let mut exit_code = SUCCESS_STATUS_CODE;
        let cmp = if self.alphabetical {
            alphabetical
        } else if self.last_modified {
            last_modified
        } else {
            regular_ordering
        };

        if self.output_format.is_structured() && self.verbose {
            return Err(Error::IllegalArguments(String::from("Cannot provide an output_type of JSON, YAML, or JUnit while the verbose flag is set")));
        } else if matches!(self.output_format, OutputFormatType::Sarif) {
            return Err(Error::IllegalArguments(String::from(
                "Cannot provide an output_type of SARIF, SARIF reporter is unsupported.",
            )));
        }

        if let Some(dir) = &self.directory {
            validate_path(dir)?;
            let walk = walkdir::WalkDir::new(dir);
            let ordered_directory = OrderedTestDirectory::from(walk);

            // Before the report and on stderr, as the unchecked-expectation note is, and here rather
            // than in either handler so that every output format says it. Read now because
            // iterating the directory consumes it.
            write_diagnostics(
                &ordered_directory
                    .orphaned_test_files
                    .iter()
                    .map(|path| unmatched_test_file_message(path))
                    .collect(),
                writer,
            )?;

            match self.output_format {
                OutputFormatType::SingleLineSummary => {
                    handle_plaintext_directory(ordered_directory, writer, self.verbose)
                }
                OutputFormatType::JSON | OutputFormatType::YAML | OutputFormatType::Junit => {
                    let test_exit_code = handle_structured_directory_report(
                        ordered_directory,
                        writer,
                        self.output_format,
                    )?;
                    exit_code = if exit_code == SUCCESS_STATUS_CODE {
                        test_exit_code
                    } else {
                        exit_code
                    };

                    Ok(exit_code)
                }
                OutputFormatType::Sarif => unreachable!(),
            }
        } else {
            let file = self.rules.as_ref().unwrap();
            let data = self.test_data.as_ref().unwrap();

            validate_path(file)?;
            validate_path(data)?;

            let data_test_files = get_files_with_filter(data, cmp, |entry| {
                entry
                    .file_name()
                    .to_str()
                    .map(|name| {
                        name.ends_with(".json")
                            || name.ends_with(".yaml")
                            || name.ends_with(".JSON")
                            || name.ends_with(".YAML")
                            || name.ends_with(".yml")
                            || name.ends_with(".jsn")
                    })
                    .unwrap_or(false)
            })?;

            let path = PathBuf::from(file);

            let rule_file = File::open(&path)?;
            if !rule_file.metadata()?.is_file() {
                return Err(Error::IoError(std::io::Error::from(
                    std::io::ErrorKind::InvalidInput,
                )));
            }

            match self.output_format {
                OutputFormatType::SingleLineSummary => handle_plaintext_single_file(
                    rule_file,
                    path.as_path(),
                    writer,
                    &data_test_files,
                    self.verbose,
                ),
                OutputFormatType::Sarif => unreachable!(),
                OutputFormatType::YAML | OutputFormatType::JSON | OutputFormatType::Junit => {
                    handle_structured_single_report(
                        rule_file,
                        path.as_path(),
                        writer,
                        &data_test_files,
                        self.output_format,
                    )
                }
            }
        }
    }
}

fn handle_plaintext_directory(
    directory: OrderedTestDirectory,
    writer: &mut Writer,
    verbose: bool,
) -> Result<i32> {
    let mut exit_code = SUCCESS_STATUS_CODE;

    for (_, guard_files) in directory {
        for each_rule_file in guard_files {
            if each_rule_file.test_files.is_empty() {
                writeln!(
                    writer,
                    "Guard File {} did not have any tests associated, skipping.",
                    each_rule_file.file.path().display()
                )?;
                writeln!(writer, "---")?;
                continue;
            }

            writeln!(
                writer,
                "Testing Guard File {}",
                each_rule_file.file.path().display()
            )?;

            let path = each_rule_file.file.path();
            let content = get_rule_content(path)?;
            let span = crate::rules::parser::Span::new_extra(&content, &each_rule_file.prefix);

            match crate::rules::parser::rules_file(span) {
                Err(e) => {
                    writeln!(writer, "Parse Error on ruleset file {e}",)?;
                    exit_code = TEST_FAILURE_STATUS_CODE;
                }
                Ok(Some(rules)) => {
                    let data_test_files = each_rule_file
                        .test_files
                        .iter()
                        .map(|de| de.path().to_path_buf())
                        .collect::<Vec<PathBuf>>();

                    let mut reporter = GenericReporter {
                        test_data: &data_test_files,
                        rules,
                        verbose,
                        writer,
                    };

                    let test_exit_code = reporter.report()?;

                    exit_code = if exit_code == SUCCESS_STATUS_CODE {
                        test_exit_code
                    } else {
                        exit_code
                    };
                }
                Ok(None) => {}
            }
            writeln!(writer, "---")?;
        }
    }

    Ok(exit_code)
}

fn handle_plaintext_single_file(
    rule_file: File,
    path: &Path,
    writer: &mut Writer,
    data_test_files: &[PathBuf],
    verbose: bool,
) -> Result<i32> {
    match read_file_content(rule_file) {
        Err(e) => {
            write!(writer, "Unable to read rule file content {e}")?;
            Ok(TEST_ERROR_STATUS_CODE)
        }
        Ok(content) => {
            let span = crate::rules::parser::Span::new_extra(&content, path.to_str().unwrap_or(""));
            match crate::rules::parser::rules_file(span) {
                Err(e) => {
                    writeln!(writer, "Parse Error on ruleset file {e}")?;
                    Ok(TEST_ERROR_STATUS_CODE)
                }

                Ok(Some(rules)) => {
                    let mut reporter = GenericReporter {
                        test_data: data_test_files,
                        writer,
                        verbose,
                        rules,
                    };

                    reporter.report()
                }
                Ok(None) => Ok(SUCCESS_STATUS_CODE),
            }
        }
    }
}
fn get_rule_content(path: &Path) -> Result<String> {
    let rule_file = File::open(path)?;
    read_file_content(rule_file)
}

pub(crate) fn handle_structured_single_report(
    rule_file: File,
    path: &Path,
    writer: &mut Writer,
    data_test_files: &[PathBuf],
    output: OutputFormatType,
) -> Result<i32> {
    let mut exit_code = SUCCESS_STATUS_CODE;
    let now = Instant::now();

    let mut diagnostics = Diagnostics::new();
    let result = match read_file_content(rule_file) {
        Err(e) => TestResult::Err(Err {
            rule_file: path.to_str().unwrap_or("").to_string(),
            error: e.to_string(),
            time: now.elapsed().as_millis(),
        }),

        Ok(content) => {
            let span = crate::rules::parser::Span::new_extra(&content, path.to_str().unwrap_or(""));
            match crate::rules::parser::rules_file(span) {
                Err(e) => TestResult::Err(Err {
                    rule_file: path.to_str().unwrap_or("").to_string(),
                    error: e.to_string(),
                    time: now.elapsed().as_millis(),
                }),
                Ok(Some(rule)) => {
                    let mut reporter = StructuredTestReporter {
                        data_test_files,
                        output,
                        rules: ContextAwareRule {
                            rule,
                            name: path.to_str().unwrap_or("").to_string(),
                        },
                        diagnostics: Diagnostics::new(),
                    };

                    let test = reporter.evaluate()?;
                    let test_code = test.get_exit_code();
                    exit_code = get_exit_code(exit_code, test_code);

                    diagnostics.append(&mut reporter.diagnostics);
                    test
                }
                Ok(None) => return Ok(exit_code),
            }
        }
    };

    // Before the report, as in `validate`, and on stderr so that stdout stays parseable.
    write_diagnostics(&diagnostics, writer)?;

    match output {
        OutputFormatType::YAML => serde_yaml::to_writer(writer, &result)?,
        OutputFormatType::JSON => serde_json::to_writer_pretty(writer, &result)?,
        OutputFormatType::Junit => JunitReport::from(&vec![result]).serialize(writer)?,
        OutputFormatType::SingleLineSummary => unreachable!(),
        OutputFormatType::Sarif => unreachable!(),
    }

    Ok(exit_code)
}

fn handle_structured_directory_report(
    directory: OrderedTestDirectory,
    writer: &mut Writer,
    output: OutputFormatType,
) -> Result<i32> {
    let mut test_results = vec![];
    let mut exit_code = SUCCESS_STATUS_CODE;
    let mut diagnostics = Diagnostics::new();

    for (_, guard_files) in directory {
        for each_rule_file in guard_files {
            let now = Instant::now();

            if each_rule_file.test_files.is_empty() {
                continue;
            }

            let path = each_rule_file.file.path();
            let content = match get_rule_content(path) {
                Ok(content) => content,
                Err(e) => {
                    exit_code = TEST_ERROR_STATUS_CODE;
                    test_results.push(TestResult::Err(Err {
                        rule_file: path.to_str().unwrap().to_string(),
                        error: e.to_string(),
                        time: now.elapsed().as_millis(),
                    }));
                    continue;
                }
            };

            let span = crate::rules::parser::Span::new_extra(&content, &each_rule_file.prefix);

            match crate::rules::parser::rules_file(span) {
                Err(e) => {
                    exit_code = TEST_ERROR_STATUS_CODE;
                    test_results.push(TestResult::Err(Err {
                        rule_file: path.to_str().unwrap().to_string(),
                        error: e.to_string(),
                        time: now.elapsed().as_millis(),
                    }))
                }
                Ok(Some(rules)) => {
                    let data_test_files = each_rule_file.get_test_files();

                    let mut reporter = StructuredTestReporter {
                        data_test_files: &data_test_files,
                        output,
                        rules: ContextAwareRule {
                            rule: rules,
                            name: path.to_str().unwrap().to_string(),
                        },
                        diagnostics: Diagnostics::new(),
                    };

                    let test = reporter.evaluate()?;
                    let test_code = test.get_exit_code();
                    exit_code = get_exit_code(exit_code, test_code);

                    diagnostics.append(&mut reporter.diagnostics);
                    test_results.push(test);
                }
                Ok(None) => {}
            }
        }
    }

    // One set for the whole directory: two rule files with the same hazard say it once.
    write_diagnostics(&diagnostics, writer)?;

    match output {
        OutputFormatType::YAML => serde_yaml::to_writer(writer, &test_results)?,
        OutputFormatType::JSON => serde_json::to_writer_pretty(writer, &test_results)?,
        OutputFormatType::Junit => JunitReport::from(&test_results).serialize(writer)?,
        // NOTE: safe since output type is checked prior to calling this function
        OutputFormatType::Sarif => unreachable!(),
        OutputFormatType::SingleLineSummary => unreachable!(),
    }

    Ok(exit_code)
}

fn get_exit_code(exit_code: i32, test_code: i32) -> i32 {
    match exit_code {
        SUCCESS_STATUS_CODE => test_code,
        TEST_ERROR_STATUS_CODE => exit_code,
        TEST_FAILURE_STATUS_CODE => {
            if test_code == TEST_ERROR_STATUS_CODE {
                TEST_ERROR_STATUS_CODE
            } else {
                TEST_FAILURE_STATUS_CODE
            }
        }
        _ => unreachable!(),
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct TestExpectations {
    pub rules: HashMap<String, String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct TestSpec {
    pub name: Option<String>,
    pub input: serde_yaml::Value,
    pub expectations: TestExpectations,
}

pub(crate) fn parse_test_specs(data: &str, path: &Path) -> Result<Vec<TestSpec>> {
    let json_error = match serde_json::from_str::<Vec<TestSpec>>(data) {
        Ok(specs) => return Ok(specs),
        Err(error) => error,
    };

    let (original, normalized) =
        crate::rules::values::parse_yaml_with_original_scalars_with_error_handlers(
            data,
            Error::ParseError,
            |_| {
                Error::ParseError(format!(
                    "Unable to process data in file {}, Error {},",
                    path.display(),
                    json_error
                ))
            },
        )?;
    let mut normalized_specs =
        serde_yaml::from_value::<Vec<TestSpec>>(normalized).map_err(|_| {
            Error::ParseError(format!(
                "Unable to process data in file {}, Error {},",
                path.display(),
                json_error
            ))
        })?;
    let Some(original) = original else {
        return Ok(normalized_specs);
    };
    let Ok(specs) = serde_yaml::from_value::<Vec<TestSpec>>(original) else {
        return Ok(normalized_specs);
    };
    if normalized_specs.len() != specs.len() {
        return Ok(specs);
    }
    for (normalized_spec, spec) in normalized_specs.iter_mut().zip(specs) {
        normalized_spec.name = spec.name;
        normalized_spec.expectations = spec.expectations;
    }
    Ok(normalized_specs)
}

struct OrderedTestDirectory {
    files: BTreeMap<String, Vec<GuardFile>>,
    /// Test files under a `tests/` directory that no rules file took, in walk order.
    ///
    /// Read by the caller before it consumes the directory. Nothing named these before, so a test
    /// file left behind by a rules file rename was discarded in silence.
    orphaned_test_files: Vec<PathBuf>,
}

impl IntoIterator for OrderedTestDirectory {
    fn into_iter(self) -> Self::IntoIter {
        self.files.into_iter()
    }

    type IntoIter = std::collections::btree_map::IntoIter<String, Vec<GuardFile>>;
    type Item = (String, Vec<GuardFile>);
}

impl From<walkdir::WalkDir> for OrderedTestDirectory {
    fn from(walk: walkdir::WalkDir) -> Self {
        let mut non_guard: Vec<DirEntry> = vec![];
        let mut files: BTreeMap<String, Vec<GuardFile>> = BTreeMap::new();
        let mut orphaned_test_files: Vec<PathBuf> = vec![];
        for file in walk
            .follow_links(true)
            .sort_by_file_name()
            .into_iter()
            .flatten()
        {
            if file.path().is_file() {
                let name = file
                    .file_name()
                    .to_str()
                    .map_or("".to_string(), |s| s.to_string());

                if name.ends_with(".guard") || name.ends_with(".ruleset") {
                    let prefix = name
                        .strip_suffix(".guard")
                        .or_else(|| name.strip_suffix(".ruleset"))
                        .unwrap()
                        .to_string();

                    files
                        .entry(
                            file.path()
                                .parent()
                                .map_or("".to_string(), |p| format!("{}", p.display())),
                        )
                        .or_default()
                        .push(GuardFile {
                            prefix,
                            file,
                            test_files: vec![],
                        });
                    continue;
                } else {
                    non_guard.push(file);
                }
            }
        }

        for file in non_guard {
            let name = file
                .file_name()
                .to_str()
                .map_or("".to_string(), |s| s.to_string());

            if name.ends_with(".yaml")
                || name.ends_with(".yml")
                || name.ends_with(".json")
                || name.ends_with(".jsn")
            {
                let parent = file.path().parent();

                if parent.map_or(false, |p| p.ends_with("tests")) {
                    let candidates = parent.unwrap().parent().and_then(|grand| {
                        let grand = format!("{}", grand.display());
                        files.get_mut(&grand)
                    });

                    // The longest matching prefix, not the first match in sort order. A shorter
                    // stem is a prefix of a longer one, so `s3_encryption_tests.yml` starts with
                    // both `s3` and `s3_encryption`, and taking the first left it on `s3.guard`
                    // while `s3_encryption.guard` was reported as having no tests.
                    //
                    // `min_by_key` over the reversed length rather than `max_by_key`: on a tie
                    // the first element in sort order must still win, as it did before, and
                    // `min_by_key` returns the first of equal keys where `max_by_key` returns
                    // the last. Ties are real -- `x.guard` and `x.ruleset` share the prefix `x`.
                    let claimed_by = candidates.and_then(|candidates| {
                        candidates
                            .iter_mut()
                            .filter(|guard_file| name.starts_with(&guard_file.prefix))
                            .min_by_key(|guard_file| Reverse(guard_file.prefix.len()))
                    });

                    // Whether the file was taken is asked once, here, and both halves read the
                    // answer. Deciding it a second time by repeating the prefix test would let the
                    // two drift, and a file could then be both paired and reported as unpaired.
                    match claimed_by {
                        Some(guard_file) => guard_file.test_files.push(file),
                        None => orphaned_test_files.push(file.path().to_path_buf()),
                    }
                }
            }
        }

        OrderedTestDirectory {
            files,
            orphaned_test_files,
        }
    }
}

#[cfg(test)]
mod test_spec_parser_tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_inputs_use_the_same_yaml_boolean_schema_as_validate() -> Result<()> {
        let data = r#"
- name: boolean spellings
  input:
    unquoted: yes
    quoted: "yes"
    explicit: !!bool YES
    holder: &flag yes
    *flag: 1
    Y: 1
  expectations:
    rules:
      check: PASS
"#;

        let specs = parse_test_specs(data, Path::new("boolean-tests.yaml"))?;
        let input = serde_json::to_value(&specs[0].input)?;

        assert_eq!(input["unquoted"], serde_json::json!(true));
        assert_eq!(input["quoted"], serde_json::json!("yes"));
        assert_eq!(input["explicit"], serde_json::json!(true));
        assert_eq!(input["holder"], serde_json::json!(true));
        assert_eq!(input["yes"], serde_json::json!(1));
        assert_eq!(input["Y"], serde_json::json!(1));
        Ok(())
    }

    #[test]
    fn test_specs_preserve_aliases_outside_and_inside_inputs() -> Result<()> {
        let data = r#"
- name: anchored
  input: &input
    enabled: yes
  expectations:
    rules:
      check: &pass PASS
- name: aliased
  input: *input
  expectations:
    rules:
      check: *pass
"#;

        let specs = parse_test_specs(data, Path::new("alias-tests.yaml"))?;
        assert_eq!(specs.len(), 2);
        for spec in specs {
            let input = serde_json::to_value(spec.input)?;
            assert_eq!(input["enabled"], serde_json::json!(true));
            assert_eq!(spec.expectations.rules["check"], "PASS");
        }
        Ok(())
    }

    #[test]
    fn test_specs_apply_merge_keys_inside_inputs() -> Result<()> {
        let data = r#"
- name: merged
  input:
    defaults: &defaults
      enabled: yes
      mode: inherited
    resource:
      mode: explicit
      <<: *defaults
    single:
      !!merge '<<': *defaults
    double:
      !!merge "<<": *defaults
    hex_escaped:
      !!merge "\x3c\x3c": *defaults
    unicode_escaped:
      !!merge "\u003c\u003c": *defaults
  expectations:
    rules:
      check: PASS
"#;

        let specs = parse_test_specs(data, Path::new("merge-tests.yaml"))?;
        let input = serde_json::to_value(&specs[0].input)?;
        assert_eq!(input["resource"]["enabled"], serde_json::json!(true));
        assert_eq!(input["resource"]["mode"], serde_json::json!("explicit"));
        assert_eq!(input["single"]["enabled"], serde_json::json!(true));
        assert_eq!(input["double"]["enabled"], serde_json::json!(true));
        assert_eq!(input["hex_escaped"]["enabled"], serde_json::json!(true));
        assert_eq!(input["unicode_escaped"]["enabled"], serde_json::json!(true));
        Ok(())
    }

    #[test]
    fn test_specs_reject_tagged_merge_operands() {
        for input in [
            "defaults: &defaults !Custom {enabled: true}\n    resource: {<<: *defaults}",
            "plain: &plain {enabled: true}\n    tagged: &tagged !Custom {mode: invalid}\n    resource: {<<: [*plain, *tagged]}",
        ] {
            let data = format!(
                "- name: invalid\n  input:\n    {input}\n  expectations: {{rules: {{check: PASS}}}}\n"
            );
            let error = parse_test_specs(&data, Path::new("invalid-merge-tests.yaml"))
                .unwrap_err();
            assert!(matches!(error, Error::ParseError(_)));
            assert!(
                error.to_string().contains("YAML merge"),
                "unexpected error: {}",
                error
            );
        }
    }

    #[test]
    fn test_specs_propagate_yaml_preflight_errors() {
        let error = parse_test_specs(
            "- name: invalid\n  input: *missing\n  expectations: {rules: {check: PASS}}\n",
            Path::new("invalid-tests.yaml"),
        )
        .unwrap_err();

        assert!(matches!(error, Error::ParseError(_)));
        assert_eq!(
            error.to_string(),
            "Parser Error when parsing `YAML alias '*missing' at L:1,C:9 references an unknown or forward anchor`"
        );
    }

    #[test]
    fn test_specs_reject_duplicate_anchors_with_preflight_diagnostic() {
        let data = "- name: duplicate\n  input:\n    first: &value one\n    second: &value two\n  expectations: {rules: {check: PASS}}\n";
        let error = parse_test_specs(data, Path::new("duplicate-tests.yaml")).unwrap_err();

        assert!(matches!(error, Error::ParseError(_)));
        assert_eq!(
            error.to_string(),
            "Parser Error when parsing `duplicate YAML anchor '&value' at L:3,C:12; first defined at L:2,C:11; Guard requires anchor names to be unique`"
        );
    }

    #[test]
    fn malformed_non_preflight_test_specs_keep_the_json_diagnostic() {
        let error = parse_test_specs("- name: [\n", Path::new("malformed-tests.yaml"))
            .expect_err("malformed test specifications must fail");

        assert!(matches!(error, Error::ParseError(_)));
        assert!(
            error
                .to_string()
                .contains("Unable to process data in file malformed-tests.yaml, Error"),
            "unexpected error: {}",
            error
        );
        assert!(!error.to_string().contains("YAML alias"));
    }

    #[test]
    fn test_specs_preserve_json_surrogate_pairs() -> Result<()> {
        let data = r#"[{"name":"emoji","input":{"emoji":"\ud83d\ude00"},"expectations":{"rules":{"check":"PASS"}}}]"#;

        let specs = parse_test_specs(data, Path::new("emoji-tests.json"))?;
        let input = serde_json::to_value(&specs[0].input)?;
        assert_eq!(input["emoji"], serde_json::json!("😀"));
        Ok(())
    }

    #[test]
    fn test_spec_remains_serializable_and_deserializable() {
        fn assert_serde<T>()
        where
            T: Serialize + for<'de> Deserialize<'de>,
        {
        }

        assert_serde::<TestSpec>();
    }

    #[test]
    fn empty_test_file_contains_no_test_cases() -> Result<()> {
        for data in ["", "# TODO\n", "---\n"] {
            assert!(parse_test_specs(data, Path::new("empty-tests.yaml"))?.is_empty());
        }
        Ok(())
    }
}
