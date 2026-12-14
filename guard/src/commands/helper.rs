// Copyright Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use enumflags2::BitFlags;

use crate::commands::reporters::validate::generic_summary::GenericSummary;
use crate::commands::validate::{DataFile, OutputFormatType, Reporter};
use crate::rules::errors::Error;
use crate::rules::eval::eval_rules_file;
use crate::rules::eval_context::root_scope;
use crate::rules::path_value::traversal::Traversal;
use crate::rules::path_value::PathAwareValue;
use crate::rules::Result;
use std::convert::TryFrom;
use std::io::BufWriter;
use std::rc::Rc;

#[allow(dead_code)]
pub struct ValidateInput<'a> {
    pub content: &'a str,
    pub file_name: &'a str,
}

#[allow(dead_code)]
pub fn validate_and_return_json(
    data: ValidateInput,
    rules: ValidateInput,
    verbose: bool,
) -> Result<String> {
    let path_value = match serde_json::from_str::<serde_json::Value>(data.content) {
        Ok(value) => PathAwareValue::try_from(value),
        Err(_) => {
            let normalized = crate::rules::values::normalize_yaml_booleans(data.content)
                .unwrap_or(std::borrow::Cow::Borrowed(data.content));
            let value = serde_yaml::from_str::<serde_yaml::Value>(&normalized)?;
            PathAwareValue::try_from(value)
        }
    }
    .map_err(|e| {
        Error::ParseError(format!(
            "Unable to process data in file {}, Error {e},",
            data.file_name,
        ))
    })?;

    let input_data = DataFile {
        content: "".to_string(), // not used later
        path_value,
        name: data.file_name.to_owned(),
    };

    let span = crate::rules::parser::Span::new_extra(rules.content, rules.file_name);

    let rules_file_name = rules.file_name;
    return match crate::rules::parser::rules_file(span) {
        Ok(Some(rules)) => {
            let mut write_output = BufWriter::new(Vec::new());
            let root = input_data.path_value;
            let traversal = Traversal::from(&root);
            let mut root_scope = root_scope(&rules, Rc::new(root.clone()));
            let status = eval_rules_file(&rules, &mut root_scope, Some(&input_data.name))?;
            let root_record = root_scope.reset_recorder().extract();

            if verbose {
                return Ok(serde_json::to_string_pretty(&root_record)?);
            }

            let reporter = &GenericSummary::new(BitFlags::empty()) as &dyn Reporter;

            reporter.report_eval(
                &mut write_output,
                status,
                &root_record,
                rules_file_name,
                data.file_name,
                data.content,
                &traversal,
                OutputFormatType::JSON,
            )?;

            match String::from_utf8(write_output.buffer().to_vec()) {
                Ok(val) => Ok(val),
                Err(e) => Err(Error::ParseError(e.to_string())),
            }
        }
        Ok(None) => Ok(String::default()),
        Err(e) => Err(Error::ParseError(e.to_string())),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_validation_accepts_empty_data() {
        let result = validate_and_return_json(
            ValidateInput {
                content: "",
                file_name: "data.yaml",
            },
            ValidateInput {
                content: "let ec2 = []",
                file_name: "rules.guard",
            },
            false,
        );

        assert!(result.is_ok());
    }

    #[test]
    fn library_validation_accepts_json_surrogate_pairs() -> Result<()> {
        let output = validate_and_return_json(
            ValidateInput {
                content: r#"{"emoji":"\ud83d\ude00"}"#,
                file_name: "data.json",
            },
            ValidateInput {
                content: "rule check { emoji is_string }\n",
                file_name: "rules.guard",
            },
            true,
        )?;

        let report: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(report["container"]["FileCheck"]["status"], "PASS");
        Ok(())
    }

    #[test]
    fn library_validation_rejects_multiple_yaml_documents() {
        let result = validate_and_return_json(
            ValidateInput {
                content: "value: true\n---\nvalue: false\n",
                file_name: "data.yaml",
            },
            ValidateInput {
                content: "rule check { value == true }\n",
                file_name: "rules.guard",
            },
            false,
        );

        assert!(result.is_err());
    }

    #[test]
    fn library_validation_rejects_duplicate_keys() {
        let result = validate_and_return_json(
            ValidateInput {
                content: "value: false\nvalue: true\n",
                file_name: "data.yaml",
            },
            ValidateInput {
                content: "rule check { value == true }\n",
                file_name: "rules.guard",
            },
            false,
        );

        assert!(result.is_err());
    }

    #[test]
    fn library_validation_limits_json_nesting_depth() {
        let nested = format!("{}0{}", "[".repeat(256), "]".repeat(256));
        let result = validate_and_return_json(
            ValidateInput {
                content: &nested,
                file_name: "data.json",
            },
            ValidateInput {
                content: "rule check { this exists }\n",
                file_name: "rules.guard",
            },
            false,
        );

        assert!(result.is_err());
    }

    #[test]
    fn library_non_verbose_output_keeps_location_contract() -> Result<()> {
        let output = validate_and_return_json(
            ValidateInput {
                content: "value: false\n",
                file_name: "data.yaml",
            },
            ValidateInput {
                content: "rule check { value == true }\n",
                file_name: "rules.guard",
            },
            false,
        )?;

        assert!(output.contains("[L:0,C:0]"));
        Ok(())
    }

    #[test]
    fn library_validation_accepts_yaml_aliases() -> Result<()> {
        let output = validate_and_return_json(
            ValidateInput {
                content: "default: &flag yes\nvalue: *flag\n",
                file_name: "data.yaml",
            },
            ValidateInput {
                content: "rule check { value == true }\n",
                file_name: "rules.guard",
            },
            true,
        )?;

        let report: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(report["container"]["FileCheck"]["status"], "PASS");
        Ok(())
    }

    #[test]
    fn library_validation_uses_the_cli_yaml_boolean_schema() -> Result<()> {
        let output = validate_and_return_json(
            ValidateInput {
                content: "value: yes\nexplicit: !!bool YES\nholder: &flag yes\n*flag: 1\n",
                file_name: "data.yaml",
            },
            ValidateInput {
                content: "rule check { value == true explicit == true holder == true yes == 1 }\n",
                file_name: "rules.guard",
            },
            true,
        )?;

        let report: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(report["container"]["FileCheck"]["status"], "PASS");
        Ok(())
    }
}
