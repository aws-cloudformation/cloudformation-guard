use pretty_assertions::assert_eq;
use std::rc::Rc;

use super::super::collections::count;
use super::*;
use crate::eval_context::eval_context_tests::BasicQueryTesting;
use crate::exprs::AccessQuery;
use crate::path_value::*;
use crate::EvalContext;

#[test]
fn test_json_parse() -> crate::Result<()> {
    let value_str = r#"
    Resources:
      newServ:
        Type: AWS::New::Service
        Properties:
          Policy: |
            {
               "Principal": "*",
               "Actions": ["s3*", "ec2*"]
            }
      s3:
         Type: AWS::S3::Bucket
    "#;
    let value = PathAwareValue::try_from(serde_yaml::from_str::<serde_yaml::Value>(value_str)?)?;

    let mut eval = BasicQueryTesting {
        root: Rc::new(value),
        recorder: None,
    };
    let query =
        AccessQuery::try_from(r#"Resources[ Type == 'AWS::New::Service' ].Properties.Policy"#)?;
    let results = eval.query(&query.query)?;

    match count(&results) {
        PathAwareValue::Int((_, cnt)) => assert_eq!(cnt, 1),
        _ => unreachable!(),
    }

    let json = json_parse(&results)?;
    assert_eq!(json.len(), 1);
    let path_value = json[0].as_ref().unwrap();
    assert!(matches!(path_value, PathAwareValue::Map(_)));
    if let PathAwareValue::Map((_, map)) = path_value {
        assert_eq!(map.values.len(), 2);
        assert!(map.values.contains_key("Principal"));
        assert!(map.values.contains_key("Actions"));
    }

    Ok(())
}

#[test]
fn json_parse_uses_the_shared_yaml_scalar_schema() -> crate::Result<()> {
    let input = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "unquoted: yes\nquoted: \"yes\"\nexplicit: !!bool YES\nholder: &flag yes\n*flag: 1\n"
            .to_string(),
    ))));

    let parsed = json_parse(&[input])?;
    let PathAwareValue::Map((_, values)) = parsed[0].as_ref().unwrap() else {
        panic!("expected a parsed map")
    };

    assert!(matches!(
        values.values.get("unquoted"),
        Some(PathAwareValue::Bool((_, true)))
    ));
    assert!(matches!(
        values.values.get("quoted"),
        Some(PathAwareValue::String((_, value))) if value == "yes"
    ));
    assert!(matches!(
        values.values.get("explicit"),
        Some(PathAwareValue::Bool((_, true)))
    ));
    assert!(matches!(
        values.values.get("holder"),
        Some(PathAwareValue::Bool((_, true)))
    ));
    assert!(matches!(
        values.values.get("yes"),
        Some(PathAwareValue::Int((_, 1)))
    ));
    Ok(())
}

#[test]
fn json_parse_preserves_empty_values_and_outer_locations() -> crate::Result<()> {
    let path = Path(
        "/Resources/Doc/Properties/PolicyText".to_string(),
        Location::new(8, 11),
    );

    let empty = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        path.clone(),
        String::new(),
    ))));
    let parsed_empty = json_parse(&[empty])?;
    assert!(matches!(
        parsed_empty[0].as_ref(),
        Some(PathAwareValue::Null(parsed_path)) if parsed_path == &path
    ));

    let document = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        path.clone(),
        r#"{"Effect":"Deny"}"#.to_string(),
    ))));
    let parsed_document = json_parse(&[document])?;
    let Some(PathAwareValue::Map((_, values))) = parsed_document[0].as_ref() else {
        panic!("expected a parsed map")
    };
    assert_eq!(values.values["Effect"].self_path().1, Location::new(8, 11));
    Ok(())
}

#[test]
fn json_parse_preserves_yaml_aliases_and_validation_errors() -> crate::Result<()> {
    let aliased = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "default: &flag yes\nvalue: *flag\n".to_string(),
    ))));
    let parsed = json_parse(&[aliased])?;
    let Some(PathAwareValue::Map((_, values))) = parsed[0].as_ref() else {
        panic!("expected a parsed map")
    };
    assert!(matches!(
        values.values.get("value"),
        Some(PathAwareValue::Bool((_, true)))
    ));

    let multiple_documents = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "value: true\n---\nvalue: false\n".to_string(),
    ))));
    assert!(json_parse(&[multiple_documents]).is_err());

    let duplicate_keys = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "value: false\nvalue: true\n".to_string(),
    ))));
    assert!(json_parse(&[duplicate_keys]).is_err());
    Ok(())
}

#[test]
fn json_parse_applies_merge_keys() -> crate::Result<()> {
    let merged = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "defaults: &defaults {enabled: true, mode: inherited}\nresource: {mode: explicit, <<: *defaults}\nsingle:\n  !!merge '<<': *defaults\ndouble:\n  !!merge \"<<\": *defaults\nhex_escaped:\n  !!merge \"\\x3c\\x3c\": *defaults\nunicode_escaped:\n  !!merge \"\\u003c\\u003c\": *defaults\n".to_string(),
    ))));

    let parsed = json_parse(&[merged])?;
    let Some(PathAwareValue::Map((_, root))) = parsed[0].as_ref() else {
        panic!("expected a parsed map")
    };
    let Some(PathAwareValue::Map((_, resource))) = root.values.get("resource") else {
        panic!("expected a merged resource map")
    };
    assert!(matches!(
        resource.values.get("enabled"),
        Some(PathAwareValue::Bool((_, true)))
    ));
    assert!(matches!(
        resource.values.get("mode"),
        Some(PathAwareValue::String((_, value))) if value == "explicit"
    ));
    assert!(!resource.values.contains_key("<<"));
    for key in ["single", "double", "hex_escaped", "unicode_escaped"] {
        let Some(PathAwareValue::Map((_, merged))) = root.values.get(key) else {
            panic!("expected a merged map for {}", key)
        };
        assert!(matches!(
            merged.values.get("enabled"),
            Some(PathAwareValue::Bool((_, true)))
        ));
    }
    Ok(())
}

#[test]
fn json_parse_rejects_duplicate_anchors() {
    let duplicate = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "first: &value one\nsecond: &value two\nresult: *value\n".to_string(),
    ))));

    let error = json_parse(&[duplicate]).unwrap_err();
    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(
        error.to_string(),
        "Parser Error when parsing `duplicate YAML anchor '&value' at L:1,C:8; first defined at L:0,C:7; Guard requires anchor names to be unique`"
    );
}

#[test]
fn json_parse_rejects_tagged_merge_sequences() {
    let invalid = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "plain: &plain {enabled: true}\ntagged: &tagged !Custom {mode: invalid}\nresource: {<<: [*plain, *tagged]}\n".to_string(),
    ))));

    let error = json_parse(&[invalid]).unwrap_err();
    assert!(matches!(error, Error::ParseError(_)));
    assert!(error.to_string().contains("must contain only mappings"));
}

#[test]
fn json_parse_propagates_yaml_preflight_errors() {
    let invalid = QueryResult::Resolved(Rc::new(PathAwareValue::String((
        Path::root(),
        "value: *missing\n".to_string(),
    ))));

    let error = json_parse(&[invalid]).unwrap_err();
    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(
        error.to_string(),
        "Parser Error when parsing `YAML alias '*missing' at L:0,C:7 references an unknown or forward anchor`"
    );
}

#[test]
fn test_regex_replace() -> crate::Result<()> {
    let value_str = r#"
    Resources:
      newServ:
        Type: AWS::New::Service
        Properties:
          Policy: |
            {
               "Principal": "*",
               "Actions": ["s3*", "ec2*"]
            }
          Arn: arn:aws:newservice:us-west-2:123456789012:Table/extracted
      s3:
         Type: AWS::S3::Bucket
    "#;
    let value = PathAwareValue::try_from(serde_yaml::from_str::<serde_yaml::Value>(value_str)?)?;

    let mut eval = BasicQueryTesting {
        root: Rc::new(value),
        recorder: None,
    };
    let query =
        AccessQuery::try_from(r#"Resources[ Type == 'AWS::New::Service' ].Properties.Arn"#)?;
    let results = eval.query(&query.query)?;

    match count(&results) {
        PathAwareValue::Int((_, cnt)) => assert_eq!(cnt, 1),
        _ => unreachable!(),
    }

    let replaced = regex_replace(
        &results,
        "^arn:(\\w+):(\\w+):([\\w0-9-]+):(\\d+):(.+)$",
        "${1}/${4}/${3}/${2}-${5}",
    )?;
    assert_eq!(replaced.len(), 1);
    let path_value = replaced[0].as_ref().unwrap();
    if let PathAwareValue::String((_, val)) = path_value {
        assert_eq!("aws/123456789012/us-west-2/newservice-Table/extracted", val);
    }

    Ok(())
}

/// `regex_replace` keeps the text that the pattern did not match.
///
/// It used to expand the captures into a fresh empty string and return that, so everything outside the
/// match was dropped: `regex_replace("prod-database-01", "database", "db")` answered `"db"` rather than
/// `"prod-db-01"`. Every shipped example anchors its pattern with `^...$`, which makes the match span
/// the whole string, so there was never any outside text to lose and no test noticed.
///
/// The no-match row is the one that mattered in practice. An unmatched pattern produced `""`, and `""`
/// is a value, so it compares: a rule that normalised an optional prefix before checking a name got a
/// pass on the name it meant to catch. Returning the input unchanged is what a replace does, and it
/// falls out of copying the unmatched remainder rather than needing a case of its own.
#[test]
fn regex_replace_keeps_the_text_outside_the_match() -> crate::Result<()> {
    let cases = [
        // (input, pattern, replacement, expected)
        // A match in the middle. The prefix and the suffix both have to survive.
        ("prod-database-01", "database", "db", "prod-db-01"),
        // Several matches, each with a capture. The gaps between them are text too.
        ("a1b2c3", r"(\d)", "<${1}>", "a<1>b<2>c<3>"),
        // A match at one end only.
        ("prod-database-01", "^prod-", "", "database-01"),
        ("prod-database-01", "-01$", "", "prod-database"),
        // No match at all: the input, unchanged. This is the fail-open case.
        (
            "MY_SECRET_BUCKET",
            "^arn:aws:s3:::(.+)$",
            "${1}",
            "MY_SECRET_BUCKET",
        ),
        ("prod-database-01", "nothing-here", "x", "prod-database-01"),
        // Anchored across the whole string, which is what the shipped fixtures and the doc example
        // do. There is no outside text, so this answer is the same before and after.
        (
            "arn:aws:newservice:us-west-2:123456789012:Table/extracted",
            r"^arn:(\w+):(\w+):([\w0-9-]+):(\d+):(.+)$",
            "${1}/${4}/${3}/${2}-${5}",
            "aws/123456789012/us-west-2/newservice-Table/extracted",
        ),
    ];

    for (input, pattern, replacement, expected) in cases {
        let value = PathAwareValue::String((Path::root(), String::from(input)));
        let args = vec![QueryResult::Resolved(Rc::new(value))];

        let result = regex_replace(&args, pattern, replacement)?;
        assert_eq!(result.len(), 1, "one input, one answer");

        match &result[0] {
            Some(PathAwareValue::String((_, got))) => assert_eq!(
                got, expected,
                "regex_replace({:?}, {:?}, {:?})",
                input, pattern, replacement
            ),
            other => panic!(
                "regex_replace({:?}, {:?}, {:?}) gave {:?}, expected {:?}",
                input, pattern, replacement, other, expected
            ),
        }
    }

    Ok(())
}

#[test]
fn test_substring() -> crate::Result<()> {
    let value_str = r#"
    Resources:
      newServ:
        Type: AWS::New::Service
        Properties:
          Policy: |
            {
               "Principal": "*",
               "Actions": ["s3*", "ec2*"]
            }
          Arn: arn:aws:newservice:us-west-2:123456789012:Table/extracted
      s3:
         Type: AWS::S3::Bucket
    "#;
    let value = PathAwareValue::try_from(serde_yaml::from_str::<serde_yaml::Value>(value_str)?)?;

    let mut eval = BasicQueryTesting {
        root: Rc::new(value),
        recorder: None,
    };
    let query =
        AccessQuery::try_from(r#"Resources[ Type == 'AWS::New::Service' ].Properties.Arn"#)?;
    let results = eval.query(&query.query)?;

    match count(&results) {
        PathAwareValue::Int((_, cnt)) => assert_eq!(cnt, 1),
        _ => unreachable!(),
    }

    let replaced = substring(&results, 0, 3)?;
    assert_eq!(replaced.len(), 1);
    let path_value = replaced[0].as_ref().unwrap();
    if let PathAwareValue::String((_, val)) = path_value {
        assert_eq!("arn", val);
    }

    Ok(())
}

/// `substring` indexes characters, and does not panic on a string that is not ASCII.
///
/// The bounds were checked against `val.len()`, which counts bytes, and the slice that followed
/// panics unless both ends land on a character boundary. `substring(x, 0, 3)` on `naïve` aborted the
/// process with `byte index 3 is not a char boundary` and exit 101 -- a stack trace rather than a
/// diagnostic, which in CI reads as the tool breaking rather than the policy failing.
///
/// The out-of-range and inverted cases keep answering with no value rather than panicking or clamping,
/// which is what the surrounding code already did for those.
#[test]
fn substring_counts_characters_and_does_not_panic() -> crate::Result<()> {
    let cases = [
        // (input, from, to, expected)
        ("hello-world", 0, 5, Some("hello")),
        // Byte 3 is inside the two bytes of `ï`. This is the panic.
        ("naïve", 0, 3, Some("naï")),
        ("naïve", 0, 5, Some("naïve")),
        ("naïve", 2, 4, Some("ïv")),
        ("日本語", 0, 2, Some("日本")),
        ("日本語", 1, 3, Some("本語")),
        // Past the end, in characters: `naïve` is 5 characters even though it is 6 bytes.
        ("naïve", 0, 6, None),
        ("naïve", 5, 6, None),
        // Empty, inverted and degenerate ranges answer with no value, as before.
        ("", 0, 1, None),
        ("hello", 3, 3, None),
        ("hello", 4, 2, None),
    ];

    for (input, from, to, expected) in cases {
        let value = PathAwareValue::String((Path::root(), String::from(input)));
        let args = vec![QueryResult::Resolved(Rc::new(value))];

        let result = substring(&args, from, to)?;
        assert_eq!(result.len(), 1, "one input, one answer");

        match (&result[0], expected) {
            (Some(PathAwareValue::String((_, got))), Some(want)) => assert_eq!(
                got, want,
                "substring({:?}, {}, {}) should be {:?}",
                input, from, to, want
            ),
            (None, None) => {}
            (got, want) => panic!(
                "substring({:?}, {}, {}) gave {:?}, expected {:?}",
                input, from, to, got, want
            ),
        }
    }

    Ok(())
}
