use super::*;
use crate::exprs::{AccessQuery, GuardClause};
use crate::exprs::{Rule, TypeBlock};
use crate::libyaml::error::{YamlPreflightErrorKind, YamlProcessingError};
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::convert::{TryFrom, TryInto};
use std::fs::read_to_string;

use crate::path_value::traversal::{Traversal, TraversalResult};
use crate::path_value::{PathAwareValue, QueryResolver};
use crate::{Error, Evaluate, EvaluationContext, EvaluationType, Result, Status};

#[test]
fn test_convert_from_to_value() -> Result<()> {
    let val = r#"
        {
            "first": {
                "block": [{
                    "number": 10,
                    "hi": "there"
                }, {
                    "number": 20,
                    "hi": "hello"
                }],
                "simple": "desserts"
            },
            "second": 50
        }
        "#;
    let json: serde_json::Value = serde_json::from_str(val)?;
    let value = Value::try_from(&json)?;
    //
    // serde_json uses a BTree for the value which preserves alphabetical
    // order for the keys
    //
    assert_eq!(
        value,
        Value::Map(make_linked_hashmap(vec![
            (
                "first",
                Value::Map(make_linked_hashmap(vec![
                    (
                        "block",
                        Value::List(vec![
                            Value::Map(make_linked_hashmap(vec![
                                ("hi", Value::String("there".to_string())),
                                ("number", Value::Int(10)),
                            ])),
                            Value::Map(make_linked_hashmap(vec![
                                ("hi", Value::String("hello".to_string())),
                                ("number", Value::Int(20)),
                            ]))
                        ])
                    ),
                    ("simple", Value::String("desserts".to_string())),
                ]))
            ),
            ("second", Value::Int(50))
        ]))
    );
    Ok(())
}

#[test]
fn test_convert_into_json() -> Result<()> {
    let value = r#"
        {
             first: {
                 block: [{
                     hi: "there",
                     number: 10
                 }, {
                     hi: "hello",
                     # comments in here for the value
                     number: 20
                 }],
                 simple: "desserts"
             }, # now for second value
             second: 50
        }
        "#;

    let value_str = r#"
        {
            "first": {
                "block": [{
                    "number": 10,
                    "hi": "there"
                }, {
                    "number": 20,
                    "hi": "hello"
                }],
                "simple": "desserts"
            },
            "second": 50
        }
        "#;

    let json: serde_json::Value = serde_json::from_str(value_str)?;
    let type_value = Value::try_from(value)?;
    assert_eq!(
        type_value,
        Value::Map(make_linked_hashmap(vec![
            (
                "first",
                Value::Map(make_linked_hashmap(vec![
                    (
                        "block",
                        Value::List(vec![
                            Value::Map(make_linked_hashmap(vec![
                                ("hi", Value::String("there".to_string())),
                                ("number", Value::Int(10)),
                            ])),
                            Value::Map(make_linked_hashmap(vec![
                                ("hi", Value::String("hello".to_string())),
                                ("number", Value::Int(20)),
                            ]))
                        ])
                    ),
                    ("simple", Value::String("desserts".to_string())),
                ]))
            ),
            ("second", Value::Int(50))
        ]))
    );

    let converted: Value = (&json).try_into()?;
    assert_eq!(converted, type_value);
    Ok(())
}

#[test]
fn test_query_on_value() -> Result<()> {
    let content = read_to_string("assets/cfn-template.json")?;
    let value = PathAwareValue::try_from(content.as_str())?;

    struct DummyResolver<'a> {
        cache: HashMap<&'a str, Vec<&'a PathAwareValue>>,
    }
    impl<'a> EvaluationContext for DummyResolver<'a> {
        fn resolve_variable(&self, variable: &str) -> Result<Vec<&PathAwareValue>> {
            if let Some(v) = self.cache.get(variable) {
                return Ok(v.clone());
            }
            Err(Error::MissingVariable(format!("Not found {}", variable)))
        }

        fn rule_status(&self, _rule_name: &str) -> Result<Status> {
            unimplemented!()
        }

        fn end_evaluation(
            &self,
            _eval_type: EvaluationType,
            _context: &str,
            _msg: String,
            _from: Option<PathAwareValue>,
            _to: Option<PathAwareValue>,
            _status: Option<Status>,
            _cmp: Option<(CmpOperator, bool)>,
        ) {
        }

        fn start_evaluation(&self, _eval_type: EvaluationType, _context: &str) {}
    }
    let dummy = DummyResolver {
        cache: HashMap::new(),
    };

    //
    // Select all resources inside a template
    //
    let query = AccessQuery::try_from("Resources.*")?;
    let selected = value.select(query.match_all, &query.query, &dummy)?;
    assert_eq!(selected.len(), 17);
    for each in selected {
        if let PathAwareValue::Map(_index) = each {
            continue;
        }
        unreachable!()
    }

    //
    // Select all IAM::Role resources inside the template
    //
    let query = AccessQuery::try_from("Resources.*[ Type == \"AWS::IAM::Role\" ]")?;
    let selected = value.select(query.match_all, &query.query, &dummy)?;
    assert_eq!(selected.len(), 1);

    println!("{:?}", selected[0]);
    let iam_role = selected[0];

    //
    // Select all policies that has Effect "allow"
    //
    let query = AccessQuery::try_from(
        "Properties.Policies.*.PolicyDocument.Statement[ Effect == \"Allow\" ]",
    )?;
    let selected = iam_role.select(query.match_all, &query.query, &dummy)?;
    assert_eq!(selected.len(), 2);

    //
    // This is the case with IAM roles where Action can be either a single value or array
    //
    //    let clause = GuardClause::try_from(
    //        "Properties.Policies.*.PolicyDocument.Statement[ Effect == \"Allow\" ].Action != \"*\"")?;
    //    let status = clause.evaluate(iam_role, &dummy)?;
    //    assert_eq!(status, Status::FAIL);

    let clause = GuardClause::try_from(
        "Properties.Policies.*.PolicyDocument.Statement[ Effect == \"Allow\" ].Action.* != \"*\"",
    )?;
    let status = clause.evaluate(iam_role, &dummy)?;
    assert_eq!(status, Status::FAIL);

    //
    // Making it work with variable references
    //
    let block = r#"
    AWS::IAM::Role {
        let statements = Properties.Policies.*.PolicyDocument.Statement[ Effect == "Allow" ]

        # %statements.Action != "*" OR
        %statements.Action.* != "*"

        %statements.Resource != "*" # OR
        # %statements.Resource.* != "*"
    }
    "#;
    let type_block = TypeBlock::try_from(block)?;
    let status = type_block.evaluate(&value, &dummy)?;
    assert_eq!(status, Status::FAIL);

    Ok(())
}

#[test]
fn test_type_block_with_var_query_evaluation() -> Result<()> {
    let content = read_to_string("assets/cfn-template.json")?;
    let value = PathAwareValue::try_from(content.as_str())?;

    struct DummyResolver {}
    impl EvaluationContext for DummyResolver {
        fn resolve_variable(&self, _variable: &str) -> Result<Vec<&PathAwareValue>> {
            unimplemented!()
        }

        fn rule_status(&self, _rule_name: &str) -> Result<Status> {
            unimplemented!()
        }

        fn end_evaluation(
            &self,
            _eval_type: EvaluationType,
            _context: &str,
            _msg: String,
            _from: Option<PathAwareValue>,
            _to: Option<PathAwareValue>,
            _status: Option<Status>,
            _cmp: Option<(CmpOperator, bool)>,
        ) {
        }

        fn start_evaluation(&self, _eval_type: EvaluationType, _context: &str) {}
    }
    let dummy = DummyResolver {};

    let block = r#"
    rule check_subnets when Resources.*[ Type == "AWS::EC2::VPC" ] !EMPTY {
        # Ensure that Zone is always set
        AWS::EC2::Subnet Properties.AvailabilityZone NOT EMPTY

        # Check if either IPv6 is correctly on or IPv4
        AWS::EC2::Subnet {
            Properties.AssignIpv6AddressOnCreation EXISTS
            Properties.AssignIpv6AddressOnCreation == true
            Properties.Ipv6CidrBlock EXISTS
            Properties.CidrBlock NOT EXISTS
        } OR
        AWS::EC2::Subnet {
            Properties.AssignIpv6AddressOnCreation !EXISTS or
            Properties.AssignIpv6AddressOnCreation == false
            Properties.CidrBlock EXISTS
            Properties.Ipv6CidrBlock NOT EXISTS
        }
    }
    "#;
    let rule = Rule::try_from(block)?;
    let status = rule.evaluate(&value, &dummy)?;
    println!("Status = {:?}", status);
    assert_eq!(status, Status::PASS);

    let block = r###"
    rule check_subnets {
        # Ensure that Zone is always set
        AWS::EC2::Subnet Properties.AvailabilityZone NOT EMPTY

        # Check if either IPv6 is correctly on or IPv4
        AWS::EC2::Subnet {
            Properties.AssignIpv6AddressOnCreation EXISTS
            Properties.AssignIpv6AddressOnCreation == true
            Properties.Ipv6CidrBlock EXISTS
            Properties.CidrBlock NOT EXISTS
        } OR
        AWS::EC2::Subnet {
            Properties.AssignIpv6AddressOnCreation !EXISTS or
            Properties.AssignIpv6AddressOnCreation == false
            Properties.CidrBlock EXISTS
            Properties.Ipv6CidrBlock NOT EXISTS
        }
    }
    "###;
    let rule = Rule::try_from(block)?;
    let status = rule.evaluate(&value, &dummy)?;
    println!("Status = {:?}", status);
    assert_eq!(status, Status::PASS);

    let content = r#"
    {
       "Resources": {
           "subnet": {
              "Type": "AWS::EC2::Subnet",
              "Properties": {
                  "AvailabilityZone": "us-east-2a",
                  "AssignIpv6AddressOnCreation": true,
                  "CidrBlock": "10.0.0.0/12"
              }
           }
       }
    }
    "#;
    let value = PathAwareValue::try_from(content)?;
    let status = rule.evaluate(&value, &dummy)?;
    println!("Status = {:?}", status);
    assert_eq!(status, Status::FAIL);

    let content = r#"
    {
       "Resources": {
           "subnet": {
              "Type": "AWS::EC2::Subnet",
              "Properties": {
                  "AvailabilityZone": "us-east-2a",
                  "CidrBlock": "10.0.0.0/12"
              }
           }
       }
    }
    "#;
    let value = PathAwareValue::try_from(content)?;
    let status = rule.evaluate(&value, &dummy)?;
    println!("Status = {:?}", status);
    assert_eq!(status, Status::PASS);

    Ok(())
}

#[test]
fn test_parse_string_with_colon() -> Result<()> {
    // let s = r#"'aws:AssumeRole'"#;
    let s = r#""aws:AssumeRole""#;
    let _value = Value::try_from(s)?;
    Ok(())
}

#[test]
fn test_yaml_json_mapping() -> Result<()> {
    let resources = r###"
    apiVersion: v1
    spec:
      containers:
        - image: docker/httpd
          cpu: 2
          memory: 10
    "###;

    let resources_json = r#"{
        "Resources": {
            "s3": {
               "Type": "AWS::S3::Bucket",
               "Properties": {
                  "AccessControl": "PublicRead"
               }
            }
        }
    }
    "#;

    let value = super::read_from(resources)?;
    println!("{:?}", value);
    let path_value = PathAwareValue::try_from((value, super::super::path_value::Path::root()))?;
    println!("{:?}", path_value);

    let value = super::read_from(resources_json)?;
    println!("{:?}", value);
    let path_value = PathAwareValue::try_from((value, super::super::path_value::Path::root()))?;
    println!("{:?}", path_value);
    Ok(())
}

#[test]
fn test_yaml_json_mapping_2() -> Result<()> {
    let resources = r#"
MyNotCondition:
    !Not [!Equals [!Ref EnvironmentType, prod]]
Resources:
  myEC2Instance:
    Type: "AWS::EC2::Instance"
    Properties:
      ImageId: !FindInMap
        - RegionMap
        - !Ref 'AWS::Region'
        - HVM64
      InstanceType: m1.small
  s3:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: !Sub
        - /${a}/works
        - a: this

      Others: !Select [ "1", [ "apples", "grapes", "oranges", "mangoes" ] ]
      TestJoin: !Join [ ":", [ a, b, c ] ]
      TestJoinWithRef: !Join [ ":", [ !Ref A, b, c ] ]
      "#;

    let value = super::read_from(resources)?;
    println!("{:?}", value);
    let path_value = PathAwareValue::try_from((value, super::super::path_value::Path::root()))?;
    let traversal = Traversal::from(&path_value);
    let root = traversal.root().unwrap();
    let test_join = traversal.at(
        "/Resources/s3/Properties/TestJoinWithRef/Fn::Join/1/0",
        root,
    )?;
    assert!(matches!(test_join, TraversalResult::Value(_)));
    let condition = traversal.at("/MyNotCondition/Fn::Not/0/Fn::Equals/0/Ref", root)?;
    assert!(matches!(condition, TraversalResult::Value(_)));
    match condition {
        TraversalResult::Value(val) => {
            assert!(val.value().is_scalar());
            match val.value() {
                PathAwareValue::String((_, v)) => {
                    assert_eq!(v, "EnvironmentType");
                }
                _ => unreachable!(),
            }
        }
        _ => unreachable!(),
    }

    let ec2_image = match traversal.at(
        "/Resources/myEC2Instance/Properties/ImageId/Fn::FindInMap",
        root,
    )? {
        TraversalResult::Value(n) => n,
        _ => unreachable!(),
    };
    match traversal.at("0/0", ec2_image)?.as_value().unwrap().value() {
        PathAwareValue::String((_, region)) => {
            assert_eq!("RegionMap", region);
        }
        _ => unreachable!(),
    }

    match traversal
        .at("0/1/Ref", ec2_image)?
        .as_value()
        .unwrap()
        .value()
    {
        PathAwareValue::String((_, region)) => {
            assert_eq!("AWS::Region", region);
        }
        _ => unreachable!(),
    }

    match traversal.at("0/2", ec2_image)?.as_value().unwrap().value() {
        PathAwareValue::String((_, region)) => {
            assert_eq!("HVM64", region);
        }
        _ => unreachable!(),
    }

    println!("{:?}", path_value);
    Ok(())
}

fn private_preflight_error(input: &str) -> (YamlPreflightErrorKind, String) {
    let error = match super::scan_yaml(input) {
        Err(error) => error,
        Ok(_) => panic!("expected YAML preflight rejection"),
    };
    let YamlProcessingError::Preflight(preflight) = &error else {
        panic!("expected a private preflight error, got {:?}", error)
    };
    (preflight.kind(), error.to_string())
}

fn assert_public_parse_error(error: Error, expected: &str) {
    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(error.to_string(), expected);
}

fn duplicate_anchor_message(
    anchor: &str,
    first_line: usize,
    first_column: usize,
    line: usize,
    column: usize,
) -> String {
    format!(
        "Parser Error when parsing `duplicate YAML anchor '&{anchor}' at L:{line},C:{column}; first defined at L:{first_line},C:{first_column}; Guard requires anchor names to be unique`"
    )
}

fn assert_duplicate_anchor_error(error: Error, expected: &str) {
    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(error.to_string(), expected);
}

#[test]
fn duplicate_anchor_preflight_is_private_and_uniform_across_public_parsers() {
    let document = "first: &value one\nsecond: &value two\nresult: *value\n";
    let expected = duplicate_anchor_message("value", 0, 7, 1, 8);
    let (kind, private_message) = private_preflight_error(document);
    assert_eq!(kind, YamlPreflightErrorKind::DuplicateAnchor);
    assert_eq!(private_message, expected);

    for error in [
        super::read_from(document).unwrap_err(),
        super::parse_yaml(document).unwrap_err(),
        super::parse_yaml_with_original_scalars(document).unwrap_err(),
        super::normalize_yaml_booleans(document).unwrap_err(),
    ] {
        assert_duplicate_anchor_error(error, &expected);
    }
}

#[rstest::rstest]
#[case("first: &value one\nsecond: &value two\n", "value")]
#[case("first: &value [one]\nsecond: &value [two]\n", "value")]
#[case("first: &value {name: one}\nsecond: &value {name: two}\n", "value")]
#[case("first: &value !Ref One\nsecond: &value !Ref Two\n", "value")]
#[case("first: &flag yes\nsecond: &flag no\n", "flag")]
#[case(
    "first: &defaults {enabled: true}\nsecond: &defaults {enabled: false}\nresource: {<<: *defaults}\n",
    "defaults"
)]
#[case(
    "first: &merge <<\nsecond: &merge <<\nresource: {*merge: {enabled: true}}\n",
    "merge"
)]
fn serde_paths_reject_duplicate_anchor_forms(#[case] document: &str, #[case] anchor: &str) {
    let expected = duplicate_anchor_message(anchor, 0, 7, 1, 8);
    assert_duplicate_anchor_error(super::parse_yaml(document).unwrap_err(), &expected);
}

#[test]
fn duplicate_anchor_state_resets_between_documents_and_names_are_case_sensitive() {
    let separate_documents = "first: &value one\n---\nsecond: &value two\n";
    assert!(super::scan_yaml(separate_documents).is_ok());
    assert!(super::normalize_yaml_booleans(separate_documents).is_ok());

    let case_distinct = "lower: &value one\nupper: &Value two\nfirst: *value\nsecond: *Value\n";
    let value = super::parse_yaml(case_distinct).expect("case-distinct anchors must parse");
    assert_eq!(value["first"], "one");
    assert_eq!(value["second"], "two");
}

#[test]
fn normalize_yaml_booleans_changes_only_plain_scalar_values() -> Result<()> {
    let input = r#"plain: yes
quoted: "yes"
on: off
tagged: !!str yes
explicit: !!bool YES
literal: |
  yes
octal: 0o12
hex: 0x1F
empty:
infinity: .inf
nullish: nUlL
custom: !Custom 123
holder: &key yes
*key: 1
anchored: &flag ON
aliased: *flag
---
second: NO
"#;
    let expected = r#"plain: true
quoted: "yes"
on: false
tagged: !!str yes
explicit: !!bool true
literal: |
  yes
octal: 0o12
hex: 0x1F
empty:
infinity: .inf
nullish: nUlL
custom: !Custom 123
holder: &key true
"yes": 1
anchored: &flag true
aliased: *flag
---
second: false
"#;

    assert_eq!(super::normalize_yaml_booleans(input)?.as_ref(), expected);
    Ok(())
}

#[test]
fn yaml_preflight_rejects_unknown_aliases_and_resets_between_documents() {
    let (kind, private_message) = private_preflight_error("value: *missing\n");
    assert_eq!(kind, YamlPreflightErrorKind::UnknownAlias);
    assert_eq!(
        private_message,
        "Parser Error when parsing `YAML alias '*missing' at L:0,C:7 references an unknown or forward anchor`"
    );

    let unknown = super::normalize_yaml_booleans("value: *missing\n").unwrap_err();
    assert_public_parse_error(
        unknown,
        "Parser Error when parsing `YAML alias '*missing' at L:0,C:7 references an unknown or forward anchor`",
    );
    for error in [
        super::read_from("value: *missing\n").unwrap_err(),
        super::parse_yaml("value: *missing\n").unwrap_err(),
        super::parse_yaml_with_original_scalars("value: *missing\n").unwrap_err(),
    ] {
        assert_public_parse_error(
            error,
            "Parser Error when parsing `YAML alias '*missing' at L:0,C:7 references an unknown or forward anchor`",
        );
    }

    let cross_document =
        super::normalize_yaml_booleans("first: &shared value\n---\nsecond: *shared\n").unwrap_err();
    assert!(matches!(cross_document, Error::ParseError(_)));
    assert!(cross_document
        .to_string()
        .contains("unknown or forward anchor"));
}

#[test]
fn yaml_preflight_rejects_alias_depth_over_the_limit() {
    let mut document = String::from("a0: &a0 {value: 0}\n");
    for index in 1..129 {
        document.push_str(&format!(
            "a{index}: &a{index} {{next: *a{previous}}}\n",
            previous = index - 1
        ));
    }
    document.push_str("result: *a128\n");

    let (kind, _) = private_preflight_error(&document);
    assert_eq!(kind, YamlPreflightErrorKind::AliasDepthExceeded);

    let error = super::normalize_yaml_booleans(&document).unwrap_err();
    assert_public_parse_error(
        error,
        "Parser Error when parsing `YAML alias dereference depth 129 exceeds limit 128 at L:129,C:8`",
    );
}

#[test]
fn yaml_preflight_accepts_the_exact_node_limit_and_rejects_one_over() -> Result<()> {
    fn document(plain_scalars: usize) -> String {
        let mut document = String::from("- &value 0\n");
        for _ in 0..plain_scalars {
            document.push_str("- 0\n");
        }
        document.push_str("- *value\n");
        document
    }

    super::normalize_yaml_booleans(&document(99_996))?;
    let over_node_limit = document(99_997);
    let (kind, _) = private_preflight_error(&over_node_limit);
    assert_eq!(kind, YamlPreflightErrorKind::MaterializedNodesExceeded);
    let error = super::normalize_yaml_booleans(&over_node_limit).unwrap_err();
    assert_public_parse_error(
        error,
        "Parser Error when parsing `YAML materialized node count 100001 exceeds limit 100000 at L:99998,C:2`",
    );

    let alias_free = format!("[{}]", vec!["0"; 100_001].join(","));
    super::normalize_yaml_booleans(&alias_free)?;

    let byte_document = |alias_count: usize| {
        let mut document = format!("- &value {}\n", "x".repeat(16_384));
        for _ in 0..alias_count {
            document.push_str("- *value\n");
        }
        document
    };
    super::normalize_yaml_booleans(&byte_document(1_022))?;
    let over_byte_limit = byte_document(1_023);
    let (kind, _) = private_preflight_error(&over_byte_limit);
    assert_eq!(kind, YamlPreflightErrorKind::MaterializedBytesExceeded);
    let byte_error = super::normalize_yaml_booleans(&over_byte_limit).unwrap_err();
    assert_public_parse_error(
        byte_error,
        "Parser Error when parsing `YAML materialized byte count 16793600 exceeds limit 16777216 at L:1023,C:2`",
    );
    Ok(())
}

#[test]
fn serde_yaml_paths_apply_only_real_merge_keys() -> Result<()> {
    let value = super::parse_yaml(
        r#"base: &base {first: 1, shared: inherited}
target:
  !!merge <<: *base
  shared: explicit
  "__CFN_GUARD_YAML_MERGE_0__": literal
merge_name: &merge_name <<
alias_target:
  *merge_name: *base
single_quoted:
  !!merge '<<': *base
double_quoted:
  !!merge "<<": *base
hex_escaped:
  !!merge "\x3c\x3c": *base
unicode_escaped:
  !!merge "\u003c\u003c": *base
quoted: {"<<": literal}
tagged: {!!str <<: literal}
"#,
    )?;

    assert_eq!(value["target"]["first"], serde_yaml::Value::from(1));
    assert_eq!(value["target"]["shared"], "explicit");
    assert_eq!(value["target"]["__CFN_GUARD_YAML_MERGE_0__"], "literal");
    assert_eq!(value["alias_target"]["first"], serde_yaml::Value::from(1));
    assert_eq!(value["single_quoted"]["first"], serde_yaml::Value::from(1));
    assert_eq!(value["double_quoted"]["first"], serde_yaml::Value::from(1));
    assert_eq!(value["hex_escaped"]["first"], serde_yaml::Value::from(1));
    assert_eq!(
        value["unicode_escaped"]["first"],
        serde_yaml::Value::from(1)
    );
    assert_eq!(value["quoted"]["<<"], "literal");
    assert_eq!(value["tagged"]["<<"], "literal");
    assert!(value["target"].get("<<").is_none());
    Ok(())
}

#[test]
fn serde_yaml_paths_accept_core_container_tags() -> Result<()> {
    let value = super::parse_yaml(
        "mapped: &mapped !!map {first: 1}\nfirst: &first !!map {second: 2}\nsecond: &second !!map {third: 3}\nsources: &sources !!seq [*first, *second]\ndirect: {<<: *mapped}\nsequence: {<<: *sources}\n",
    )?;

    assert_eq!(value["direct"]["first"], 1);
    assert_eq!(value["sequence"]["second"], 2);
    assert_eq!(value["sequence"]["third"], 3);
    Ok(())
}

#[rstest::rstest]
#[case(
    "target: {<<: scalar}\n",
    "must be a mapping or a sequence of mappings"
)]
#[case(
    "base: &base {value: 1}\ntarget: {<<: [[*base]]}\n",
    "must contain only mappings"
)]
#[case(
    "defaults: &defaults !Custom {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings"
)]
#[case(
    "plain: &plain {a: 1}\ntagged: &tagged !Custom {b: 2}\ntarget: {<<: [*plain, *tagged]}\n",
    "must contain only mappings"
)]
#[case(
    "defaults: &defaults !<tag:example.com,2026:custom> {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings"
)]
#[case(
    "%TAG !e! tag:example.com,2026:\n---\ndefaults: &defaults !e!custom {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings"
)]
#[case(
    "plain: &plain {a: 1}\ntagged: &tagged !<tag:example.com,2026:custom> {b: 2}\ntarget: {<<: [*plain, *tagged]}\n",
    "must contain only mappings"
)]
#[case(
    "%TAG !e! tag:example.com,2026:\n---\nplain: &plain {a: 1}\ntagged: &tagged !e!custom {b: 2}\ntarget: {<<: [*plain, *tagged]}\n",
    "must contain only mappings"
)]
#[case(
    "defaults: &defaults !!seq {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings"
)]
#[case(
    "defaults: &defaults !!map [{value: 1}]\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings"
)]
fn serde_yaml_paths_reject_invalid_merge_operands(#[case] document: &str, #[case] expected: &str) {
    let (kind, _) = private_preflight_error(document);
    assert_eq!(kind, YamlPreflightErrorKind::InvalidMergeOperand);

    let error = super::parse_yaml(document).unwrap_err();
    assert!(matches!(error, Error::ParseError(_)));
    assert!(
        error.to_string().contains(expected),
        "unexpected error: {}",
        error
    );
}

#[test]
fn malformed_yaml_retains_serde_line_and_column_diagnostics() {
    let error = super::parse_yaml("value: [1,\n").unwrap_err();
    assert!(matches!(error, Error::YamlError(_)));
    let message = error.to_string();
    assert!(message.contains("line"), "unexpected error: {}", error);
    assert!(message.contains("column"), "unexpected error: {}", error);
    assert!(!message.ends_with("error parsing file"), "{}", error);
}
