use crate::{
    libyaml::error::{YamlPreflightErrorKind, YamlProcessingError},
    Result,
};
use pretty_assertions::assert_eq;

use super::*;

#[test]
fn yaml_loader() -> Result<()> {
    let docs = r###"
#    apiVersion: v1
#    next: true
#    number: 3
#    spec:
#      containers:
#        - image: blah
#          second: true
    Name: !Sub
      - www.${Domain}
      - { Domain: !Ref RootDomainName }
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Name", Location { line: 8, col: 4 }): Map({("Fn::Sub", Location { line: 8, col: 10 }): List([String("www.${Domain}", Location { line: 9, col: 8 }), Map({("Domain", Location { line: 10, col: 10 }): Map({("Ref", Location { line: 10, col: 18 }): String("RootDomainName", Location { line: 10, col: 18 })}, Location { line: 10, col: 18 })}, Location { line: 10, col: 8 })], Location { line: 8, col: 10 })}, Location { line: 8, col: 10 })}, Location { line: 8, col: 4 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

#[rstest::rstest]
#[case("")]
#[case("   \n")]
fn empty_yaml_document_returns_a_parse_error(#[case] document: &str) {
    let mut loader = Loader::new();
    assert!(matches!(
        loader.load(document.to_string()),
        Err(YamlProcessingError::Public(Error::ParseError(message)))
            if message == "Unable to parse an empty YAML document"
    ));
}

#[rstest::rstest]
#[case::standard_lowercase_true("true", true)]
#[case::standard_capitalized_true("True", true)]
#[case::standard_uppercase_true("TRUE", true)]
#[case::yaml_yes_lowercase("yes", true)]
#[case::yaml_yes_capitalized("Yes", true)]
#[case::yaml_yes_uppercase("YES", true)]
#[case::yaml_on_lowercase("on", true)]
#[case::yaml_on_capitalized("On", true)]
#[case::yaml_on_uppercase("ON", true)]
#[case::yaml_y_lowercase("y", true)]
#[case::yaml_y_uppercase("Y", true)]
#[case::standard_lowercase_false("false", false)]
#[case::standard_capitalized_false("False", false)]
#[case::standard_uppercase_false("FALSE", false)]
#[case::yaml_no_lowercase("no", false)]
#[case::yaml_no_capitalized("No", false)]
#[case::yaml_no_uppercase("NO", false)]
#[case::yaml_off_lowercase("off", false)]
#[case::yaml_off_capitalized("Off", false)]
#[case::yaml_off_uppercase("OFF", false)]
#[case::yaml_n_lowercase("n", false)]
#[case::yaml_n_uppercase("N", false)]
fn test_handle_bool_happy_path(
    #[case] arg: &str,
    #[case] expected: bool,
    #[values("", "!!bool ")] tag: &str,
) -> Result<()> {
    let docs = format!("check: {tag}{arg}");

    let mut loader = Loader::new();
    match loader.load(String::from(docs))? {
        MarkedValue::Map(map, ..) => {
            assert!(map.len() == 1);
            let (.., result) = map.first().unwrap();

            match *result {
                MarkedValue::Bool(result, ..) => assert_eq!(result, expected),
                ref other => panic!(
                    "expected `{}{}` to load as a bool, got {:?}",
                    tag, arg, other
                ),
            }
        }
        _ => unreachable!("this isn't possible"),
    }

    Ok(())
}

#[rstest::rstest]
#[case("Y")]
#[case("on")]
#[case("OFF")]
fn yaml_boolean_spellings_remain_string_mapping_keys(#[case] key: &str) -> Result<()> {
    let docs = format!("{key}: 1");

    let mut loader = Loader::new();
    match loader.load(docs)? {
        MarkedValue::Map(map, ..) => {
            let ((loaded_key, _), _) = map.first().unwrap();
            assert_eq!(loaded_key, key);
        }
        _ => unreachable!("this isn't possible"),
    }

    Ok(())
}

#[rstest::rstest]
#[case("true: 1")]
#[case("False: 1")]
#[case("!!bool yes: 1")]
fn boolean_typed_mapping_keys_are_rejected(#[case] document: &str) {
    let mut loader = Loader::new();
    assert!(matches!(
        loader.load(document.to_string()),
        Err(YamlProcessingError::Public(Error::InternalError(
            InvalidKeyType(_)
        )))
    ));
}

#[rstest::rstest]
#[case::mixed_case("tRUE")]
#[case::not_a_bool("maybe")]
fn test_handle_bool_invalid_spelling_with_tag_loads_as_string(#[case] arg: &str) -> Result<()> {
    let docs = format!("check: !!bool {arg}");

    let mut loader = Loader::new();
    match loader.load(docs)? {
        MarkedValue::Map(map, ..) => {
            let (.., result) = map.first().unwrap();
            match result {
                MarkedValue::String(result, ..) => assert_eq!(result, arg),
                other => panic!("expected `{}` to load as a string, got {:?}", arg, other),
            }
        }
        _ => unreachable!("this isn't possible"),
    }

    Ok(())
}

#[test]
fn yaml_loader2() -> Result<()> {
    let docs = r###"
Resources:
  MyEc2Thing:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: "some string"
      EbsOptimized: true
      EndDate: "12/31/2023"
      EphemeralStorage: false
      InstanceCount: 312
      InstanceMatchCriteria: "open"
      TagSpecifications:
      - ResourceType: instance
        Tags:
        - Key: Name
          Value: CFN EC2 Spot Instance
      Tenancy: String
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Resources", Location { line: 1, col: 0 }): Map({("MyEc2Thing", Location { line: 2, col: 2 }): Map({("Type", Location { line: 3, col: 4 }): String("AWS::EC2::CapacityReservation", Location { line: 3, col: 10 }), ("Properties", Location { line: 4, col: 4 }): Map({("AvailabilityZone", Location { line: 5, col: 6 }): String("some string", Location { line: 5, col: 24 }), ("EbsOptimized", Location { line: 6, col: 6 }): Bool(true, Location { line: 6, col: 20 }), ("EndDate", Location { line: 7, col: 6 }): String("12/31/2023", Location { line: 7, col: 15 }), ("EphemeralStorage", Location { line: 8, col: 6 }): Bool(false, Location { line: 8, col: 24 }), ("InstanceCount", Location { line: 9, col: 6 }): Int(312, Location { line: 9, col: 21 }), ("InstanceMatchCriteria", Location { line: 10, col: 6 }): String("open", Location { line: 10, col: 29 }), ("TagSpecifications", Location { line: 11, col: 6 }): List([Map({("ResourceType", Location { line: 12, col: 8 }): String("instance", Location { line: 12, col: 22 }), ("Tags", Location { line: 13, col: 8 }): List([Map({("Key", Location { line: 14, col: 10 }): String("Name", Location { line: 14, col: 15 }), ("Value", Location { line: 15, col: 10 }): String("CFN EC2 Spot Instance", Location { line: 15, col: 17 })}, Location { line: 14, col: 10 })], Location { line: 14, col: 8 })}, Location { line: 12, col: 8 })], Location { line: 12, col: 6 }), ("Tenancy", Location { line: 16, col: 6 }): String("String", Location { line: 16, col: 15 })}, Location { line: 5, col: 6 })}, Location { line: 3, col: 4 })}, Location { line: 2, col: 2 })}, Location { line: 1, col: 0 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

#[test]
fn yaml_loader3() -> Result<()> {
    let docs = r###"
Resources:
  MyEc2Thing:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: "some string"
      EbsOptimized: true
      EndDate: "12/31/2023"
      EphemeralStorage: false
      InstanceCount: 3.12
      InstanceMatchCriteria: "open"
      TagSpecifications:
      - ResourceType: instance
        Tags:
        - Key: Name
          Value: CFN EC2 Spot Instance
      Tenancy: String
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Resources", Location { line: 1, col: 0 }): Map({("MyEc2Thing", Location { line: 2, col: 2 }): Map({("Type", Location { line: 3, col: 4 }): String("AWS::EC2::CapacityReservation", Location { line: 3, col: 10 }), ("Properties", Location { line: 4, col: 4 }): Map({("AvailabilityZone", Location { line: 5, col: 6 }): String("some string", Location { line: 5, col: 24 }), ("EbsOptimized", Location { line: 6, col: 6 }): Bool(true, Location { line: 6, col: 20 }), ("EndDate", Location { line: 7, col: 6 }): String("12/31/2023", Location { line: 7, col: 15 }), ("EphemeralStorage", Location { line: 8, col: 6 }): Bool(false, Location { line: 8, col: 24 }), ("InstanceCount", Location { line: 9, col: 6 }): Float(3.12, Location { line: 9, col: 21 }), ("InstanceMatchCriteria", Location { line: 10, col: 6 }): String("open", Location { line: 10, col: 29 }), ("TagSpecifications", Location { line: 11, col: 6 }): List([Map({("ResourceType", Location { line: 12, col: 8 }): String("instance", Location { line: 12, col: 22 }), ("Tags", Location { line: 13, col: 8 }): List([Map({("Key", Location { line: 14, col: 10 }): String("Name", Location { line: 14, col: 15 }), ("Value", Location { line: 15, col: 10 }): String("CFN EC2 Spot Instance", Location { line: 15, col: 17 })}, Location { line: 14, col: 10 })], Location { line: 14, col: 8 })}, Location { line: 12, col: 8 })], Location { line: 12, col: 6 }), ("Tenancy", Location { line: 16, col: 6 }): String("String", Location { line: 16, col: 15 })}, Location { line: 5, col: 6 })}, Location { line: 3, col: 4 })}, Location { line: 2, col: 2 })}, Location { line: 1, col: 0 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

#[test]
fn yaml_loader4() -> Result<()> {
    let docs = r###"
Resources:
  MyEc2Thing:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: "some string"
      EbsOptimized: true
      EndDate: "12/31/2023"
      EphemeralStorage: !!bool "false"
      InstanceCount: !!float "3.12"
      InstanceMatchCriteria: "open"
      TagSpecifications:
      - ResourceType: instance
        Tags:
        - Key: Name
          Value: CFN EC2 Spot Instance
      Tenancy: String
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Resources", Location { line: 1, col: 0 }): Map({("MyEc2Thing", Location { line: 2, col: 2 }): Map({("Type", Location { line: 3, col: 4 }): String("AWS::EC2::CapacityReservation", Location { line: 3, col: 10 }), ("Properties", Location { line: 4, col: 4 }): Map({("AvailabilityZone", Location { line: 5, col: 6 }): String("some string", Location { line: 5, col: 24 }), ("EbsOptimized", Location { line: 6, col: 6 }): Bool(true, Location { line: 6, col: 20 }), ("EndDate", Location { line: 7, col: 6 }): String("12/31/2023", Location { line: 7, col: 15 }), ("EphemeralStorage", Location { line: 8, col: 6 }): Bool(false, Location { line: 8, col: 24 }), ("InstanceCount", Location { line: 9, col: 6 }): Float(3.12, Location { line: 9, col: 21 }), ("InstanceMatchCriteria", Location { line: 10, col: 6 }): String("open", Location { line: 10, col: 29 }), ("TagSpecifications", Location { line: 11, col: 6 }): List([Map({("ResourceType", Location { line: 12, col: 8 }): String("instance", Location { line: 12, col: 22 }), ("Tags", Location { line: 13, col: 8 }): List([Map({("Key", Location { line: 14, col: 10 }): String("Name", Location { line: 14, col: 15 }), ("Value", Location { line: 15, col: 10 }): String("CFN EC2 Spot Instance", Location { line: 15, col: 17 })}, Location { line: 14, col: 10 })], Location { line: 14, col: 8 })}, Location { line: 12, col: 8 })], Location { line: 12, col: 6 }), ("Tenancy", Location { line: 16, col: 6 }): String("String", Location { line: 16, col: 15 })}, Location { line: 5, col: 6 })}, Location { line: 3, col: 4 })}, Location { line: 2, col: 2 })}, Location { line: 1, col: 0 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

#[test]
fn yaml_loader5() -> Result<()> {
    let docs = r###"
Resources:
  MyEc2Thing:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: "some string"
      EbsOptimized: true
      EndDate: "12/31/2023"
      EphemeralStorage: false
      InstanceCount: !!int "312"
      InstanceMatchCriteria: "open"
      TagSpecifications:
      - ResourceType: instance
        Tags:
        - Key: Name
          Value: CFN EC2 Spot Instance
      Tenancy: !!null "String"
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Resources", Location { line: 1, col: 0 }): Map({("MyEc2Thing", Location { line: 2, col: 2 }): Map({("Type", Location { line: 3, col: 4 }): String("AWS::EC2::CapacityReservation", Location { line: 3, col: 10 }), ("Properties", Location { line: 4, col: 4 }): Map({("AvailabilityZone", Location { line: 5, col: 6 }): String("some string", Location { line: 5, col: 24 }), ("EbsOptimized", Location { line: 6, col: 6 }): Bool(true, Location { line: 6, col: 20 }), ("EndDate", Location { line: 7, col: 6 }): String("12/31/2023", Location { line: 7, col: 15 }), ("EphemeralStorage", Location { line: 8, col: 6 }): Bool(false, Location { line: 8, col: 24 }), ("InstanceCount", Location { line: 9, col: 6 }): Int(312, Location { line: 9, col: 21 }), ("InstanceMatchCriteria", Location { line: 10, col: 6 }): String("open", Location { line: 10, col: 29 }), ("TagSpecifications", Location { line: 11, col: 6 }): List([Map({("ResourceType", Location { line: 12, col: 8 }): String("instance", Location { line: 12, col: 22 }), ("Tags", Location { line: 13, col: 8 }): List([Map({("Key", Location { line: 14, col: 10 }): String("Name", Location { line: 14, col: 15 }), ("Value", Location { line: 15, col: 10 }): String("CFN EC2 Spot Instance", Location { line: 15, col: 17 })}, Location { line: 14, col: 10 })], Location { line: 14, col: 8 })}, Location { line: 12, col: 8 })], Location { line: 12, col: 6 }), ("Tenancy", Location { line: 16, col: 6 }): Null(Location { line: 16, col: 15 })}, Location { line: 5, col: 6 })}, Location { line: 3, col: 4 })}, Location { line: 2, col: 2 })}, Location { line: 1, col: 0 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

#[test]
fn yaml_loader6() -> Result<()> {
    let docs = r###"
Resources:
  MyEc2Thing:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: "some string"
      EbsOptimized: true
      EndDate: "12/31/2023"
      EphemeralStorage: false
      InstanceCount: !!int "312"
      InstanceMatchCriteria: "open"
      TagSpecifications:
      - ResourceType: instance
        Tags:
        - Key: Name
          Value: CFN EC2 Spot Instance
      Tenancy: !!null "~"
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Resources", Location { line: 1, col: 0 }): Map({("MyEc2Thing", Location { line: 2, col: 2 }): Map({("Type", Location { line: 3, col: 4 }): String("AWS::EC2::CapacityReservation", Location { line: 3, col: 10 }), ("Properties", Location { line: 4, col: 4 }): Map({("AvailabilityZone", Location { line: 5, col: 6 }): String("some string", Location { line: 5, col: 24 }), ("EbsOptimized", Location { line: 6, col: 6 }): Bool(true, Location { line: 6, col: 20 }), ("EndDate", Location { line: 7, col: 6 }): String("12/31/2023", Location { line: 7, col: 15 }), ("EphemeralStorage", Location { line: 8, col: 6 }): Bool(false, Location { line: 8, col: 24 }), ("InstanceCount", Location { line: 9, col: 6 }): Int(312, Location { line: 9, col: 21 }), ("InstanceMatchCriteria", Location { line: 10, col: 6 }): String("open", Location { line: 10, col: 29 }), ("TagSpecifications", Location { line: 11, col: 6 }): List([Map({("ResourceType", Location { line: 12, col: 8 }): String("instance", Location { line: 12, col: 22 }), ("Tags", Location { line: 13, col: 8 }): List([Map({("Key", Location { line: 14, col: 10 }): String("Name", Location { line: 14, col: 15 }), ("Value", Location { line: 15, col: 10 }): String("CFN EC2 Spot Instance", Location { line: 15, col: 17 })}, Location { line: 14, col: 10 })], Location { line: 14, col: 8 })}, Location { line: 12, col: 8 })], Location { line: 12, col: 6 }), ("Tenancy", Location { line: 16, col: 6 }): Null(Location { line: 16, col: 15 })}, Location { line: 5, col: 6 })}, Location { line: 3, col: 4 })}, Location { line: 2, col: 2 })}, Location { line: 1, col: 0 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

#[test]
fn yaml_loader7() -> Result<()> {
    let docs = r###"
Resources:
  MyEc2Thing:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: "some string"
      EbsOptimized: true
      EndDate: "12/31/2023"
      EphemeralStorage: false
      InstanceCount: !!int "3x12"
      InstanceMatchCriteria: "open"
      TagSpecifications:
      - ResourceType: instance
        Tags:
        - Key: Name
          Value: CFN EC2 Spot Instance
      Tenancy: !!null "~"
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Resources", Location { line: 1, col: 0 }): Map({("MyEc2Thing", Location { line: 2, col: 2 }): Map({("Type", Location { line: 3, col: 4 }): String("AWS::EC2::CapacityReservation", Location { line: 3, col: 10 }), ("Properties", Location { line: 4, col: 4 }): Map({("AvailabilityZone", Location { line: 5, col: 6 }): String("some string", Location { line: 5, col: 24 }), ("EbsOptimized", Location { line: 6, col: 6 }): Bool(true, Location { line: 6, col: 20 }), ("EndDate", Location { line: 7, col: 6 }): String("12/31/2023", Location { line: 7, col: 15 }), ("EphemeralStorage", Location { line: 8, col: 6 }): Bool(false, Location { line: 8, col: 24 }), ("InstanceCount", Location { line: 9, col: 6 }): BadValue("3x12", Location { line: 9, col: 21 }), ("InstanceMatchCriteria", Location { line: 10, col: 6 }): String("open", Location { line: 10, col: 29 }), ("TagSpecifications", Location { line: 11, col: 6 }): List([Map({("ResourceType", Location { line: 12, col: 8 }): String("instance", Location { line: 12, col: 22 }), ("Tags", Location { line: 13, col: 8 }): List([Map({("Key", Location { line: 14, col: 10 }): String("Name", Location { line: 14, col: 15 }), ("Value", Location { line: 15, col: 10 }): String("CFN EC2 Spot Instance", Location { line: 15, col: 17 })}, Location { line: 14, col: 10 })], Location { line: 14, col: 8 })}, Location { line: 12, col: 8 })], Location { line: 12, col: 6 }), ("Tenancy", Location { line: 16, col: 6 }): Null(Location { line: 16, col: 15 })}, Location { line: 5, col: 6 })}, Location { line: 3, col: 4 })}, Location { line: 2, col: 2 })}, Location { line: 1, col: 0 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

#[test]
fn yaml_loader8() -> Result<()> {
    let docs = r###"
Resources:
  MyEc2Thing:
    Type: AWS::EC2::CapacityReservation
    Properties:
      AvailabilityZone: "some string"
      EbsOptimized: true
      EndDate: "12/31/2023"
      EphemeralStorage: false
      InstanceCount: !!int "3x12"
      InstanceMatchCriteria: "open"
      TagSpecifications:
      - ResourceType: instance
        Tags:
        - Key: Name
          Value: CFN EC2 Spot Instance
      Tenancy: !!str ~
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs))?;

    let expected_string = r#"Map({("Resources", Location { line: 1, col: 0 }): Map({("MyEc2Thing", Location { line: 2, col: 2 }): Map({("Type", Location { line: 3, col: 4 }): String("AWS::EC2::CapacityReservation", Location { line: 3, col: 10 }), ("Properties", Location { line: 4, col: 4 }): Map({("AvailabilityZone", Location { line: 5, col: 6 }): String("some string", Location { line: 5, col: 24 }), ("EbsOptimized", Location { line: 6, col: 6 }): Bool(true, Location { line: 6, col: 20 }), ("EndDate", Location { line: 7, col: 6 }): String("12/31/2023", Location { line: 7, col: 15 }), ("EphemeralStorage", Location { line: 8, col: 6 }): Bool(false, Location { line: 8, col: 24 }), ("InstanceCount", Location { line: 9, col: 6 }): BadValue("3x12", Location { line: 9, col: 21 }), ("InstanceMatchCriteria", Location { line: 10, col: 6 }): String("open", Location { line: 10, col: 29 }), ("TagSpecifications", Location { line: 11, col: 6 }): List([Map({("ResourceType", Location { line: 12, col: 8 }): String("instance", Location { line: 12, col: 22 }), ("Tags", Location { line: 13, col: 8 }): List([Map({("Key", Location { line: 14, col: 10 }): String("Name", Location { line: 14, col: 15 }), ("Value", Location { line: 15, col: 10 }): String("CFN EC2 Spot Instance", Location { line: 15, col: 17 })}, Location { line: 14, col: 10 })], Location { line: 14, col: 8 })}, Location { line: 12, col: 8 })], Location { line: 12, col: 6 }), ("Tenancy", Location { line: 16, col: 6 }): String("~", Location { line: 16, col: 15 })}, Location { line: 5, col: 6 })}, Location { line: 3, col: 4 })}, Location { line: 2, col: 2 })}, Location { line: 1, col: 0 })"#;
    let result_as_string = format!("{:?}", value);
    assert_eq!(expected_string, result_as_string);

    Ok(())
}

fn map_value<'a>(value: &'a MarkedValue, key: &str) -> &'a MarkedValue {
    map_entry(value, key).1
}

fn map_entry<'a>(value: &'a MarkedValue, key: &str) -> (&'a (String, Location), &'a MarkedValue) {
    let MarkedValue::Map(map, _) = value else {
        panic!("expected a map, got {:?}", value)
    };
    map.iter()
        .find(|((candidate, _), _)| candidate == key)
        .unwrap_or_else(|| panic!("missing key {} in {:?}", key, value))
}

fn list_values(value: &MarkedValue) -> &[MarkedValue] {
    let MarkedValue::List(values, _) = value else {
        panic!("expected a list, got {:?}", value)
    };
    values
}

fn parse_error(document: String) -> String {
    match Loader::new().load(document) {
        Err(error) => error.to_string(),
        Ok(value) => panic!("expected a parse error, got {:?}", value),
    }
}

fn structured_preflight_error(document: String) -> (YamlPreflightErrorKind, String) {
    match Loader::new().load(document) {
        Err(error) => {
            let YamlProcessingError::Preflight(preflight) = &error else {
                panic!(
                    "expected a structured YAML preflight error, got {:?}",
                    error
                )
            };
            (preflight.kind(), error.to_string())
        }
        Ok(value) => panic!("expected a parse error, got {:?}", value),
    }
}

#[test]
fn aliases_materialize_scalars_sequences_mappings_keys_and_tags() -> Result<()> {
    let document = r#"scalar: &scalar yes
scalar_copy: *scalar
sequence: &sequence [1, two, !Ref Parameter]
sequence_copy: *sequence
mapping: &mapping
  nested: value
mapping_copy: *mapping
repeated: [*scalar, *scalar]
key_name: &key_name aliased_key
*key_name: key_value
boolean_key: &boolean_key ON
*boolean_key: boolean_value
substitution: &substitution !Sub ["${Name}", {Name: !Ref Name}]
substitution_copy: *substitution
"#;

    let value = Loader::new().load(document.to_string())?;
    assert!(matches!(
        map_value(&value, "scalar_copy"),
        MarkedValue::Bool(true, _)
    ));
    assert_eq!(list_values(map_value(&value, "sequence_copy")).len(), 3);
    assert!(matches!(
        map_value(&value, "mapping_copy"),
        MarkedValue::Map(_, _)
    ));
    assert_eq!(list_values(map_value(&value, "repeated")).len(), 2);
    assert!(
        matches!(map_value(&value, "aliased_key"), MarkedValue::String(text, _) if text == "key_value")
    );
    assert!(
        matches!(map_value(&value, "ON"), MarkedValue::String(text, _) if text == "boolean_value")
    );
    assert!(matches!(
        map_value(&value, "substitution_copy"),
        MarkedValue::Map(_, _)
    ));
    Ok(())
}

#[test]
fn scalar_aliases_preserve_yaml_types_and_explicit_tags() -> Result<()> {
    let document = r#"integer: &integer 42
integer_copy: *integer
float: &float 1.5
float_copy: *float
boolean: &boolean !!bool YES
boolean_copy: *boolean
"null": &null !!null ignored
null_copy: *null
string: &string "42"
string_copy: *string
reference: &reference !Ref Parameter
reference_copy: *reference
"#;
    let value = Loader::new().load(document.to_string())?;

    assert!(matches!(
        map_value(&value, "integer_copy"),
        MarkedValue::Int(42, _)
    ));
    assert!(
        matches!(map_value(&value, "float_copy"), MarkedValue::Float(number, _) if *number == 1.5)
    );
    assert!(matches!(
        map_value(&value, "boolean_copy"),
        MarkedValue::Bool(true, _)
    ));
    assert!(matches!(
        map_value(&value, "null_copy"),
        MarkedValue::Null(_)
    ));
    assert!(
        matches!(map_value(&value, "string_copy"), MarkedValue::String(text, _) if text == "42")
    );
    assert!(matches!(
        map_value(&value, "reference_copy"),
        MarkedValue::Map(_, _)
    ));
    Ok(())
}

#[rstest::rstest]
#[case("first: &value one\nsecond: &value two\n", 0, 7, 1, 8)]
#[case("first: &value [one]\nsecond: &value [two]\n", 0, 7, 1, 8)]
#[case(
    "first: &value {name: first}\nsecond: &value {name: second}\n",
    0,
    7,
    1,
    8
)]
#[case("first: &value one\nsecond: &value [two]\n", 0, 7, 1, 8)]
fn duplicate_anchor_definitions_are_located_errors(
    #[case] document: &str,
    #[case] first_line: usize,
    #[case] first_column: usize,
    #[case] line: usize,
    #[case] column: usize,
) {
    let (kind, message) = structured_preflight_error(document.to_string());

    assert_eq!(kind, YamlPreflightErrorKind::DuplicateAnchor);
    assert_eq!(
        message,
        format!(
            "Parser Error when parsing `duplicate YAML anchor '&value' at L:{line},C:{column}; first defined at L:{first_line},C:{first_column}; Guard requires anchor names to be unique`"
        )
    );
}

#[test]
fn duplicate_pending_container_anchor_is_rejected_before_cycle_handling() {
    let document = "outer: &value\n  inner: &value {name: nested}\n";
    let (kind, message) = structured_preflight_error(document.to_string());

    assert_eq!(kind, YamlPreflightErrorKind::DuplicateAnchor);
    assert_eq!(
        message,
        "Parser Error when parsing `duplicate YAML anchor '&value' at L:1,C:9; first defined at L:0,C:7; Guard requires anchor names to be unique`"
    );
}

#[test]
fn anchor_names_are_case_sensitive() -> Result<()> {
    let document = "lower: &value one\nupper: &Value two\nfirst: *value\nsecond: *Value\n";
    let value = Loader::new().load(document.to_string())?;

    assert!(matches!(map_value(&value, "first"), MarkedValue::String(text, _) if text == "one"));
    assert!(matches!(map_value(&value, "second"), MarkedValue::String(text, _) if text == "two"));
    Ok(())
}

#[test]
fn duplicate_explicit_keys_retain_the_existing_source_entries() -> Result<()> {
    let value = Loader::new().load("key: first\nkey: second\n".to_string())?;
    let MarkedValue::Map(entries, _) = value else {
        panic!("expected a map")
    };

    assert_eq!(entries.len(), 2);
    assert!(matches!(
        entries.last(),
        Some((_, MarkedValue::String(text, _))) if text == "second"
    ));
    Ok(())
}

#[test]
fn merge_keys_resolve_nested_sources_and_yaml_precedence() -> Result<()> {
    let document = r#"first: &first
  first_only: 1
  shared: first
second: &second
  second_only: 2
  shared: second
nested: &nested
  <<: *first
  nested_only: 3
explicit_before:
  shared: before
  <<: [*first, *second]
explicit_after:
  <<: [*first, *second]
  shared: after
from_nested:
  <<: *nested
merge_name: &merge_name <<
from_aliased_key:
  *merge_name: *first
explicit_merge_tag:
  !!merge <<: *first
explicit_single_quoted_merge:
  !!merge '<<': *first
explicit_double_quoted_merge:
  !!merge "<<": *first
explicit_hex_escaped_merge:
  !!merge "\x3c\x3c": *first
explicit_unicode_escaped_merge:
  !!merge "\u003c\u003c": *first
literal_quoted:
  "<<": literal
literal_tagged:
  !!str <<: literal
"#;

    let value = Loader::new().load(document.to_string())?;
    let explicit_before = map_value(&value, "explicit_before");
    let explicit_after = map_value(&value, "explicit_after");
    let from_nested = map_value(&value, "from_nested");

    assert!(
        matches!(map_value(explicit_before, "shared"), MarkedValue::String(text, _) if text == "before")
    );
    assert!(
        matches!(map_value(explicit_after, "shared"), MarkedValue::String(text, _) if text == "after")
    );
    assert!(matches!(
        map_value(explicit_after, "first_only"),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(explicit_after, "second_only"),
        MarkedValue::Int(2, _)
    ));
    assert!(matches!(
        map_value(from_nested, "nested_only"),
        MarkedValue::Int(3, _)
    ));
    assert!(matches!(
        map_value(from_nested, "first_only"),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(map_value(&value, "from_aliased_key"), "first_only"),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(map_value(&value, "explicit_merge_tag"), "first_only"),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(
            map_value(&value, "explicit_single_quoted_merge"),
            "first_only"
        ),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(
            map_value(&value, "explicit_double_quoted_merge"),
            "first_only"
        ),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(
            map_value(&value, "explicit_hex_escaped_merge"),
            "first_only"
        ),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(
            map_value(&value, "explicit_unicode_escaped_merge"),
            "first_only"
        ),
        MarkedValue::Int(1, _)
    ));
    assert!(
        matches!(map_value(map_value(&value, "literal_quoted"), "<<"), MarkedValue::String(text, _) if text == "literal")
    );
    assert!(
        matches!(map_value(map_value(&value, "literal_tagged"), "<<"), MarkedValue::String(text, _) if text == "literal")
    );
    Ok(())
}

#[test]
fn core_container_tags_remain_valid_merge_operands() -> Result<()> {
    let document = r#"mapped: &mapped !!map {first: 1}
first: &first !!map {second: 2}
second: &second !!map {third: 3}
sources: &sources !!seq [*first, *second]
direct: {<<: *mapped}
sequence: {<<: *sources}
"#;
    let value = Loader::new().load(document.to_string())?;

    assert!(matches!(
        map_value(map_value(&value, "direct"), "first"),
        MarkedValue::Int(1, _)
    ));
    assert!(matches!(
        map_value(map_value(&value, "sequence"), "second"),
        MarkedValue::Int(2, _)
    ));
    assert!(matches!(
        map_value(map_value(&value, "sequence"), "third"),
        MarkedValue::Int(3, _)
    ));
    Ok(())
}

#[rstest::rstest]
#[case(
    "base: &base {value: 1}\ntarget: {<<: scalar}\n",
    "must be a mapping or a sequence of mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "base: &base {value: 1}\ntarget: {<<: [[*base]]}\n",
    "must contain only mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "first: &first {a: 1}\nsecond: &second {b: 2}\ntarget:\n  <<: *first\n  <<: *second\n",
    "duplicate YAML merge key",
    YamlPreflightErrorKind::DuplicateMergeKey
)]
#[case(
    "defaults: &defaults !Custom {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "plain: &plain {a: 1}\ntagged: &tagged !Custom {b: 2}\ntarget: {<<: [*plain, *tagged]}\n",
    "must contain only mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "defaults: &defaults !<tag:example.com,2026:custom> {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "%TAG !e! tag:example.com,2026:\n---\ndefaults: &defaults !e!custom {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "plain: &plain {a: 1}\ntagged: &tagged !<tag:example.com,2026:custom> {b: 2}\ntarget: {<<: [*plain, *tagged]}\n",
    "must contain only mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "%TAG !e! tag:example.com,2026:\n---\nplain: &plain {a: 1}\ntagged: &tagged !e!custom {b: 2}\ntarget: {<<: [*plain, *tagged]}\n",
    "must contain only mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "defaults: &defaults !!seq {value: 1}\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
#[case(
    "defaults: &defaults !!map [{value: 1}]\ntarget: {<<: *defaults}\n",
    "must be a mapping or a sequence of mappings",
    YamlPreflightErrorKind::InvalidMergeOperand
)]
fn invalid_merge_operands_are_rejected(
    #[case] document: &str,
    #[case] expected: &str,
    #[case] expected_kind: YamlPreflightErrorKind,
) {
    let (kind, error) = structured_preflight_error(document.to_string());
    assert_eq!(kind, expected_kind);
    assert!(error.contains(expected), "unexpected error: {}", error);
    assert!(error.contains("L:"), "missing source location: {}", error);
}

#[rstest::rstest]
#[case(
    "value: *missing\n",
    "unknown or forward anchor",
    YamlPreflightErrorKind::UnknownAlias
)]
#[case(
    "copy: *later\nlater: &later value\n",
    "unknown or forward anchor",
    YamlPreflightErrorKind::UnknownAlias
)]
#[case(
    "value: &value [*value]\n",
    "unfinished or cyclic anchor",
    YamlPreflightErrorKind::UnfinishedAlias
)]
#[case(
    "value: &value {nested: &nested [*value]}\n",
    "unfinished or cyclic anchor",
    YamlPreflightErrorKind::UnfinishedAlias
)]
fn invalid_alias_references_are_stable_errors(
    #[case] document: &str,
    #[case] expected: &str,
    #[case] expected_kind: YamlPreflightErrorKind,
) {
    let (kind, error) = structured_preflight_error(document.to_string());
    assert_eq!(kind, expected_kind);
    assert!(error.contains(expected), "unexpected error: {}", error);
    assert!(
        error.contains("L:0,C:"),
        "missing alias location: {}",
        error
    );
}

#[test]
fn aliases_relocate_only_the_cloned_root() -> Result<()> {
    let document = "base: &base\n  nested: value\ncopy: *base\n";
    let value = Loader::new().load(document.to_string())?;
    let copy = map_value(&value, "copy");

    assert_eq!(copy.location(), &Location::new(2, 6));
    assert_eq!(map_value(copy, "nested").location(), &Location::new(1, 10));
    Ok(())
}

#[test]
fn merged_and_explicit_values_keep_definition_locations() -> Result<()> {
    let document = r#"defaults: &defaults
  imported: value
  nested:
    child: nested
  override: default
before:
  override: before
  <<: *defaults
after:
  <<: *defaults
  override: after
"#;
    let value = Loader::new().load(document.to_string())?;
    let before = map_value(&value, "before");
    let after = map_value(&value, "after");

    let (imported_key, imported_value) = map_entry(before, "imported");
    assert_eq!(imported_key.1, Location::new(1, 2));
    assert_eq!(imported_value.location(), &Location::new(1, 12));

    let nested = map_value(before, "nested");
    let (child_key, child_value) = map_entry(nested, "child");
    assert_eq!(child_key.1, Location::new(3, 4));
    assert_eq!(child_value.location(), &Location::new(3, 11));

    let (before_key, before_value) = map_entry(before, "override");
    assert_eq!(before_key.1, Location::new(6, 2));
    assert_eq!(before_value.location(), &Location::new(6, 12));

    let (after_key, after_value) = map_entry(after, "override");
    assert_eq!(after_key.1, Location::new(10, 2));
    assert_eq!(after_value.location(), &Location::new(10, 12));
    Ok(())
}

#[test]
fn loader_state_resets_after_success_and_error() -> Result<()> {
    let mut loader = Loader::new();
    loader.load("saved: &saved [1, 2]\n".to_string())?;

    let unknown = loader.load("copy: *saved\n".to_string()).unwrap_err();
    assert!(unknown.to_string().contains("unknown or forward anchor"));

    assert!(loader.load("broken: &broken [1,".to_string()).is_err());
    let clean = loader.load("clean: true\n".to_string())?;
    assert!(matches!(
        map_value(&clean, "clean"),
        MarkedValue::Bool(true, _)
    ));
    Ok(())
}

fn alias_chain(anchor_count: usize) -> String {
    let mut document = String::from("a0: &a0 {value: 0}\n");
    for index in 1..anchor_count {
        document.push_str(&format!(
            "a{index}: &a{index} {{next: *a{previous}}}\n",
            previous = index - 1
        ));
    }
    document.push_str(&format!("result: *a{}\n", anchor_count - 1));
    document
}

fn scalar_alias_budget_document(plain_scalars: usize) -> String {
    let mut document = String::from("- &value 0\n");
    for _ in 0..plain_scalars {
        document.push_str("- 0\n");
    }
    document.push_str("- *value\n");
    document
}

fn retained_anchor_budget_document(tail_scalars: usize) -> String {
    let mut document = String::from("- &values\n");
    for _ in 0..49_998 {
        document.push_str("  - 0\n");
    }
    for _ in 0..tail_scalars {
        document.push_str("- 0\n");
    }
    document
}

fn mapping_key_budget_document(tail_scalars: usize) -> String {
    let mut document = String::from("- &mapping\n");
    for index in 0..100 {
        document.push_str(&format!("  key{index}: 0\n"));
    }
    for _ in 0..495 {
        document.push_str("- *mapping\n");
    }
    for _ in 0..tail_scalars {
        document.push_str("- 0\n");
    }
    document
}

fn scalar_alias_byte_budget_document(alias_count: usize) -> String {
    let mut document = format!("- &value {}\n", "x".repeat(16_384));
    for _ in 0..alias_count {
        document.push_str("- *value\n");
    }
    document
}

#[test]
fn alias_resource_limits_accept_exact_boundaries_and_reject_one_over() -> Result<()> {
    Loader::new().load(alias_chain(128))?;
    let (depth_kind, depth_error) = structured_preflight_error(alias_chain(129));
    assert_eq!(depth_kind, YamlPreflightErrorKind::AliasDepthExceeded);
    assert_eq!(
        depth_error,
        "Parser Error when parsing `YAML alias dereference depth 129 exceeds limit 128 at L:129,C:8`"
    );

    Loader::new().load(scalar_alias_budget_document(99_996))?;
    let (node_kind, node_error) = structured_preflight_error(scalar_alias_budget_document(99_997));
    assert_eq!(node_kind, YamlPreflightErrorKind::MaterializedNodesExceeded);
    assert_eq!(
        node_error,
        "Parser Error when parsing `YAML materialized node count 100001 exceeds limit 100000 at L:99998,C:2`"
    );

    Loader::new().load(retained_anchor_budget_document(1))?;
    let retention_error = parse_error(retained_anchor_budget_document(2));
    assert!(
        retention_error.contains("node count 100001 exceeds limit 100000"),
        "{}",
        retention_error
    );

    Loader::new().load(mapping_key_budget_document(102))?;
    let mapping_key_error = parse_error(mapping_key_budget_document(103));
    assert!(
        mapping_key_error.contains("node count 100001 exceeds limit 100000"),
        "{}",
        mapping_key_error
    );

    Loader::new().load(scalar_alias_byte_budget_document(1_022))?;
    let (byte_kind, byte_error) =
        structured_preflight_error(scalar_alias_byte_budget_document(1_023));
    assert_eq!(byte_kind, YamlPreflightErrorKind::MaterializedBytesExceeded);
    assert_eq!(
        byte_error,
        "Parser Error when parsing `YAML materialized byte count 16793600 exceeds limit 16777216 at L:1023,C:2`"
    );

    let alias_free = format!("[{}]", vec!["0"; 100_001].join(","));
    Loader::new().load(alias_free)?;
    Ok(())
}

#[test]
fn acyclic_alias_expansion_bombs_are_rejected_before_materialization() {
    let mut document = String::from("a0: &a0 [0]\n");
    for index in 1..20 {
        document.push_str(&format!(
            "a{index}: &a{index} [*a{previous}, *a{previous}]\n",
            previous = index - 1
        ));
    }
    document.push_str("result: *a19\n");

    let error = parse_error(document);
    assert!(
        error.contains("exceeds limit 100000"),
        "unexpected error: {}",
        error
    );
}

#[test]
fn test_handle_null() {
    let docs = r###"
    Resources: NULL
    "###;

    let mut loader = Loader::new();
    let value = loader.load(String::from(docs)).unwrap();

    let map = match &value {
        MarkedValue::Map(m, _) => m,
        _ => unreachable!(),
    };

    let val = map
        .get(&("Resources".to_string(), Location::new(1, 4)))
        .unwrap()
        .to_owned();

    assert!(matches!(val, MarkedValue::Null(_)));

    let docs = r###"
    Resources: ~
    "###;

    let value = loader.load(String::from(docs)).unwrap();

    let map = match &value {
        MarkedValue::Map(m, _) => m,
        _ => unreachable!(),
    };

    let val = map
        .get(&("Resources".to_string(), Location::new(1, 4)))
        .unwrap()
        .to_owned();

    assert!(matches!(val, MarkedValue::Null(_)));

    let docs = r###"
    Resources: "~"
    "###;

    let value = loader.load(String::from(docs)).unwrap();

    let map = match &value {
        MarkedValue::Map(m, _) => m,
        _ => unreachable!(),
    };

    let val = map
        .get(&("Resources".to_string(), Location::new(1, 4)))
        .unwrap()
        .to_owned();

    assert!(matches!(val, MarkedValue::String(..)));

    let docs = r###"
    Resources: "null"
    "###;

    let value = loader.load(String::from(docs)).unwrap();

    let map = match &value {
        MarkedValue::Map(m, _) => m,
        _ => unreachable!(),
    };

    let val = map
        .get(&("Resources".to_string(), Location::new(1, 4)))
        .unwrap()
        .to_owned();

    assert!(matches!(val, MarkedValue::String(..)));
}

/// `f64::from_str` accepts `nan`, `inf` and `infinity`. YAML resolves none of those to a float --
/// it spells the non-finite floats `.nan` and `.inf`, and both of those were already falling
/// through to `String` here, so the two halves of the same question disagreed.
///
/// What the disagreement cost: `Float(NaN)` is not equal to itself, and `PathAwareValue` asserts
/// `Eq` while hashing its own contents. Two identical scalars in one document compared unequal,
/// and the negation of that comparison passed -- a clause asserting two fields *differ* was
/// satisfied by two fields spelled the same way.
#[rstest::rstest]
#[case::bare_nan("nan")]
#[case::capitalized_nan("NaN")]
#[case::uppercase_nan("NAN")]
#[case::yaml_nan(".nan")]
#[case::bare_inf("inf")]
#[case::negative_inf("-inf")]
#[case::spelled_out_infinity("infinity")]
#[case::yaml_inf(".inf")]
#[case::overflowing_exponent("1e999")]
fn a_non_finite_scalar_is_not_a_float(#[case] scalar: &str) -> Result<()> {
    let mut loader = Loader::new();
    let value = loader.load(format!("check: {scalar}"))?;

    let map = match &value {
        MarkedValue::Map(m, _) => m,
        _ => unreachable!("a single mapping loads as a map"),
    };
    let (.., loaded) = map.first().unwrap();

    assert!(
        matches!(loaded, MarkedValue::String(s, ..) if s == scalar),
        "{} loaded as {:?}, but YAML resolves it to a string",
        scalar,
        loaded
    );

    Ok(())
}

/// The control for the case above: rejecting the non-finite spellings must not cost the finite
/// floats, which is the entire reason the `f64` arm is there.
#[rstest::rstest]
#[case::simple_fraction("1.5", 1.5)]
#[case::negative_fraction("-1.5", -1.5)]
#[case::exponent("1e3", 1000.0)]
#[case::negative_exponent("1e-3", 0.001)]
#[case::largest_finite_f64("1.7976931348623157e308", f64::MAX)]
fn a_finite_scalar_is_still_a_float(#[case] scalar: &str, #[case] expected: f64) -> Result<()> {
    let mut loader = Loader::new();
    let value = loader.load(format!("check: {scalar}"))?;

    let map = match &value {
        MarkedValue::Map(m, _) => m,
        _ => unreachable!("a single mapping loads as a map"),
    };
    let (.., loaded) = map.first().unwrap();

    assert!(
        matches!(loaded, MarkedValue::Float(f, ..) if *f == expected),
        "{} loaded as {:?}, not the float {}",
        scalar,
        loaded,
        expected
    );

    Ok(())
}
