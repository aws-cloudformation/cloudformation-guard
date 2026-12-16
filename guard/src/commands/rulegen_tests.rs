use crate::commands::rulegen;
use crate::rules::errors::Error;
use crate::utils::writer::Writer;
use pretty_assertions::assert_eq;

#[test]
fn test_rulegen() {
    let data = String::from(
        r#"
        {
            "Resources": {
                "NewVolume" : {
                    "Type" : "AWS::EC2::Volume",
                    "Properties" : {
                        "Size" : 500,
                        "Encrypted": false,
                        "AvailabilityZone" : "us-west-2b"
                    }
                },
                "NewVolume2" : {
                    "Type" : "AWS::EC2::Volume",
                    "Properties" : {
                        "Size" : 50,
                        "Encrypted": false,
                        "AvailabilityZone" : "us-west-2c"
                    }
                }
            }
        }
        "#,
    );

    let mut writer = Writer::default();
    let generated_rules = rulegen::parse_template_and_call_gen(&data, &mut writer);

    assert_eq!(1, generated_rules.len());
    assert!(generated_rules.contains_key("AWS::EC2::Volume"));

    let property_map = &generated_rules["AWS::EC2::Volume"];

    assert_eq!(3, property_map.len());
    assert!(property_map.contains_key("Encrypted"));
    assert!(property_map.contains_key("Size"));
    assert!(property_map.contains_key("AvailabilityZone"));
}

#[test]
fn rulegen_uses_the_validation_yaml_boolean_schema() {
    let data = r#"
Resources:
  NewVolume:
    Type: AWS::EC2::Volume
    Properties:
      Encrypted: yes
      Explicit: !!bool YES
      Holder: &flag yes
      *flag: 1
      Name: "yes"
"#;

    let mut writer = Writer::default();
    let generated_rules = rulegen::parse_template_and_call_gen(data, &mut writer);

    assert_eq!(
        generated_rules["AWS::EC2::Volume"]["Encrypted"],
        vec!["true".to_string()].into_iter().collect()
    );
    assert_eq!(
        generated_rules["AWS::EC2::Volume"]["Explicit"],
        vec!["true".to_string()].into_iter().collect()
    );
    assert_eq!(
        generated_rules["AWS::EC2::Volume"]["Holder"],
        vec!["true".to_string()].into_iter().collect()
    );
    assert_eq!(
        generated_rules["AWS::EC2::Volume"]["yes"],
        vec!["1".to_string()].into_iter().collect()
    );
    assert_eq!(
        generated_rules["AWS::EC2::Volume"]["Name"],
        vec!["\"yes\"".to_string()].into_iter().collect()
    );
}

#[test]
fn rulegen_preserves_yaml_aliases_and_rejects_multiple_documents() {
    let aliased = r#"
Resources:
  First: &volume
    Type: AWS::EC2::Volume
    Properties:
      Encrypted: yes
  Second: *volume
"#;
    let template = super::parse_template(aliased).unwrap();
    assert_eq!(
        template["Resources"]["Second"]["Properties"]["Encrypted"],
        true
    );

    let multiple_documents = "Resources: {}\n---\nResources: {}\n";
    assert!(super::parse_template(multiple_documents).is_err());
}

#[test]
fn rulegen_applies_merge_keys() {
    let merged = r#"
defaults: &defaults
  Type: AWS::EC2::Volume
  Properties:
    Encrypted: yes
    Size: 100
Resources:
  Volume:
    <<: *defaults
    Properties:
      Encrypted: no
      Size: 100
  SingleQuoted:
    !!merge '<<': *defaults
  DoubleQuoted:
    !!merge "<<": *defaults
  HexEscaped:
    !!merge "\x3c\x3c": *defaults
  UnicodeEscaped:
    !!merge "\u003c\u003c": *defaults
"#;

    let template = super::parse_template(merged).unwrap();
    assert_eq!(template["Resources"]["Volume"]["Type"], "AWS::EC2::Volume");
    assert_eq!(
        template["Resources"]["SingleQuoted"]["Type"],
        "AWS::EC2::Volume"
    );
    assert_eq!(
        template["Resources"]["DoubleQuoted"]["Type"],
        "AWS::EC2::Volume"
    );
    assert_eq!(
        template["Resources"]["HexEscaped"]["Type"],
        "AWS::EC2::Volume"
    );
    assert_eq!(
        template["Resources"]["UnicodeEscaped"]["Type"],
        "AWS::EC2::Volume"
    );
    assert_eq!(
        template["Resources"]["Volume"]["Properties"]["Encrypted"],
        false
    );
}

#[test]
fn rulegen_rejects_tagged_merge_operands() {
    for document in [
        "defaults: &defaults !Custom {Type: AWS::S3::Bucket}\nResources: {Bucket: {<<: *defaults}}\n",
        "plain: &plain {Type: AWS::S3::Bucket}\ntagged: &tagged !Custom {Properties: {}}\nResources: {Bucket: {<<: [*plain, *tagged]}}\n",
    ] {
        let error = super::parse_template(document).unwrap_err();
        assert!(matches!(error, Error::ParseError(_)));
        assert!(
            error.to_string().contains("YAML merge"),
            "unexpected error: {}",
            error
        );
    }
}

#[test]
fn rulegen_rejects_duplicate_anchor_rebinding_before_resource_generation() {
    let document = r#"first: &resource
  Type: AWS::S3::Bucket
  Properties: {BucketName: bad-first}
second: &resource
  Type: AWS::S3::Bucket
  Properties: {BucketName: bad-intended}
unrelated: &other
  Type: AWS::EC2::Volume
  Properties: {Encrypted: true}
Resources:
  Resource: *resource
"#;

    let error = super::parse_template(document).unwrap_err();
    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(
        error.to_string(),
        "Parser Error when parsing `duplicate YAML anchor '&resource' at L:3,C:8; first defined at L:0,C:7; Guard requires anchor names to be unique`"
    );
}

#[test]
fn rulegen_propagates_yaml_preflight_errors() {
    let error = super::parse_template("Resources: *missing\n").unwrap_err();
    assert!(matches!(error, Error::ParseError(_)));
    assert_eq!(
        error.to_string(),
        "Parser Error when parsing `YAML alias '*missing' at L:0,C:11 references an unknown or forward anchor`"
    );
}

#[test]
fn test_rulegen_no_properties() {
    let data = String::from(
        r#"
        {
            "Resources": {
                "NewVolume" : {
                    "Type" : "AWS::EC2::Volume",
                },
                "NewVolume2" : {
                    "Type" : "AWS::EC2::Volume",
                }
            }
        }
        "#,
    );

    let mut writer = Writer::default();
    let generated_rules = rulegen::parse_template_and_call_gen(&data, &mut writer);

    assert_eq!(0, generated_rules.len());
}
