#[cfg(test)]
mod tests {
    use cfn_guard_lambda::main::{call_cfn_guard, CustomEvent, CustomOutput};
    use lambda_runtime::LambdaEvent;

    const NON_COMPLIANT_DATA: &str = "{\"Resources\":{\"NewVolume\":{\"Type\":\"AWS::EC2::Volume\",\"Properties\":{\"Size\":500,\"Encrypted\":false,\"AvailabilityZone\":\"us-west-2b\"}},\"NewVolume2\":{\"Type\":\"AWS::EC2::Volume\",\"Properties\":{\"Size\":50,\"Encrypted\":true,\"AvailabilityZone\":\"us-west-2c\"}}}}";
    const RULE: &str = "let ec2_volumes = Resources.*[ Type == /EC2::Volume/ ]\nrule EC2_ENCRYPTION_BY_DEFAULT when %ec2_volumes !empty {\n    %ec2_volumes.Properties.Encrypted == true \n      <<\n            Violation: All EBS Volumes should be encrypted \n            Fix: Set Encrypted property to true\n       >>\n}";
    const FAILURE_MESSAGE: &str = "Failed to handle event";

    fn create_lambda_event(event: CustomEvent) -> LambdaEvent<CustomEvent> {
        LambdaEvent::new(event, lambda_runtime::Context::default())
    }

    #[tokio::test]
    async fn test_guard_lambda_handler_non_verbose() {
        let request = CustomEvent {
            data: NON_COMPLIANT_DATA.parse().unwrap(),
            rules: vec![RULE.parse().unwrap()],
            verbose: false,
        };
        println!("Request:\n{}", request);

        let response: CustomOutput = call_cfn_guard(create_lambda_event(request))
            .await
            .expect(FAILURE_MESSAGE);
        println!("Response:\n{}", response);
    }

    #[tokio::test]
    async fn test_guard_lambda_handler_verbose() {
        let request = CustomEvent {
            data: NON_COMPLIANT_DATA.parse().unwrap(),
            rules: vec![RULE.parse().unwrap()],
            verbose: true,
        };
        println!("Request:\n{}", request);

        let response: CustomOutput = call_cfn_guard(create_lambda_event(request))
            .await
            .expect(FAILURE_MESSAGE);
        println!("Response:\n{}", response);
    }

    #[tokio::test]
    async fn lambda_handler_applies_yaml_aliases_and_merge_keys() {
        let request = CustomEvent {
            data: "defaults: &defaults {enabled: true, mode: inherited}\nresource: {mode: explicit, <<: *defaults}\n".to_string(),
            rules: vec![
                "rule check { resource.enabled == true resource.mode == 'explicit' }\n"
                    .to_string(),
            ],
            verbose: true,
        };

        let response = call_cfn_guard(create_lambda_event(request))
            .await
            .expect(FAILURE_MESSAGE);
        assert_eq!(
            response.message[0]["container"]["FileCheck"]["status"],
            "PASS"
        );
    }

    #[tokio::test]
    async fn lambda_handler_rejects_duplicate_anchors() {
        let request = CustomEvent {
            data: "first: &value one\nsecond: &value two\nresult: *value\n".to_string(),
            rules: vec!["rule check { this exists }\n".to_string()],
            verbose: false,
        };

        let error = match call_cfn_guard(create_lambda_event(request)).await {
            Err(error) => error,
            Ok(_) => panic!("duplicate anchors must fail before validation"),
        };
        assert_eq!(
            error.to_string(),
            "Parser Error when parsing `duplicate YAML anchor '&value' at L:1,C:8; first defined at L:0,C:7; Guard requires anchor names to be unique`"
        );
    }

    #[tokio::test]
    async fn lambda_handler_propagates_yaml_preflight_errors() {
        let request = CustomEvent {
            data: "value: *missing\n".to_string(),
            rules: vec!["rule check { this exists }\n".to_string()],
            verbose: false,
        };

        let error = match call_cfn_guard(create_lambda_event(request)).await {
            Err(error) => error,
            Ok(_) => panic!("unknown aliases must fail before validation"),
        };
        assert_eq!(
            error.to_string(),
            "Parser Error when parsing `YAML alias '*missing' at L:0,C:7 references an unknown or forward anchor`"
        );
    }
}
