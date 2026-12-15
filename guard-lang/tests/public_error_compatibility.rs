use cloudformation_guard_lang::Error;

fn classify(error: &Error) -> &'static str {
    match error {
        Error::JsonError(_) => "json",
        Error::YamlError(_) => "yaml",
        Error::FormatError(_) => "format",
        Error::IoError(_) => "io",
        Error::ParseError(_) => "parse",
        Error::RegexError(_) => "regex",
        Error::MissingProperty(_) => "missing-property",
        Error::MissingValue(_) => "missing-value",
        Error::RetrievalError(_) => "retrieval",
        Error::MissingVariable(_) => "missing-variable",
        Error::MultipleValues(_) => "multiple-values",
        Error::IncompatibleRetrievalError(_) => "incompatible-retrieval",
        Error::IncompatibleError(_) => "incompatible",
        Error::NotComparable(_) => "not-comparable",
        Error::ConversionError(_) => "conversion",
        Error::FileNotFoundError(_) => "file-not-found",
        Error::Errors(_) => "errors",
        Error::IllegalArguments(_) => "illegal-arguments",
        #[cfg(feature = "junit")]
        Error::XMLError(_) => "xml",
        Error::InternalError(_) => "internal",
    }
}

#[test]
fn base_error_variants_remain_exhaustively_matchable() {
    assert_eq!(
        "parse",
        classify(&Error::ParseError("diagnostic".to_string()))
    );
}
