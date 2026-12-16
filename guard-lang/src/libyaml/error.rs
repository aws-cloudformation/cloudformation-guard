use std::fmt::{Display, Formatter};

use thiserror::Error;

use crate::errors::Error as PublicError;

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum YamlPreflightErrorKind {
    UnknownAlias,
    UnfinishedAlias,
    AliasDepthExceeded,
    MaterializedNodesExceeded,
    MaterializedBytesExceeded,
    DuplicateAnchor,
    DuplicateMergeKey,
    InvalidMergeOperand,
}

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub(crate) enum YamlPreflightError {
    #[error(
        "YAML alias '*{alias}' at L:{line},C:{column} references an unknown or forward anchor"
    )]
    UnknownAlias {
        alias: String,
        line: usize,
        column: usize,
    },
    #[error(
        "YAML alias '*{alias}' at L:{line},C:{column} references an unfinished or cyclic anchor"
    )]
    UnfinishedAlias {
        alias: String,
        line: usize,
        column: usize,
    },
    #[error("YAML alias dereference depth {depth} exceeds limit {limit} at L:{line},C:{column}")]
    AliasDepthExceeded {
        depth: usize,
        limit: usize,
        line: usize,
        column: usize,
    },
    #[error("YAML materialized node count {count} exceeds limit {limit} at L:{line},C:{column}")]
    MaterializedNodesExceeded {
        count: usize,
        limit: usize,
        line: usize,
        column: usize,
    },
    #[error("YAML materialized byte count {count} exceeds limit {limit} at L:{line},C:{column}")]
    MaterializedBytesExceeded {
        count: usize,
        limit: usize,
        line: usize,
        column: usize,
    },
    #[error(
        "duplicate YAML anchor '&{anchor}' at L:{line},C:{column}; first defined at L:{first_line},C:{first_column}; Guard requires anchor names to be unique"
    )]
    DuplicateAnchor {
        anchor: String,
        first_line: usize,
        first_column: usize,
        line: usize,
        column: usize,
    },
    #[error("duplicate YAML merge key at L:{line},C:{column}")]
    DuplicateMergeKey { line: usize, column: usize },
    #[error("YAML merge value at L:{line},C:{column} must be a mapping or a sequence of mappings")]
    InvalidMergeValue { line: usize, column: usize },
    #[error("YAML merge sequence at L:{line},C:{column} must contain only mappings")]
    InvalidMergeSequence { line: usize, column: usize },
}

#[cfg(test)]
impl YamlPreflightError {
    pub(crate) fn kind(&self) -> YamlPreflightErrorKind {
        match self {
            Self::UnknownAlias { .. } => YamlPreflightErrorKind::UnknownAlias,
            Self::UnfinishedAlias { .. } => YamlPreflightErrorKind::UnfinishedAlias,
            Self::AliasDepthExceeded { .. } => YamlPreflightErrorKind::AliasDepthExceeded,
            Self::MaterializedNodesExceeded { .. } => {
                YamlPreflightErrorKind::MaterializedNodesExceeded
            }
            Self::MaterializedBytesExceeded { .. } => {
                YamlPreflightErrorKind::MaterializedBytesExceeded
            }
            Self::DuplicateAnchor { .. } => YamlPreflightErrorKind::DuplicateAnchor,
            Self::DuplicateMergeKey { .. } => YamlPreflightErrorKind::DuplicateMergeKey,
            Self::InvalidMergeValue { .. } | Self::InvalidMergeSequence { .. } => {
                YamlPreflightErrorKind::InvalidMergeOperand
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum YamlProcessingError {
    Public(PublicError),
    Preflight(YamlPreflightError),
}

pub(crate) type YamlResult<T> = std::result::Result<T, YamlProcessingError>;

impl YamlProcessingError {
    pub(crate) fn into_public(self) -> PublicError {
        match self {
            Self::Public(error) => error,
            Self::Preflight(error) => PublicError::ParseError(error.to_string()),
        }
    }
}

impl Display for YamlProcessingError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Public(error) => Display::fmt(error, formatter),
            Self::Preflight(error) => {
                write!(formatter, "Parser Error when parsing `{error}`")
            }
        }
    }
}

impl std::error::Error for YamlProcessingError {}

impl From<PublicError> for YamlProcessingError {
    fn from(error: PublicError) -> Self {
        Self::Public(error)
    }
}

impl From<YamlPreflightError> for YamlProcessingError {
    fn from(error: YamlPreflightError) -> Self {
        Self::Preflight(error)
    }
}

impl From<serde_json::Error> for YamlProcessingError {
    fn from(error: serde_json::Error) -> Self {
        Self::Public(error.into())
    }
}

impl From<serde_yaml::Error> for YamlProcessingError {
    fn from(error: serde_yaml::Error) -> Self {
        Self::Public(error.into())
    }
}

impl From<YamlProcessingError> for PublicError {
    fn from(error: YamlProcessingError) -> Self {
        error.into_public()
    }
}
