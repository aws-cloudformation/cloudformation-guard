use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    convert::TryFrom,
    fmt,
    fmt::Display,
    hash::{Hash, Hasher},
};

use indexmap::map::IndexMap;
use nom::lib::std::fmt::Formatter;

use crate::{
    errors::{Error, InternalError},
    libyaml::{
        error::{YamlPreflightError, YamlProcessingError, YamlResult},
        event::{Event, ScalarStyle},
        loader::Loader,
        parser::Parser,
    },
    parser::Span,
    path_value::Location,
    short_form_to_long, SEQUENCE_VALUE_FUNC_REF, SINGLE_VALUE_FUNC_REF,
};

use serde::{Deserialize, Serialize};

#[derive(Eq, PartialEq, Debug, Clone, Serialize, Deserialize, Hash, Copy)]
pub enum CmpOperator {
    Eq,
    In,
    Gt,
    Lt,
    Le,
    Ge,
    Exists,
    Empty,

    IsString,
    IsList,
    IsMap,
    IsBool,
    IsInt,
    IsFloat,
    IsNull,
}

impl CmpOperator {
    pub fn is_unary(&self) -> bool {
        matches!(
            self,
            CmpOperator::Exists
                | CmpOperator::Empty
                | CmpOperator::IsString
                | CmpOperator::IsBool
                | CmpOperator::IsList
                | CmpOperator::IsInt
                | CmpOperator::IsMap
                | CmpOperator::IsFloat
                | CmpOperator::IsNull
        )
    }
}

impl Display for CmpOperator {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            CmpOperator::Eq => f.write_str("EQUALS")?,
            CmpOperator::In => f.write_str("IN")?,
            CmpOperator::Gt => f.write_str("GREATER THAN")?,
            CmpOperator::Lt => f.write_str("LESS THAN")?,
            CmpOperator::Ge => f.write_str("GREATER THAN EQUALS")?,
            CmpOperator::Le => f.write_str("LESS THAN EQUALS")?,
            CmpOperator::Exists => f.write_str("EXISTS")?,
            CmpOperator::Empty => f.write_str("EMPTY")?,
            CmpOperator::IsString => f.write_str("IS STRING")?,
            CmpOperator::IsBool => f.write_str("IS BOOL")?,
            CmpOperator::IsInt => f.write_str("IS INT")?,
            CmpOperator::IsList => f.write_str("IS LIST")?,
            CmpOperator::IsMap => f.write_str("IS MAP")?,
            CmpOperator::IsNull => f.write_str("IS NULL")?,
            CmpOperator::IsFloat => f.write_str("IS FLOAT")?,
        }
        Ok(())
    }
}

#[derive(PartialEq, Debug, Clone, Serialize, Deserialize)]
pub enum Value {
    Null,
    String(String),
    Regex(String),
    Bool(bool),
    Int(i64),
    Float(f64),
    Char(char),
    List(Vec<Value>),
    Map(indexmap::IndexMap<String, Value>),
    RangeInt(RangeType<i64>),
    RangeFloat(RangeType<f64>),
    RangeChar(RangeType<char>),
}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Value::String(s) | Value::Regex(s) => {
                s.hash(state);
            }

            Value::Char(c) => {
                c.hash(state);
            }
            Value::Int(i) => {
                i.hash(state);
            }
            Value::Null => {
                "NULL".hash(state);
            }
            Value::Float(f) => {
                (*f as u64).hash(state);
            }

            Value::RangeChar(r) => {
                r.lower.hash(state);
                r.upper.hash(state);
                r.inclusive.hash(state);
            }

            Value::RangeInt(r) => {
                r.lower.hash(state);
                r.upper.hash(state);
                r.inclusive.hash(state);
            }

            Value::RangeFloat(r) => {
                (r.lower as u64).hash(state);
                (r.upper as u64).hash(state);
                r.inclusive.hash(state);
            }

            Value::Bool(b) => {
                b.hash(state);
            }

            Value::List(l) => {
                for each in l {
                    each.hash(state);
                }
            }

            Value::Map(map) => {
                for (key, value) in map.iter() {
                    key.hash(state);
                    value.hash(state);
                }
            }
        }
    }
}

impl Display for Value {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Value::String(s) => write!(f, "\"{}\"", s),
            Value::Regex(s) => write!(f, "/{}/", s),
            Value::Int(int) => write!(f, "{}", int),
            Value::Float(float) => write!(f, "{}", float),
            Value::Bool(bool) => write!(f, "{}", bool),
            Value::List(list) => {
                let result: Vec<String> = list.iter().map(|item| format!("{}", item)).collect();
                write!(f, "[{}]", result.join(", "))
            }
            Value::Map(map) => {
                let key_values: Vec<String> = map
                    .into_iter()
                    .map(|(key, value)| format!("\"{}\": {}", key, value))
                    .collect();
                write!(f, "{{{}}}", key_values.join(", "))
            }
            Value::Null => {
                write!(f, "null")
            }
            Value::RangeChar(range) => {
                if (range.inclusive & LOWER_INCLUSIVE) == LOWER_INCLUSIVE {
                    write!(f, "[")?;
                } else {
                    write!(f, "(")?;
                }
                write!(f, "{},{}", range.lower, range.upper)?;

                if (range.inclusive & UPPER_INCLUSIVE) == UPPER_INCLUSIVE {
                    write!(f, "]")
                } else {
                    write!(f, ")")
                }
            }
            Value::RangeFloat(range) => {
                if (range.inclusive & LOWER_INCLUSIVE) == LOWER_INCLUSIVE {
                    write!(f, "[")?;
                } else {
                    write!(f, "(")?;
                }
                write!(f, "{},{}", range.lower, range.upper)?;

                if (range.inclusive & UPPER_INCLUSIVE) == UPPER_INCLUSIVE {
                    write!(f, "]")
                } else {
                    write!(f, ")")
                }
            }
            Value::RangeInt(range) => {
                if (range.inclusive & LOWER_INCLUSIVE) == LOWER_INCLUSIVE {
                    write!(f, "[")?;
                } else {
                    write!(f, "(")?;
                }
                write!(f, "{},{}", range.lower, range.upper)?;

                if (range.inclusive & UPPER_INCLUSIVE) == UPPER_INCLUSIVE {
                    write!(f, "]")
                } else {
                    write!(f, ")")
                }
            }
            Value::Char(c) => {
                write!(f, "\"{}\"", c)
            }
        }
    }
}

//
//    .X > 10
//    .X <= 20
//
//    .X in r(10, 20]
//    .X in r(10, 20)
#[derive(PartialEq, Debug, Clone, Serialize, Deserialize)]
pub struct RangeType<T: PartialOrd> {
    pub upper: T,
    pub lower: T,
    pub inclusive: u8,
}

pub const LOWER_INCLUSIVE: u8 = 0x01;
pub const UPPER_INCLUSIVE: u8 = 0x01 << 1;

pub(crate) trait WithinRange<RHS: PartialOrd = Self> {
    fn is_within(&self, range: &RangeType<RHS>) -> bool;
}

impl WithinRange for i64 {
    fn is_within(&self, range: &RangeType<i64>) -> bool {
        is_within(range, self)
    }
}

impl WithinRange for f64 {
    fn is_within(&self, range: &RangeType<f64>) -> bool {
        is_within(range, self)
    }
}

impl WithinRange for char {
    fn is_within(&self, range: &RangeType<char>) -> bool {
        is_within(range, self)
    }
}

//impl WithinRange for

fn is_within<T: PartialOrd>(range: &RangeType<T>, other: &T) -> bool {
    let lower = if (range.inclusive & LOWER_INCLUSIVE) > 0 {
        range.lower.le(other)
    } else {
        range.lower.lt(other)
    };
    let upper = if (range.inclusive & UPPER_INCLUSIVE) > 0 {
        range.upper.ge(other)
    } else {
        range.upper.gt(other)
    };
    lower && upper
}

impl<'a> TryFrom<&'a serde_yaml::Value> for Value {
    type Error = Error;

    fn try_from(value: &'a serde_yaml::Value) -> Result<Self, Self::Error> {
        match value {
            serde_yaml::Value::String(s) => Ok(Value::String(s.to_owned())),
            serde_yaml::Value::Number(num) => {
                if num.is_i64() {
                    Ok(Value::Int(num.as_i64().unwrap()))
                } else if num.is_u64() {
                    //
                    // Yes we are losing precision here. TODO fix this
                    //
                    Ok(Value::Int(num.as_u64().unwrap() as i64))
                } else {
                    Ok(Value::Float(num.as_f64().unwrap()))
                }
            }
            serde_yaml::Value::Bool(b) => Ok(Value::Bool(*b)),
            serde_yaml::Value::Sequence(sequence) => Ok(Value::List(sequence.iter().try_fold(
                vec![],
                |mut res, val| -> Result<Vec<Self>, Self::Error> {
                    res.push(Value::try_from(val)?);
                    Ok(res)
                },
            )?)),
            serde_yaml::Value::Mapping(mapping) => Ok(Value::Map(mapping.iter().try_fold(
                IndexMap::with_capacity(mapping.len()),
                |mut res, (key, val)| -> Result<IndexMap<String, Self>, Self::Error> {
                    match key {
                        serde_yaml::Value::String(key) => {
                            res.insert(key.to_string(), Value::try_from(val)?);
                        }
                        _ => {
                            // NOTE: can't provide a location for our error here since serde_yaml
                            // doesn't provide that for us
                            return Err(Error::InternalError(InternalError::InvalidKeyType(
                                String::default(),
                            )));
                        }
                    }
                    Ok(res)
                },
            )?)),
            serde_yaml::Value::Tagged(tag) => {
                let prefix = tag.tag.to_string();
                let value = tag.value.clone();

                match prefix.matches('!').count() {
                    1 => {
                        let stripped_prefix = prefix.strip_prefix('!').unwrap();
                        Ok(handle_tagged_value(value, stripped_prefix)?)
                    }
                    _ => Ok(Value::try_from(value)?),
                }
            }
            serde_yaml::Value::Null => Ok(Value::Null),
        }
    }
}

impl<'a> TryFrom<&'a serde_json::Value> for Value {
    type Error = Error;

    fn try_from(value: &'a serde_json::Value) -> Result<Self, Self::Error> {
        match value {
            serde_json::Value::String(s) => Ok(Value::String(s.to_owned())),
            serde_json::Value::Number(num) => {
                if num.is_i64() {
                    Ok(Value::Int(num.as_i64().unwrap()))
                } else if num.is_u64() {
                    //
                    // Yes we are losing precision here. TODO fix this
                    //
                    Ok(Value::Int(num.as_u64().unwrap() as i64))
                } else {
                    Ok(Value::Float(num.as_f64().unwrap()))
                }
            }
            serde_json::Value::Bool(b) => Ok(Value::Bool(*b)),
            serde_json::Value::Null => Ok(Value::Null),
            serde_json::Value::Array(v) => {
                let mut result: Vec<Value> = Vec::with_capacity(v.len());
                for each in v {
                    result.push(Value::try_from(each)?)
                }
                Ok(Value::List(result))
            }
            serde_json::Value::Object(map) => {
                let mut result = IndexMap::with_capacity(map.len());
                for (key, value) in map.iter() {
                    result.insert(key.to_owned(), Value::try_from(value)?);
                }
                Ok(Value::Map(result))
            }
        }
    }
}

impl TryFrom<serde_json::Value> for Value {
    type Error = Error;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        Value::try_from(&value)
    }
}

impl TryFrom<serde_yaml::Value> for Value {
    type Error = Error;

    fn try_from(value: serde_yaml::Value) -> Result<Self, Self::Error> {
        Value::try_from(&value)
    }
}

impl<'a> TryFrom<&'a str> for Value {
    type Error = Error;

    fn try_from(value: &'a str) -> Result<Self, Self::Error> {
        Ok(super::parser::parse_value(Span::new_extra(value, ""))?.1)
    }
}

#[derive(PartialEq, Debug, Clone)]
#[allow(dead_code)]
pub enum MarkedValue {
    Null(Location),
    BadValue(String, Location),
    String(String, Location),
    Regex(String, Location),
    Bool(bool, Location),
    Int(i64, Location),
    Float(f64, Location),
    Char(char, Location),
    List(Vec<MarkedValue>, Location),
    Map(
        indexmap::IndexMap<(String, Location), MarkedValue>,
        Location,
    ),
    RangeInt(RangeType<i64>, Location),
    RangeFloat(RangeType<f64>, Location),
    RangeChar(RangeType<char>, Location),
}

impl MarkedValue {
    pub(crate) fn location(&self) -> &Location {
        match self {
            Self::Null(loc)
            | Self::BadValue(_, loc)
            | Self::String(_, loc)
            | Self::Regex(_, loc)
            | Self::Bool(_, loc)
            | Self::Int(_, loc)
            | Self::Float(_, loc)
            | Self::Char(_, loc)
            | Self::List(_, loc)
            | Self::Map(_, loc)
            | Self::RangeInt(_, loc)
            | Self::RangeFloat(_, loc)
            | Self::RangeChar(_, loc) => loc,
        }
    }
}

fn map_yaml_result<T, Preflight, Other>(
    result: YamlResult<T>,
    on_preflight: Preflight,
    on_other: Other,
) -> crate::Result<T>
where
    Preflight: FnOnce(String) -> Error,
    Other: FnOnce(Error) -> Error,
{
    match result {
        Ok(value) => Ok(value),
        Err(YamlProcessingError::Preflight(error)) => Err(on_preflight(error.to_string())),
        Err(YamlProcessingError::Public(error)) => Err(on_other(error)),
    }
}

fn read_from_internal(from_reader: &str) -> YamlResult<MarkedValue> {
    let mut loader = Loader::new();
    loader.load(from_reader.to_string())
}

fn normalize_read_error(error: Error) -> Error {
    match error {
        Error::InternalError(..) => error,
        _ => Error::ParseError(error.to_string()),
    }
}

pub fn read_from(from_reader: &str) -> crate::Result<MarkedValue> {
    map_yaml_result(
        read_from_internal(from_reader),
        Error::ParseError,
        normalize_read_error,
    )
}

#[doc(hidden)]
pub fn read_from_with_error_handlers<Preflight, Other>(
    from_reader: &str,
    on_preflight: Preflight,
    on_other: Other,
) -> crate::Result<MarkedValue>
where
    Preflight: FnOnce(String) -> Error,
    Other: FnOnce(Error) -> Error,
{
    map_yaml_result(read_from_internal(from_reader), on_preflight, on_other)
}

const YAML_MERGE_MARKER_PREFIX: &str = "__CFN_GUARD_YAML_MERGE_";
const MAX_YAML_MERGE_MARKER_LENGTH: usize = 64;

struct YamlScanResult {
    boolean_replacements: Vec<(usize, usize, String)>,
    merge_replacements: Vec<(usize, usize, String)>,
    merge_marker: Option<String>,
}

struct MergeReplacementRange {
    start: usize,
    end: usize,
    scalar_style: Option<ScalarStyle>,
}

enum YamlScanContainer {
    Mapping { has_merge_key: bool },
    Sequence,
}

fn parse_yaml_internal(input: &str) -> YamlResult<serde_yaml::Value> {
    let scan = match scan_yaml(input) {
        Ok(scan) => scan,
        Err(error @ YamlProcessingError::Preflight(_)) => return Err(error),
        Err(YamlProcessingError::Public(_)) => return Ok(serde_yaml::from_str(input)?),
    };
    let prepared = apply_yaml_replacements(
        input,
        scan.boolean_replacements
            .into_iter()
            .chain(scan.merge_replacements),
    );
    let mut value = serde_yaml::from_str::<serde_yaml::Value>(&prepared)?;
    if let Some(marker) = &scan.merge_marker {
        apply_yaml_merges(&mut value, marker)?;
    }
    Ok(value)
}

pub fn parse_yaml(input: &str) -> crate::Result<serde_yaml::Value> {
    map_yaml_result(parse_yaml_internal(input), Error::ParseError, |error| error)
}

fn parse_yaml_with_original_scalars_internal(
    input: &str,
) -> YamlResult<(Option<serde_yaml::Value>, serde_yaml::Value)> {
    let scan = match scan_yaml(input) {
        Ok(scan) => scan,
        Err(error @ YamlProcessingError::Preflight(_)) => return Err(error),
        Err(YamlProcessingError::Public(_)) => {
            let original = serde_yaml::from_str(input)?;
            let normalized = serde_yaml::from_str(input)?;
            return Ok((Some(original), normalized));
        }
    };
    let original = apply_yaml_replacements(input, scan.merge_replacements.iter().cloned());
    let normalized = apply_yaml_replacements(
        input,
        scan.boolean_replacements
            .into_iter()
            .chain(scan.merge_replacements),
    );
    let mut original_value = serde_yaml::from_str::<serde_yaml::Value>(&original).ok();
    let mut normalized_value = serde_yaml::from_str::<serde_yaml::Value>(&normalized)?;
    if let Some(marker) = &scan.merge_marker {
        if let Some(value) = &mut original_value {
            apply_yaml_merges(value, marker)?;
        }
        apply_yaml_merges(&mut normalized_value, marker)?;
    }
    Ok((original_value, normalized_value))
}

pub fn parse_yaml_with_original_scalars(
    input: &str,
) -> crate::Result<(Option<serde_yaml::Value>, serde_yaml::Value)> {
    map_yaml_result(
        parse_yaml_with_original_scalars_internal(input),
        Error::ParseError,
        |error| error,
    )
}

#[doc(hidden)]
pub fn parse_yaml_with_original_scalars_with_error_handlers<Preflight, Other>(
    input: &str,
    on_preflight: Preflight,
    on_other: Other,
) -> crate::Result<(Option<serde_yaml::Value>, serde_yaml::Value)>
where
    Preflight: FnOnce(String) -> Error,
    Other: FnOnce(Error) -> Error,
{
    map_yaml_result(
        parse_yaml_with_original_scalars_internal(input),
        on_preflight,
        on_other,
    )
}

pub(crate) fn parse_yaml_boolean(value: &str) -> Option<bool> {
    match value {
        "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" | "y" | "Y" => {
            Some(true)
        }
        "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" | "n" | "N" => {
            Some(false)
        }
        _ => None,
    }
}

pub(crate) fn is_yaml_1_1_only_boolean(value: &str) -> bool {
    parse_yaml_boolean(value).is_some()
        && !matches!(
            value,
            "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
        )
}

pub fn normalize_yaml_booleans(input: &str) -> crate::Result<Cow<'_, str>> {
    map_yaml_result(
        scan_yaml(input).map(|scan| apply_yaml_replacements(input, scan.boolean_replacements)),
        Error::ParseError,
        |error| error,
    )
}

fn scan_yaml(input: &str) -> YamlResult<YamlScanResult> {
    let mut parser = Parser::new(Cow::Borrowed(input.as_bytes()));
    let mut resource_limits = crate::libyaml::resource_limits::ResourceLimitTracker::new();
    let mut boolean_anchors: HashMap<Vec<u8>, String> = HashMap::new();
    let mut merge_anchors: HashMap<Vec<u8>, ()> = HashMap::new();
    let mut containers = Vec::new();
    let mut boolean_replacements = Vec::new();
    let mut merge_ranges = Vec::new();
    let mut marker_candidates = HashSet::new();

    loop {
        let (event, location) = parser.next()?;
        let position = resource_limits.observe(&event, location)?;
        match event {
            Event::StreamStart => {}
            Event::StreamEnd => break,
            Event::DocumentStart => {
                boolean_anchors.clear();
                merge_anchors.clear();
                containers.clear();
            }
            Event::DocumentEnd => {}
            Event::MappingEnd | Event::SequenceEnd => {
                containers.pop();
            }
            Event::MappingStart(mapping) => {
                if let Some(anchor) = mapping.anchor {
                    boolean_anchors.remove(anchor.as_bytes());
                    merge_anchors.remove(anchor.as_bytes());
                }
                containers.push(YamlScanContainer::Mapping {
                    has_merge_key: false,
                });
            }
            Event::SequenceStart(sequence) => {
                if let Some(anchor) = sequence.anchor {
                    boolean_anchors.remove(anchor.as_bytes());
                    merge_anchors.remove(anchor.as_bytes());
                }
                containers.push(YamlScanContainer::Sequence);
            }
            Event::Alias(anchor, start, end) => {
                if position.is_mapping_key {
                    if let Some(value) = boolean_anchors.get(anchor.as_bytes()) {
                        boolean_replacements.push((start, end, serde_json::to_string(value)?));
                    }
                    if merge_anchors.contains_key(anchor.as_bytes()) {
                        record_merge_key(&mut containers, location)?;
                        merge_ranges.push(MergeReplacementRange {
                            start,
                            end,
                            scalar_style: None,
                        });
                    }
                }
            }
            Event::Scalar(scalar) => {
                if scalar.value.len() <= MAX_YAML_MERGE_MARKER_LENGTH
                    && scalar
                        .value
                        .starts_with(YAML_MERGE_MARKER_PREFIX.as_bytes())
                {
                    marker_candidates.insert(scalar.value.to_vec());
                }
                let is_merge_key = crate::libyaml::resource_limits::is_merge_key_scalar(&scalar);
                if let Some(anchor) = &scalar.anchor {
                    boolean_anchors.remove(anchor.as_bytes());
                    merge_anchors.remove(anchor.as_bytes());
                    if is_merge_key {
                        merge_anchors.insert(anchor.as_bytes().to_vec(), ());
                    }
                }
                if position.is_mapping_key && is_merge_key {
                    record_merge_key(&mut containers, location)?;
                    if let Some((start, end)) = scalar_value_range(input, &scalar) {
                        merge_ranges.push(MergeReplacementRange {
                            start,
                            end,
                            scalar_style: Some(scalar.style),
                        });
                    }
                }
                if position.is_mapping_key || scalar.style != ScalarStyle::Plain {
                    continue;
                }

                let value = std::str::from_utf8(&scalar.value)
                    .map_err(|error| Error::ParseError(error.to_string()))?;
                let is_explicit_boolean = scalar
                    .tag
                    .as_ref()
                    .is_some_and(|tag| tag == "tag:yaml.org,2002:bool");
                if scalar.tag.is_some() && !is_explicit_boolean {
                    continue;
                }

                let Some(boolean) = parse_yaml_boolean(value) else {
                    continue;
                };
                if scalar.tag.is_none() && is_yaml_1_1_only_boolean(value) {
                    if let Some(anchor) = &scalar.anchor {
                        boolean_anchors.insert(anchor.as_bytes().to_vec(), value.to_string());
                    }
                }

                if let Some((start, end)) = scalar_value_range(input, &scalar) {
                    boolean_replacements.push((start, end, boolean.to_string()));
                }
            }
        }
    }

    let merge_marker = (!merge_ranges.is_empty()).then(|| select_merge_marker(&marker_candidates));
    let merge_replacements = match &merge_marker {
        Some(marker) => merge_ranges
            .into_iter()
            .map(|range| {
                Ok((
                    range.start,
                    range.end,
                    merge_marker_replacement(marker, range.scalar_style)?,
                ))
            })
            .collect::<YamlResult<Vec<_>>>()?,
        None => Vec::new(),
    };

    Ok(YamlScanResult {
        boolean_replacements,
        merge_replacements,
        merge_marker,
    })
}

fn record_merge_key(containers: &mut [YamlScanContainer], location: Location) -> YamlResult<()> {
    let Some(YamlScanContainer::Mapping { has_merge_key }) = containers.last_mut() else {
        return Ok(());
    };
    if *has_merge_key {
        return Err(YamlPreflightError::DuplicateMergeKey {
            line: location.line,
            column: location.col,
        }
        .into());
    }
    *has_merge_key = true;
    Ok(())
}

fn merge_marker_replacement(marker: &str, scalar_style: Option<ScalarStyle>) -> YamlResult<String> {
    match scalar_style {
        Some(
            ScalarStyle::SingleQuoted
            | ScalarStyle::DoubleQuoted
            | ScalarStyle::Literal
            | ScalarStyle::Folded,
        ) => Ok(marker.to_string()),
        None | Some(ScalarStyle::Plain) => Ok(serde_json::to_string(marker)?),
    }
}

fn select_merge_marker(candidates: &HashSet<Vec<u8>>) -> String {
    for nonce in 0usize.. {
        let marker = format!("{YAML_MERGE_MARKER_PREFIX}{nonce}__");
        if !candidates.contains(marker.as_bytes()) {
            return marker;
        }
    }
    unreachable!()
}

fn scalar_value_range(
    input: &str,
    scalar: &crate::libyaml::event::Scalar<'_>,
) -> Option<(usize, usize)> {
    let representation = input.as_bytes().get(scalar.start..scalar.end)?;
    let payload = match scalar.style {
        ScalarStyle::SingleQuoted => quoted_scalar_payload(representation, b'\''),
        ScalarStyle::DoubleQuoted => quoted_scalar_payload(representation, b'"'),
        ScalarStyle::Plain | ScalarStyle::Literal | ScalarStyle::Folded => representation
            .windows(scalar.value.len())
            .rposition(|window| window == scalar.value.as_ref())
            .map(|start| (start, start + scalar.value.len())),
    }?;
    Some((scalar.start + payload.0, scalar.start + payload.1))
}

fn quoted_scalar_payload(representation: &[u8], quote: u8) -> Option<(usize, usize)> {
    let start = representation.iter().position(|byte| *byte == quote)? + 1;
    let end = representation.iter().rposition(|byte| *byte == quote)?;
    (start <= end).then_some((start, end))
}

fn apply_yaml_replacements(
    input: &str,
    replacements: impl IntoIterator<Item = (usize, usize, String)>,
) -> Cow<'_, str> {
    let mut replacements = replacements.into_iter().collect::<Vec<_>>();
    if replacements.is_empty() {
        return Cow::Borrowed(input);
    }
    replacements.sort_unstable_by_key(|(start, _, _)| *start);

    let mut prepared = String::with_capacity(input.len());
    let mut copied_until = 0;
    for (start, end, replacement) in replacements {
        prepared.push_str(&input[copied_until..start]);
        prepared.push_str(&replacement);
        copied_until = end;
    }
    prepared.push_str(&input[copied_until..]);
    Cow::Owned(prepared)
}

fn apply_yaml_merges(value: &mut serde_yaml::Value, marker: &str) -> YamlResult<()> {
    match value {
        serde_yaml::Value::Sequence(values) => {
            for value in values {
                apply_yaml_merges(value, marker)?;
            }
        }
        serde_yaml::Value::Mapping(mapping) => {
            for value in mapping.values_mut() {
                apply_yaml_merges(value, marker)?;
            }
            let merge_key = serde_yaml::Value::String(marker.to_string());
            if let Some(merge_value) = mapping.remove(&merge_key) {
                merge_serde_value(mapping, merge_value)?;
            }
        }
        serde_yaml::Value::Tagged(tagged) => apply_yaml_merges(&mut tagged.value, marker)?,
        _ => {}
    }
    Ok(())
}

fn merge_serde_value(
    target: &mut serde_yaml::Mapping,
    merge_value: serde_yaml::Value,
) -> YamlResult<()> {
    match merge_value {
        serde_yaml::Value::Mapping(source) => {
            for (key, value) in source {
                target.entry(key).or_insert(value);
            }
            Ok(())
        }
        serde_yaml::Value::Sequence(sources) => {
            for source in sources {
                match source {
                    serde_yaml::Value::Mapping(source) => {
                        for (key, value) in source {
                            target.entry(key).or_insert(value);
                        }
                    }
                    serde_yaml::Value::Sequence(_) => {
                        return Err(
                            YamlPreflightError::InvalidMergeSequence { line: 0, column: 0 }.into(),
                        )
                    }
                    _ => {
                        return Err(
                            YamlPreflightError::InvalidMergeSequence { line: 0, column: 0 }.into(),
                        )
                    }
                }
            }
            Ok(())
        }
        _ => Err(YamlPreflightError::InvalidMergeValue { line: 0, column: 0 }.into()),
    }
}

#[cfg(test)]
pub(super) fn make_linked_hashmap<'a, I>(values: I) -> IndexMap<String, Value>
where
    I: IntoIterator<Item = (&'a str, Value)>,
{
    values.into_iter().map(|(s, v)| (s.to_owned(), v)).collect()
}

fn handle_tagged_value(val: serde_yaml::Value, fn_ref: &str) -> crate::Result<Value> {
    if SINGLE_VALUE_FUNC_REF.contains(fn_ref) || SEQUENCE_VALUE_FUNC_REF.contains(fn_ref) {
        let mut map = indexmap::IndexMap::new();
        let fn_ref = short_form_to_long(fn_ref);
        map.insert(fn_ref.to_string(), Value::try_from(val)?);

        return Ok(Value::Map(map));
    }

    Value::try_from(val)
}

#[cfg(test)]
#[path = "values_tests.rs"]
mod values_tests;
