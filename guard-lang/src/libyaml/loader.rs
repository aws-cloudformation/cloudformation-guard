use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use crate::{
    errors::{Error, InternalError::InvalidKeyType},
    libyaml::{
        error::{YamlPreflightError, YamlProcessingError, YamlResult},
        event::{Anchor, Event, MappingStart, Scalar, ScalarStyle, SequenceStart},
        parser::Parser,
        resource_limits::{is_merge_key_scalar, ResourceLimitTracker},
    },
    path_value::Location,
    short_form_to_long,
    values::{is_yaml_1_1_only_boolean, parse_yaml_boolean, MarkedValue},
    SEQUENCE_VALUE_FUNC_REF, SINGLE_VALUE_FUNC_REF,
};

const TYPE_REF_PREFIX: &str = "tag:yaml.org,2002:";
const YAML_MAP_TAG: &str = "tag:yaml.org,2002:map";
const YAML_SEQUENCE_TAG: &str = "tag:yaml.org,2002:seq";

#[derive(Clone, Copy)]
enum MergeNodeKind {
    Scalar,
    Sequence { tagged: bool },
    Mapping { tagged: bool },
}

struct StackValue {
    value: MarkedValue,
    is_merge_key: bool,
    alias_key_override: Option<String>,
    merge_kind: MergeNodeKind,
    sequence_element_kinds: Vec<MergeNodeKind>,
}

struct AnchorValue {
    value: StackValue,
}

enum AnchorBinding {
    Pending { generation: u64 },
    Ready(AnchorValue),
}

enum ContainerKind {
    Sequence,
    Mapping,
}

struct ContainerFrame {
    stack_index: usize,
    kind: ContainerKind,
    anchor: Option<(Vec<u8>, u64)>,
}

#[derive(Default)]
pub struct Loader {
    stack: Vec<StackValue>,
    containers: Vec<ContainerFrame>,
    func_support_index: Vec<(usize, (String, Location))>,
    anchors: HashMap<Vec<u8>, AnchorBinding>,
    next_anchor_generation: u64,
    resource_limits: ResourceLimitTracker,
}

impl Loader {
    pub(crate) fn new() -> Loader {
        Loader::default()
    }

    pub(crate) fn load(&mut self, content: String) -> YamlResult<MarkedValue> {
        self.reset();
        let mut parser = Parser::new(Cow::Borrowed(content.as_bytes()));

        loop {
            let (event, location) = parser.next()?;
            self.resource_limits.observe(&event, location)?;
            match event {
                Event::StreamStart | Event::DocumentStart => {}
                Event::StreamEnd => {
                    return Err(Error::ParseError(
                        "Unable to parse an empty YAML document".to_string(),
                    )
                    .into())
                }
                Event::DocumentEnd => {
                    if !self.containers.is_empty() || self.stack.len() != 1 {
                        return Err(Error::ParseError(
                            "YAML document ended before its value was complete".to_string(),
                        )
                        .into());
                    }
                    return Ok(self.stack.pop().unwrap().value);
                }
                Event::MappingStart(mapping) => self.handle_mapping_start(mapping, location),
                Event::MappingEnd => self.handle_mapping_end()?,
                Event::SequenceStart(sequence) => self.handle_sequence_start(sequence, location),
                Event::SequenceEnd => self.handle_sequence_end()?,
                Event::Scalar(scalar) => self.handle_scalar_event(scalar, location)?,
                Event::Alias(anchor, ..) => self.handle_alias(anchor, location)?,
            }
        }
    }

    fn reset(&mut self) {
        self.stack.clear();
        self.containers.clear();
        self.func_support_index.clear();
        self.anchors.clear();
        self.next_anchor_generation = 0;
        self.resource_limits = ResourceLimitTracker::new();
    }

    fn expects_mapping_key(&self) -> bool {
        self.containers.last().is_some_and(|frame| {
            matches!(frame.kind, ContainerKind::Mapping)
                && (self.stack.len() - frame.stack_index - 1) % 2 == 0
        })
    }

    fn handle_scalar_event(&mut self, event: Scalar<'_>, location: Location) -> YamlResult<()> {
        let is_mapping_key = self.expects_mapping_key();
        let is_merge_key = is_merge_key_scalar(&event);
        let Scalar {
            anchor,
            tag,
            value,
            style,
            ..
        } = event;
        let val = std::str::from_utf8(&value).unwrap_or_default().to_string();
        let alias_key_override = (!is_mapping_key
            && tag.is_none()
            && style == ScalarStyle::Plain
            && is_yaml_1_1_only_boolean(&val))
        .then(|| val.clone());

        let path_value = if is_mapping_key && tag.is_none() && is_yaml_1_1_only_boolean(&val) {
            MarkedValue::String(val, location)
        } else if let Some(tag) = tag {
            let handle = tag.get_handle();
            let suffix = tag.get_suffix(handle.len());

            if handle == "!" {
                handle_single_value_func_ref(val.clone(), location, suffix.as_ref())
                    .unwrap_or(MarkedValue::String(val, location))
            } else if suffix.starts_with(TYPE_REF_PREFIX) {
                handle_type_ref(val, location, suffix.as_ref())
            } else {
                MarkedValue::String(val, location)
            }
        } else if style != ScalarStyle::Plain {
            MarkedValue::String(val, location)
        } else {
            match val.parse::<i64>() {
                Ok(integer) => MarkedValue::Int(integer, location),
                Err(_) => match val.parse::<f64>() {
                    // Rust also parses bare `nan` and `inf`, which YAML does not resolve as
                    // floats. More importantly, NaN would violate MarkedValue's Eq and hashing
                    // assumptions because it is not equal to itself.
                    Ok(float) if float.is_finite() => MarkedValue::Float(float, location),
                    _ => match parse_yaml_boolean(&val) {
                        Some(boolean) => MarkedValue::Bool(boolean, location),
                        None => match val.to_lowercase().as_str() {
                            "~" | "null" => MarkedValue::Null(location),
                            _ => MarkedValue::String(val, location),
                        },
                    },
                },
            }
        };

        self.stack.push(StackValue {
            value: path_value,
            is_merge_key,
            alias_key_override,
            merge_kind: MergeNodeKind::Scalar,
            sequence_element_kinds: Vec::new(),
        });
        if let Some(anchor) = anchor {
            self.register_scalar_anchor(anchor);
        }
        Ok(())
    }

    fn handle_alias(&mut self, anchor: Anchor, location: Location) -> YamlResult<()> {
        let name = anchor.as_bytes().to_vec();
        let anchor_value = match self.anchors.get(&name) {
            Some(AnchorBinding::Ready(value)) => value,
            Some(AnchorBinding::Pending { .. }) => {
                return Err(unfinished_alias_error(&name, location))
            }
            None => return Err(unknown_alias_error(&name, location)),
        };

        let value = if self.expects_mapping_key() {
            match &anchor_value.value.alias_key_override {
                Some(key) => StackValue {
                    value: MarkedValue::String(key.clone(), location),
                    is_merge_key: anchor_value.value.is_merge_key,
                    alias_key_override: Some(key.clone()),
                    merge_kind: MergeNodeKind::Scalar,
                    sequence_element_kinds: Vec::new(),
                },
                None => clone_stack_value(&anchor_value.value, Some(location)),
            }
        } else {
            clone_stack_value(&anchor_value.value, Some(location))
        };
        self.stack.push(value);
        Ok(())
    }

    fn handle_sequence_start(&mut self, event: SequenceStart, location: Location) {
        let tagged_sequence = has_invalid_container_tag(event.tag.as_ref(), YAML_SEQUENCE_TAG);
        let anchor = event
            .anchor
            .as_ref()
            .map(|anchor| self.start_container_anchor(anchor));
        if let Some(tag) = &event.tag {
            let handle = tag.get_handle();
            let suffix = tag.get_suffix(handle.len());
            if handle == "!" {
                if let Some(value) = handle_sequence_value_func_ref(location, &suffix) {
                    self.stack.push(StackValue::mapping(value, true));
                    let function = short_form_to_long(&suffix);
                    self.func_support_index
                        .push((self.stack.len() - 1, (function.to_owned(), location)));
                }
            }
        }
        self.stack.push(StackValue::sequence(
            MarkedValue::List(vec![], location),
            tagged_sequence,
        ));
        self.containers.push(ContainerFrame {
            stack_index: self.stack.len() - 1,
            kind: ContainerKind::Sequence,
            anchor,
        });
    }

    fn handle_sequence_end(&mut self) -> YamlResult<()> {
        let frame = self.pop_container(ContainerKind::Sequence)?;
        let values = self
            .stack
            .drain(frame.stack_index + 1..)
            .collect::<Vec<_>>();
        self.stack[frame.stack_index].sequence_element_kinds =
            values.iter().map(|value| value.merge_kind).collect();
        let marked_values = values.into_iter().map(|value| value.value);
        match &mut self.stack[frame.stack_index].value {
            MarkedValue::List(sequence, _) => sequence.extend(marked_values),
            _ => unreachable!(),
        }

        let completed_index = if self
            .func_support_index
            .last()
            .is_some_and(|(index, _)| *index == frame.stack_index - 1)
        {
            let (_, function) = self.func_support_index.pop().unwrap();
            let sequence = self.stack.pop().unwrap().value;
            let wrapper_index = self.stack.len() - 1;
            match &mut self.stack[wrapper_index].value {
                MarkedValue::Map(map, _) => {
                    map.insert(function, sequence);
                }
                MarkedValue::BadValue(..) => {}
                _ => unreachable!(),
            }
            wrapper_index
        } else {
            frame.stack_index
        };

        self.finish_container_anchor(frame.anchor, completed_index);
        Ok(())
    }

    fn handle_mapping_start(&mut self, event: MappingStart, location: Location) {
        let tagged_mapping = has_invalid_container_tag(event.tag.as_ref(), YAML_MAP_TAG);
        let anchor = event
            .anchor
            .as_ref()
            .map(|anchor| self.start_container_anchor(anchor));
        self.stack.push(StackValue::mapping(
            MarkedValue::Map(indexmap::IndexMap::new(), location),
            tagged_mapping,
        ));
        self.containers.push(ContainerFrame {
            stack_index: self.stack.len() - 1,
            kind: ContainerKind::Mapping,
            anchor,
        });
    }

    fn handle_mapping_end(&mut self) -> YamlResult<()> {
        let frame = self.pop_container(ContainerKind::Mapping)?;
        let key_values = self.stack.drain(frame.stack_index + 1..).collect();
        let entries = resolve_mapping_entries(key_values)?;
        match &mut self.stack[frame.stack_index].value {
            MarkedValue::Map(map, _) => *map = entries,
            _ => unreachable!(),
        }
        self.finish_container_anchor(frame.anchor, frame.stack_index);
        Ok(())
    }

    fn pop_container(&mut self, expected: ContainerKind) -> YamlResult<ContainerFrame> {
        let frame = self.containers.pop().ok_or_else(|| {
            Error::ParseError("YAML container ended without a matching start".to_string())
        })?;
        let matches = matches!(
            (&frame.kind, &expected),
            (ContainerKind::Sequence, ContainerKind::Sequence)
                | (ContainerKind::Mapping, ContainerKind::Mapping)
        );
        if !matches {
            return Err(
                Error::ParseError("YAML container ended with the wrong type".to_string()).into(),
            );
        }
        Ok(frame)
    }

    fn register_scalar_anchor(&mut self, anchor: Anchor) {
        let name = anchor.as_bytes().to_vec();
        let _ = self.next_generation();
        let value = clone_stack_value(self.stack.last().unwrap(), None);
        self.anchors
            .insert(name, AnchorBinding::Ready(AnchorValue { value }));
    }

    fn start_container_anchor(&mut self, anchor: &Anchor) -> (Vec<u8>, u64) {
        let name = anchor.as_bytes().to_vec();
        let generation = self.next_generation();
        self.anchors
            .insert(name.clone(), AnchorBinding::Pending { generation });
        (name, generation)
    }

    fn finish_container_anchor(&mut self, anchor: Option<(Vec<u8>, u64)>, index: usize) {
        let Some((name, generation)) = anchor else {
            return;
        };
        if matches!(
            self.anchors.get(&name),
            Some(AnchorBinding::Pending { generation: current }) if *current == generation
        ) {
            let value = clone_stack_value(&self.stack[index], None);
            self.anchors
                .insert(name, AnchorBinding::Ready(AnchorValue { value }));
        }
    }

    fn next_generation(&mut self) -> u64 {
        let generation = self.next_anchor_generation;
        self.next_anchor_generation += 1;
        generation
    }
}

impl StackValue {
    fn sequence(value: MarkedValue, tagged: bool) -> Self {
        Self {
            value,
            is_merge_key: false,
            alias_key_override: None,
            merge_kind: MergeNodeKind::Sequence { tagged },
            sequence_element_kinds: Vec::new(),
        }
    }

    fn mapping(value: MarkedValue, tagged: bool) -> Self {
        Self {
            value,
            is_merge_key: false,
            alias_key_override: None,
            merge_kind: MergeNodeKind::Mapping { tagged },
            sequence_element_kinds: Vec::new(),
        }
    }
}

fn resolve_mapping_entries(
    key_values: Vec<StackValue>,
) -> YamlResult<indexmap::IndexMap<(String, Location), MarkedValue>> {
    if key_values.len() % 2 != 0 {
        return Err(
            Error::ParseError("YAML mapping ended with an unfinished key".to_string()).into(),
        );
    }

    let mut entries = indexmap::IndexMap::with_capacity(key_values.len() / 2);
    let mut merge_value = None;
    let mut pairs = key_values.into_iter();
    while let Some(key) = pairs.next() {
        let value = pairs.next().unwrap();
        if key.is_merge_key {
            if merge_value.is_some() {
                return Err(YamlPreflightError::DuplicateMergeKey {
                    line: key.value.location().line,
                    column: key.value.location().col,
                }
                .into());
            }
            merge_value = Some(value);
            continue;
        }

        let MarkedValue::String(key, location) = key.value else {
            return Err(
                Error::InternalError(InvalidKeyType(key.value.location().to_string())).into(),
            );
        };
        entries.insert((key, location), value.value);
    }

    if let Some(merge_value) = merge_value {
        let mut occupied = entries
            .keys()
            .map(|(key, _)| key.clone())
            .collect::<HashSet<_>>();
        consume_merge_value(merge_value, &mut entries, &mut occupied)?;
    }

    Ok(entries)
}

fn consume_merge_value(
    value: StackValue,
    entries: &mut indexmap::IndexMap<(String, Location), MarkedValue>,
    occupied: &mut HashSet<String>,
) -> YamlResult<()> {
    let location = *value.value.location();
    match (value.merge_kind, value.value) {
        (MergeNodeKind::Mapping { tagged: false }, MarkedValue::Map(map, _)) => {
            let mut source = indexmap::IndexMap::with_capacity(map.len());
            for ((key, location), value) in map {
                source.insert(key, (location, value));
            }
            for (key, (location, value)) in source {
                if occupied.insert(key.clone()) {
                    entries.insert((key, location), value);
                }
            }
            Ok(())
        }
        (
            MergeNodeKind::Sequence { tagged: false },
            MarkedValue::List(values, sequence_location),
        ) => {
            for (value, merge_kind) in values.into_iter().zip(value.sequence_element_kinds) {
                if !matches!(merge_kind, MergeNodeKind::Mapping { tagged: false }) {
                    return Err(YamlPreflightError::InvalidMergeSequence {
                        line: sequence_location.line,
                        column: sequence_location.col,
                    }
                    .into());
                }
                consume_merge_value(
                    StackValue {
                        value,
                        is_merge_key: false,
                        alias_key_override: None,
                        merge_kind,
                        sequence_element_kinds: Vec::new(),
                    },
                    entries,
                    occupied,
                )?;
            }
            Ok(())
        }
        _ => Err(YamlPreflightError::InvalidMergeValue {
            line: location.line,
            column: location.col,
        }
        .into()),
    }
}

enum CloneTask<'a> {
    Value(&'a MarkedValue, bool),
    FinishList(usize, Location),
    FinishMap(Vec<(String, Location)>, Location),
}

fn clone_stack_value(value: &StackValue, alias_location: Option<Location>) -> StackValue {
    StackValue {
        value: clone_marked_value(&value.value, alias_location),
        is_merge_key: value.is_merge_key,
        alias_key_override: value.alias_key_override.clone(),
        merge_kind: value.merge_kind,
        sequence_element_kinds: value.sequence_element_kinds.clone(),
    }
}

fn clone_marked_value(value: &MarkedValue, root_location: Option<Location>) -> MarkedValue {
    let mut tasks = vec![CloneTask::Value(value, true)];
    let mut completed = Vec::new();

    while let Some(task) = tasks.pop() {
        match task {
            CloneTask::Value(value, is_root) => {
                let location = root_location
                    .filter(|_| is_root)
                    .unwrap_or(*value.location());
                match value {
                    MarkedValue::List(values, _) => {
                        tasks.push(CloneTask::FinishList(values.len(), location));
                        tasks.extend(
                            values
                                .iter()
                                .rev()
                                .map(|value| CloneTask::Value(value, false)),
                        );
                    }
                    MarkedValue::Map(map, _) => {
                        let keys = map.keys().cloned().collect();
                        tasks.push(CloneTask::FinishMap(keys, location));
                        tasks.extend(
                            map.values()
                                .rev()
                                .map(|value| CloneTask::Value(value, false)),
                        );
                    }
                    scalar => completed.push(clone_scalar(scalar, location)),
                }
            }
            CloneTask::FinishList(length, location) => {
                let values = completed.split_off(completed.len() - length);
                completed.push(MarkedValue::List(values, location));
            }
            CloneTask::FinishMap(keys, location) => {
                let values = completed.split_off(completed.len() - keys.len());
                completed.push(MarkedValue::Map(
                    keys.into_iter().zip(values).collect(),
                    location,
                ));
            }
        }
    }

    completed.pop().unwrap()
}

fn clone_scalar(value: &MarkedValue, location: Location) -> MarkedValue {
    match value {
        MarkedValue::Null(_) => MarkedValue::Null(location),
        MarkedValue::BadValue(value, _) => MarkedValue::BadValue(value.clone(), location),
        MarkedValue::String(value, _) => MarkedValue::String(value.clone(), location),
        MarkedValue::Regex(value, _) => MarkedValue::Regex(value.clone(), location),
        MarkedValue::Bool(value, _) => MarkedValue::Bool(*value, location),
        MarkedValue::Int(value, _) => MarkedValue::Int(*value, location),
        MarkedValue::Float(value, _) => MarkedValue::Float(*value, location),
        MarkedValue::Char(value, _) => MarkedValue::Char(*value, location),
        MarkedValue::RangeInt(value, _) => MarkedValue::RangeInt(value.clone(), location),
        MarkedValue::RangeFloat(value, _) => MarkedValue::RangeFloat(value.clone(), location),
        MarkedValue::RangeChar(value, _) => MarkedValue::RangeChar(value.clone(), location),
        MarkedValue::List(..) | MarkedValue::Map(..) => unreachable!(),
    }
}

fn unknown_alias_error(name: &[u8], location: Location) -> YamlProcessingError {
    YamlPreflightError::UnknownAlias {
        alias: String::from_utf8_lossy(name).into_owned(),
        line: location.line,
        column: location.col,
    }
    .into()
}

fn unfinished_alias_error(name: &[u8], location: Location) -> YamlProcessingError {
    YamlPreflightError::UnfinishedAlias {
        alias: String::from_utf8_lossy(name).into_owned(),
        line: location.line,
        column: location.col,
    }
    .into()
}

fn has_invalid_container_tag(tag: Option<&crate::libyaml::tag::Tag>, expected_tag: &str) -> bool {
    tag.is_some_and(|tag| tag.get_suffix(0) != expected_tag)
}

fn handle_single_value_func_ref(val: String, loc: Location, fn_ref: &str) -> Option<MarkedValue> {
    if SINGLE_VALUE_FUNC_REF.contains(fn_ref) {
        let mut map = indexmap::IndexMap::new();
        let function = short_form_to_long(fn_ref);
        map.insert((function.to_string(), loc), MarkedValue::String(val, loc));
        return Some(MarkedValue::Map(map, loc));
    }
    None
}

fn handle_sequence_value_func_ref(loc: Location, fn_ref: &str) -> Option<MarkedValue> {
    if SEQUENCE_VALUE_FUNC_REF.contains(fn_ref) {
        let mut map = indexmap::IndexMap::new();
        let function = short_form_to_long(fn_ref);
        map.insert((function.to_string(), loc), MarkedValue::Null(loc));
        return Some(MarkedValue::Map(map, loc));
    }
    None
}

fn handle_type_ref(val: String, loc: Location, type_ref: &str) -> MarkedValue {
    match type_ref {
        "tag:yaml.org,2002:bool" => match parse_yaml_boolean(&val) {
            None => MarkedValue::String(val, loc),
            Some(value) => MarkedValue::Bool(value, loc),
        },
        "tag:yaml.org,2002:int" => match val.parse::<i64>() {
            Err(_) => MarkedValue::BadValue(val, loc),
            Ok(value) => MarkedValue::Int(value, loc),
        },
        "tag:yaml.org,2002:float" => match val.parse::<f64>() {
            Err(_) => MarkedValue::BadValue(val, loc),
            Ok(value) => MarkedValue::Float(value, loc),
        },
        "tag:yaml.org,2002:null" => MarkedValue::Null(loc),
        _ => MarkedValue::String(val, loc),
    }
}

#[cfg(test)]
#[path = "loader_tests.rs"]
mod loader_tests;
