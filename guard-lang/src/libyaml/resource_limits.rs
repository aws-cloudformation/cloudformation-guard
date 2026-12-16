use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

use indexmap::IndexMap;

use crate::{
    errors::Error,
    libyaml::{
        error::{YamlPreflightError, YamlProcessingError, YamlResult},
        event::{Anchor, Event, Scalar, ScalarStyle, SequenceStart},
    },
    path_value::Location,
    short_form_to_long, SEQUENCE_VALUE_FUNC_REF, SINGLE_VALUE_FUNC_REF,
};

pub const MAX_ALIAS_DEREFERENCE_DEPTH: usize = 128;
pub const MAX_ALIAS_MATERIALIZED_NODES: usize = 100_000;
pub const MAX_ALIAS_MATERIALIZED_BYTES: usize = 16 * 1024 * 1024;

const YAML_MERGE_TAG: &str = "tag:yaml.org,2002:merge";
const YAML_MAP_TAG: &str = "tag:yaml.org,2002:map";
const YAML_SEQUENCE_TAG: &str = "tag:yaml.org,2002:seq";

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EventPosition {
    pub(crate) is_mapping_key: bool,
    is_merge_operand: bool,
}

#[derive(Clone)]
struct NodeSummary(Rc<NodeSummaryData>);

struct NodeSummaryData {
    node_count: usize,
    byte_count: usize,
    alias_depth: usize,
    location: Location,
    kind: NodeKind,
}

enum NodeKind {
    Scalar(ScalarSummary),
    Sequence(Vec<NodeSummary>, bool),
    Mapping(Vec<MappingEntry>, bool),
    Alias(NodeSummary),
}

struct ScalarSummary {
    key: Vec<u8>,
    is_merge_key: bool,
}

struct MappingEntry {
    key: Vec<u8>,
    key_location: Location,
    value: NodeSummary,
}

enum ContainerKind {
    Sequence,
    Mapping { expects_key: bool },
}

struct ContainerFrame {
    kind: ContainerKind,
    capture_summary: bool,
    children: Vec<NodeSummary>,
    anchor: Option<(Vec<u8>, u64)>,
    location: Location,
    intrinsic_key_bytes: usize,
    invalid_container_tag: bool,
    has_merge_key: bool,
    awaiting_merge_operand: bool,
    is_merge_operand: bool,
}

enum AnchorState {
    Pending {
        generation: u64,
        defined_at: Location,
    },
    Ready {
        value: NodeSummary,
        defined_at: Location,
    },
}

pub(crate) struct ResourceLimitTracker {
    frames: Vec<ContainerFrame>,
    anchors: HashMap<Vec<u8>, AnchorState>,
    next_generation: u64,
    source_nodes: usize,
    source_bytes: usize,
    materialized_nodes: usize,
    materialized_bytes: usize,
    limits_active: bool,
}

impl Default for ResourceLimitTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourceLimitTracker {
    pub(crate) fn new() -> Self {
        Self {
            frames: Vec::new(),
            anchors: HashMap::new(),
            next_generation: 0,
            source_nodes: 0,
            source_bytes: 0,
            materialized_nodes: 0,
            materialized_bytes: 0,
            limits_active: false,
        }
    }

    pub(crate) fn observe(
        &mut self,
        event: &Event<'_>,
        location: Location,
    ) -> YamlResult<EventPosition> {
        match event {
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => {
                Ok(EventPosition::default())
            }
            Event::DocumentStart => {
                self.reset_document();
                Ok(EventPosition::default())
            }
            Event::Scalar(scalar) => self.observe_scalar(scalar, location),
            Event::Alias(anchor, ..) => self.observe_alias(anchor, location),
            Event::SequenceStart(sequence) => self.observe_sequence_start(sequence, location),
            Event::SequenceEnd => self.observe_container_end(false, location),
            Event::MappingStart(mapping) => {
                let anchor = mapping.anchor.as_ref().map(anchor_name);
                let invalid_container_tag =
                    has_invalid_container_tag(mapping.tag.as_ref(), YAML_MAP_TAG);
                self.observe_container_start(anchor, false, location, 0, invalid_container_tag)
            }
            Event::MappingEnd => self.observe_container_end(true, location),
        }
    }

    fn reset_document(&mut self) {
        self.frames.clear();
        self.anchors.clear();
        self.next_generation = 0;
        self.source_nodes = 0;
        self.source_bytes = 0;
        self.materialized_nodes = 0;
        self.materialized_bytes = 0;
        self.limits_active = false;
    }

    fn observe_scalar(
        &mut self,
        scalar: &Scalar<'_>,
        location: Location,
    ) -> YamlResult<EventPosition> {
        let position = self.begin_node();
        let anchor = scalar.anchor.as_ref().map(anchor_name);
        let generation = match &anchor {
            Some(name) => Some(self.start_anchor(name.clone(), location)?),
            None => None,
        };
        if anchor.is_some() {
            self.activate_limits(location)?;
        }

        let summary = scalar_summary(scalar, location)?;
        if position.is_mapping_key && summary.is_merge_key() {
            self.mark_merge_key(location)?;
        }
        if position.is_merge_operand {
            validate_merge_operand(&summary)?;
        }
        self.charge_source(summary.0.node_count, summary.0.byte_count, location)?;

        if let Some((anchor, generation)) = anchor.zip(generation) {
            self.charge_materialized(summary.0.node_count, summary.0.byte_count, location)?;
            self.finish_anchor(anchor, generation, summary.clone());
        }
        self.finish_node(summary);
        Ok(position)
    }

    fn observe_alias(&mut self, anchor: &Anchor, location: Location) -> YamlResult<EventPosition> {
        let position = self.begin_node();
        let name = anchor_name(anchor);
        let target = match self.anchors.get(&name) {
            Some(AnchorState::Ready { value, .. }) => value.clone(),
            Some(AnchorState::Pending { .. }) => {
                return Err(unfinished_alias_error(&name, location))
            }
            None => return Err(unknown_alias_error(&name, location)),
        };
        self.activate_limits(location)?;

        let alias_depth = target
            .0
            .alias_depth
            .checked_add(1)
            .ok_or_else(|| depth_error(usize::MAX, location))?;
        if alias_depth > MAX_ALIAS_DEREFERENCE_DEPTH {
            return Err(depth_error(alias_depth, location));
        }
        self.charge_materialized(target.0.node_count, target.0.byte_count, location)?;

        let summary = NodeSummary(Rc::new(NodeSummaryData {
            node_count: target.0.node_count,
            byte_count: target.0.byte_count,
            alias_depth,
            location,
            kind: NodeKind::Alias(target),
        }));
        if position.is_mapping_key && summary.is_merge_key() {
            self.mark_merge_key(location)?;
        }
        if position.is_merge_operand {
            validate_merge_operand(&summary)?;
        }
        self.finish_node(summary);
        Ok(position)
    }

    fn observe_sequence_start(
        &mut self,
        sequence: &SequenceStart,
        location: Location,
    ) -> YamlResult<EventPosition> {
        let intrinsic_key_bytes = sequence
            .tag
            .as_ref()
            .and_then(sequence_intrinsic_key_bytes)
            .unwrap_or(0);
        let invalid_container_tag =
            has_invalid_container_tag(sequence.tag.as_ref(), YAML_SEQUENCE_TAG);
        let anchor = sequence.anchor.as_ref().map(anchor_name);
        self.observe_container_start(
            anchor,
            true,
            location,
            intrinsic_key_bytes,
            invalid_container_tag,
        )
    }

    fn observe_container_start(
        &mut self,
        anchor: Option<Vec<u8>>,
        is_sequence: bool,
        location: Location,
        intrinsic_key_bytes: usize,
        invalid_container_tag: bool,
    ) -> YamlResult<EventPosition> {
        let position = self.begin_node();
        let generation = match &anchor {
            Some(name) => Some(self.start_anchor(name.clone(), location)?),
            None => None,
        };
        if anchor.is_some() {
            self.activate_limits(location)?;
        }

        let source_nodes = if intrinsic_key_bytes > 0 { 3 } else { 1 };
        self.charge_source(source_nodes, intrinsic_key_bytes, location)?;
        let capture_summary = anchor.is_some()
            || position.is_merge_operand
            || self
                .frames
                .last()
                .is_some_and(|frame| frame.capture_summary);
        self.frames.push(ContainerFrame {
            kind: if is_sequence {
                ContainerKind::Sequence
            } else {
                ContainerKind::Mapping { expects_key: true }
            },
            capture_summary,
            children: Vec::new(),
            anchor: anchor.zip(generation),
            location,
            intrinsic_key_bytes,
            invalid_container_tag,
            has_merge_key: false,
            awaiting_merge_operand: false,
            is_merge_operand: position.is_merge_operand,
        });
        Ok(position)
    }

    fn observe_container_end(
        &mut self,
        is_mapping: bool,
        location: Location,
    ) -> YamlResult<EventPosition> {
        let frame = self.frames.pop().ok_or_else(|| {
            Error::ParseError(format!("unexpected YAML container end at {location}"))
        })?;
        let kind_matches = matches!(
            (&frame.kind, is_mapping),
            (ContainerKind::Mapping { .. }, true) | (ContainerKind::Sequence, false)
        );
        if !kind_matches {
            return Err(
                Error::ParseError(format!("mismatched YAML container end at {location}")).into(),
            );
        }

        if !frame.capture_summary {
            return Ok(EventPosition::default());
        }

        let anchor = frame.anchor.clone();
        let frame_location = frame.location;
        let is_merge_operand = frame.is_merge_operand;
        let summary = if matches!(&frame.kind, ContainerKind::Sequence) {
            sequence_summary(frame)?
        } else {
            mapping_summary(frame)?
        };
        if is_merge_operand {
            validate_merge_operand(&summary)?;
        }
        if let Some((name, generation)) = anchor {
            if self.is_current_pending_anchor(&name, generation) {
                self.charge_materialized(
                    summary.0.node_count,
                    summary.0.byte_count,
                    frame_location,
                )?;
                self.finish_anchor(name, generation, summary.clone());
            }
        }
        self.finish_node(summary);
        Ok(EventPosition::default())
    }

    fn begin_node(&mut self) -> EventPosition {
        let mut position = EventPosition::default();
        if let Some(ContainerFrame {
            kind: ContainerKind::Mapping { expects_key },
            awaiting_merge_operand,
            ..
        }) = self.frames.last_mut()
        {
            position.is_mapping_key = *expects_key;
            *expects_key = !*expects_key;
            if !position.is_mapping_key && *awaiting_merge_operand {
                position.is_merge_operand = true;
                *awaiting_merge_operand = false;
            }
        }
        position
    }

    fn mark_merge_key(&mut self, location: Location) -> YamlResult<()> {
        let Some(frame) = self.frames.last_mut() else {
            return Ok(());
        };
        if frame.has_merge_key {
            return Err(YamlPreflightError::DuplicateMergeKey {
                line: location.line,
                column: location.col,
            }
            .into());
        }
        frame.has_merge_key = true;
        frame.awaiting_merge_operand = true;
        Ok(())
    }

    fn finish_node(&mut self, summary: NodeSummary) {
        if let Some(frame) = self.frames.last_mut() {
            if frame.capture_summary {
                frame.children.push(summary);
            }
        }
    }

    fn activate_limits(&mut self, location: Location) -> YamlResult<()> {
        if !self.limits_active {
            self.limits_active = true;
            self.materialized_nodes = self.source_nodes;
            self.materialized_bytes = self.source_bytes;
            self.enforce_materialized_limits(location)?;
        }
        Ok(())
    }

    fn charge_source(&mut self, nodes: usize, bytes: usize, location: Location) -> YamlResult<()> {
        self.source_nodes = self
            .source_nodes
            .checked_add(nodes)
            .ok_or_else(|| node_limit_error(usize::MAX, location))?;
        self.source_bytes = self
            .source_bytes
            .checked_add(bytes)
            .ok_or_else(|| byte_limit_error(usize::MAX, location))?;
        if self.limits_active {
            self.charge_materialized(nodes, bytes, location)?;
        }
        Ok(())
    }

    fn charge_materialized(
        &mut self,
        nodes: usize,
        bytes: usize,
        location: Location,
    ) -> YamlResult<()> {
        self.materialized_nodes = self
            .materialized_nodes
            .checked_add(nodes)
            .ok_or_else(|| node_limit_error(usize::MAX, location))?;
        self.materialized_bytes = self
            .materialized_bytes
            .checked_add(bytes)
            .ok_or_else(|| byte_limit_error(usize::MAX, location))?;
        self.enforce_materialized_limits(location)
    }

    fn enforce_materialized_limits(&self, location: Location) -> YamlResult<()> {
        if self.materialized_nodes > MAX_ALIAS_MATERIALIZED_NODES {
            return Err(node_limit_error(self.materialized_nodes, location));
        }
        if self.materialized_bytes > MAX_ALIAS_MATERIALIZED_BYTES {
            return Err(byte_limit_error(self.materialized_bytes, location));
        }
        Ok(())
    }

    fn start_anchor(&mut self, name: Vec<u8>, location: Location) -> YamlResult<u64> {
        if let Some(existing) = self.anchors.get(&name) {
            let first = match existing {
                AnchorState::Pending { defined_at, .. } | AnchorState::Ready { defined_at, .. } => {
                    *defined_at
                }
            };
            return Err(YamlPreflightError::DuplicateAnchor {
                anchor: String::from_utf8_lossy(&name).into_owned(),
                first_line: first.line,
                first_column: first.col,
                line: location.line,
                column: location.col,
            }
            .into());
        }

        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        self.anchors.insert(
            name,
            AnchorState::Pending {
                generation,
                defined_at: location,
            },
        );
        Ok(generation)
    }

    fn is_current_pending_anchor(&self, name: &[u8], generation: u64) -> bool {
        matches!(
            self.anchors.get(name),
            Some(AnchorState::Pending { generation: current, .. }) if *current == generation
        )
    }

    fn finish_anchor(&mut self, name: Vec<u8>, generation: u64, value: NodeSummary) {
        let defined_at = match self.anchors.get(&name) {
            Some(AnchorState::Pending {
                generation: current,
                defined_at,
            }) if *current == generation => Some(*defined_at),
            _ => None,
        };
        if let Some(defined_at) = defined_at {
            self.anchors
                .insert(name, AnchorState::Ready { value, defined_at });
        }
    }
}

fn scalar_summary(scalar: &Scalar<'_>, location: Location) -> YamlResult<NodeSummary> {
    let scalar_bytes = scalar.value.len();
    if let Some(intrinsic_key_bytes) = scalar.tag.as_ref().and_then(scalar_intrinsic_key_bytes) {
        let scalar_value = NodeSummary(Rc::new(NodeSummaryData {
            node_count: 1,
            byte_count: scalar_bytes,
            alias_depth: 0,
            location,
            kind: NodeKind::Scalar(ScalarSummary {
                key: scalar.value.to_vec(),
                is_merge_key: false,
            }),
        }));
        let byte_count = scalar_bytes
            .checked_add(intrinsic_key_bytes)
            .ok_or_else(|| byte_limit_error(usize::MAX, location))?;
        let entries = vec![MappingEntry {
            key: Vec::new(),
            key_location: location,
            value: scalar_value,
        }];
        return Ok(NodeSummary(Rc::new(NodeSummaryData {
            node_count: 3,
            byte_count,
            alias_depth: 0,
            location,
            kind: NodeKind::Mapping(entries, true),
        })));
    }

    Ok(NodeSummary(Rc::new(NodeSummaryData {
        node_count: 1,
        byte_count: scalar_bytes,
        alias_depth: 0,
        location,
        kind: NodeKind::Scalar(ScalarSummary {
            key: scalar.value.to_vec(),
            is_merge_key: is_merge_key_scalar(scalar),
        }),
    })))
}

fn sequence_summary(frame: ContainerFrame) -> YamlResult<NodeSummary> {
    let location = frame.location;
    let intrinsic_key_bytes = frame.intrinsic_key_bytes;
    let children_count = sum_node_counts(&frame.children, location)?;
    let children_bytes = sum_byte_counts(&frame.children, location)?;
    let mut node_count = children_count
        .checked_add(1)
        .ok_or_else(|| node_limit_error(usize::MAX, location))?;
    let alias_depth = max_alias_depth(&frame.children);
    let sequence = NodeSummary(Rc::new(NodeSummaryData {
        node_count,
        byte_count: children_bytes,
        alias_depth,
        location,
        kind: NodeKind::Sequence(frame.children, frame.invalid_container_tag),
    }));

    if intrinsic_key_bytes == 0 {
        return Ok(sequence);
    }

    node_count = node_count
        .checked_add(2)
        .ok_or_else(|| node_limit_error(usize::MAX, location))?;
    let byte_count = children_bytes
        .checked_add(intrinsic_key_bytes)
        .ok_or_else(|| byte_limit_error(usize::MAX, location))?;
    let entries = vec![MappingEntry {
        key: Vec::new(),
        key_location: location,
        value: sequence,
    }];
    Ok(NodeSummary(Rc::new(NodeSummaryData {
        node_count,
        byte_count,
        alias_depth,
        location,
        kind: NodeKind::Mapping(entries, true),
    })))
}

fn mapping_summary(frame: ContainerFrame) -> YamlResult<NodeSummary> {
    if frame.children.len() % 2 != 0 {
        return Err(Error::ParseError(format!(
            "YAML mapping has an unfinished key at {}",
            frame.location
        ))
        .into());
    }

    let mut entries = Vec::with_capacity(frame.children.len() / 2);
    let mut occupied = HashSet::new();
    let mut merge_value = None;
    for pair in frame.children.chunks_exact(2) {
        let key = &pair[0];
        let value = pair[1].clone();
        if key.is_merge_key() {
            if merge_value.is_some() {
                return Err(YamlPreflightError::DuplicateMergeKey {
                    line: key.0.location.line,
                    column: key.0.location.col,
                }
                .into());
            }
            merge_value = Some(value);
        } else {
            let key_bytes = key.key_bytes().unwrap_or_default().to_vec();
            occupied.insert(key_bytes.clone());
            entries.push(MappingEntry {
                key: key_bytes,
                key_location: key.0.location,
                value,
            });
        }
    }

    if let Some(merge_value) = merge_value {
        merge_entries(&merge_value, &mut entries, &mut occupied)?;
    }

    let value_nodes = entries.iter().try_fold(0usize, |total, entry| {
        total
            .checked_add(entry.value.0.node_count)
            .ok_or_else(|| node_limit_error(usize::MAX, frame.location))
    })?;
    let node_count = 1usize
        .checked_add(entries.len())
        .and_then(|count| count.checked_add(value_nodes))
        .ok_or_else(|| node_limit_error(usize::MAX, frame.location))?;
    let byte_count = entries.iter().try_fold(0usize, |total, entry| {
        total
            .checked_add(entry.key.len())
            .and_then(|count| count.checked_add(entry.value.0.byte_count))
            .ok_or_else(|| byte_limit_error(usize::MAX, frame.location))
    })?;
    let alias_depth = entries
        .iter()
        .map(|entry| entry.value.0.alias_depth)
        .max()
        .unwrap_or(0);

    Ok(NodeSummary(Rc::new(NodeSummaryData {
        node_count,
        byte_count,
        alias_depth,
        location: frame.location,
        kind: NodeKind::Mapping(entries, frame.invalid_container_tag),
    })))
}

fn validate_merge_operand(value: &NodeSummary) -> YamlResult<()> {
    match value.resolved_kind() {
        NodeKind::Mapping(_, false) => Ok(()),
        NodeKind::Sequence(sources, false)
            if sources
                .iter()
                .all(|source| matches!(source.resolved_kind(), NodeKind::Mapping(_, false))) =>
        {
            Ok(())
        }
        NodeKind::Sequence(_, false) => Err(YamlPreflightError::InvalidMergeSequence {
            line: value.0.location.line,
            column: value.0.location.col,
        }
        .into()),
        _ => Err(YamlPreflightError::InvalidMergeValue {
            line: value.0.location.line,
            column: value.0.location.col,
        }
        .into()),
    }
}

fn merge_entries(
    value: &NodeSummary,
    entries: &mut Vec<MappingEntry>,
    occupied: &mut HashSet<Vec<u8>>,
) -> YamlResult<()> {
    match value.resolved_kind() {
        NodeKind::Mapping(source, false) => {
            let mut source_latest = IndexMap::with_capacity(source.len());
            for entry in source {
                source_latest.insert(entry.key.clone(), entry);
            }
            for (key, entry) in source_latest {
                if occupied.insert(key) {
                    entries.push(MappingEntry {
                        key: entry.key.clone(),
                        key_location: entry.key_location,
                        value: entry.value.clone(),
                    });
                }
            }
            Ok(())
        }
        NodeKind::Sequence(sources, false) => {
            for source in sources {
                if !matches!(source.resolved_kind(), NodeKind::Mapping(_, false)) {
                    return Err(YamlPreflightError::InvalidMergeSequence {
                        line: value.0.location.line,
                        column: value.0.location.col,
                    }
                    .into());
                }
                merge_entries(source, entries, occupied)?;
            }
            Ok(())
        }
        _ => Err(YamlPreflightError::InvalidMergeValue {
            line: value.0.location.line,
            column: value.0.location.col,
        }
        .into()),
    }
}

impl NodeSummary {
    fn resolved_kind(&self) -> &NodeKind {
        let mut current = self;
        loop {
            match &current.0.kind {
                NodeKind::Alias(target) => current = target,
                kind => return kind,
            }
        }
    }

    fn is_merge_key(&self) -> bool {
        matches!(
            self.resolved_kind(),
            NodeKind::Scalar(ScalarSummary {
                is_merge_key: true,
                ..
            })
        )
    }

    fn key_bytes(&self) -> Option<&[u8]> {
        match self.resolved_kind() {
            NodeKind::Scalar(scalar) => Some(&scalar.key),
            _ => None,
        }
    }
}

pub(crate) fn is_merge_key_scalar(scalar: &Scalar<'_>) -> bool {
    if scalar.value.as_ref() != b"<<" {
        return false;
    }
    match &scalar.tag {
        Some(tag) => tag == YAML_MERGE_TAG,
        None => scalar.style == ScalarStyle::Plain,
    }
}

fn has_invalid_container_tag(tag: Option<&crate::libyaml::tag::Tag>, expected_tag: &str) -> bool {
    tag.is_some_and(|tag| tag.get_suffix(0) != expected_tag)
}

fn scalar_intrinsic_key_bytes(tag: &crate::libyaml::tag::Tag) -> Option<usize> {
    let handle = tag.get_handle();
    let suffix = tag.get_suffix(handle.len());
    (handle == "!" && SINGLE_VALUE_FUNC_REF.contains(suffix.as_str()))
        .then(|| short_form_to_long(&suffix).len())
}

fn sequence_intrinsic_key_bytes(tag: &crate::libyaml::tag::Tag) -> Option<usize> {
    let handle = tag.get_handle();
    let suffix = tag.get_suffix(handle.len());
    (handle == "!" && SEQUENCE_VALUE_FUNC_REF.contains(suffix.as_str()))
        .then(|| short_form_to_long(&suffix).len())
}

fn anchor_name(anchor: &Anchor) -> Vec<u8> {
    anchor.as_bytes().to_vec()
}

fn max_alias_depth(nodes: &[NodeSummary]) -> usize {
    nodes
        .iter()
        .map(|node| node.0.alias_depth)
        .max()
        .unwrap_or(0)
}

fn sum_node_counts(nodes: &[NodeSummary], location: Location) -> YamlResult<usize> {
    nodes.iter().try_fold(0usize, |total, node| {
        total
            .checked_add(node.0.node_count)
            .ok_or_else(|| node_limit_error(usize::MAX, location))
    })
}

fn sum_byte_counts(nodes: &[NodeSummary], location: Location) -> YamlResult<usize> {
    nodes.iter().try_fold(0usize, |total, node| {
        total
            .checked_add(node.0.byte_count)
            .ok_or_else(|| byte_limit_error(usize::MAX, location))
    })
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

fn depth_error(depth: usize, location: Location) -> YamlProcessingError {
    YamlPreflightError::AliasDepthExceeded {
        depth,
        limit: MAX_ALIAS_DEREFERENCE_DEPTH,
        line: location.line,
        column: location.col,
    }
    .into()
}

fn node_limit_error(nodes: usize, location: Location) -> YamlProcessingError {
    YamlPreflightError::MaterializedNodesExceeded {
        count: nodes,
        limit: MAX_ALIAS_MATERIALIZED_NODES,
        line: location.line,
        column: location.col,
    }
    .into()
}

fn byte_limit_error(bytes: usize, location: Location) -> YamlProcessingError {
    YamlPreflightError::MaterializedBytesExceeded {
        count: bytes,
        limit: MAX_ALIAS_MATERIALIZED_BYTES,
        line: location.line,
        column: location.col,
    }
    .into()
}
