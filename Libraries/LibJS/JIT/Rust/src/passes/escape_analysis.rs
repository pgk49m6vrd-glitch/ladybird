/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! Escape analysis and scalar replacement of allocations.
//!
//! An object an `AllocateObject` makes, or a closure an `AllocateFunction`
//! makes, escapes when anything could see it
//! besides accesses of its named properties: when it is stored into the
//! frame or into an object that escapes, passed to anything but property
//! accesses and checks (an operand of a slow path or a call included),
//! passed to an inlined call whose legacy `arguments` code it runs can read
//! where no `AssumeLegacyArgumentsUnread` follows, or where code read them
//! before (`ExitKind::LegacyArgumentsRead`), or merged in a phi. An object
//! that does not escape is never allocated: its properties become SSA
//! values, initialized to `undefined`. Stores update them, loads become the
//! value stored last, checks of the object (whose shape is known) go away,
//! and where paths merge, phis merge the values.
//!
//! Frame states only reach the frame when compiled code leaves: at exits,
//! and when slow paths and calls do not continue in compiled code (see
//! `SiteKind::Leave`). Frame states that need the object refer to an
//! `Op::VirtualObject` with the values its properties have there, and the
//! runtime creates it then. So does code that reads it through legacy
//! `arguments`, after which compiled code leaves at the next
//! `AssumeLegacyArgumentsUnread` (see that).
//!
//! Values stored into an object that does not escape do not escape by being
//! stored there, so nested objects (an options bag holding a location
//! object, say) go away together. But where paths merge the property that
//! holds one in a phi, the object escapes and the pass starts over: a phi
//! of objects that are never allocated cannot be the value of a property
//! of a virtual object.
//!
//! A closure escapes when anything but a frame state refers to it: the frame
//! of an inlined call of it, which has its environments as the inputs of the
//! `AllocateFunction` (see `GraphBuilder::frame_field()`), needs no more. It
//! escapes where frame states that refer to it are published with their
//! headers too (see `codegen::lowering_info::LoweringInfo::publishes_frames`),
//! since only the runtime could write them, every time. Calls without the
//! frames of inlined calls (see `Op::CallDirect`) leave those frames to stack
//! walks, which would show a closure created for them as the legacy caller
//! of the callee, so closures that would be one escape at those too.

use super::edit;
use super::edit::Constants;
use super::edit::Replacements;
use crate::code::ExitKind;
use crate::code::Repr;
use crate::codegen::lowering_info::lowering_info;
use crate::ir::Block;
use crate::ir::BlockId;
use crate::ir::FrameState;
use crate::ir::FrameStateId;
use crate::ir::Graph;
use crate::ir::NodeId;
use crate::ir::Op;
use crate::ir::VirtualObjectKind;
use crate::ir::value;
use crate::snapshot::CellId;
use crate::snapshot::SampleSlot;
use ak::Zone;
use ak::ZoneBitSet;
use ak::ZoneMap;
use ak::ZoneSet;
use ak::ZoneVec;

/// The shape and property count each object has at some point, which
/// `AddNamed` nodes change.
/// The shape of a candidate: that of an object, or for a closure, the slot of the sample it is a copy of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ObjectShape {
    Object(CellId),
    Closure(SampleSlot),
}

type Shapes<'w> = ZoneMap<'w, NodeId, (ObjectShape, u32)>;

/// The analysis of one graph.
struct Analysis<'w> {
    /// The allocations that may be replaced.
    candidates: ZoneSet<'w, NodeId>,
    /// The candidates that are closures.
    closures: ZoneSet<'w, NodeId>,
    /// For every value that is a candidate or stands for one (a candidate
    /// with empty values made undefined, or its cell address): the candidate.
    roots: ZoneMap<'w, NodeId, NodeId>,
    escaped: ZoneBitSet<'w>,
    /// Whether an object that does not escape is stored into another one.
    has_nested_objects: bool,
}

impl Analysis<'_> {
    fn root(&self, value: NodeId) -> Option<NodeId> {
        self.roots.get(&value).copied()
    }
}

fn placed_nodes<'w>(graph: &Graph, work: &'w Zone) -> ZoneVec<'w, NodeId> {
    ZoneVec::from_iter_in(graph.blocks.iter().flat_map(Block::nodes), work)
}

/// What candidate (if any) a named property `(owner, offset)` may hold at a point in the graph.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PropertyCandidate {
    /// Known not to hold any candidate (freshly allocated `undefined` or a non-candidate value).
    None,
    /// Known to hold exactly this candidate on every path reaching this point.
    One(NodeId),
    /// May hold a candidate on some path, but not a single uniquely known one.
    Multiple,
}

impl PropertyCandidate {
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, Self::None) => Self::None,
            (Self::One(left), Self::One(right)) if left == right => Self::One(left),
            _ => Self::Multiple,
        }
    }
}

type PropertyCandidates<'w> = ZoneMap<'w, (NodeId, u32), PropertyCandidate>;

fn property_candidates_equal(left: &PropertyCandidates<'_>, right: &PropertyCandidates<'_>) -> bool {
    left.len() == right.len() && left.iter().all(|(key, value)| right.get(key) == Some(value))
}

fn merge_property_candidates<'a, 'w: 'a>(
    mut exits: impl Iterator<Item = &'a PropertyCandidates<'w>>,
    work: &'w Zone,
) -> PropertyCandidates<'w> {
    let Some(first) = exits.next() else {
        return PropertyCandidates::new_in(work);
    };
    let mut merged = first.clone();
    let mut updates: ZoneVec<((NodeId, u32), PropertyCandidate)> = ZoneVec::new_in(work);
    for exit in exits {
        updates.clear();
        for (key, value) in merged.iter() {
            let other = exit.get(key).copied().unwrap_or(PropertyCandidate::None);
            let combined = value.merge(other);
            if combined != *value {
                updates.push((*key, combined));
            }
        }
        for (key, value) in exit.iter() {
            if !merged.contains_key(key) {
                let combined = PropertyCandidate::None.merge(*value);
                updates.push((*key, combined));
            }
        }
        for (key, value) in updates.drain_all() {
            merged.insert(key, value);
        }
    }
    merged
}

fn extend_direct_roots(graph: &Graph, placed: &[NodeId], roots: &mut ZoneMap<NodeId, NodeId>) {
    // Values that stand for a candidate directly (checks/refinements/empty-to-undefined/cell address).
    let mut changed = true;
    while changed {
        changed = false;
        for node in placed {
            let data = graph.node(*node);
            let stands_for_input = matches!(data.op, Op::EmptyToUndefined | Op::CellAddress)
                || data.op.refined_input() == Some(0) && data.repr.is_some();
            if !stands_for_input || roots.contains_key(node) {
                continue;
            }
            if let Some(root) = roots.get(&data.inputs[0]).copied() {
                roots.insert(*node, root);
                changed = true;
            }
        }
    }
}

fn step_property_candidates<'w>(
    graph: &Graph,
    node: NodeId,
    candidates: &ZoneSet<NodeId>,
    closures: &ZoneSet<NodeId>,
    roots: &ZoneMap<NodeId, NodeId>,
    state: &mut PropertyCandidates<'w>,
    stale: &mut ZoneVec<'w, (NodeId, u32)>,
) {
    let data = graph.node(node);
    match data.op {
        Op::AllocateObject { property_count, .. } if candidates.contains(&node) => {
            // Re-executing an allocation in a loop produces a fresh instance distinct from any
            // previous iteration's instance still referenced by another object's property.
            stale.clear();
            for (key, value) in state.iter() {
                if *value == PropertyCandidate::One(node) {
                    stale.push(*key);
                }
            }
            for key in stale.drain_all() {
                state.insert(key, PropertyCandidate::Multiple);
            }
            for offset in 0..property_count {
                state.insert((node, offset), PropertyCandidate::None);
            }
        }
        Op::AddNamed { offset, .. } | Op::InitializeNamed { offset } | Op::StoreNamed { offset, .. } => {
            if let Some(&owner) = roots.get(&data.inputs[0])
                && !closures.contains(&owner)
            {
                let stored = match roots.get(&data.inputs[1]).copied() {
                    Some(value_root) => PropertyCandidate::One(value_root),
                    None => PropertyCandidate::None,
                };
                state.insert((owner, offset), stored);
            }
        }
        _ => {}
    }
}

/// Propagates candidate identities through `Op::LoadNamed` of properties on non-escaped candidate objects.
/// Returns the `(owner, offset)` pairs that are read by at least one `LoadNamed` which may yield a
/// candidate without resolving to a single unique non-escaped one.
fn propagate_loaded_roots<'w>(
    graph: &Graph,
    work: &'w Zone,
    placed: &[NodeId],
    candidates: &ZoneSet<NodeId>,
    closures: &ZoneSet<NodeId>,
    escaped: &ZoneBitSet,
    roots: &mut ZoneMap<'w, NodeId, NodeId>,
) -> ZoneSet<'w, (NodeId, u32)> {
    let block_count = graph.blocks.len();
    let mut ambiguous_loaded = ZoneSet::new_in(work);
    let mut stale: ZoneVec<(NodeId, u32)> = ZoneVec::new_in(work);

    loop {
        extend_direct_roots(graph, placed, roots);

        let mut exits: ZoneVec<Option<PropertyCandidates>> = ZoneVec::from_iter_in((0..block_count).map(|_| None), work);
        loop {
            let mut inner_changed = false;
            for (index, block) in graph.blocks.iter().enumerate() {
                let visited_exits = block
                    .predecessors
                    .iter()
                    .filter_map(|predecessor| exits[predecessor.index()].as_ref());
                let mut state = merge_property_candidates(visited_exits, work);
                for node in block.nodes() {
                    step_property_candidates(graph, node, candidates, closures, roots, &mut state, &mut stale);
                }
                if exits[index]
                    .as_ref()
                    .is_none_or(|previous| !property_candidates_equal(previous, &state))
                {
                    exits[index] = Some(state);
                    inner_changed = true;
                }
            }
            if !inner_changed {
                break;
            }
        }

        ambiguous_loaded.clear();
        let mut outer_changed = false;
        for block in &graph.blocks {
            let visited_exits = block
                .predecessors
                .iter()
                .filter_map(|predecessor| exits[predecessor.index()].as_ref());
            let mut state = merge_property_candidates(visited_exits, work);
            for node in block.nodes() {
                let data = graph.node(node);
                if let Op::LoadNamed { offset, .. } = data.op
                    && let Some(&owner) = roots.get(&data.inputs[0])
                    && !closures.contains(&owner)
                {
                    let slot = state.get(&(owner, offset)).copied().unwrap_or(PropertyCandidate::None);
                    match slot {
                        PropertyCandidate::One(value_root) if !escaped.contains(owner.index()) => {
                            if roots.get(&node) != Some(&value_root) {
                                roots.insert(node, value_root);
                                outer_changed = true;
                            }
                        }
                        PropertyCandidate::One(_) | PropertyCandidate::Multiple => {
                            ambiguous_loaded.insert((owner, offset));
                        }
                        PropertyCandidate::None => {}
                    }
                }
                step_property_candidates(graph, node, candidates, closures, roots, &mut state, &mut stale);
            }
        }
        if !outer_changed {
            break;
        }
    }

    ambiguous_loaded
}

fn analyze<'w>(graph: &Graph, work: &'w Zone, placed: &[NodeId], escaping: &[NodeId]) -> Analysis<'w> {
    let mut candidates = ZoneSet::new_in(work);
    let mut closures = ZoneSet::new_in(work);
    let mut roots = ZoneMap::new_in(work);
    for node in placed {
        match graph.node(*node).op {
            Op::AllocateObject { .. } => {}
            Op::AllocateFunction { .. } => {
                closures.insert(*node);
            }
            _ => continue,
        }
        candidates.insert(*node);
        roots.insert(*node, *node);
    }
    let mut escaped = ZoneBitSet::new_in(graph.nodes.len(), work);
    for object in escaping {
        escaped.insert(object.index());
    }
    if candidates.is_empty() {
        return Analysis {
            candidates,
            closures,
            roots,
            escaped,
            has_nested_objects: false,
        };
    }

    let ambiguous_loaded = propagate_loaded_roots(graph, work, placed, &candidates, &closures, &escaped, &mut roots);

    // NB: Code that calls run may read the legacy `arguments` of the frames
    //     of inlined calls. The runtime creates the objects among them that
    //     the code never allocated then, after nodes that guard against that
    //     (see `Op::AssumeLegacyArgumentsUnread`), except where code read
    //     them before: there, and after other nodes, they stay allocated.
    let guarded = ZoneSet::from_iter_in(
        graph
            .legacy_arguments_guards
            .iter()
            .flat_map(|(_, nodes)| nodes.iter().copied()),
        work,
    );
    let read_before = ZoneSet::from_iter_in(
        graph
            .exit_sites
            .iter()
            .filter(|(_, _, kind)| *kind == ExitKind::LegacyArgumentsRead)
            .map(|(executable, pc, _)| (*executable, *pc)),
        work,
    );
    for node in placed {
        let allocated_in = |frame_state: &FrameState| {
            !guarded.contains(node) || read_before.contains(&(frame_state.executable, frame_state.pc))
        };
        for value in graph.legacy_argument_values_read_by(*node, allocated_in) {
            if let Some(root) = roots.get(&value) {
                escaped.insert(root.index());
            }
        }
    }

    let shapes_before = shapes_before_uses(graph, work, &candidates, &roots, &mut escaped);

    // NB: Only closures escape from frame states.
    for node in placed.iter().filter(|_| !closures.is_empty()) {
        let data = graph.node(*node);
        let Some(frame_state) = data.frame_state else {
            continue;
        };
        let is_published = graph.frame_state(frame_state).parent.is_some() && lowering_info(data).publishes_frames;
        let is_call_without_frames = matches!(
            data.op,
            Op::CallDirect { inlined_frame_bytes, .. } | Op::CallNative { inlined_frame_bytes, .. }
                if inlined_frame_bytes != 0
        );
        if !is_published && !is_call_without_frames {
            continue;
        }
        for value in frame_state_values(graph, frame_state) {
            let Some(root) = roots.get(&value).copied().filter(|root| closures.contains(root)) else {
                continue;
            };
            let legacy_caller = matches!(
                graph.node(root).op,
                Op::AllocateFunction {
                    legacy_caller: true,
                    ..
                }
            );
            if is_published || legacy_caller {
                escaped.insert(root.index());
            }
        }
    }

    // Values stored into candidates: (value's candidate, the candidate it is stored into).
    let mut stored_into = ZoneVec::new_in(work);
    for node in placed {
        let data = graph.node(*node);
        for (index, input) in data.inputs.iter().enumerate() {
            let Some(root) = roots.get(input).copied() else {
                continue;
            };
            // NB: Every use of a candidate is where it has a known shape.
            let Some((shape, count)) = shapes_before.get(&(*node, root)).copied() else {
                escaped.insert(root.index());
                continue;
            };
            // NB: Closures have no properties that this pass knows.
            if closures.contains(&root) {
                if !matches!(data.op, Op::EmptyToUndefined | Op::CellAddress | Op::CheckObject) {
                    escaped.insert(root.index());
                }
                continue;
            }
            let accesses_object = match &data.op {
                Op::EmptyToUndefined | Op::CellAddress | Op::CheckObject => true,
                Op::LoadNamed { offset, .. } => *offset < count,
                Op::CheckShape { shapes } => shapes
                    .iter()
                    .any(|check| ObjectShape::Object(check.shape) == shape && check.dictionary_generation.is_none()),
                Op::InitializeNamed { offset } | Op::StoreNamed { offset, .. } if index != 1 => *offset < count,
                Op::AddNamed { offset, .. } if index != 1 => *offset == count,
                Op::InitializeNamed { offset } | Op::StoreNamed { offset, .. } | Op::AddNamed { offset, .. } => {
                    stored_into.push((root, roots.get(&data.inputs[0]).copied(), *offset));
                    true
                }
                _ => false,
            };
            if !accesses_object {
                escaped.insert(root.index());
            }
        }
        // A frame state that refers to a candidate describes it as a virtual object with the shape it has there,
        // so it escapes where that shape isn't known: at a loop header that only a back edge reaches, e.g.
        if let Some(frame_state) = data.frame_state {
            for value in frame_state_values(graph, frame_state) {
                if let Some(root) = roots.get(&value).copied()
                    && !shapes_before.contains_key(&(*node, root))
                {
                    escaped.insert(root.index());
                }
            }
        }
    }
    // An object stored into one that escapes escapes too, as does one stored into a
    // property whose load could not be resolved to a single known candidate.
    let mut changed = true;
    while changed {
        changed = false;
        for (value, target, offset) in &stored_into {
            let target_escapes = target
                .is_none_or(|target| escaped.contains(target.index()) || ambiguous_loaded.contains(&(target, *offset)));
            if target_escapes && !escaped.contains(value.index()) {
                escaped.insert(value.index());
                changed = true;
            }
        }
    }
    let has_nested_objects = stored_into
        .iter()
        .any(|(value, target, _)| target.is_some() && !escaped.contains(value.index()));
    Analysis {
        candidates,
        closures,
        roots,
        escaped,
        has_nested_objects,
    }
}

/// Merges the shapes objects have at the ends of a block's predecessors:
/// objects whose shapes differ between paths escape, and objects missing on
/// a path are not defined after the merge.
fn merge_shapes<'a, 'w: 'a>(
    mut exits: impl Iterator<Item = &'a Shapes<'w>> + Clone,
    escaped: &mut ZoneBitSet,
    work: &'w Zone,
) -> Shapes<'w> {
    let Some(first) = exits.next() else {
        return Shapes::new_in(work);
    };
    let mut merged = Shapes::with_capacity_in(first.len(), work);
    for (object, shape) in first.iter() {
        let mut kept = true;
        for exit in exits.clone() {
            match exit.get(object) {
                Some(other) if other == shape => {}
                Some(_) => {
                    escaped.insert(object.index());
                    kept = false;
                    break;
                }
                None => {
                    kept = false;
                    break;
                }
            }
        }
        if kept {
            merged.insert(*object, *shape);
        }
    }
    merged
}

/// The shape and property count each object candidate has where each node
/// uses it, or its frame state refers to it, as (node, candidate). Objects
/// whose shapes differ between paths joining, or around a loop, escape.
fn shapes_before_uses<'w>(
    graph: &Graph,
    work: &'w Zone,
    candidates: &ZoneSet<NodeId>,
    roots: &ZoneMap<NodeId, NodeId>,
    escaped: &mut ZoneBitSet,
) -> ZoneMap<'w, (NodeId, NodeId), (ObjectShape, u32)> {
    let mut before = ZoneMap::new_in(work);
    let block_count = graph.blocks.len();
    let mut entries: ZoneVec<Shapes> = ZoneVec::from_iter_in((0..block_count).map(|_| Shapes::new_in(work)), work);
    let mut exits: ZoneVec<Option<Shapes>> = ZoneVec::from_iter_in((0..block_count).map(|_| None), work);
    for (index, block) in graph.blocks.iter().enumerate() {
        let forward = block
            .predecessors
            .iter()
            .filter(|predecessor| predecessor.index() < index)
            .filter_map(|predecessor| exits[predecessor.index()].as_ref());
        let mut shapes = merge_shapes(forward, escaped, work);
        entries[index] = shapes.clone();
        for node in block.nodes() {
            let data = graph.node(node);
            let referred = data
                .frame_state
                .into_iter()
                .flat_map(|frame_state| frame_state_values(graph, frame_state));
            for value in data.inputs.iter().copied().chain(referred) {
                if let Some(root) = roots.get(&value)
                    && let Some(shape) = shapes.get(root)
                {
                    before.insert((node, *root), *shape);
                }
            }
            match data.op {
                Op::AllocateObject {
                    shape, property_count, ..
                } if candidates.contains(&node) => {
                    shapes.insert(node, (ObjectShape::Object(shape), property_count));
                }
                // NB: A closure has one shape, and no properties that this pass knows.
                Op::AllocateFunction { sample_slot, .. } if candidates.contains(&node) => {
                    shapes.insert(node, (ObjectShape::Closure(sample_slot), 0));
                }
                Op::AddNamed {
                    shape, property_count, ..
                } => {
                    if let Some(root) = roots.get(&data.inputs[0]) {
                        shapes.insert(*root, (ObjectShape::Object(shape), property_count));
                    }
                }
                _ => {}
            }
        }
        exits[index] = Some(shapes);
    }
    for (index, block) in graph.blocks.iter().enumerate() {
        for predecessor in block
            .predecessors
            .iter()
            .filter(|predecessor| predecessor.index() >= index)
        {
            let Some(exit) = exits[predecessor.index()].as_ref() else {
                continue;
            };
            for (object, shape) in entries[index].iter() {
                if exit.get(object).is_some_and(|other| other != shape) {
                    escaped.insert(object.index());
                }
            }
        }
    }
    before
}

/// The values the frame states in the chain `frame_state` starts refer to.
fn frame_state_values<'g>(graph: &'g Graph, frame_state: FrameStateId) -> impl Iterator<Item = NodeId> + 'g {
    graph
        .frame_state_chain(frame_state)
        .flat_map(|id| graph.frame_state(id).values.iter().map(|(_, value)| *value))
}

/// The value of each property of each replaced object at one point.
type Properties<'w> = ZoneMap<'w, (NodeId, u32), NodeId>;

pub fn run(graph: &mut Graph, work: &Zone, steps: &mut [Zone; 2]) {
    let [step, _] = steps;
    let placed = placed_nodes(graph, work);
    let mut escaping = ZoneVec::new_in(work);
    loop {
        // NB: Each trial makes an analysis and a copy of the graph, which go when it ends.
        let done = step.scope(|step| {
            let analysis = analyze(graph, step, &placed, &escaping);
            // NB: Only objects stored into others can be values of phis of
            //     properties.
            if !analysis.has_nested_objects {
                replace_objects(graph, &analysis, step)
                    .expect("objects not stored into others merge in no phi of properties");
                return true;
            }
            // NB: A trial leaves the graph half edited where it fails, so it edits a copy, and the graph gets the
            //     same edits where it works.
            let mut copy = graph.clone_in(step);
            match replace_objects(&mut copy, &analysis, step) {
                Ok(()) => {
                    replace_objects(graph, &analysis, step).expect("the edits of a copy of the graph worked");
                    true
                }
                Err(objects) => {
                    escaping.extend_from_slice(objects);
                    false
                }
            }
        });
        if done {
            break;
        }
    }
    resolve_legacy_arguments_guards(graph, work);
}

/// Makes the `AssumeLegacyArgumentsUnread` nodes after nodes whose code may
/// read objects the code never allocated through legacy `arguments` (see
/// `Graph::defers_legacy_argument_objects()`) `AssumeValid` nodes, and
/// removes the others.
fn resolve_legacy_arguments_guards(graph: &mut Graph, work: &Zone) {
    let mut placed = ZoneBitSet::new_in(graph.nodes.len(), work);
    for node in placed_nodes(graph, work) {
        placed.insert(node.index());
    }
    let mut removed = ZoneBitSet::new_in(graph.nodes.len(), work);
    for (guard, nodes) in graph.legacy_arguments_guards.take() {
        let needed = nodes
            .iter()
            .any(|node| placed.contains(node.index()) && graph.defers_legacy_argument_objects(*node));
        if needed {
            graph.nodes[guard.index()].op = Op::AssumeValid;
        } else {
            removed.insert(guard.index());
        }
    }
    edit::remove_nodes(graph, &removed);
}

/// Lists that `virtualize_frame_state()` uses for each frame state, which it
/// empties when it is done with them.
struct Scratch<'w> {
    /// A frame state chain, innermost frame first.
    chain: ZoneVec<'w, FrameStateId>,
    /// The virtual object of each replaced object, made once for a point.
    objects: ZoneMap<'w, NodeId, NodeId>,
    /// The virtual objects whose inputs are their properties.
    filled: ZoneVec<'w, NodeId>,
    inputs: ZoneVec<'w, NodeId>,
}

/// Replaces the objects of `analysis` that do not escape. Fails with the
/// replaced objects that would be the values of phis of properties where
/// paths merge, which must escape instead, leaving `graph` half edited.
fn replace_objects<'w>(graph: &mut Graph, analysis: &Analysis, work: &'w Zone) -> Result<(), &'w [NodeId]> {
    if analysis
        .candidates
        .iter()
        .all(|candidate| analysis.escaped.contains(candidate.index()))
    {
        return Ok(());
    }
    let is_replaced = |value: NodeId| {
        analysis
            .root(value)
            .is_some_and(|root| !analysis.escaped.contains(root.index()))
    };

    let mut constants = Constants::new(graph, work);
    let undefined = constants.get(graph, value::UNDEFINED);
    let mut replacements = Replacements::new(graph, work);
    let mut removed = ZoneBitSet::new_in(graph.nodes.len(), work);
    let block_count = graph.blocks.len();
    let mut exit_properties: ZoneVec<Option<Properties>> = ZoneVec::from_iter_in((0..block_count).map(|_| None), work);
    let mut exit_shapes: ZoneVec<Option<Shapes>> = ZoneVec::from_iter_in((0..block_count).map(|_| None), work);
    // Loop header phis whose inputs along back edges are filled in last:
    // (phi, block, property).
    let mut pending_phis: ZoneVec<(NodeId, BlockId, (NodeId, u32))> = ZoneVec::new_in(work);
    // Replaced objects that would be values of those phis.
    let mut conflicts: ZoneVec<NodeId> = ZoneVec::new_in(work);
    let mut predecessors = ZoneVec::new_in(work);
    let mut values = ZoneVec::new_in(work);
    let mut nodes = ZoneVec::new_in(work);
    let mut scratch = Scratch {
        chain: ZoneVec::new_in(work),
        objects: ZoneMap::new_in(work),
        filled: ZoneVec::new_in(work),
        inputs: ZoneVec::new_in(work),
    };

    for block_index in 0..block_count {
        let block = BlockId::from_index(block_index);
        predecessors.assign(&graph.block(block).predecessors);
        let mut forward = predecessors
            .iter()
            .filter(|predecessor| predecessor.index() < block_index)
            .copied();
        let first = forward.next();
        let forward_count = forward.count() + usize::from(first.is_some());
        let mut properties = Properties::new_in(work);
        // NB: Replaced objects have the same shape on every path.
        let mut shapes = first
            .and_then(|first| exit_shapes[first.index()].clone())
            .unwrap_or_else(|| Shapes::new_in(work));
        if let Some(first) = first
            && let Some(first_properties) = exit_properties[first.index()].as_ref()
        {
            let has_back_edges = forward_count < predecessors.len();
            for (key, first_value) in first_properties.iter() {
                let (key, first_value) = (*key, *first_value);
                values.clear();
                let mut defined = true;
                for predecessor in &predecessors {
                    let value = if predecessor.index() < block_index {
                        exit_properties[predecessor.index()]
                            .as_ref()
                            .and_then(|exit| exit.get(&key).copied())
                    } else {
                        Some(first_value)
                    };
                    match value {
                        Some(value) => values.push(value),
                        None => {
                            defined = false;
                            break;
                        }
                    }
                }
                // NB: An object missing on a path is not defined there, so
                //     nothing after the merge uses it.
                if !defined {
                    continue;
                }
                if !has_back_edges && values.iter().all(|value| *value == first_value) {
                    properties.insert(key, first_value);
                    continue;
                }
                conflicts.extend(
                    values
                        .iter()
                        .map(|value| replacements.resolve(*value))
                        .filter(|value| is_replaced(*value))
                        .filter_map(|value| analysis.root(value)),
                );
                let phi = graph.add(Op::Phi, &values, Some(Repr::Tagged), 0);
                graph.blocks[block_index].phis.push(phi);
                if has_back_edges {
                    pending_phis.push((phi, block, key));
                }
                properties.insert(key, phi);
            }
        }

        nodes.clear();
        nodes.extend(
            graph
                .block(block)
                .body
                .iter()
                .chain(&graph.block(block).control)
                .copied(),
        );
        for node in &nodes {
            let node = *node;
            let data = graph.node(node);
            let (node_op, first_input, second_input, node_repr, node_frame_state) = (
                data.op.clone(),
                data.inputs.first().copied(),
                data.inputs.get(1).copied(),
                data.repr,
                data.frame_state,
            );
            let second_input = || second_input.expect("stores have a value");
            if let Some(frame_state) = node_frame_state {
                let new_frame_state = virtualize_frame_state(
                    graph,
                    analysis,
                    (&is_replaced, &replacements),
                    (&properties, &shapes),
                    frame_state,
                    &mut scratch,
                );
                graph.nodes[node.index()].frame_state = new_frame_state.or(node_frame_state);
            }
            let object = first_input.filter(|object| is_replaced(*object));
            match node_op {
                Op::AllocateObject {
                    shape, property_count, ..
                } if is_replaced(node) => {
                    for offset in 0..property_count {
                        properties.insert((node, offset), undefined);
                    }
                    shapes.insert(node, (ObjectShape::Object(shape), property_count));
                    removed.insert(node.index());
                }
                Op::AllocateFunction { sample_slot, .. } if is_replaced(node) => {
                    shapes.insert(node, (ObjectShape::Closure(sample_slot), 0));
                    removed.insert(node.index());
                }
                Op::AddNamed {
                    offset,
                    shape,
                    property_count,
                } if object.is_some() => {
                    let root = analysis
                        .root(object.expect("checked"))
                        .expect("replaced objects have roots");
                    properties.insert((root, offset), replacements.resolve(second_input()));
                    shapes.insert(root, (ObjectShape::Object(shape), property_count));
                    removed.insert(node.index());
                }
                Op::InitializeNamed { offset } | Op::StoreNamed { offset, .. } if object.is_some() => {
                    let root = analysis
                        .root(object.expect("checked"))
                        .expect("replaced objects have roots");
                    properties.insert((root, offset), replacements.resolve(second_input()));
                    removed.insert(node.index());
                }
                Op::LoadNamed { offset, .. } if object.is_some() => {
                    let root = analysis
                        .root(object.expect("checked"))
                        .expect("replaced objects have roots");
                    let value = properties.get(&(root, offset)).copied().unwrap_or(undefined);
                    replacements.replace(node, value);
                    removed.insert(node.index());
                }
                Op::CheckShape { .. } | Op::CheckObject | Op::EmptyToUndefined | Op::CellAddress
                    if object.is_some() =>
                {
                    // NB: What a removed check refined is the object itself.
                    if node_op.refined_input().is_some() && node_repr.is_some() {
                        replacements.replace(node, object.expect("checked"));
                    }
                    removed.insert(node.index());
                }
                _ => {}
            }
        }
        exit_properties[block_index] = Some(properties);
        exit_shapes[block_index] = Some(shapes);
    }

    for (phi, block, key) in pending_phis.drain_all() {
        predecessors.assign(&graph.block(block).predecessors);
        for (index, predecessor) in predecessors.iter().enumerate() {
            if predecessor.index() < block.index() {
                continue;
            }
            // NB: A path that does not define the object leaves the phi's
            //     value as it is.
            let value = exit_properties[predecessor.index()]
                .as_ref()
                .and_then(|exit| exit.get(&key).copied())
                .unwrap_or(phi);
            let value = replacements.resolve(value);
            if is_replaced(value) {
                conflicts.extend(analysis.root(value));
            }
            graph.nodes[phi.index()].inputs[index] = value;
        }
    }

    if !conflicts.is_empty() {
        conflicts.sort_unstable();
        conflicts.dedup();
        return Err(conflicts.into_slice());
    }
    replacements.apply(graph);
    edit::remove_nodes(graph, &removed);
    edit::remove_trivial_phis(graph, work);
    Ok(())
}

/// A copy of the frame state chain `frame_state` with the objects that were
/// replaced made virtual objects with the shapes and property values they
/// have there, or `None` if it refers to no such object.
fn virtualize_frame_state(
    graph: &mut Graph,
    analysis: &Analysis,
    (is_replaced, replacements): (&dyn Fn(NodeId) -> bool, &Replacements),
    (properties, shapes): (&Properties, &Shapes),
    frame_state: FrameStateId,
    scratch: &mut Scratch,
) -> Option<FrameStateId> {
    let refers_to_replaced = graph.frame_state_chain(frame_state).any(|id| {
        graph
            .frame_state(id)
            .values
            .iter()
            .any(|(_, value)| is_replaced(replacements.resolve(*value)))
    });
    if !refers_to_replaced {
        return None;
    }
    let Scratch {
        chain,
        objects,
        filled,
        inputs,
    } = scratch;
    chain.clear();
    chain.extend(graph.frame_state_chain(frame_state));
    objects.clear();
    filled.clear();
    // The virtual object of each replaced object, made once for this point.
    let virtual_object = |graph: &mut Graph, objects: &mut ZoneMap<NodeId, NodeId>, value: NodeId| -> NodeId {
        let value = replacements.resolve(value);
        if !is_replaced(value) {
            return value;
        }
        let root = analysis.root(value).expect("replaced objects have roots");
        if let Some(object) = objects.get(&root) {
            return *object;
        }
        let (shape, _) = *shapes.get(&root).expect("replaced objects have shapes");
        let kind = match shape {
            ObjectShape::Closure(sample_slot) => VirtualObjectKind::Closure { sample_slot },
            ObjectShape::Object(shape) => VirtualObjectKind::Object { shape },
        };
        let object = graph.add(
            Op::VirtualObject { kind, allocation: root },
            &[],
            Some(Repr::Tagged),
            graph.node(root).pc,
        );
        objects.insert(root, object);
        object
    };
    let mut parent = None;
    for id in chain.iter().rev() {
        let mut copy = graph.frame_state(*id).clone();
        for (_, value) in &mut copy.values {
            *value = virtual_object(graph, objects, *value);
        }
        copy.parent = parent;
        parent = Some(graph.add_frame_state(copy));
    }
    // The properties of the virtual objects, which may be virtual objects
    // themselves.
    loop {
        let Some((root, object)) = objects
            .iter()
            .map(|(root, object)| (*root, *object))
            .find(|(_, object)| !filled.contains(object))
        else {
            break;
        };
        filled.push(object);
        inputs.clear();
        // NB: The environments of a closure are what its allocation had.
        if analysis.closures.contains(&root) {
            inputs.extend(graph.node(root).inputs.iter().map(|input| replacements.resolve(*input)));
            graph.nodes[object.index()].inputs.assign(inputs);
            continue;
        }
        let (_, property_count) = *shapes.get(&root).expect("replaced objects have shapes");
        for offset in 0..property_count {
            let property = properties
                .get(&(root, offset))
                .copied()
                .expect("replaced objects have every property");
            let value = virtual_object(graph, objects, property);
            inputs.push(value);
        }
        graph.nodes[object.index()].inputs.assign(inputs);
    }
    parent
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::BranchCondition;

    fn run_pass(graph: &mut Graph) {
        let mut steps = [Zone::new(1 << 20, c"test-step-0"), Zone::new(1 << 20, c"test-step-1")];
        run(graph, crate::test_zone(), &mut steps);
    }

    fn count_allocations(graph: &Graph) -> usize {
        graph
            .blocks
            .iter()
            .flat_map(Block::nodes)
            .filter(|node| matches!(graph.node(*node).op, Op::AllocateObject { .. }))
            .count()
    }

    fn alloc_object(graph: &mut Graph, block: usize, shape_id: u64, property_count: u32) -> NodeId {
        let node = graph.add(
            Op::AllocateObject {
                shape: CellId::from_address(shape_id),
                property_count,
                reserve: property_count,
            },
            &[],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[block].body.push(node);
        node
    }

    #[test]
    fn nested_object_read_through_property_is_scalar_replaced() {
        let mut graph = Graph::default();
        graph.add_block(Block::default());
        let forty_two = graph.add(Op::Constant(42), &[], Some(Repr::Tagged), 0);
        let inner = alloc_object(&mut graph, 0, 1, 1);
        let store_x = graph.add(Op::InitializeNamed { offset: 0 }, &[inner, forty_two], None, 0);
        graph.blocks[0].body.push(store_x);
        let outer = alloc_object(&mut graph, 0, 2, 1);
        let store_a = graph.add(Op::InitializeNamed { offset: 0 }, &[outer, inner], None, 0);
        graph.blocks[0].body.push(store_a);
        let load_a = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[outer],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[0].body.push(load_a);
        let load_x = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[load_a],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[0].body.push(load_x);
        let ret = graph.add(Op::Return, &[load_x], None, 0);
        graph.blocks[0].control = Some(ret);

        run_pass(&mut graph);

        assert_eq!(count_allocations(&graph), 0);
        assert_eq!(graph.node(ret).inputs.as_slice(), &[forty_two]);
    }

    #[test]
    fn deeply_nested_chain_and_mutation_through_load_are_scalar_replaced() {
        let mut graph = Graph::default();
        graph.add_block(Block::default());
        let one = graph.add(Op::Constant(1), &[], Some(Repr::Tagged), 0);
        let seven = graph.add(Op::Constant(7), &[], Some(Repr::Tagged), 0);
        let c = alloc_object(&mut graph, 0, 1, 1);
        let init_c = graph.add(Op::InitializeNamed { offset: 0 }, &[c, one], None, 0);
        graph.blocks[0].body.push(init_c);
        let b = alloc_object(&mut graph, 0, 2, 1);
        let init_b = graph.add(Op::InitializeNamed { offset: 0 }, &[b, c], None, 0);
        graph.blocks[0].body.push(init_b);
        let a = alloc_object(&mut graph, 0, 3, 1);
        let init_a = graph.add(Op::InitializeNamed { offset: 0 }, &[a, b], None, 0);
        graph.blocks[0].body.push(init_a);

        let load_b = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[a],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[0].body.push(load_b);
        let load_c = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[load_b],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[0].body.push(load_c);
        let mutate_c = graph.add(
            Op::StoreNamed {
                offset: 0,
                holds_data: true,
            },
            &[load_c, seven],
            None,
            0,
        );
        graph.blocks[0].body.push(mutate_c);
        let read_c_x = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[c],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[0].body.push(read_c_x);
        let ret = graph.add(Op::Return, &[read_c_x], None, 0);
        graph.blocks[0].control = Some(ret);

        run_pass(&mut graph);

        assert_eq!(count_allocations(&graph), 0);
        assert_eq!(graph.node(ret).inputs.as_slice(), &[seven]);
    }

    #[test]
    fn nested_object_escaping_through_loaded_property_keeps_inner_allocated() {
        let mut graph = Graph::default();
        graph.add_block(Block::default());
        let inner = alloc_object(&mut graph, 0, 1, 1);
        let outer = alloc_object(&mut graph, 0, 2, 1);
        let store_a = graph.add(Op::InitializeNamed { offset: 0 }, &[outer, inner], None, 0);
        graph.blocks[0].body.push(store_a);
        let load_a = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[outer],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[0].body.push(load_a);
        let ret = graph.add(Op::Return, &[load_a], None, 0);
        graph.blocks[0].control = Some(ret);

        run_pass(&mut graph);

        assert_eq!(count_allocations(&graph), 1);
        assert!(graph.blocks[0].body.contains(&inner));
        assert!(!graph.blocks[0].body.contains(&outer));
        assert_eq!(graph.node(ret).inputs.as_slice(), &[inner]);
    }

    #[test]
    fn conflicting_stores_to_loaded_property_escape_candidates() {
        let mut graph = Graph::default();
        let entry = graph.add_block(Block::default());
        let left = graph.add_block(Block::default());
        let right = graph.add_block(Block::default());
        let merge = graph.add_block(Block::default());
        graph.blocks[left.index()].predecessors.push(entry);
        graph.blocks[right.index()].predecessors.push(entry);
        graph.blocks[merge.index()].predecessors.push(left);
        graph.blocks[merge.index()].predecessors.push(right);

        let cond = graph.add(Op::Constant(1), &[], Some(Repr::Bool), 0);
        let one = graph.add(Op::Constant(1), &[], Some(Repr::Tagged), 0);
        let two = graph.add(Op::Constant(2), &[], Some(Repr::Tagged), 0);
        let outer = alloc_object(&mut graph, entry.index(), 10, 1);
        let inner1 = alloc_object(&mut graph, entry.index(), 1, 1);
        let init1 = graph.add(Op::InitializeNamed { offset: 0 }, &[inner1, one], None, 0);
        graph.blocks[entry.index()].body.push(init1);
        let inner2 = alloc_object(&mut graph, entry.index(), 1, 1);
        let init2 = graph.add(Op::InitializeNamed { offset: 0 }, &[inner2, two], None, 0);
        graph.blocks[entry.index()].body.push(init2);
        let branch = graph.add(
            Op::Branch {
                condition: BranchCondition::Bool,
                if_true: left,
                if_false: right,
            },
            &[cond],
            None,
            0,
        );
        graph.blocks[entry.index()].control = Some(branch);

        let store_left = graph.add(
            Op::StoreNamed {
                offset: 0,
                holds_data: true,
            },
            &[outer, inner1],
            None,
            0,
        );
        graph.blocks[left.index()].body.push(store_left);
        graph.blocks[left.index()].control = Some(graph.add(Op::Jump { target: merge }, &[], None, 0));

        let store_right = graph.add(
            Op::StoreNamed {
                offset: 0,
                holds_data: true,
            },
            &[outer, inner2],
            None,
            0,
        );
        graph.blocks[right.index()].body.push(store_right);
        graph.blocks[right.index()].control = Some(graph.add(Op::Jump { target: merge }, &[], None, 0));

        let load_a = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[outer],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[merge.index()].body.push(load_a);
        let load_x = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[load_a],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[merge.index()].body.push(load_x);
        let ret = graph.add(Op::Return, &[load_x], None, 0);
        graph.blocks[merge.index()].control = Some(ret);

        run_pass(&mut graph);

        // Both inner objects must stay allocated because merge can read either; outer is still scalar-replaced.
        assert_eq!(count_allocations(&graph), 2);
        assert!(graph.blocks[entry.index()].body.contains(&inner1));
        assert!(graph.blocks[entry.index()].body.contains(&inner2));
        assert!(!graph.blocks[entry.index()].body.contains(&outer));
    }

    #[test]
    fn loop_backedge_overwrite_of_loaded_property_escapes_candidates() {
        let mut graph = Graph::default();
        let entry = graph.add_block(Block::default());
        let header = graph.add_block(Block::default());
        let exit = graph.add_block(Block::default());
        graph.blocks[header.index()].predecessors.push(entry);
        graph.blocks[header.index()].predecessors.push(header);
        graph.blocks[exit.index()].predecessors.push(header);

        let cond = graph.add(Op::Constant(1), &[], Some(Repr::Bool), 0);
        let outer = alloc_object(&mut graph, entry.index(), 10, 1);
        let inner1 = alloc_object(&mut graph, entry.index(), 1, 1);
        let inner2 = alloc_object(&mut graph, entry.index(), 1, 1);
        let init_a = graph.add(Op::InitializeNamed { offset: 0 }, &[outer, inner1], None, 0);
        graph.blocks[entry.index()].body.push(init_a);
        graph.blocks[entry.index()].control = Some(graph.add(Op::Jump { target: header }, &[], None, 0));

        let load_a = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[outer],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[header.index()].body.push(load_a);
        let load_x = graph.add(
            Op::LoadNamed {
                offset: 0,
                holds_data: true,
            },
            &[load_a],
            Some(Repr::Tagged),
            0,
        );
        graph.blocks[header.index()].body.push(load_x);
        let overwrite_a = graph.add(
            Op::StoreNamed {
                offset: 0,
                holds_data: true,
            },
            &[outer, inner2],
            None,
            0,
        );
        graph.blocks[header.index()].body.push(overwrite_a);
        graph.blocks[header.index()].control = Some(graph.add(
            Op::Branch {
                condition: BranchCondition::Bool,
                if_true: header,
                if_false: exit,
            },
            &[cond],
            None,
            0,
        ));

        let ret = graph.add(Op::Return, &[load_x], None, 0);
        graph.blocks[exit.index()].control = Some(ret);

        run_pass(&mut graph);

        assert_eq!(count_allocations(&graph), 2);
        assert!(graph.blocks[entry.index()].body.contains(&inner1));
        assert!(graph.blocks[entry.index()].body.contains(&inner2));
        assert!(!graph.blocks[entry.index()].body.contains(&outer));
    }
}
