/*
 * Copyright (c) 2026, Tim Ledbetter <tim.ledbetter@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

use libgfx_rust::bsp_tree::{
    BspPolygon, map_polygon_through_projection, map_rect_through_projection, polygon_crosses_eye_plane,
    split_and_sort_polygons_back_to_front,
};
use libgfx_rust::filter::Filter;
use libgfx_rust::{
    CompositingAndBlendingOperator, FloatMatrix4x4, FloatRect, FloatVector3, IntRect, enclosing_int_rect,
};

use super::commands::{DisplayListCommandRun, EffectNodeIndex, SpatialNodeIndex};
use crate::visual_context::queries::TreeCullingScratch;
use crate::visual_context::{EffectNode, EffectNodeData, NO_SORTING_CONTEXT, SortingContexts};

struct LeafBounds {
    leaf: SpatialNodeIndex,
    bounds: FloatRect,
    unbounded: bool,
}

struct PlaneRunSpan {
    first_run: u32,
    run_count: u32,
    leaf: SpatialNodeIndex,
    context: SpatialNodeIndex,
    bounds_in_leaf_of_each_enclosing_context: Vec<LeafBounds>,
    has_filter: bool,
    reads_external_backdrop: bool,
}

#[derive(Clone, Copy)]
struct RunSpanPlacement {
    child_context: SpatialNodeIndex,
    leaf: SpatialNodeIndex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepthSortedReplayStep {
    RunSpan {
        first_run: u32,
        run_count: u32,
    },
    PushPlaneClip {
        vertex_offset: u32,
        vertex_count: u32,
    },
    PopPlaneClip,
    BeginSplitPlaneRaster {
        plane_id: u32,
        device_bounds: IntRect,
    },
    EndSplitPlaneRaster {
        plane_id: u32,
    },
    DrawSplitPlaneRaster {
        plane_id: u32,
        release_after_draw: bool,
    },
}

pub struct DepthSortedReplayPlan {
    pub steps: Vec<DepthSortedReplayStep>,
    pub vertices: Vec<FloatVector3>,
}

struct DepthSortedPlanBuilder<'a> {
    contexts: &'a SortingContexts,
    transform_palette: &'a [FloatMatrix4x4],
    leaf_to_context_palette: &'a [FloatMatrix4x4],
    steps: Vec<DepthSortedReplayStep>,
    vertices: Vec<FloatVector3>,
    next_split_plane_raster_id: u32,
}

fn device_bounds_of_polygon(vertices: &[FloatVector3]) -> Option<IntRect> {
    let mut vertices = vertices.iter();
    let first = vertices.next()?;
    let mut min_x = first.x;
    let mut min_y = first.y;
    let mut max_x = first.x;
    let mut max_y = first.y;
    for vertex in vertices {
        min_x = min_x.min(vertex.x);
        min_y = min_y.min(vertex.y);
        max_x = max_x.max(vertex.x);
        max_y = max_y.max(vertex.y);
    }
    const SPLIT_PLANE_RASTER_AA_MARGIN_IN_DEVICE_PIXELS: f32 = 2.0;
    let rect = FloatRect::new(min_x, min_y, max_x - min_x, max_y - min_y).inflated(
        SPLIT_PLANE_RASTER_AA_MARGIN_IN_DEVICE_PIXELS * 2.0,
        SPLIT_PLANE_RASTER_AA_MARGIN_IN_DEVICE_PIXELS * 2.0,
    );
    let (left, top, right, bottom) = (
        rect.x.floor(),
        rect.y.floor(),
        rect.right().ceil(),
        rect.bottom().ceil(),
    );
    let fits_in_int_rect = |value: f32| value.is_finite() && value >= i32::MIN as f32 && value < i32::MAX as f32;
    if ![left, top, right, bottom, right - left, bottom - top]
        .into_iter()
        .all(fits_in_int_rect)
    {
        return None;
    }
    let bounds = enclosing_int_rect(rect);
    (!bounds.is_empty()).then_some(bounds)
}

impl DepthSortedPlanBuilder<'_> {
    fn emit_run_spans(&mut self, run_spans: &[PlaneRunSpan], enclosing_context: SpatialNodeIndex) {
        let mut index = 0;
        while index < run_spans.len() {
            let child_context =
                place_run_span_within(&run_spans[index], enclosing_context, self.contexts).child_context;
            if child_context == NO_SORTING_CONTEXT {
                self.steps.push(DepthSortedReplayStep::RunSpan {
                    first_run: run_spans[index].first_run,
                    run_count: run_spans[index].run_count,
                });
                index += 1;
                continue;
            }
            let mut end_of_spans_in_child_context = index + 1;
            while end_of_spans_in_child_context < run_spans.len()
                && place_run_span_within(
                    &run_spans[end_of_spans_in_child_context],
                    enclosing_context,
                    self.contexts,
                )
                .child_context
                    == child_context
            {
                end_of_spans_in_child_context += 1;
            }
            self.sort_and_emit_context(&run_spans[index..end_of_spans_in_child_context], child_context);
            index = end_of_spans_in_child_context;
        }
    }

    fn sort_and_emit_context(&mut self, run_spans: &[PlaneRunSpan], sorting_context: SpatialNodeIndex) {
        // Not whole planes: separate spans of one plane interleaved with a coplanar sibling keep their recorded
        // positions relative to it, as coplanar planes render in painting order.
        struct ConsecutiveSpansOfOnePlane {
            leaf: SpatialNodeIndex,
            begin: usize,
            end: usize,
            bounds: FloatRect,
            unbounded: bool,
            has_filter: bool,
            reads_external_backdrop: bool,
        }

        let mut sorting_units: Vec<ConsecutiveSpansOfOnePlane> = Vec::new();
        for (index, run_span) in run_spans.iter().enumerate() {
            let leaf = place_run_span_within(run_span, sorting_context, self.contexts).leaf;
            if sorting_units.last().is_none_or(|unit| unit.leaf != leaf) {
                sorting_units.push(ConsecutiveSpansOfOnePlane {
                    leaf,
                    begin: index,
                    end: index + 1,
                    bounds: FloatRect::default(),
                    unbounded: false,
                    has_filter: false,
                    reads_external_backdrop: false,
                });
            } else {
                sorting_units.last_mut().unwrap().end = index + 1;
            }
            let unit = sorting_units.last_mut().unwrap();
            unit.has_filter |= run_span.has_filter;
            unit.reads_external_backdrop |= run_span.reads_external_backdrop;
            for leaf_bounds in &run_span.bounds_in_leaf_of_each_enclosing_context {
                if leaf_bounds.leaf == leaf {
                    unit.bounds = unit.bounds.united(leaf_bounds.bounds);
                    unit.unbounded |= leaf_bounds.unbounded;
                }
            }
        }

        if sorting_units.iter().any(|unit| unit.unbounded) {
            self.emit_run_spans(run_spans, sorting_context);
            return;
        }

        let context_to_device = self.transform_palette[sorting_context.0 as usize];
        let Some(device_to_context) = context_to_device.inverse() else {
            self.emit_run_spans(run_spans, sorting_context);
            return;
        };
        let mut eye = device_to_context.map_vector4([0.0, 0.0, 1.0, 0.0]);
        if eye[3] < 0.0 {
            eye = [-eye[0], -eye[1], -eye[2], -eye[3]];
        }

        const MARGIN_KEEPING_SPLIT_CLIPS_CLEAR_OF_ANTIALIASED_EDGES: f32 = 4.0;
        let mut polygons = Vec::new();
        let mut device_bounds_by_unit = vec![None; sorting_units.len()];
        for (unit_index, unit) in sorting_units.iter().enumerate() {
            if unit.bounds.is_empty() {
                continue;
            }
            let leaf_to_context = self.leaf_to_context_palette[unit.leaf.0 as usize];
            let vertices = map_rect_through_projection(
                leaf_to_context,
                unit.bounds.inflated(
                    MARGIN_KEEPING_SPLIT_CLIPS_CLEAR_OF_ANTIALIASED_EDGES,
                    MARGIN_KEEPING_SPLIT_CLIPS_CLEAR_OF_ANTIALIASED_EDGES,
                ),
            );
            let lies_behind_eye_in_context = vertices.len() < 3;
            if lies_behind_eye_in_context {
                continue;
            }
            let device_vertices = map_polygon_through_projection(context_to_device, &vertices);
            let lies_behind_eye_on_device = device_vertices.len() < 3;
            if lies_behind_eye_on_device {
                continue;
            }
            if unit.has_filter && !unit.reads_external_backdrop {
                device_bounds_by_unit[unit_index] = device_bounds_of_polygon(&device_vertices);
            }
            polygons.push(BspPolygon {
                vertices,
                plane_index: unit_index,
                clipped: false,
            });
        }

        struct EmittedPolygon {
            plane_index: usize,
            clip_vertices: Option<Vec<FloatVector3>>,
        }

        let sorted_polygons = split_and_sort_polygons_back_to_front(polygons, eye, context_to_device);
        let mut emitted_polygons = Vec::with_capacity(sorted_polygons.len());
        let mut unit_has_clipped_piece = vec![false; sorting_units.len()];
        let mut remaining_draws_by_unit = vec![0usize; sorting_units.len()];
        for polygon in sorted_polygons {
            let clip_vertices = if polygon.clipped || polygon_crosses_eye_plane(context_to_device, &polygon.vertices) {
                let clip_vertices = map_polygon_through_projection(context_to_device, &polygon.vertices);
                if clip_vertices.len() < 3 {
                    continue;
                }
                Some(clip_vertices)
            } else {
                None
            };
            if polygon.clipped {
                unit_has_clipped_piece[polygon.plane_index] = true;
            }
            remaining_draws_by_unit[polygon.plane_index] += 1;
            emitted_polygons.push(EmittedPolygon {
                plane_index: polygon.plane_index,
                clip_vertices,
            });
        }

        // Rasterize any BSP-split plane that carries filter effects once offscreen in full, so filters
        // evaluate across the uncut plane rather than independently inside each clipped piece.
        let mut split_plane_raster_id_by_unit = vec![None; sorting_units.len()];
        for (unit_index, unit) in sorting_units.iter().enumerate() {
            if !unit_has_clipped_piece[unit_index] || remaining_draws_by_unit[unit_index] == 0 {
                continue;
            }
            let Some(device_bounds) = device_bounds_by_unit[unit_index] else {
                continue;
            };
            let plane_id = self.next_split_plane_raster_id;
            self.next_split_plane_raster_id += 1;
            split_plane_raster_id_by_unit[unit_index] = Some(plane_id);
            self.steps.push(DepthSortedReplayStep::BeginSplitPlaneRaster {
                plane_id,
                device_bounds,
            });
            self.emit_run_spans(&run_spans[unit.begin..unit.end], sorting_context);
            self.steps
                .push(DepthSortedReplayStep::EndSplitPlaneRaster { plane_id });
        }

        for emitted in emitted_polygons {
            let unit = &sorting_units[emitted.plane_index];
            let emit_content = |builder: &mut Self, remaining: &mut [usize]| {
                if let Some(plane_id) = split_plane_raster_id_by_unit[emitted.plane_index] {
                    remaining[emitted.plane_index] -= 1;
                    let release_after_draw = remaining[emitted.plane_index] == 0;
                    builder.steps.push(DepthSortedReplayStep::DrawSplitPlaneRaster {
                        plane_id,
                        release_after_draw,
                    });
                } else {
                    builder.emit_run_spans(&run_spans[unit.begin..unit.end], sorting_context);
                }
            };

            if let Some(clip_vertices) = emitted.clip_vertices {
                self.steps.push(DepthSortedReplayStep::PushPlaneClip {
                    vertex_offset: self.vertices.len() as u32,
                    vertex_count: clip_vertices.len() as u32,
                });
                self.vertices.extend(clip_vertices);
                emit_content(self, &mut remaining_draws_by_unit);
                self.steps.push(DepthSortedReplayStep::PopPlaneClip);
            } else {
                emit_content(self, &mut remaining_draws_by_unit);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct LeafMapping {
    leaf: SpatialNodeIndex,
    to_leaf: Option<FloatMatrix4x4>,
    unbounded: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct LeafMappingsKey {
    leaf: SpatialNodeIndex,
    context: SpatialNodeIndex,
    spatial_node: SpatialNodeIndex,
}

fn ensure_mappings_to_enclosing_leaves(
    key: LeafMappingsKey,
    mappings_key: &mut Option<LeafMappingsKey>,
    mappings: &mut Vec<LeafMapping>,
    contexts: &SortingContexts,
    transform_palette: &[FloatMatrix4x4],
) {
    if *mappings_key == Some(key) {
        return;
    }
    *mappings_key = Some(key);
    mappings.clear();
    let mut leaf = key.leaf;
    let mut sorting_context = key.context;
    while sorting_context != NO_SORTING_CONTEXT {
        if key.spatial_node == leaf {
            mappings.push(LeafMapping {
                leaf,
                to_leaf: None,
                unbounded: false,
            });
        } else if let Some(inverse) = transform_palette[leaf.0 as usize].inverse() {
            mappings.push(LeafMapping {
                leaf,
                to_leaf: Some(inverse.multiplied(transform_palette[key.spatial_node.0 as usize])),
                unbounded: false,
            });
        } else {
            mappings.push(LeafMapping {
                leaf,
                to_leaf: None,
                unbounded: true,
            });
        }
        let Some(link) = contexts.links.get(&sorting_context.0) else {
            break;
        };
        leaf = link.parent_leaf;
        sorting_context = link.parent_context;
    }
}

fn bounds_of_mapped_rect(matrix: FloatMatrix4x4, rect: FloatRect) -> FloatRect {
    let mut vertices = map_rect_through_projection(matrix, rect).into_iter();
    let Some(first) = vertices.next() else {
        return FloatRect::default();
    };
    let mut min_x = first.x;
    let mut min_y = first.y;
    let mut max_x = first.x;
    let mut max_y = first.y;
    for vertex in vertices {
        if vertex.x < min_x {
            min_x = vertex.x;
        }
        if vertex.y < min_y {
            min_y = vertex.y;
        }
        if max_x < vertex.x {
            max_x = vertex.x;
        }
        if max_y < vertex.y {
            max_y = vertex.y;
        }
    }
    FloatRect::new(min_x, min_y, max_x - min_x, max_y - min_y)
}

fn rect_is_finite(rect: FloatRect) -> bool {
    rect.x.is_finite() && rect.y.is_finite() && rect.width.is_finite() && rect.height.is_finite()
}

struct RunEffectBounds {
    spatial_node: SpatialNodeIndex,
    rect: FloatRect,
    unbounded: bool,
    has_filter: bool,
    reads_external_backdrop: bool,
}

fn expand_run_bounds_through_context_effects(
    start_space: SpatialNodeIndex,
    start_rect: FloatRect,
    mut effect: EffectNodeIndex,
    effect_nodes: &[EffectNode],
    contexts: &SortingContexts,
    transform_palette: &[FloatMatrix4x4],
    draw_space: &[SpatialNodeIndex],
) -> RunEffectBounds {
    let mut current_space = start_space;
    let mut current_rect = start_rect;
    let mut unbounded = false;
    let mut has_filter = false;
    let mut reads_external_backdrop = false;

    while !effect.is_none() {
        let Some(effect_node) = effect_nodes.get(effect.0 as usize) else {
            break;
        };
        if contexts.context_by_node[effect_node.spatial.0 as usize] == NO_SORTING_CONTEXT {
            break;
        }
        match &effect_node.data {
            EffectNodeData::Effects(effects) => {
                if effects.needs_layer() {
                    reads_external_backdrop = false;
                }
                if effects.backdrop_filter.is_some()
                    || effects.blend_mode != CompositingAndBlendingOperator::Normal
                {
                    reads_external_backdrop = true;
                }
                if let Some(filter) = effects.filter.as_deref() {
                    has_filter = true;
                    if !unbounded && Filter::serialized_may_affect_output_bounds(filter) {
                        let effect_space = draw_space[effect_node.spatial.0 as usize];
                        if effect_space != current_space {
                            if let Some(inverse) = transform_palette[effect_space.0 as usize].inverse() {
                                let from_to = inverse.multiplied(transform_palette[current_space.0 as usize]);
                                current_rect = bounds_of_mapped_rect(from_to, current_rect);
                                current_space = effect_space;
                            } else {
                                unbounded = true;
                            }
                        }
                        if !unbounded {
                            match Filter::serialized_output_bounds(filter, current_rect) {
                                Some(expanded) if rect_is_finite(expanded) => {
                                    current_rect = expanded;
                                }
                                _ => {
                                    unbounded = true;
                                }
                            }
                        }
                    }
                }
            }
            EffectNodeData::Mask(_) => {
                reads_external_backdrop = false;
            }
            EffectNodeData::BackgroundColorAnimation | EffectNodeData::Dead => {}
        }
        effect = effect_node.parent;
    }

    RunEffectBounds {
        spatial_node: current_space,
        rect: current_rect,
        unbounded,
        has_filter,
        reads_external_backdrop,
    }
}

fn partition_command_runs_into_plane_run_spans<'a>(
    command_runs: impl IntoIterator<Item = &'a DisplayListCommandRun>,
    effect_nodes: &[EffectNode],
    contexts: &SortingContexts,
    transform_palette: &[FloatMatrix4x4],
    draw_space: &[SpatialNodeIndex],
    backface_culled: &[bool],
    culling: &TreeCullingScratch,
) -> Vec<PlaneRunSpan> {
    let mut mappings = Vec::new();
    let mut mappings_key = None;

    // Ink bounds leave out clips, so mapping their union once per enclosing context only widens a plane's bounds.
    let mut run_spans: Vec<PlaneRunSpan> = Vec::new();
    for (run_index, run) in command_runs.into_iter().enumerate() {
        let spatial = run.context.spatial;
        let leaf = contexts.leaf_by_node[spatial.0 as usize];
        let sorting_context = contexts.context_by_node[spatial.0 as usize];
        if run_spans
            .last()
            .is_none_or(|run_span| run_span.leaf != leaf || run_span.context != sorting_context)
        {
            run_spans.push(PlaneRunSpan {
                first_run: run_index as u32,
                run_count: 1,
                leaf,
                context: sorting_context,
                bounds_in_leaf_of_each_enclosing_context: Vec::new(),
                has_filter: false,
                reads_external_backdrop: false,
            });
        } else {
            run_spans.last_mut().unwrap().run_count += 1;
        }

        if run.ink_bounds.is_empty() || sorting_context == NO_SORTING_CONTEXT || backface_culled[spatial.0 as usize] {
            continue;
        }
        if culling.context_culls_everything(run.context) {
            continue;
        }
        let effect_bounds = expand_run_bounds_through_context_effects(
            draw_space[spatial.0 as usize],
            run.ink_bounds.to_float(),
            run.context.effect,
            effect_nodes,
            contexts,
            transform_palette,
            draw_space,
        );
        let run_span = run_spans.last_mut().unwrap();
        run_span.has_filter |= effect_bounds.has_filter;
        run_span.reads_external_backdrop |= effect_bounds.reads_external_backdrop;
        ensure_mappings_to_enclosing_leaves(
            LeafMappingsKey {
                leaf,
                context: sorting_context,
                spatial_node: effect_bounds.spatial_node,
            },
            &mut mappings_key,
            &mut mappings,
            contexts,
            transform_palette,
        );
        let rect = effect_bounds.rect;
        let bounds_in_enclosing_leaves = &mut run_span.bounds_in_leaf_of_each_enclosing_context;
        for mapping in &mappings {
            let existing_index = bounds_in_enclosing_leaves
                .iter()
                .position(|leaf_bounds| leaf_bounds.leaf == mapping.leaf);
            let leaf_bounds = if let Some(index) = existing_index {
                &mut bounds_in_enclosing_leaves[index]
            } else {
                bounds_in_enclosing_leaves.push(LeafBounds {
                    leaf: mapping.leaf,
                    bounds: FloatRect::default(),
                    unbounded: false,
                });
                bounds_in_enclosing_leaves.last_mut().unwrap()
            };
            if mapping.unbounded || effect_bounds.unbounded {
                leaf_bounds.unbounded = true;
            } else if let Some(to_leaf) = mapping.to_leaf {
                leaf_bounds.bounds = leaf_bounds.bounds.united(bounds_of_mapped_rect(to_leaf, rect));
            } else {
                leaf_bounds.bounds = leaf_bounds.bounds.united(rect);
            }
        }
    }
    run_spans
}

fn place_run_span_within(
    run_span: &PlaneRunSpan,
    enclosing_context: SpatialNodeIndex,
    contexts: &SortingContexts,
) -> RunSpanPlacement {
    if run_span.context == enclosing_context {
        return RunSpanPlacement {
            child_context: NO_SORTING_CONTEXT,
            leaf: run_span.leaf,
        };
    }
    let mut current = run_span.context;
    while current != NO_SORTING_CONTEXT {
        let Some(link) = contexts.links.get(&current.0) else {
            break;
        };
        if link.parent_context == enclosing_context {
            return RunSpanPlacement {
                child_context: current,
                leaf: link.parent_leaf,
            };
        }
        current = link.parent_context;
    }
    RunSpanPlacement {
        child_context: NO_SORTING_CONTEXT,
        leaf: run_span.leaf,
    }
}

// https://drafts.csswg.org/css-transforms-2/#3d-rendering-contexts
// The element establishing the 3D rendering context, and each other 3D transformed element participating in the
// 3D rendering context, is rendered into its own plane. Intersection is performed between this set of planes,
// according to Newell's algorithm, with the planes transformed by the accumulated 3D transformation matrix.
// Coplanar 3D transformed elements are rendered in painting order.
//
// The command runs are partitioned into contiguous run spans that share a plane. Each 3D rendering context's
// planes are ordered back to front with a BSP tree over their content bounds; a plane cut by another's plane is
// replayed once per piece under a device-space polygon clip, or rasterized once offscreen before clipping when
// its content carries filter effects so filter output is neither truncated nor seamed at the cut. Run spans in a
// nested context sort among themselves inside the plane of the outer context they render into.
#[allow(clippy::too_many_arguments)]
pub fn build_depth_sorted_replay_plan<'a>(
    command_runs: impl IntoIterator<Item = &'a DisplayListCommandRun>,
    effect_nodes: &[EffectNode],
    contexts: &SortingContexts,
    transform_palette: &[FloatMatrix4x4],
    leaf_to_context_palette: &[FloatMatrix4x4],
    draw_space: &[SpatialNodeIndex],
    backface_culled: &[bool],
    culling: &TreeCullingScratch,
) -> DepthSortedReplayPlan {
    let run_spans = partition_command_runs_into_plane_run_spans(
        command_runs,
        effect_nodes,
        contexts,
        transform_palette,
        draw_space,
        backface_culled,
        culling,
    );
    let mut builder = DepthSortedPlanBuilder {
        contexts,
        transform_palette,
        leaf_to_context_palette,
        steps: Vec::new(),
        vertices: Vec::new(),
        next_split_plane_raster_id: 0,
    };
    builder.emit_run_spans(&run_spans, NO_SORTING_CONTEXT);
    DepthSortedReplayPlan {
        steps: builder.steps,
        vertices: builder.vertices,
    }
}

#[cfg(test)]
mod tests {
    use ak::math;
    use libgfx_rust::{FloatMatrix4x4, IntRect, scale_matrix, translation_matrix};

    use super::*;
    use crate::display_list::commands::ContextRef;
    use crate::visual_context::resolve_sorting_contexts_over_nodes;

    fn sorting_contexts(parents: &[u32], sorting_context_roots: &[Option<u32>]) -> SortingContexts {
        let index_order: Vec<u32> = (0..parents.len() as u32).collect();
        resolve_sorting_contexts_over_nodes(parents.len(), &index_order, |index| {
            (
                SpatialNodeIndex(parents[index]),
                sorting_context_roots[index].map(SpatialNodeIndex),
            )
        })
    }

    fn leaf_to_context_palette(contexts: &SortingContexts, palette: &[FloatMatrix4x4]) -> Vec<FloatMatrix4x4> {
        palette
            .iter()
            .enumerate()
            .map(|(index, matrix)| {
                let context = contexts.context_by_node[index];
                if context == NO_SORTING_CONTEXT {
                    return *matrix;
                }
                palette[context.0 as usize]
                    .inverse()
                    .unwrap_or(FloatMatrix4x4::identity())
                    .multiplied(*matrix)
            })
            .collect()
    }

    fn command_run(spatial: u32) -> DisplayListCommandRun {
        DisplayListCommandRun {
            context: ContextRef::spatial_only(SpatialNodeIndex(spatial)),
            ink_bounds: IntRect::new(-10, -10, 20, 20),
            ..Default::default()
        }
    }

    fn plan_of(spatial_nodes: &[u32], contexts: &SortingContexts, palette: &[FloatMatrix4x4]) -> DepthSortedReplayPlan {
        let command_runs: Vec<DisplayListCommandRun> =
            spatial_nodes.iter().map(|&spatial| command_run(spatial)).collect();
        let draw_space: Vec<SpatialNodeIndex> =
            (0..palette.len()).map(|index| SpatialNodeIndex(index as u32)).collect();
        build_depth_sorted_replay_plan(
            &command_runs,
            &[],
            contexts,
            palette,
            &leaf_to_context_palette(contexts, palette),
            &draw_space,
            &vec![false; palette.len()],
            &TreeCullingScratch::default(),
        )
    }

    fn run_spans(plan: &DepthSortedReplayPlan) -> Vec<(u32, u32)> {
        plan.steps
            .iter()
            .filter_map(|step| match *step {
                DepthSortedReplayStep::RunSpan { first_run, run_count } => Some((first_run, run_count)),
                _ => None,
            })
            .collect()
    }

    fn plane_clip_vertex_ranges_and_pop_count(plan: &DepthSortedReplayPlan) -> (Vec<(u32, u32)>, usize) {
        let vertex_ranges = plan
            .steps
            .iter()
            .filter_map(|step| match *step {
                DepthSortedReplayStep::PushPlaneClip {
                    vertex_offset,
                    vertex_count,
                } => Some((vertex_offset, vertex_count)),
                _ => None,
            })
            .collect();
        let pop_count = plan
            .steps
            .iter()
            .filter(|step| **step == DepthSortedReplayStep::PopPlaneClip)
            .count();
        (vertex_ranges, pop_count)
    }

    fn rotate_y(radians: f32) -> FloatMatrix4x4 {
        let cosine = math::cos(radians);
        let sine = math::sin(radians);
        FloatMatrix4x4 {
            elements: [
                [cosine, 0.0, sine, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [-sine, 0.0, cosine, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ],
        }
    }

    #[test]
    fn runs_outside_sorting_contexts_pass_through_in_merged_record_order() {
        let contexts = sorting_contexts(&[0, 0, 1], &[None, None, Some(1)]);
        let palette = vec![FloatMatrix4x4::identity(); 3];
        let plan = plan_of(&[0, 0], &contexts, &palette);
        assert_eq!(run_spans(&plan), vec![(0, 2)]);
        assert!(plan.vertices.is_empty());
    }

    #[test]
    fn parallel_planes_emit_back_to_front_regardless_of_record_order() {
        let contexts = sorting_contexts(&[0, 0, 1, 1], &[None, None, Some(1), Some(1)]);
        let mut palette = vec![FloatMatrix4x4::identity(); 4];
        palette[2] = translation_matrix(0.0, 0.0, 100.0);
        palette[3] = translation_matrix(0.0, 0.0, -100.0);
        let plan = plan_of(&[2, 3], &contexts, &palette);
        assert_eq!(run_spans(&plan), vec![(1, 1), (0, 1)]);
        assert!(
            plan.steps
                .iter()
                .all(|step| matches!(step, DepthSortedReplayStep::RunSpan { .. }))
        );
    }

    #[test]
    fn intersecting_planes_emit_clips_for_split_pieces() {
        let contexts = sorting_contexts(&[0, 0, 1, 1], &[None, None, Some(1), Some(1)]);
        let mut palette = vec![FloatMatrix4x4::identity(); 4];
        palette[3] = rotate_y(std::f32::consts::FRAC_PI_4);
        let plan = plan_of(&[2, 3], &contexts, &palette);
        let (plane_clips, pop_count) = plane_clip_vertex_ranges_and_pop_count(&plan);
        assert!(!plane_clips.is_empty());
        assert_eq!(plane_clips.len(), pop_count);
        assert!(plane_clips.iter().all(|&(vertex_offset, vertex_count)| {
            vertex_count >= 3 && vertex_offset as usize + vertex_count as usize <= plan.vertices.len()
        }));
    }

    #[test]
    fn a_plane_crossing_the_eye_plane_emits_a_clip_without_splitting() {
        let contexts = sorting_contexts(&[0, 0, 1], &[None, None, Some(1)]);
        let mut palette = vec![FloatMatrix4x4::identity(); 3];
        let mut perspective = FloatMatrix4x4::identity();
        perspective.elements[3][2] = -0.0025;
        palette[1] = perspective;
        palette[2] =
            perspective.multiplied(rotate_y(std::f32::consts::FRAC_PI_2).multiplied(scale_matrix(100.0, 100.0, 100.0)));
        let plan = plan_of(&[2], &contexts, &palette);
        let (plane_clips, pop_count) = plane_clip_vertex_ranges_and_pop_count(&plan);
        assert_eq!(plane_clips.len(), 1);
        assert_eq!(pop_count, 1);
        assert_eq!(run_spans(&plan), vec![(0, 1)]);
    }

    #[test]
    fn a_singular_leaf_palette_forces_recorded_order_without_clips() {
        let contexts = sorting_contexts(&[0, 0, 1, 2, 1], &[None, None, Some(1), None, Some(1)]);
        let mut palette = vec![FloatMatrix4x4::identity(); 5];
        palette[2] = scale_matrix(0.0, 1.0, 1.0);
        let plan = plan_of(&[3, 4], &contexts, &palette);
        assert_eq!(run_spans(&plan), vec![(0, 1), (1, 1)]);
        assert!(
            plan.steps
                .iter()
                .all(|step| matches!(step, DepthSortedReplayStep::RunSpan { .. }))
        );
    }

    #[test]
    fn coplanar_runs_keep_recorded_relative_order() {
        let contexts = sorting_contexts(&[0, 0, 1, 1], &[None, None, Some(1), Some(1)]);
        let palette = vec![FloatMatrix4x4::identity(); 4];
        let plan = plan_of(&[3, 2], &contexts, &palette);
        assert_eq!(run_spans(&plan), vec![(0, 1), (1, 1)]);
    }

    #[test]
    fn a_nested_context_sorts_inside_its_outer_plane() {
        let contexts = sorting_contexts(
            &[0, 0, 1, 2, 3, 3, 1],
            &[None, None, Some(1), None, Some(3), Some(3), Some(1)],
        );
        let mut palette = vec![FloatMatrix4x4::identity(); 7];
        palette[2] = translation_matrix(0.0, 0.0, 100.0);
        palette[3] = translation_matrix(0.0, 0.0, 100.0);
        palette[4] = translation_matrix(0.0, 0.0, 90.0);
        palette[5] = translation_matrix(0.0, 0.0, 110.0);
        palette[6] = translation_matrix(0.0, 0.0, -100.0);
        let plan = plan_of(&[5, 4, 6], &contexts, &palette);
        assert_eq!(run_spans(&plan), vec![(2, 1), (1, 1), (0, 1)]);
    }

    fn tree_with_effect(
        effect: EffectNodeData,
        spatial: u32,
    ) -> (crate::visual_context::VisualContextTree, TreeCullingScratch) {
        use crate::display_list::commands::ClipNodeIndex;
        use crate::visual_context::{SpatialData, VisualContextTree, test_nodes};
        let mut tree = VisualContextTree::create(test_nodes::transform(FloatMatrix4x4::identity()));
        while tree.spatial_nodes.len() <= spatial as usize {
            tree.append_spatial(
                SpatialData::Transform(test_nodes::transform(FloatMatrix4x4::identity())),
                SpatialNodeIndex(0),
            );
        }
        tree.append_effect(effect, EffectNodeIndex::NONE, SpatialNodeIndex(spatial), ClipNodeIndex::NONE);
        let mut culling = TreeCullingScratch::default();
        tree.fill_culling_scratch(&mut culling);
        (tree, culling)
    }

    fn blur_effect_data(radius: f32) -> EffectNodeData {
        use crate::visual_context::EffectsData;
        EffectNodeData::Effects(EffectsData {
            isolation: false,
            opacity: 1.0,
            blend_mode: CompositingAndBlendingOperator::Normal,
            filter: Some(std::sync::Arc::new(Filter::blur(radius, radius, None).serialize())),
            backdrop_filter: None,
        })
    }

    #[test]
    fn split_plane_with_filter_rasterizes_once_offscreen_with_expanded_bounds() {
        let contexts = sorting_contexts(&[0, 0, 1, 1], &[None, None, Some(1), Some(1)]);
        let mut palette = vec![FloatMatrix4x4::identity(); 4];
        palette[2] = rotate_y(std::f32::consts::FRAC_PI_4);
        palette[3] = rotate_y(-std::f32::consts::FRAC_PI_4);
        let (tree, culling) = tree_with_effect(blur_effect_data(10.0), 2);
        let command_runs = [
            DisplayListCommandRun {
                context: ContextRef {
                    spatial: SpatialNodeIndex(2),
                    effect: EffectNodeIndex(0),
                    ..Default::default()
                },
                ink_bounds: IntRect::new(-10, -10, 20, 20),
                ..Default::default()
            },
            command_run(3),
        ];
        let draw_space: Vec<SpatialNodeIndex> =
            (0..palette.len()).map(|index| SpatialNodeIndex(index as u32)).collect();
        let plan = build_depth_sorted_replay_plan(
            &command_runs,
            &tree.effect_nodes,
            &contexts,
            &palette,
            &leaf_to_context_palette(&contexts, &palette),
            &draw_space,
            &vec![false; palette.len()],
            &culling,
        );

        let begin_steps: Vec<(u32, IntRect)> = plan
            .steps
            .iter()
            .filter_map(|step| match *step {
                DepthSortedReplayStep::BeginSplitPlaneRaster {
                    plane_id,
                    device_bounds,
                } => Some((plane_id, device_bounds)),
                _ => None,
            })
            .collect();
        assert_eq!(begin_steps.len(), 1);
        let (plane_id, device_bounds) = begin_steps[0];
        // Unfiltered ink_bounds is [-10, 10] rotated 45deg around Y (~[-7, 7] in X, [-10, 10] in Y).
        // With blur(10), output bounds expand by ~30px on each side in leaf space before rotation,
        // so device_bounds must cover well beyond the unfiltered height of 20px.
        assert!(
            device_bounds.height >= 70,
            "expected blur-expanded device bounds height >= 70, got {device_bounds:?}"
        );

        let end_count = plan
            .steps
            .iter()
            .filter(|step| **step == DepthSortedReplayStep::EndSplitPlaneRaster { plane_id })
            .count();
        assert_eq!(end_count, 1);

        // The filtered run (index 0) must be executed exactly once (inside Begin..End), never twice!
        let filtered_run_executions = plan
            .steps
            .iter()
            .filter(|step| {
                **step
                    == DepthSortedReplayStep::RunSpan {
                        first_run: 0,
                        run_count: 1,
                    }
            })
            .count();
        assert_eq!(filtered_run_executions, 1);

        let draw_steps: Vec<bool> = plan
            .steps
            .iter()
            .filter_map(|step| match *step {
                DepthSortedReplayStep::DrawSplitPlaneRaster {
                    plane_id: draw_id,
                    release_after_draw,
                } if draw_id == plane_id => Some(release_after_draw),
                _ => None,
            })
            .collect();
        assert!(draw_steps.len() >= 2, "split filtered plane should draw >= 2 clipped pieces");
        assert!(draw_steps[..draw_steps.len() - 1].iter().all(|release| !*release));
        assert_eq!(draw_steps.last(), Some(&true));
    }

    #[test]
    fn unsplit_plane_with_filter_does_not_allocate_split_plane_raster() {
        let contexts = sorting_contexts(&[0, 0, 1, 1], &[None, None, Some(1), Some(1)]);
        let mut palette = vec![FloatMatrix4x4::identity(); 4];
        palette[2] = translation_matrix(0.0, 0.0, 100.0);
        palette[3] = translation_matrix(0.0, 0.0, -100.0);
        let (tree, culling) = tree_with_effect(blur_effect_data(10.0), 2);
        let command_runs = [
            DisplayListCommandRun {
                context: ContextRef {
                    spatial: SpatialNodeIndex(2),
                    effect: EffectNodeIndex(0),
                    ..Default::default()
                },
                ink_bounds: IntRect::new(-10, -10, 20, 20),
                ..Default::default()
            },
            command_run(3),
        ];
        let draw_space: Vec<SpatialNodeIndex> =
            (0..palette.len()).map(|index| SpatialNodeIndex(index as u32)).collect();
        let plan = build_depth_sorted_replay_plan(
            &command_runs,
            &tree.effect_nodes,
            &contexts,
            &palette,
            &leaf_to_context_palette(&contexts, &palette),
            &draw_space,
            &vec![false; palette.len()],
            &culling,
        );
        assert!(
            plan.steps
                .iter()
                .all(|step| matches!(step, DepthSortedReplayStep::RunSpan { .. }))
        );
    }

    #[test]
    fn split_filtered_plane_that_blends_with_external_backdrop_replays_directly() {
        use crate::visual_context::EffectsData;

        let contexts = sorting_contexts(&[0, 0, 1, 1], &[None, None, Some(1), Some(1)]);
        let mut palette = vec![FloatMatrix4x4::identity(); 4];
        palette[2] = rotate_y(std::f32::consts::FRAC_PI_4);
        palette[3] = rotate_y(-std::f32::consts::FRAC_PI_4);
        let (tree, culling) = tree_with_effect(
            EffectNodeData::Effects(EffectsData {
                isolation: false,
                opacity: 1.0,
                blend_mode: CompositingAndBlendingOperator::Multiply,
                filter: Some(std::sync::Arc::new(Filter::blur(5.0, 5.0, None).serialize())),
                backdrop_filter: None,
            }),
            2,
        );
        let command_runs = [
            DisplayListCommandRun {
                context: ContextRef {
                    spatial: SpatialNodeIndex(2),
                    effect: EffectNodeIndex(0),
                    ..Default::default()
                },
                ink_bounds: IntRect::new(-10, -10, 20, 20),
                ..Default::default()
            },
            command_run(3),
        ];
        let draw_space: Vec<SpatialNodeIndex> =
            (0..palette.len()).map(|index| SpatialNodeIndex(index as u32)).collect();
        let plan = build_depth_sorted_replay_plan(
            &command_runs,
            &tree.effect_nodes,
            &contexts,
            &palette,
            &leaf_to_context_palette(&contexts, &palette),
            &draw_space,
            &vec![false; palette.len()],
            &culling,
        );
        assert!(
            !plan
                .steps
                .iter()
                .any(|step| matches!(step, DepthSortedReplayStep::BeginSplitPlaneRaster { .. }))
        );
    }
}

