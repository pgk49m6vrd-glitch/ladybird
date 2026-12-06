/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! Selection of legal target instructions from target-independent LowIR.

use super::ir::{Function, Instruction, Operand, Program};
use crate::Architecture;
use crate::low_ir::preallocate::{
    materialize_program_counter_reads, orient_commutative_updates, schedule_x86_relational_operand_loads,
    split_rematerializable_live_ranges_across_calls,
};
use crate::low_ir::{self, AddressDisplacement, Operand as LowOperand};
use crate::target::description::{IntegerWidth, Operation};
use crate::{CompileError, CompileStage};

pub(crate) fn select_program(
    mut program: low_ir::Program,
    architecture: Architecture,
) -> Result<Program, CompileError> {
    let functions = std::mem::take(&mut program.handlers)
        .into_iter()
        .map(|mut handler| -> Result<_, CompileError> {
            materialize_program_counter_reads(&mut handler.instructions)
                .map_err(|message| selection_error(&handler.name, message))?;
            if architecture == Architecture::X86_64 {
                schedule_x86_relational_operand_loads(&mut handler.instructions);
            }
            orient_commutative_updates(&mut handler.instructions);
            split_rematerializable_live_ranges_across_calls(&mut handler.instructions);
            materialize_constant_register_inputs(&mut handler.instructions);
            if architecture == Architecture::X86_64 {
                fold_x86_singleton_equality_branches(&mut handler.instructions, &program.runtime);
                materialize_wide_immediates(&mut handler.instructions);
            }
            // Splitting and constant materialization create new virtual registers, so interning must follow them.
            let virtual_registers = low_ir::intern_virtual_registers(handler.id, &mut handler.instructions);
            let mut instructions = Vec::with_capacity(handler.instructions.len());
            for mut instruction in handler.instructions {
                let operation = instruction.opcode;
                for (index, operand) in instruction.operands.iter_mut().enumerate() {
                    legalize_operand(operand, operation, index, architecture, &handler.name)?;
                }
                let mut operands = instruction.operands;
                if operation == Operation::Move(IntegerWidth::U32)
                    && let Some(Operand::Immediate(value)) = operands.get_mut(1)
                {
                    *value = (*value as u64 & 0xffff_ffff) as i64;
                }
                let opcode = instruction.opcode.select_for_operands(architecture, &operands);
                debug_assert_eq!(opcode.architecture(), architecture);
                if architecture == Architecture::Aarch64
                    && matches!(
                        operation,
                        Operation::IntegerBinary {
                            operation: crate::intrinsic::IntegerBinaryOperation::Binary(
                                crate::target::description::BinaryOperation::Add
                            ),
                            width: IntegerWidth::U64,
                        }
                    )
                    && let Some(Operand::Immediate(value)) = operands.get_mut(1)
                {
                    match opcode.aarch64() {
                        crate::target::aarch64::Opcode::AddSubtractImmediate {
                            operation: crate::target::aarch64::AddSubtractOperation::Subtract,
                            ..
                        } => {
                            *value = value.checked_neg().ok_or_else(|| {
                                CompileError::new(
                                    CompileStage::Selection,
                                    Some(&handler.name),
                                    "AArch64 add immediate cannot be negated",
                                )
                            })?;
                        }
                        crate::target::aarch64::Opcode::AddSubtractImmediate {
                            shift: crate::target::aarch64::ImmediateShift::Twelve,
                            ..
                        } => {
                            *value >>= 12;
                        }
                        _ => {}
                    }
                }
                opcode.add_contract_operands(&mut operands);
                instructions.push(Instruction { opcode, operands });
            }
            Ok(Function {
                id: handler.id,
                name: handler.name,
                size: handler.size,
                is_cold: handler.is_cold,
                architecture,
                virtual_registers,
                instructions,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Program {
        runtime: program.runtime,
        dispatch_handlers: program.dispatch_handlers,
        dispatch: program.dispatch,
        architecture,
        functions,
    })
}

fn materialize_constant_register_inputs(instructions: &mut Vec<low_ir::Instruction>) {
    let mut materialized = Vec::with_capacity(instructions.len());
    for (instruction_index, mut instruction) in std::mem::take(instructions).into_iter().enumerate() {
        let description = instruction.opcode.description();
        let operand_count = instruction.operands.len();
        for (operand_index, operand) in instruction.operands.iter_mut().enumerate() {
            if description.operand_kind(operand_index, operand_count) != Some(super::description::OperandKind::GprIn)
                || !matches!(operand, LowOperand::Immediate(_) | LowOperand::ValueConstant(_))
            {
                continue;
            }
            let register = LowOperand::VirtualRegister(low_ir::VirtualRegister::new(format!(
                "constant_{instruction_index}_{operand_index}"
            )));
            materialized.push(low_ir::Instruction {
                opcode: Operation::Move(IntegerWidth::U64),
                operands: vec![register.clone(), std::mem::replace(operand, register)],
            });
        }
        materialized.push(instruction);
    }
    *instructions = materialized;
}

/// On x86-64, multi-use singleton constants that are only compared for equality can use
/// direct tag checks (`BranchOperation::Singleton`) and drop their `movabs` materialization,
/// while AArch64 keeps reusing the single materialized constant register.
fn fold_x86_singleton_equality_branches(
    instructions: &mut Vec<low_ir::Instruction>,
    runtime: &super::ir::RuntimeConstants,
) {
    use crate::frontend::layout::KnownLayoutConstant;
    use crate::hash::HashMap;
    use crate::intrinsic::BranchOperation;

    let singleton_values = [
        KnownLayoutConstant::EmptyValue,
        KnownLayoutConstant::UndefinedValue,
        KnownLayoutConstant::NullValue,
    ]
    .into_iter()
    .filter_map(|known| runtime.get(known))
    .collect::<Vec<_>>();
    if singleton_values.is_empty() {
        return;
    }

    let mut def_counts = HashMap::<low_ir::VirtualRegister, usize>::default();
    let mut singleton_defs = HashMap::<low_ir::VirtualRegister, (usize, i64)>::default();
    for (index, instruction) in instructions.iter().enumerate() {
        let access = low_ir::analysis::virtual_register_access(instruction, None);
        for def in &access.definitions {
            *def_counts.entry(def.clone()).or_default() += 1;
        }
        if instruction.opcode == Operation::Move(IntegerWidth::U64)
            && let [LowOperand::VirtualRegister(destination), LowOperand::ValueConstant(value)] =
                instruction.operands.as_slice()
            && singleton_values.contains(value)
        {
            singleton_defs.insert(destination.clone(), (index, *value));
        }
    }
    singleton_defs.retain(|register, _| def_counts.get(register).copied() == Some(1));
    if singleton_defs.is_empty() {
        return;
    }

    let mut branch_only = HashMap::<low_ir::VirtualRegister, bool>::default();
    for register in singleton_defs.keys() {
        branch_only.insert(register.clone(), true);
    }

    for instruction in instructions.iter() {
        let access = low_ir::analysis::virtual_register_access(instruction, None);
        let equality_branch = matches!(
            instruction.opcode,
            Operation::Branch(BranchOperation::Equality {
                width: IntegerWidth::U64,
                ..
            }) | Operation::AssertBranch(BranchOperation::Equality {
                width: IntegerWidth::U64,
                ..
            })
        );
        for read in &access.reads {
            let Some(eligible) = branch_only.get_mut(read) else {
                continue;
            };
            if !*eligible {
                continue;
            }
            let valid_use = equality_branch
                && matches!(
                    instruction.operands.as_slice(),
                    [LowOperand::VirtualRegister(lhs), LowOperand::VirtualRegister(rhs), LowOperand::Label(_)]
                        if (lhs == read) ^ (rhs == read)
                );
            if !valid_use {
                *eligible = false;
            }
        }
    }

    let foldable = singleton_defs
        .into_iter()
        .filter(|(register, _)| branch_only.get(register).copied().unwrap_or(false))
        .collect::<HashMap<_, _>>();
    if foldable.is_empty() {
        return;
    }

    let mut removed_defs = crate::hash::HashSet::default();
    for instruction in instructions.iter_mut() {
        let (is_assert, condition) = match instruction.opcode {
            Operation::Branch(BranchOperation::Equality {
                width: IntegerWidth::U64,
                condition,
            }) => (false, condition),
            Operation::AssertBranch(BranchOperation::Equality {
                width: IntegerWidth::U64,
                condition,
            }) => (true, condition),
            _ => continue,
        };
        let [LowOperand::VirtualRegister(lhs), LowOperand::VirtualRegister(rhs), LowOperand::Label(target)] =
            instruction.operands.as_slice()
        else {
            continue;
        };
        let replacement = if let Some(&(def_index, value)) = foldable.get(rhs) {
            Some((def_index, lhs.clone(), value, target.clone()))
        } else if let Some(&(def_index, value)) = foldable.get(lhs) {
            Some((def_index, rhs.clone(), value, target.clone()))
        } else {
            None
        };
        if let Some((def_index, compared, value, target)) = replacement {
            removed_defs.insert(def_index);
            instruction.opcode = if is_assert {
                Operation::AssertBranch(BranchOperation::Singleton(condition))
            } else {
                Operation::Branch(BranchOperation::Singleton(condition))
            };
            instruction.operands = vec![
                LowOperand::VirtualRegister(compared),
                LowOperand::ValueConstant(value),
                LowOperand::Label(target),
            ];
        }
    }
    if !removed_defs.is_empty() {
        let mut index = 0;
        instructions.retain(|_| {
            let keep = !removed_defs.contains(&index);
            index += 1;
            keep
        });
    }
}

/// x86-64 compares, combines, and multiplies 64-bit registers only with sign-extended 32-bit immediates, so other
/// immediates go into a register first, which also spares the operations scratch registers of their own.
fn materialize_wide_immediates(instructions: &mut Vec<low_ir::Instruction>) {
    let mut materialized = Vec::with_capacity(instructions.len());
    for (instruction_index, mut instruction) in std::mem::take(instructions).into_iter().enumerate() {
        let compares_64_bits = matches!(
            instruction.opcode,
            Operation::Branch(
                crate::intrinsic::BranchOperation::Equality {
                    width: IntegerWidth::U64,
                    ..
                } | crate::intrinsic::BranchOperation::Ordered {
                    width: IntegerWidth::U64,
                    ..
                }
            ) | Operation::AssertBranch(
                crate::intrinsic::BranchOperation::Equality {
                    width: IntegerWidth::U64,
                    ..
                } | crate::intrinsic::BranchOperation::Ordered {
                    width: IntegerWidth::U64,
                    ..
                }
            )
        );
        let combines_64_bits = matches!(
            instruction.opcode,
            Operation::IntegerBinary {
                operation: crate::intrinsic::IntegerBinaryOperation::Binary(
                    crate::target::description::BinaryOperation::Add
                        | crate::target::description::BinaryOperation::Subtract
                        | crate::target::description::BinaryOperation::And
                        | crate::target::description::BinaryOperation::Or
                        | crate::target::description::BinaryOperation::Xor
                ),
                width: IntegerWidth::U64,
            }
        );
        // Masking with 0xffffffff is a 32-bit move, which needs no immediate.
        let is_low_half_mask = matches!(
            instruction.opcode,
            Operation::IntegerBinary {
                operation: crate::intrinsic::IntegerBinaryOperation::Binary(
                    crate::target::description::BinaryOperation::And
                ),
                ..
            }
        ) && matches!(instruction.operands.get(1), Some(LowOperand::Immediate(value)) if *value as u64 == 0xffff_ffff);
        let multiplies_64_bits = matches!(
            instruction.opcode,
            Operation::IntegerBinary {
                operation: crate::intrinsic::IntegerBinaryOperation::Binary(
                    crate::target::description::BinaryOperation::Multiply
                ),
                width: IntegerWidth::U64,
            }
        );
        // A multiplication can take its immediate in any input position, the others take it second.
        let candidates = if multiplies_64_bits {
            1..instruction.operands.len()
        } else if compares_64_bits || combines_64_bits {
            1..instruction.operands.len().min(2)
        } else {
            0..0
        };
        for position in candidates {
            if is_low_half_mask {
                break;
            }
            let operand = &mut instruction.operands[position];
            if !matches!(operand, LowOperand::Immediate(value) if i32::try_from(*value).is_err()) {
                continue;
            }
            let register = LowOperand::VirtualRegister(low_ir::VirtualRegister::new(format!(
                "wide_immediate_{instruction_index}_{position}"
            )));
            materialized.push(low_ir::Instruction {
                opcode: Operation::Move(IntegerWidth::U64),
                operands: vec![register.clone(), std::mem::replace(operand, register)],
            });
        }
        materialized.push(instruction);
    }
    *instructions = materialized;
}

fn legalize_operand(
    operand: &mut LowOperand,
    operation: Operation,
    operand_index: usize,
    architecture: Architecture,
    handler: &str,
) -> Result<(), CompileError> {
    let operation = match operation {
        Operation::AssertBranch(branch) => Operation::Branch(branch),
        operation => operation,
    };
    match operand {
        LowOperand::VirtualRegister(register) => {
            debug_assert!(register.id().is_some());
        }
        LowOperand::ValueConstant(value) => {
            let compares_value_tag = operand_index == 1
                && (matches!(operation, Operation::Branch(crate::intrinsic::BranchOperation::Tag(_)))
                    || (matches!(
                        operation,
                        Operation::Branch(crate::intrinsic::BranchOperation::Singleton(_))
                    ) && architecture == Architecture::X86_64));
            *operand = LowOperand::Immediate(if compares_value_tag {
                ((*value as u64) >> 48) as i64
            } else {
                *value
            });
        }
        LowOperand::LayoutConstant(constant) => {
            return Err(selection_error(
                handler,
                format!("unresolved layout constant #{}", constant.id().index()),
            ));
        }
        LowOperand::BytecodeField(field) => {
            return Err(selection_error(
                handler,
                format!("unresolved bytecode field #{}", field.index()),
            ));
        }
        LowOperand::Address(address) => {
            for register in std::iter::once(&address.base).chain(address.index.iter()) {
                if let low_ir::AddressRegister::Virtual(register) = register {
                    debug_assert!(register.id().is_some());
                }
            }
            if let Some(crate::low_ir::AddressScale::LayoutConstant(constant)) = &address.scale {
                return Err(selection_error(
                    handler,
                    format!("unresolved address scale layout constant #{}", constant.id().index()),
                ));
            }
            if let Some(AddressDisplacement::LayoutConstant(constant)) = &address.displacement {
                return Err(selection_error(
                    handler,
                    format!(
                        "unresolved address displacement layout constant #{}",
                        constant.id().index()
                    ),
                ));
            }
            if let Some(AddressDisplacement::BytecodeField(field)) = &address.displacement {
                return Err(selection_error(
                    handler,
                    format!("unresolved bytecode field #{}", field.index()),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn selection_error(handler: &str, message: impl Into<String>) -> CompileError {
    CompileError::new(CompileStage::Selection, Some(handler), message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontend::layout::KnownLayoutConstant;
    use crate::intrinsic::{BranchOperation, EqualityCondition};

    #[test]
    fn folds_branch_only_multi_use_singletons_on_x86_64_only() {
        let empty = 0x7ffb_0000_0000_0000_u64 as i64;
        let runtime = super::super::ir::RuntimeConstants::from_values([(KnownLayoutConstant::EmptyValue, empty)]);

        let make_instructions = || {
            vec![
                low_ir::Instruction {
                    opcode: Operation::Move(IntegerWidth::U64),
                    operands: vec![
                        LowOperand::VirtualRegister("empty".into()),
                        LowOperand::ValueConstant(empty),
                    ],
                },
                low_ir::Instruction {
                    opcode: Operation::Branch(BranchOperation::Equality {
                        width: IntegerWidth::U64,
                        condition: EqualityCondition::Equal,
                    }),
                    operands: vec![
                        LowOperand::VirtualRegister("first".into()),
                        LowOperand::VirtualRegister("empty".into()),
                        LowOperand::Label(low_ir::Label::new(".first")),
                    ],
                },
                low_ir::Instruction {
                    opcode: Operation::Branch(BranchOperation::Equality {
                        width: IntegerWidth::U64,
                        condition: EqualityCondition::NotEqual,
                    }),
                    operands: vec![
                        LowOperand::VirtualRegister("second".into()),
                        LowOperand::VirtualRegister("empty".into()),
                        LowOperand::Label(low_ir::Label::new(".second")),
                    ],
                },
            ]
        };

        let mut x86_instructions = make_instructions();
        fold_x86_singleton_equality_branches(&mut x86_instructions, &runtime);
        assert_eq!(x86_instructions.len(), 2);
        assert_eq!(
            x86_instructions[0].opcode,
            Operation::Branch(BranchOperation::Singleton(EqualityCondition::Equal))
        );
        assert_eq!(
            x86_instructions[1].opcode,
            Operation::Branch(BranchOperation::Singleton(EqualityCondition::NotEqual))
        );

        let mut non_branch_instructions = make_instructions();
        non_branch_instructions.push(low_ir::Instruction {
            opcode: Operation::StoreOperand,
            operands: vec![
                LowOperand::Immediate(0),
                LowOperand::VirtualRegister("empty".into()),
            ],
        });
        fold_x86_singleton_equality_branches(&mut non_branch_instructions, &runtime);
        assert_eq!(non_branch_instructions.len(), 4);
        assert_eq!(non_branch_instructions[0].opcode, Operation::Move(IntegerWidth::U64));
    }
}
