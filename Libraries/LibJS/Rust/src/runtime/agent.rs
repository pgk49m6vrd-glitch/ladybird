/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

use core::sync::atomic::{AtomicU64, Ordering};

use crate::embedding::hooks::EmbedderAgent;
use crate::interpreter::vm::Vm;

/// Uniquely identifies an agent within the process ([[Signifier]] in 9.7 Agents).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AgentSignifier(u64);

impl AgentSignifier {
    pub fn new_unique() -> Self {
        static NEXT_SIGNIFIER: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_SIGNIFIER.fetch_add(1, Ordering::Relaxed))
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// The fields of the surrounding agent's Agent Record that the runtime reads, 9.7 Agents, and the event loop of the
/// agent if the embedder provides it.
#[derive(Clone, Copy)]
pub struct AgentRecord {
    pub signifier: AgentSignifier, // [[Signifier]]
    pub can_block: bool,           // [[CanBlock]]
    pub embedder_agent: Option<EmbedderAgent>,
}

/// The agent of a VM whose embedder provides none, such as standalone LibJS.
impl Default for AgentRecord {
    fn default() -> Self {
        Self {
            signifier: AgentSignifier::new_unique(),
            can_block: true,
            embedder_agent: None,
        }
    }
}

// 9.7.1 AgentSignifier ( ), https://tc39.es/ecma262/#sec-agentsignifier
pub fn agent_signifier(vm: &Vm) -> AgentSignifier {
    // 1. Let AR be the Agent Record of the surrounding agent.
    let agent = vm.agent();

    // 2. Return AR.[[Signifier]].
    agent.signifier
}

// 9.7.2 AgentCanSuspend ( ), https://tc39.es/ecma262/#sec-agentcansuspend
pub fn agent_can_suspend(vm: &Vm) -> bool {
    // 1. Let AR be the Agent Record of the surrounding agent.
    let agent = vm.agent();

    // 2. Return AR.[[CanBlock]].
    // NOTE: We default to true if no agent has been provided (standalone LibJS with no embedder).
    agent.can_block
}
