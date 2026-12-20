//! crates/core/src/cfg.rs

// BasicBlocks indexés par BlockId(u32) + arêtes

use std::collections::{BTreeSet, HashMap};
use serde::{Deserialize, Serialize};
use crate::ir::{BlockId, Instruction, Mnemonic};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeKind {
    Fallthrough,
    Jump,
    BranchTrue,
    BranchFalse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from: BlockId,
    pub to: BlockId,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: BlockId,
    pub start_addr: u64,
    pub end_addr: u64,
    pub instructions: Vec<Instruction>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Cfg {
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
}

impl Cfg {
    pub fn from_instructions(mut insns: Vec<Instruction>) -> Self {
        if insns.is_empty() {
            return Self::default();
        }
        insns.sort_by_key(|i| i.addr);

        let mut leaders = BTreeSet::new();
        leaders.insert(insns[0].addr);

        for (idx, insn) in insns.iter().enumerate() {
            match insn.mnemonic {
                Mnemonic::Jmp(target) => {
                    leaders.insert(target);
                    if let Some(next) = insns.get(idx + 1) {
                        leaders.insert(next.addr);
                    }
                }
                Mnemonic::Jcc(target) => {
                    leaders.insert(target);
                    if let Some(next) = insns.get(idx + 1) {
                        leaders.insert(next.addr);
                    }
                }
                Mnemonic::Ret => {
                    if let Some(next) = insns.get(idx + 1) {
                        leaders.insert(next.addr);
                    }
                }
                _ => {}
            }
        }

        let leader_addrs: Vec<u64> = leaders.into_iter().collect();
        let mut blocks = Vec::new();
        let mut addr_to_block: HashMap<u64, BlockId> = HashMap::new();

        for (i, &start) in leader_addrs.iter().enumerate() {
            let end_limit = leader_addrs.get(i + 1).copied().unwrap_or(u64::MAX);
            let slice: Vec<Instruction> = insns
                .iter()
                .filter(|insn| insn.addr >= start && insn.addr < end_limit)
                .cloned()
                .collect();

            if slice.is_empty() {
                continue;
            }
            let id = BlockId(blocks.len() as u32);
            let end_addr = slice.last().unwrap().addr;
            addr_to_block.insert(start, id);
            blocks.push(BasicBlock {
                id,
                start_addr: start,
                end_addr,
                instructions: slice,
            });
        }

        let mut edges = Vec::new();
        for (idx, block) in blocks.iter().enumerate() {
            let last = match block.instructions.last() {
                Some(i) => i,
                None => continue,
            };
            let next_block_id = blocks.get(idx + 1).map(|b| b.id);

            match last.mnemonic {
                Mnemonic::Ret => {}
                Mnemonic::Jmp(target) => {
                    if let Some(&to) = addr_to_block.get(&target) {
                        edges.push(CfgEdge { from: block.id, to, kind: EdgeKind::Jump });
                    }
                }
                Mnemonic::Jcc(target) => {
                    if let Some(&to) = addr_to_block.get(&target) {
                        edges.push(CfgEdge { from: block.id, to, kind: EdgeKind::BranchTrue });
                    }
                    if let Some(to) = next_block_id {
                        edges.push(CfgEdge { from: block.id, to, kind: EdgeKind::BranchFalse });
                    }
                }
                _ => {
                    if let Some(to) = next_block_id {
                        edges.push(CfgEdge { from: block.id, to, kind: EdgeKind::Fallthrough });
                    }
                }
            }
        }

        Self { blocks, edges }
    }
}