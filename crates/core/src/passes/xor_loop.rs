//! crates/core/src/passes/xor_loop.rs

use serde::{Deserialize, Serialize};
use crate::cfg::{Cfg, EdgeKind};
use crate::ir::{BlockId, Mnemonic};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XorLoopFinding {
    pub loop_block: BlockId,
    pub back_edge_target: BlockId,
    pub edge_kind: EdgeKind,
    pub start_addr: u64,
    pub end_addr: u64,
    pub xor_count: usize,
}

pub fn detect_xor_loops(cfg: &Cfg) -> Vec<XorLoopFinding> {
    let mut findings = Vec::new();

    for edge in &cfg.edges {
        // Back-edge candidate: edge pointing to a block with lower or equal ID
        // (sufficient for a first pass; refine with dominators later)
        if edge.to.0 > edge.from.0 {
            continue;
        }

        let Some(from_block) = cfg.blocks.iter().find(|b| b.id == edge.from) else {
            continue;
        };
        let Some(to_block) = cfg.blocks.iter().find(|b| b.id == edge.to) else {
            continue;
        };

        let xor_count = cfg
            .blocks
            .iter()
            .filter(|b| b.id.0 >= to_block.id.0 && b.id.0 <= from_block.id.0)
            .flat_map(|b| b.instructions.iter())
            .filter(|insn| matches!(insn.mnemonic, Mnemonic::Xor))
            .count();

        if xor_count > 0 {
            findings.push(XorLoopFinding {
                loop_block: from_block.id,
                back_edge_target: to_block.id,
                edge_kind: edge.kind,
                start_addr: to_block.start_addr,
                end_addr: from_block.end_addr,
                xor_count,
            });
        }
    }

    findings
}