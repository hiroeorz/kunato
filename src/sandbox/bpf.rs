//! Minimal label-based classic BPF (cBPF) assembler for seccomp filters.
//!
//! Replacing manual `jt`/`jf` jump arithmetic with forward labels eliminates
//! off-by-one branch bugs and automatically upgrades branches exceeding 255
//! instructions to an inverted short skip over an unconditional `BPF_JA`.

use super::SandboxError;

pub(crate) const BPF_LD: u16 = 0x00;
pub(crate) const BPF_ALU: u16 = 0x04;
pub(crate) const BPF_JMP: u16 = 0x05;
pub(crate) const BPF_RET: u16 = 0x06;
pub(crate) const BPF_W: u16 = 0x00;
pub(crate) const BPF_ABS: u16 = 0x20;
pub(crate) const BPF_AND: u16 = 0x50;
pub(crate) const BPF_JA: u16 = 0x00;
pub(crate) const BPF_JEQ: u16 = 0x10;
pub(crate) const BPF_JSET: u16 = 0x40;
pub(crate) const BPF_K: u16 = 0x00;

/// Opaque forward-jump target created by [`Builder::label`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Label(usize);

#[derive(Debug, Clone, Copy)]
enum Op {
    Raw(u16, u32),
    JumpAlways(Label),
    JumpIfEq { k: u32, target: Label },
    JumpIfNe { k: u32, target: Label },
    JumpIfSet { k: u32, target: Label },
}

pub(crate) struct Builder {
    ops: Vec<Op>,
    /// Index into `ops` where each label is bound.
    labels: Vec<Option<usize>>,
}

impl Builder {
    pub(crate) fn new() -> Self {
        Self {
            ops: Vec::with_capacity(128),
            labels: Vec::with_capacity(16),
        }
    }

    pub(crate) fn label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    pub(crate) fn bind(&mut self, label: Label) {
        debug_assert!(self.labels[label.0].is_none(), "label bound twice");
        self.labels[label.0] = Some(self.ops.len());
    }

    pub(crate) fn ld_w_abs(&mut self, offset: u32) {
        self.ops.push(Op::Raw(BPF_LD | BPF_W | BPF_ABS, offset));
    }

    pub(crate) fn and_k(&mut self, mask: u32) {
        self.ops.push(Op::Raw(BPF_ALU | BPF_AND | BPF_K, mask));
    }

    pub(crate) fn ret_k(&mut self, value: u32) {
        self.ops.push(Op::Raw(BPF_RET | BPF_K, value));
    }

    pub(crate) fn jmp(&mut self, target: Label) {
        self.ops.push(Op::JumpAlways(target));
    }

    pub(crate) fn jeq_k(&mut self, k: u32, target: Label) {
        self.ops.push(Op::JumpIfEq { k, target });
    }

    pub(crate) fn jne_k(&mut self, k: u32, target: Label) {
        self.ops.push(Op::JumpIfNe { k, target });
    }

    pub(crate) fn jset_k(&mut self, k: u32, target: Label) {
        self.ops.push(Op::JumpIfSet { k, target });
    }

    /// Lower all labeled operations into a Linux `sock_filter` sequence.
    /// Rejects unbound labels, backward jumps (seccomp requires acyclic BPF),
    /// and programs longer than `u16::MAX` instructions.
    pub(crate) fn build(self) -> Result<Vec<libc::sock_filter>, SandboxError> {
        let mut label_op_index = Vec::with_capacity(self.labels.len());
        for (id, bound) in self.labels.iter().enumerate() {
            let index = bound.ok_or_else(|| {
                SandboxError::Setup(format!("seccomp BPF label {id} was never bound"))
            })?;
            label_op_index.push(index);
        }

        // Fixed-point relaxation: conditional branches start at 1 instruction
        // and expand to 2 instructions (short inverted skip + BPF_JA) whenever
        // the forward distance exceeds 255.
        let mut long = vec![false; self.ops.len()];
        let mut offsets = vec![0usize; self.ops.len() + 1];
        loop {
            let mut pc = 0usize;
            for (i, is_long) in long.iter().enumerate() {
                offsets[i] = pc;
                pc += if *is_long { 2 } else { 1 };
            }
            offsets[self.ops.len()] = pc;

            let mut changed = false;
            for (i, op) in self.ops.iter().enumerate() {
                let target = match *op {
                    Op::Raw(_, _) | Op::JumpAlways(_) => continue,
                    Op::JumpIfEq { target, .. }
                    | Op::JumpIfNe { target, .. }
                    | Op::JumpIfSet { target, .. } => target,
                };
                let target_op = label_op_index[target.0];
                if target_op <= i {
                    return Err(SandboxError::Setup(
                        "seccomp BPF contains a backward jump".to_owned(),
                    ));
                }
                let next_pc = offsets[i] + 1;
                let distance = offsets[target_op].saturating_sub(next_pc);
                if distance > usize::from(u8::MAX) && !long[i] {
                    long[i] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let total = offsets[self.ops.len()];
        if total > usize::from(u16::MAX) {
            return Err(SandboxError::Setup(format!(
                "seccomp BPF program is too long ({total} instructions)"
            )));
        }

        let mut out = Vec::with_capacity(total);
        for (i, op) in self.ops.iter().enumerate() {
            match *op {
                Op::Raw(code, k) => out.push(stmt(code, k)),
                Op::JumpAlways(target) => {
                    let target_op = label_op_index[target.0];
                    if target_op <= i {
                        return Err(SandboxError::Setup(
                            "seccomp BPF contains a backward jump".to_owned(),
                        ));
                    }
                    let distance = offsets[target_op] - (offsets[i] + 1);
                    out.push(stmt(BPF_JMP | BPF_JA | BPF_K, distance as u32));
                }
                Op::JumpIfEq { k, target } => {
                    emit_cond(
                        &mut out,
                        BPF_JMP | BPF_JEQ | BPF_K,
                        k,
                        false,
                        long[i],
                        offsets[i],
                        offsets[label_op_index[target.0]],
                    );
                }
                Op::JumpIfNe { k, target } => {
                    emit_cond(
                        &mut out,
                        BPF_JMP | BPF_JEQ | BPF_K,
                        k,
                        true,
                        long[i],
                        offsets[i],
                        offsets[label_op_index[target.0]],
                    );
                }
                Op::JumpIfSet { k, target } => {
                    emit_cond(
                        &mut out,
                        BPF_JMP | BPF_JSET | BPF_K,
                        k,
                        false,
                        long[i],
                        offsets[i],
                        offsets[label_op_index[target.0]],
                    );
                }
            }
        }
        debug_assert_eq!(out.len(), total);
        Ok(out)
    }
}

fn emit_cond(
    out: &mut Vec<libc::sock_filter>,
    code: u16,
    k: u32,
    invert: bool,
    is_long: bool,
    pc: usize,
    target_pc: usize,
) {
    if is_long {
        // Skip the following `BPF_JA` (distance 1) when the condition is false.
        let (jt, jf) = if invert { (1, 0) } else { (0, 1) };
        out.push(libc::sock_filter { code, jt, jf, k });
        let ja_distance = target_pc - (pc + 2);
        out.push(stmt(BPF_JMP | BPF_JA | BPF_K, ja_distance as u32));
    } else {
        let distance = (target_pc - (pc + 1)) as u8;
        let (jt, jf) = if invert { (0, distance) } else { (distance, 0) };
        out.push(libc::sock_filter { code, jt, jf, k });
    }
}

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Test-only `struct seccomp_data` mirror and strict cBPF evaluator.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SeccompData {
    pub nr: u32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[cfg(test)]
impl SeccompData {
    pub(crate) fn new(arch: u32, nr: i64) -> Self {
        Self {
            nr: nr as u32,
            arch,
            instruction_pointer: 0,
            args: [0; 6],
        }
    }

    pub(crate) fn with_args(mut self, args: [u64; 6]) -> Self {
        self.args = args;
        self
    }

    fn load_word(&self, offset: u32) -> u32 {
        assert_eq!(offset % 4, 0, "unaligned seccomp_data load at {offset}");
        let mut bytes = [0u8; 64];
        bytes[0..4].copy_from_slice(&self.nr.to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.arch.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.instruction_pointer.to_ne_bytes());
        for (index, arg) in self.args.iter().enumerate() {
            let start = 16 + index * 8;
            bytes[start..start + 8].copy_from_slice(&arg.to_ne_bytes());
        }
        let start = offset as usize;
        assert!(start + 4 <= bytes.len(), "out-of-bounds load at {offset}");
        u32::from_ne_bytes([
            bytes[start],
            bytes[start + 1],
            bytes[start + 2],
            bytes[start + 3],
        ])
    }
}

/// Evaluate a seccomp cBPF program against `data`, asserting Linux verifier
/// invariants (bounds, aligned loads, accumulator initialization, termination).
#[cfg(test)]
pub(crate) fn eval(program: &[libc::sock_filter], data: &SeccompData) -> u32 {
    let mut pc = 0usize;
    let mut acc: Option<u32> = None;
    let mut steps = 0usize;
    while pc < program.len() {
        steps += 1;
        assert!(
            steps <= program.len(),
            "BPF program exceeded acyclic step bound"
        );
        let insn = program[pc];
        pc += 1;
        match insn.code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                acc = Some(data.load_word(insn.k));
            }
            c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                let value = acc.expect("BPF_AND read uninitialized accumulator");
                acc = Some(value & insn.k);
            }
            c if c == (BPF_JMP | BPF_JA | BPF_K) => {
                pc = pc.checked_add(insn.k as usize).expect("BPF_JA overflow");
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let value = acc.expect("BPF_JEQ read uninitialized accumulator");
                let delta = if value == insn.k { insn.jt } else { insn.jf };
                pc += usize::from(delta);
            }
            c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                let value = acc.expect("BPF_JSET read uninitialized accumulator");
                let delta = if value & insn.k != 0 {
                    insn.jt
                } else {
                    insn.jf
                };
                pc += usize::from(delta);
            }
            c if c == (BPF_RET | BPF_K) => {
                return insn.k;
            }
            other => panic!(
                "unsupported BPF opcode {other:#x} at instruction {}",
                pc - 1
            ),
        }
    }
    panic!("BPF program fell off the end without BPF_RET");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_long_forward_branches_past_255_instructions() {
        let mut b = Builder::new();
        let hit = b.label();
        let miss = b.label();
        b.ld_w_abs(0);
        b.jeq_k(42, hit);
        for n in 100..400u32 {
            b.jeq_k(n, miss);
        }
        b.bind(miss);
        b.ret_k(0);
        b.bind(hit);
        b.ret_k(1);
        let program = b.build().expect("valid long program");
        assert!(program.len() > 300);
        assert_eq!(eval(&program, &SeccompData::new(0, 42)), 1);
        assert_eq!(eval(&program, &SeccompData::new(0, 250)), 0);
        assert_eq!(eval(&program, &SeccompData::new(0, 999)), 0);
    }
}
