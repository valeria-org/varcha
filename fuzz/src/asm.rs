//! Listing round trips: Varcha text -> llvm-mc -> bytes -> Varcha decode.
//! The round trip holds when the bytes are identical, when the re-decoded
//! instruction prints the same text, or when it is semantically equivalent
//! under a reviewed rule. Otherwise the difference is classified (see
//! classify.rs) or reported.
use crate::check::{Ctx, Family, describe_bytes};
use crate::classify;
use crate::llvm::{AsmDialect, Assembled, Assembler, label_symbol};
use crate::sink::{AsmItem, Sink, hex};
use varcha::printing::{Options, Printer, Reference, ReferenceKind, Symbol};
use varcha::{Instruction, Operand, State, Syntax, x86};

/// Address at which x86 listings are decoded for reassembly. A64, A32 and T32
/// listings use address zero, where an absolute target equals the PC-relative
/// offset from the start of the instruction (`fzK`).
pub const X86_ASM_IP: u64 = 0x1000;

pub fn asm_ip(family: Family) -> u64 {
    match family {
        Family::X86 => X86_ASM_IP,
        Family::A64 | Family::A32 | Family::T32 | Family::Riscv32 | Family::Riscv64 => 0,
    }
}

fn distance(mode: u32, from: u64, to: u64) -> i64 {
    let d = to.wrapping_sub(from);
    match mode {
        16 => d as u16 as i16 as i64,
        32 => d as u32 as i32 as i64,
        _ => d as i64,
    }
}

/// Render `i` for llvm-mc. x86 branch targets become `fzK+distance`
/// where `fzK` labels the start of the same instruction.
pub fn listing(
    ctx: &Ctx,
    i: &Instruction<'_>,
    syntax: Syntax,
    index: usize,
) -> Result<String, String> {
    let mut out = String::new();
    let label = label_symbol(index);
    let mode = ctx.mode;
    let ip = i.ip;
    let len = i.bytes.len() as u64;
    // JMPABS carries an absolute 64-bit address; keep it numeric.
    let absolute = ctx.family == Family::X86 && x86::is_jmpabs(i);
    // The relative field's width decides where the target wraps (for
    // example 32 bits for `data32 jcc` in 16-bit code).
    let width = if ctx.family == Family::X86 {
        x86::decode_fields(i.profile, i.bytes, i.ip, true)
            .ok()
            .and_then(|(_, f)| f.immediate.or(f.displacement))
            .map_or(mode, |span| {
                u32::from(x86::relative_target_bits(i, span.len))
            })
    } else {
        64
    };
    let mut resolve = |r: Reference| match (ctx.family, r.kind) {
        (Family::X86, ReferenceKind::Target) if !absolute => Some(Symbol {
            name: label.as_str(),
            // The encoded displacement plus the instruction length, so the
            // label expression reproduces the original relative field.
            addend: distance(width, ip.wrapping_add(len), r.address) + len as i64,
        }),
        (Family::A32 | Family::T32, ReferenceKind::Target | ReferenceKind::Memory) => {
            Some(Symbol {
                name: label.as_str(),
                addend: distance(32, ip, r.address),
            })
        }
        (Family::Riscv32 | Family::Riscv64, ReferenceKind::Target) => Some(Symbol {
            name: label.as_str(),
            addend: distance(mode, ip, r.address),
        }),
        _ => None,
    };
    let no_aliases =
        matches!(ctx.family, Family::Riscv32 | Family::Riscv64) && syntax == Syntax::Nasm;
    let r = varcha::render(
        i,
        &mut Printer::new(
            &mut out,
            Options {
                syntax,
                no_aliases,
                ..Default::default()
            },
            Some(&mut resolve),
            None,
        ),
    );
    r.map_err(|_| "render failed".to_string())?;
    Ok(out)
}

fn dialect(family: Family, syntax: Syntax) -> AsmDialect {
    match (family, syntax) {
        (Family::A64, _) => AsmDialect::A64,
        (Family::A32, _) => AsmDialect::A32,
        (Family::T32, _) => AsmDialect::T32,
        (Family::Riscv32, _) => AsmDialect::Riscv32,
        (Family::Riscv64, _) => AsmDialect::Riscv64,
        (_, Syntax::Gas) => AsmDialect::Att,
        _ => AsmDialect::Intel,
    }
}

pub fn syntax_tag(family: Family, s: Syntax) -> &'static str {
    if matches!(family, Family::Riscv32 | Family::Riscv64) && s == Syntax::Nasm {
        "no-aliases"
    } else {
        syntax_name(s)
    }
}

pub fn syntax_name(s: Syntax) -> &'static str {
    match s {
        Syntax::Default => "default",
        Syntax::Intel => "intel",
        Syntax::Gas => "att",
        Syntax::Nasm => "nasm",
        Syntax::Masm => "masm",
        Syntax::Fast => "fast",
    }
}

/// Items with a branch target go to separate batches: only they can make
/// llvm-mc fail during layout (a fixup overflow without a line number),
/// which is then located by bisection within the smaller batch.
pub fn is_branch(ctx: &Ctx, bytes: &[u8]) -> bool {
    matches!(varcha::step(ctx.profile, bytes, asm_ip(ctx.family), State::default(), true), Ok((i, _)) if has_target(&i))
}

fn has_target(i: &Instruction<'_>) -> bool {
    i.operands().iter().any(|o| matches!(o, Operand::Target(_)))
}

/// Immediate and memory equality up to encoding choices that do not change
/// the operation: an immediate is compared modulo the operand width (a
/// sign-extended imm8 and an imm32 of the same value), and a PC-relative
/// memory operand by its target.
fn operands_equivalent(a: &Instruction<'_>, b: &Instruction<'_>) -> bool {
    let bits = match a.profile.target {
        varcha::Target::X86 => u32::from(x86::width(a)).clamp(8, 64),
        _ => 64,
    };
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let value = |o: &Operand<'_>| match o {
        Operand::Imm(v) => Some(*v & mask),
        Operand::Signed(v) => Some(*v as u64 & mask),
        _ => None,
    };
    a.operands
        .iter()
        .zip(&b.operands)
        .all(|(x, y)| match (value(x), value(y)) {
            (Some(p), Some(q)) => p == q,
            _ => crate::check::same_operands(&[*x; 5], &[*y; 5]),
        })
}

/// Reviewed semantic equivalences for a re-read whose text differs.
fn equivalence(
    ctx: &Ctx,
    a: &Instruction<'_>,
    b: &Instruction<'_>,
    original: &str,
    reread: &str,
) -> Option<&'static str> {
    // A32 ADR (ADD/SUB Rd, PC, #imm with S=0): llvm-mc may canonicalize a
    // non-canonical modified-immediate rotation to the smallest rotation that
    // computes the exact same target, modifiers, and effects.
    if ctx.family == Family::A32
        && a.code == 0x028f_0000
        && b.code == 0x028f_0000
        && a.mnemonic == b.mnemonic
        && a.modifiers == b.modifiers
        && a.effects == b.effects
        && crate::check::same_operands(&a.operands, &b.operands)
    {
        return Some("equivalent.a32-adr-rotation");
    }
    if matches!(ctx.family, Family::Riscv32 | Family::Riscv64) {
        let is_zero = |op: Operand<'_>| matches!(op, Operand::Imm(0) | Operand::Signed(0));
        // BEQ/BNE are symmetric: llvm-mc swaps (zero, rs2) to (rs2, zero), and
        // may compress (rs, zero) to c.beqz/c.bnez with identical target.
        if (a.mnemonic == "beq" && matches!(b.mnemonic, "beq" | "c.beqz"))
            || (a.mnemonic == "bne" && matches!(b.mnemonic, "bne" | "c.bnez"))
        {
            let non_zero = if a.operands[0] == Operand::Reg(0) {
                Some(a.operands[1])
            } else if a.operands[1] == Operand::Reg(0) {
                Some(a.operands[0])
            } else {
                None
            };
            if let Some(rs) = non_zero
                && a.operands[3] == Operand::None
                && b.operands[0] == rs
            {
                let target_eq = if matches!(b.mnemonic, "c.beqz" | "c.bnez") {
                    b.operands[1] == a.operands[2] && b.operands[2] == Operand::None
                } else {
                    b.operands[1] == Operand::Reg(0)
                        && b.operands[2] == a.operands[2]
                        && b.operands[3] == Operand::None
                };
                if target_eq {
                    return Some("equivalent.riscv-branch-zero-swap");
                }
            }
        }
        // `c.addi rd, 0` (HINT) re-assembles through `addi rd, rd, 0` as `c.mv rd, rd`.
        if a.mnemonic == "c.addi"
            && a.operands[0] == a.operands[1]
            && is_zero(a.operands[2])
            && b.mnemonic == "c.mv"
            && b.operands[0] == a.operands[0]
            && b.operands[1] == a.operands[0]
            && b.operands[2] == Operand::None
        {
            return Some("equivalent.riscv-hint-addi-mv-self");
        }
        // `c.addi x0, imm` / `c.li x0, imm` HINTs round-trip through `li zero, imm` / `nop`.
        if a.mnemonic == "c.addi"
            && matches!(b.mnemonic, "addi" | "c.addi")
            && a.operands[0] == Operand::Reg(0)
            && b.operands[0] == Operand::Reg(0)
            && b.operands[1] == Operand::Reg(0)
            && a.operands[2] == b.operands[2]
        {
            return Some("equivalent.riscv-hint-addi-zero");
        }
        if a.mnemonic == "c.li"
            && a.operands[0] == Operand::Reg(0)
            && ((b.mnemonic == "c.nop" && is_zero(a.operands[1]) && b.operands[0] == Operand::None)
                || (matches!(b.mnemonic, "addi" | "c.addi")
                    && b.operands[0] == Operand::Reg(0)
                    && b.operands[1] == Operand::Reg(0)
                    && ((is_zero(a.operands[1]) && is_zero(b.operands[2]))
                        || a.operands[1] == b.operands[2])))
        {
            return Some("equivalent.riscv-hint-li-zero");
        }
        // `jal x0, off` compresses to `c.j off`; RV32 `jal x1, off` compresses to `c.jal off`.
        if a.mnemonic == "jal"
            && ((b.mnemonic == "c.j" && a.operands[0] == Operand::Reg(0))
                || (ctx.family == Family::Riscv32
                    && b.mnemonic == "c.jal"
                    && a.operands[0] == Operand::Reg(1)))
            && a.operands[1] == b.operands[0]
            && b.operands[1] == Operand::None
        {
            return Some("equivalent.riscv-jal-compress");
        }
    }
    if ctx.family != Family::X86 {
        return None;
    }
    let seg = |m: u64| m & x86::SEGMENT_MASK;
    let other = |m: u64| m & !x86::SEGMENT_MASK;
    // Same form apart from immediate width or displacement size.
    if a.mnemonic == b.mnemonic
        && operands_equivalent(a, b)
        && other(a.modifiers) == other(b.modifiers)
        && seg(a.modifiers) == seg(b.modifiers)
    {
        return Some("equivalent.encoding-choice");
    }
    // A segment prefix on an instruction without a memory operand has no
    // effect (SDM Vol. 2A 2.1.1); the assembler drops it.
    let has_mem = |i: &Instruction<'_>| i.operands().iter().any(|o| matches!(o, Operand::Mem(_)));
    if a.mnemonic == b.mnemonic
        && operands_equivalent(a, b)
        && other(a.modifiers) == other(b.modifiers)
        && seg(a.modifiers) != seg(b.modifiers)
        && !has_mem(a)
        && !has_mem(b)
    {
        return Some("equivalent.segment-without-memory-dropped");
    }
    // An address-size prefix changes only memory addressing and implicit
    // address registers (SDM Vol. 1, 3.6; Vol. 2A, 2.1.1). Without a memory
    // operand and with identical effects, which would show a changed count
    // register such as LOOP's ECX, it has no effect and the listing omits it.
    let addr = |m: u64| other(m) & !x86::ADDR_OVERRIDE;
    if a.mnemonic == b.mnemonic
        && operands_equivalent(a, b)
        && addr(a.modifiers) == addr(b.modifiers)
        && other(a.modifiers) != other(b.modifiers)
        && seg(a.modifiers) == seg(b.modifiers)
        && !has_mem(a)
        && !has_mem(b)
        && x86::analyze(a, None) == x86::analyze(b, None)
    {
        return Some("equivalent.address-size-without-memory-dropped");
    }
    // XCHG is symmetric (SDM Vol. 2D, XCHG): LLVM may emit either order.
    if a.mnemonic == "xchg" && b.mnemonic == "xchg" {
        let ops = |s: &str| -> Vec<String> {
            s.split_once(' ')
                .map_or(vec![], |(_, r)| r.split(", ").map(str::to_string).collect())
        };
        let (mut x, mut y) = (ops(original), ops(reread));
        x.sort();
        y.sort();
        if x == y && x.len() == 2 && original.split(' ').next() == reread.split(' ').next() {
            return Some("equivalent.xchg-operand-order");
        }
    }
    // A redundant default-segment prefix dropped by the assembler. DS is
    // the default for any base other than (E/R)BP and (E/R)SP.
    if seg(a.modifiers) == 0x3e00 && seg(b.modifiers) == 0 {
        let stripped = original.replace("%ds:", "").replace("ds:", "");
        let stack_base = ["bp", "sp"].iter().any(|r| {
            original.contains(&format!("[{r}"))
                || original.contains(&format!("e{r}"))
                || original.contains(&format!("r{r}"))
        });
        if stripped == reread && !stack_base {
            return Some("equivalent.default-segment-dropped");
        }
    }
    // In 64-bit mode CS, DS, ES and SS overrides are ignored (SDM Vol. 1, 3.3.7.1).
    if ctx.mode == 64
        && matches!(seg(a.modifiers), 0x2e00 | 0x3e00 | 0x2600 | 0x3600)
        && seg(b.modifiers) == 0
        && a.mnemonic == b.mnemonic
        && operands_equivalent(a, b)
    {
        return Some("equivalent.ignored-segment-dropped");
    }
    // x87 arithmetic with ST(0) as both operands: the D8 and DC encodings
    // compute the same result (SDM Vol. 2A, FADD/FSUB/FMUL/FDIV families).
    let st0 = |s: &str| {
        s.split_once(' ').is_some_and(|(_, r)| {
            r.split(", ")
                .all(|o| matches!(o, "st" | "st(0)" | "%st" | "%st(0)"))
        })
    };
    if a.mnemonic == b.mnemonic && a.mnemonic.starts_with('f') && st0(original) && st0(reread) {
        return Some("equivalent.x87-st0-st0");
    }
    None
}

struct Pending<'a> {
    item: &'a AsmItem,
    index: usize,
    original: String,
    assembled: Option<Vec<u8>>,
    message: Option<String>,
    reread: Option<String>,
}

/// Assemble one batch of items of the same syntax and record each outcome.
pub fn run_batch(
    ctx: &Ctx,
    assembler: &mut Assembler,
    syntax: Syntax,
    batch: &[&AsmItem],
    s: &mut Sink,
) {
    let ip = asm_ip(ctx.family);
    let tag = syntax_tag(ctx.family, syntax);
    let mut lines = Vec::with_capacity(batch.len());
    let mut originals = Vec::with_capacity(batch.len());
    for (k, it) in batch.iter().enumerate() {
        let text = match varcha::step(ctx.profile, &it.bytes, ip, State::default(), true) {
            Ok((i, _)) => listing(ctx, &i, syntax, k),
            Err(e) => Err(format!("{e:?}")),
        };
        match text {
            Ok(t) => {
                lines.push(t.clone());
                originals.push(Some(t));
            }
            Err(e) => {
                s.fail(
                    format!("asm.{tag}.redecode"),
                    "listing-ip",
                    format!("bytes {} at {ip:#x}: {e}", hex(&it.bytes)),
                );
                lines.push("nop".into());
                originals.push(None);
            }
        }
    }
    let results = assembler.assemble(ctx.mode, dialect(ctx.family, syntax), &lines);
    let mut unresolved: Vec<Pending<'_>> = Vec::new();
    for (k, (it, res)) in batch.iter().zip(results).enumerate() {
        let Some(original) = &originals[k] else {
            continue;
        };
        match res {
            Assembled::Bytes(b) => {
                if b == it.bytes {
                    s.count(format!("asm.{tag}.same-bytes"));
                    continue;
                }
                let a = varcha::step(ctx.profile, &it.bytes, ip, State::default(), true);
                let back = varcha::step(ctx.profile, &b, ip, State::default(), true);
                let reread = match &back {
                    Ok((j, _)) if j.bytes.len() == b.len() => listing(ctx, j, syntax, k).ok(),
                    _ => None,
                };
                if reread.as_deref() == Some(original.as_str()) {
                    s.count(format!("asm.{tag}.same-text"));
                    continue;
                }
                if let (Ok((ai, _)), Ok((bi, _)), Some(r)) = (&a, &back, &reread)
                    && let Some(cat) = equivalence(ctx, ai, bi, original, r)
                {
                    s.count(format!("asm.{tag}.{cat}"));
                    continue;
                }
                unresolved.push(Pending {
                    item: it,
                    index: k,
                    original: original.clone(),
                    assembled: Some(b),
                    message: None,
                    reread,
                });
            }
            Assembled::Error(msg) => unresolved.push(Pending {
                item: it,
                index: k,
                original: original.clone(),
                assembled: None,
                message: Some(msg),
                reread: None,
            }),
            Assembled::Relocated => s.count(format!("asm.{tag}.relocated")),
        }
    }
    if unresolved.is_empty() {
        return;
    }
    // Does LLVM round-trip its own listing of the same bytes? If not, the
    // loss is in LLVM's assembler or printer rather than in Varcha's text.
    let own = own_spelling(ctx, assembler, syntax, &unresolved);
    for (p, own_ok) in unresolved.iter().zip(own) {
        let what = if p.assembled.is_some() {
            "text-differs"
        } else {
            "rejected"
        };
        let cat = if own_ok == Some(false) {
            Some("llvm-own-listing-also-fails")
        } else if let Some(msg) = &p.message {
            classify::asm_rejection(ctx, syntax, &p.item.bytes, &p.original, msg)
        } else {
            classify::asm_difference(
                ctx,
                syntax,
                &p.item.bytes,
                p.assembled.as_deref().unwrap_or(&[]),
                &p.original,
                p.reread.as_deref(),
            )
        };
        match cat {
            Some(cat) => s.count(format!("asm.{tag}.{what}.{cat}")),
            None => {
                let i0 = varcha::step(ctx.profile, &p.item.bytes, ip, State::default(), true);
                s.fail(
                    format!("asm.{tag}.{what}"),
                    i0.as_ref().map_or("?", |(i, _)| i.mnemonic).to_string(),
                    format!(
                        "bytes {} mode {} syntax {tag}\n  listing  {:?}\n  llvm-mc  {}\n  re-read  {:?} ({})\n  seed {:#x} gen {}",
                        hex(&p.item.bytes),
                        ctx.mode,
                        p.original,
                        p.message.clone().unwrap_or_else(|| hex(p.assembled.as_deref().unwrap_or(&[]))),
                        p.reread,
                        p.assembled.as_deref().map_or("-".into(), |b| describe_bytes(ctx, b, ip)),
                        p.item.case_seed,
                        p.item.generator
                    ),
                );
            }
        }
        let _ = p.index;
    }
}

/// For each pending item: Some(true) when LLVM's own listing of the bytes
/// reassembles to an instruction Varcha prints exactly as the original,
/// Some(false) when it does not, None when the check does not apply
/// (x86/A32/T32 branches, whose LLVM listing prints a relative number).
fn own_spelling(
    ctx: &Ctx,
    assembler: &mut Assembler,
    syntax: Syntax,
    pending: &[Pending<'_>],
) -> Vec<Option<bool>> {
    let ip = asm_ip(ctx.family);
    let disasm = match (ctx.family, syntax) {
        (Family::X86, Syntax::Gas) => ctx.llvm_att.as_ref(),
        _ => Some(&ctx.llvm),
    };
    let Some(disasm) = disasm else {
        return vec![None; pending.len()];
    };
    let mut lines = Vec::new();
    let mut slot = Vec::new();
    for p in pending {
        let i = varcha::step(ctx.profile, &p.item.bytes, ip, State::default(), true);
        let ok = matches!(&i, Ok((i, _)) if ctx.family == Family::A64 || !has_target(i));
        match (ok, disasm.decode(&p.item.bytes, ip)) {
            (true, Some((n, text))) if n == p.item.bytes.len() => {
                slot.push(Some(lines.len()));
                lines.push(text);
            }
            _ => slot.push(None),
        }
    }
    if lines.is_empty() {
        return vec![None; pending.len()];
    }
    let results = assembler.assemble(ctx.mode, dialect(ctx.family, syntax), &lines);
    pending
        .iter()
        .zip(slot)
        .map(|(p, slot)| {
            let k = slot?;
            Some(match &results[k] {
                Assembled::Bytes(b) => {
                    *b == p.item.bytes
                        || matches!(
                            varcha::step(ctx.profile, b, ip, State::default(), true),
                            Ok((j, _)) if j.bytes.len() == b.len()
                                && listing(ctx, &j, syntax, p.index).ok().as_deref() == Some(p.original.as_str())
                        )
                }
                _ => false,
            })
        })
        .collect()
}
