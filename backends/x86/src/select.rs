//! Scalar mnemonic selection. The result uses the same checked recipes as
//! exact construction, including availability and prefix restrictions.
use super::*;
use construct::{Immediate, make};
use forms::NONE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mnemonic {
    /// x87 stack, memory, control and WAIT operations.
    X87(X87Op),
    Aad,
    Aam,
    Arpl,
    Cli,
    Cpuid,
    Hlt,
    Hreset,
    Int,
    Int3,
    Lds,
    Les,
    Lfence,
    Mfence,
    Movnti,
    Rdtsc,
    Sfence,
    Sti,
    Cyrix(CyrixOp),
    D3Now(D3NowOp),
    Femms,
    PadLock(PadLockOp),
    KeyLocker(KeyLockerOp),
    System(SystemOp),
    Urdmsr,
    Uwrmsr,
    Descriptor(DescriptorOp),
    StateForm(StateOp),
    Mpx(MpxOp),
    Historical(HistoricalOp),
    /// Alias requiring exactly one of LOADALL286 and LOADALL386.
    Loadall,
    Fixed(Fixed01),
    Enter,
    Xbegin,
    Xabort,
    Xend,
    Xtest,
    Daa,
    Das,
    Aaa,
    Aas,
    Pusha,
    Pushad,
    Popa,
    Popad,
    Bound,
    Retf,
    Into,
    Iret,
    Iretd,
    Iretq,
    Xlatb,
    In,
    Out,
    Int1,
    /// String operation and element width in bits.
    StringForm(StringOp, u8),
    /// Mask operation and mask width in bits. Unpack takes the output width.
    Mask(MaskOp, u8),
    /// AMD XOP. Scalar TBM and LWP operations also have named selectors.
    XopForm(Xop),
    /// AMX VEX tiles, including historical forms.
    Amx(AmxOp),
    /// Legacy byte immediate alias using opcode 82h. Invalid in 64-bit mode.
    Alu82(Alu),
    /// Group 2 left shift with ModRM.reg = 6. The SAL alias still selects SHL /4.
    SalR6,
    /// Group 3 TEST immediate with ModRM.reg = 1, including on the accumulator.
    TestR1,
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
    Mov,
    Movsx,
    Movzx,
    Movsxd,
    Lea,
    Test,
    Xchg,
    Xadd,
    Cmpxchg,
    Cmpxchg8b,
    Cmpxchg16b,
    Salc,
    Udb,
    Inc,
    Dec,
    Not,
    Neg,
    Mul,
    Imul,
    Imulzu,
    Shld,
    Shrd,
    Adcx,
    Adox,
    Andn,
    Bextr,
    Blsi,
    Blsmsk,
    Blsr,
    Bzhi,
    Mulx,
    Pdep,
    Pext,
    Rorx,
    Sarx,
    Shlx,
    Shrx,
    Kmovb,
    Kmovw,
    Kmovd,
    Kmovq,
    Movbe,
    Crc32,
    Movrs,
    Movdiri,
    Aadd,
    Aand,
    Axor,
    Aor,
    Movdir64b,
    Enqcmd,
    Enqcmds,
    Invpcid,
    Invept,
    Invvpid,
    Wrssd,
    Wrssq,
    Wrussd,
    Wrussq,
    Div,
    Idiv,
    Rol,
    Ror,
    Rcl,
    Rcr,
    Shl,
    Shr,
    Sar,
    Bt,
    Bts,
    Btr,
    Btc,
    Bsf,
    Bsr,
    Bswap,
    Popcnt,
    Tzcnt,
    Lzcnt,
    Push,
    Pop,
    Pushp,
    Popp,
    Push2,
    Pop2,
    Push2p,
    Pop2p,
    Nop,
    /// Two-field 0F hint selected by its second opcode byte. The profile
    /// must leave this spelling reserved or explicitly force historical NOPs.
    ReservedNop(u8),
    Prefetch,
    Prefetchw,
    Prefetchwt1,
    Prefetchnta,
    Prefetcht0,
    Prefetcht1,
    Prefetcht2,
    Prefetchrst2,
    Ibhf,
    Prefetchit0,
    Prefetchit1,
    Cldemote,
    Rdsspd,
    Rdsspq,
    Endbr32,
    Endbr64,
    Pause,
    Ret,
    Leave,
    Jmp,
    /// Far JMP. Use one packed immediate or a full-width memory pointer.
    JmpFar,
    Jmpabs,
    Call,
    /// Far CALL. Use one packed immediate or a full-width memory pointer.
    CallFar,
    Loop,
    Loope,
    Loopne,
    Jcxz,
    Jecxz,
    Jrcxz,
    Clc,
    Stc,
    Cmc,
    Cld,
    Std,
    Lahf,
    Sahf,
    Pushf,
    Popf,
    Cbw,
    Cwde,
    Cdqe,
    Cwd,
    Cdq,
    Cqo,
    Jcc(Condition),
    Setcc(Condition),
    Setzucc(Condition),
    Cmovcc(Condition),
    Cfcmovcc(Condition),
    Cmpccxadd(Condition),
    Ccmp(SourceCondition),
    Ctest(SourceCondition),
}

use Mnemonic::*;
const BASIC: &[(&str, Mnemonic)] = &[
    ("urdmsr", Urdmsr),
    ("uwrmsr", Uwrmsr),
    ("femms", Femms),
    ("enter", Enter),
    ("xbegin", Xbegin),
    ("xabort", Xabort),
    ("xend", Xend),
    ("xtest", Xtest),
    ("daa", Daa),
    ("das", Das),
    ("aaa", Aaa),
    ("aas", Aas),
    ("pusha", Pusha),
    ("pushad", Pushad),
    ("popa", Popa),
    ("popad", Popad),
    ("bound", Bound),
    ("retf", Retf),
    ("into", Into),
    ("iret", Iret),
    ("iretd", Iretd),
    ("iretq", Iretq),
    ("xlatb", Xlatb),
    ("in", In),
    ("out", Out),
    ("int1", Int1),
    ("add", Add),
    ("or", Or),
    ("adc", Adc),
    ("sbb", Sbb),
    ("and", And),
    ("sub", Sub),
    ("xor", Xor),
    ("cmp", Cmp),
    ("mov", Mov),
    ("movsx", Movsx),
    ("movzx", Movzx),
    ("movsxd", Movsxd),
    ("lea", Lea),
    ("test", Test),
    ("xchg", Xchg),
    ("xadd", Xadd),
    ("cmpxchg", Cmpxchg),
    ("cmpxchg8b", Cmpxchg8b),
    ("cmpxchg16b", Cmpxchg16b),
    ("salc", Salc),
    ("udb", Udb),
    ("inc", Inc),
    ("dec", Dec),
    ("not", Not),
    ("neg", Neg),
    ("mul", Mul),
    ("imul", Imul),
    ("div", Div),
    ("idiv", Idiv),
    ("rol", Rol),
    ("ror", Ror),
    ("rcl", Rcl),
    ("rcr", Rcr),
    ("shl", Shl),
    ("shr", Shr),
    ("sar", Sar),
    ("bt", Bt),
    ("bts", Bts),
    ("btr", Btr),
    ("btc", Btc),
    ("bsf", Bsf),
    ("bsr", Bsr),
    ("bswap", Bswap),
    ("popcnt", Popcnt),
    ("tzcnt", Tzcnt),
    ("lzcnt", Lzcnt),
    ("push", Push),
    ("pop", Pop),
    ("pushp", Pushp),
    ("popp", Popp),
    ("push2", Push2),
    ("pop2", Pop2),
    ("push2p", Push2p),
    ("pop2p", Pop2p),
    ("nop", Nop),
    ("prefetch", Prefetch),
    ("prefetchw", Prefetchw),
    ("prefetchwt1", Prefetchwt1),
    ("prefetchnta", Prefetchnta),
    ("prefetcht0", Prefetcht0),
    ("prefetcht1", Prefetcht1),
    ("prefetcht2", Prefetcht2),
    ("prefetchrst2", Prefetchrst2),
    ("ibhf", Ibhf),
    ("prefetchit0", Prefetchit0),
    ("prefetchit1", Prefetchit1),
    ("cldemote", Cldemote),
    ("rdsspd", Rdsspd),
    ("rdsspq", Rdsspq),
    ("endbr32", Endbr32),
    ("endbr64", Endbr64),
    ("pause", Pause),
    ("ret", Ret),
    ("leave", Leave),
    ("jmp", Jmp),
    ("call", Call),
    ("ljmp", JmpFar),
    ("lcall", CallFar),
    ("loop", Loop),
    ("loope", Loope),
    ("loopne", Loopne),
    ("jcxz", Jcxz),
    ("jecxz", Jecxz),
    ("jrcxz", Jrcxz),
    ("clc", Clc),
    ("stc", Stc),
    ("cmc", Cmc),
    ("cld", Cld),
    ("std", Std),
    ("lahf", Lahf),
    ("sahf", Sahf),
    ("pushf", Pushf),
    ("popf", Popf),
    ("cbw", Cbw),
    ("cwde", Cwde),
    ("cdqe", Cdqe),
    ("cwd", Cwd),
    ("cdq", Cdq),
    ("cqo", Cqo),
    ("jmpabs", Jmpabs),
    ("imulzu", Imulzu),
    ("shld", Shld),
    ("shrd", Shrd),
    ("adcx", Adcx),
    ("adox", Adox),
    ("andn", Andn),
    ("bextr", Bextr),
    ("blcfill", XopForm(Xop::BLCFILL)),
    ("blsfill", XopForm(Xop::BLSFILL)),
    ("blcs", XopForm(Xop::BLCS)),
    ("tzmsk", XopForm(Xop::TZMSK)),
    ("blcic", XopForm(Xop::BLCIC)),
    ("blsic", XopForm(Xop::BLSIC)),
    ("t1mskc", XopForm(Xop::T1MSKC)),
    ("blcmsk", XopForm(Xop::BLCMSK)),
    ("blci", XopForm(Xop::BLCI)),
    ("llwpcb", XopForm(Xop::LLWPCB)),
    ("slwpcb", XopForm(Xop::SLWPCB)),
    ("lwpins", XopForm(Xop::LWPINS)),
    ("lwpval", XopForm(Xop::LWPVAL)),
    ("blsi", Blsi),
    ("blsmsk", Blsmsk),
    ("blsr", Blsr),
    ("bzhi", Bzhi),
    ("mulx", Mulx),
    ("pdep", Pdep),
    ("pext", Pext),
    ("rorx", Rorx),
    ("sarx", Sarx),
    ("shlx", Shlx),
    ("shrx", Shrx),
    ("kmovb", Kmovb),
    ("kmovw", Kmovw),
    ("kmovd", Kmovd),
    ("kmovq", Kmovq),
    ("movbe", Movbe),
    ("crc32", Crc32),
    ("movrs", Movrs),
    ("movdiri", Movdiri),
    ("aadd", Aadd),
    ("aand", Aand),
    ("axor", Axor),
    ("aor", Aor),
    ("movdir64b", Movdir64b),
    ("enqcmd", Enqcmd),
    ("enqcmds", Enqcmds),
    ("invpcid", Invpcid),
    ("invept", Invept),
    ("invvpid", Invvpid),
    ("wrssd", Wrssd),
    ("wrssq", Wrssq),
    ("wrussd", Wrussd),
    ("wrussq", Wrussq),
    ("aad", Aad),
    ("aam", Aam),
    ("arpl", Arpl),
    ("cli", Cli),
    ("cpuid", Cpuid),
    ("hlt", Hlt),
    ("hreset", Hreset),
    ("int", Int),
    ("int3", Int3),
    ("lds", Lds),
    ("les", Les),
    ("lfence", Lfence),
    ("mfence", Mfence),
    ("movnti", Movnti),
    ("rdtsc", Rdtsc),
    ("sfence", Sfence),
    ("sti", Sti),
];

/// Canonical selector names. Discovery order is not a public numeric ID.
pub fn mnemonics() -> impl Iterator<Item = (&'static str, Mnemonic)> {
    BASIC
        .iter()
        .copied()
        .chain((0..16).flat_map(|k| {
            let cc = Condition::ALL[k];
            let sc = SourceCondition::ALL[k];
            let mods = (k as u64) << 28;
            [
                (forms::JCC[k], Jcc(cc)),
                (forms::SET[k], Setcc(cc)),
                (forms::CMOV[k], Cmovcc(cc)),
                (apx::CFCMOV[k], Cfcmovcc(cc)),
                (apx::CMPXADD[k], Cmpccxadd(cc)),
                (apx::SETZU[k], Setzucc(cc)),
                (conditional::name(0x39, mods), Ccmp(sc)),
                (conditional::name(0x85, mods), Ctest(sc)),
            ]
        }))
        .chain(
            CyrixOp::ALL
                .into_iter()
                .filter(|(op, _, name)| {
                    *name != "undoc" && !matches!(op, CyrixOp::Smint0f7e | CyrixOp::Pmulhrw)
                })
                .map(|(op, _, name)| (name, Cyrix(op))),
        )
        .chain(
            D3NowOp::ALL
                .into_iter()
                .map(|(op, _, name)| (name, D3Now(op))),
        )
        .chain(
            PadLockOp::ALL
                .into_iter()
                .map(|(op, name)| (name, PadLock(op))),
        )
        .chain(
            KeyLockerOp::ALL
                .into_iter()
                .map(|op| (op.name(), KeyLocker(op))),
        )
        .chain(
            StateOp::ALL
                .into_iter()
                .map(|op| (op.name(), StateForm(op))),
        )
        .chain(
            Fixed01::ALL
                .into_iter()
                .filter(|op| *op != Fixed01::VmgexitF2)
                .map(|op| (op.name(), Fixed(op))),
        )
        .chain(MpxOp::ALL.into_iter().map(|op| (op.name(), Mpx(op))))
        .chain(
            HistoricalOp::ALL
                .into_iter()
                .map(|op| (op.name(), Historical(op))),
        )
        .chain(StringOp::ALL.into_iter().flat_map(|op| {
            [8, 16, 32, 64]
                .into_iter()
                .filter_map(move |bits| op.name(bits).map(|name| (name, StringForm(op, bits))))
        }))
        .chain(AmxOp::ALL.into_iter().map(|op| (op.name(), Amx(op))))
        .chain(SystemOp::ALL.into_iter().map(|op| (op.name(), System(op))))
        .chain(
            DescriptorOp::ALL
                .into_iter()
                .map(|op| (op.name(), Descriptor(op))),
        )
        .chain(MaskOp::ALL.into_iter().flat_map(|op| {
            [8, 16, 32, 64]
                .into_iter()
                .filter_map(move |bits| op.name(bits).map(|name| (name, Mask(op, bits))))
        }))
        .chain(X87Op::ALL.into_iter().map(|(op, name)| (name, X87(op))))
        // These display names have several distinct forms with identical
        // operands. Name the encoding explicitly instead of guessing one.
        .chain([
            ("reservednop_0f0d", ReservedNop(0x0d)),
            ("reservednop_0f18", ReservedNop(0x18)),
            ("reservednop_0f19", ReservedNop(0x19)),
            ("reservednop_0f1a", ReservedNop(0x1a)),
            ("reservednop_0f1b", ReservedNop(0x1b)),
            ("reservednop_0f1c", ReservedNop(0x1c)),
            ("reservednop_0f1d", ReservedNop(0x1d)),
            ("reservednop_0f1e", ReservedNop(0x1e)),
            ("reservednop_0f1f", ReservedNop(0x1f)),
            ("undoc_d9d7", Cyrix(CyrixOp::D9d7)),
            ("undoc_d9e2", Cyrix(CyrixOp::D9e2)),
            ("undoc_d9e7", Cyrix(CyrixOp::D9e7)),
            ("undoc_ded8", Cyrix(CyrixOp::Ded8)),
            ("undoc_deda", Cyrix(CyrixOp::Deda)),
            ("undoc_dedc", Cyrix(CyrixOp::Dedc)),
            ("undoc_dedd", Cyrix(CyrixOp::Dedd)),
            ("undoc_dede", Cyrix(CyrixOp::Dede)),
        ])
        .chain([
            ("add_82", Alu82(Alu::Add)),
            ("or_82", Alu82(Alu::Or)),
            ("adc_82", Alu82(Alu::Adc)),
            ("sbb_82", Alu82(Alu::Sbb)),
            ("and_82", Alu82(Alu::And)),
            ("sub_82", Alu82(Alu::Sub)),
            ("xor_82", Alu82(Alu::Xor)),
            ("cmp_82", Alu82(Alu::Cmp)),
            ("sal_r6", SalR6),
            ("test_r1", TestR1),
        ])
}

// These synonyms use the ordinary x86 conditions. Do not apply them
// blindly to CCMP/CTEST, where the APX source-condition space differs.
fn alias_condition(text: &str) -> Option<Mnemonic> {
    let (begin, end, select) = [
        ("j", "", Jcc as fn(Condition) -> Mnemonic),
        ("set", "", Setcc),
        ("cmov", "", Cmovcc),
        ("cmp", "xadd", Cmpccxadd),
    ]
    .into_iter()
    .find(|(begin, end, _)| {
        text.get(..begin.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(begin))
            && text
                .get(text.len().saturating_sub(end.len())..)
                .is_some_and(|s| s.eq_ignore_ascii_case(end))
    })?;
    let suffix = text.get(begin.len()..text.len() - end.len())?;
    use Condition::*;
    [
        ("c", B),
        ("nae", B),
        ("nb", Ae),
        ("nc", Ae),
        ("z", E),
        ("nz", Ne),
        ("na", Be),
        ("nbe", A),
        ("pe", P),
        ("po", Np),
        ("nge", L),
        ("nl", Ge),
        ("ng", Le),
        ("nle", G),
    ]
    .into_iter()
    .find(|(k, _)| suffix.eq_ignore_ascii_case(k))
    .map(|(_, cc)| select(cc))
}

impl Mnemonic {
    /// The selector that rebuilds a decoded or constructed scalar
    /// instruction, with [Modifiers::of] for its options. Display names
    /// shared by several encodings map to their qualified selectors: far
    /// transfers, reserved NOPs, the Cyrix duplicates, SAL /6, opcode 82
    /// and TEST /1. SIMD and Knights Corner forms have their own
    /// selectors and return `None`, as does an unpublished selector.
    pub fn of(i: &Instruction<'_>) -> Option<Self> {
        if i.profile.target != Target::X86
            || knc_form(i).is_some()
            || VectorCandidate::from_code(i.code).is_some()
        {
            return None;
        }
        if let Some(op) = cyrix_op(i) {
            return Some(Cyrix(op));
        }
        let key = forms::key(i.code);
        let g = ((i.code >> 10) & 15) as u8;
        if i.mnemonic == "reservednop" {
            return Some(ReservedNop(key as u8));
        }
        let named = Self::named(i.mnemonic).ok()?;
        Some(match (named, key, g) {
            (Call, ..) if far_offset_bits(i).is_some() => CallFar,
            (Jmp, ..) if far_offset_bits(i).is_some() => JmpFar,
            (_, 0x82, _) => Alu82(forms::ALU.iter().position(|n| *n == i.mnemonic).and_then(
                |k| {
                    [
                        Alu::Add,
                        Alu::Or,
                        Alu::Adc,
                        Alu::Sbb,
                        Alu::And,
                        Alu::Sub,
                        Alu::Xor,
                        Alu::Cmp,
                    ]
                    .get(k)
                    .copied()
                },
            )?),
            (Shl, 0xc0 | 0xc1 | 0xd0..=0xd3, 6) => SalR6,
            (Test, 0xf6 | 0xf7, 1) => TestR1,
            // The alias needs one active generation. Name the decoded one.
            (Loadall, ..) => Historical(historical_op(i)?),
            (other, ..) => other,
        })
    }
    pub fn named(text: &str) -> Result<Self> {
        if let Some(alias) = alias_condition(text) {
            return Ok(alias);
        }
        if text.eq_ignore_ascii_case("loopz") {
            return Ok(Loope);
        }
        if text.eq_ignore_ascii_case("loopnz") {
            return Ok(Loopne);
        }
        if text.eq_ignore_ascii_case("pmulhrw_cyrix") {
            return Ok(Cyrix(CyrixOp::Pmulhrw));
        }
        if text.eq_ignore_ascii_case("smint_0f7e") {
            return Ok(Cyrix(CyrixOp::Smint0f7e));
        }
        if text.eq_ignore_ascii_case("sal") {
            return Ok(Shl);
        }
        if text.eq_ignore_ascii_case("fwait") {
            return Ok(X87(X87Op::Wait));
        }
        if text.eq_ignore_ascii_case("loadall") {
            return Ok(Loadall);
        }
        mnemonics()
            .find(|(name, _)| name.eq_ignore_ascii_case(text))
            .map(|(_, m)| m)
            .ok_or(Error::Unsupported)
    }
}

/// One emission's options. These bits are independent of encoded instruction modifiers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Modifiers(u32);
impl Modifiers {
    pub const NONE: Self = Self(0);
    /// APX suppression of status-flag updates.
    pub const NF: Self = Self(1);
    pub const LOCK: Self = Self(2);
    /// Prefer the full operand immediate over sign-extended short forms.
    /// On Group 2 rotates and shifts, emit the count byte even for count 1.
    pub const FULL_IMMEDIATE: Self = Self(4);
    /// Force the near relative encoding of JMP or Jcc.
    pub const NEAR: Self = Self(8);
    /// Zero upper bits on SETcc or immediate IMUL.
    pub const ZU: Self = Self(16);
    /// XACQUIRE. Explicit LOCK is required except on memory XCHG.
    pub const XACQUIRE: Self = Self(32);
    /// XRELEASE. Also valid on memory XCHG and MOV stores without LOCK.
    pub const XRELEASE: Self = Self(64);
    /// Select the alternate 16/32-bit operand size on a memory
    /// descriptor operation. LGDT and LIDT use this to select the
    /// number of base-address bits loaded in legacy modes.
    /// On a reserved NOP request 66h, including under REX.W.
    pub const OPERAND_OVERRIDE: Self = Self(128);
    /// REP or REPE for CMPS and SCAS. F3h on reserved NOP, ordinary
    /// NOP under NO_PAUSE, or a short accumulator XCHG unless it selects PAUSE.
    pub const REP: Self = Self(0x100);
    /// REPNE on strings or F2h on reserved NOP, ordinary NOP or a short accumulator XCHG.
    pub const REPNE: Self = Self(0x200);
    /// Use the alternate address size for strings, XLAT, LOOP counters,
    /// address-sensitive fixed 0F 01 operations, displacement-only
    /// operands, or EIP-relative memory in long mode.
    pub const ADDRESS_OVERRIDE: Self = Self(0x400);
    /// MPX BND (F2). A direct JMP selects the near form.
    pub const BND: Self = Self(0x800);
    /// Select 16-bit IP arithmetic for a near control transfer (in long
    /// mode this requires `AMD_BRANCHES`), or a 16-bit direct far offset.
    pub const BRANCH16: Self = Self(0x1000);
    /// 32-bit IP or far offset in legacy modes, dword RETF, or rel32 XBEGIN.
    pub const BRANCH32: Self = Self(1 << 20);
    /// Native long-mode IP width or a qword RETF.
    pub const BRANCH64: Self = Self(1 << 21);
    /// Emit 3Eh on a conditional jump. Whether it influences prediction is CPU-specific.
    pub const HINT_TAKEN: Self = Self(1 << 28);
    /// Emit 2Eh on a conditional jump.
    pub const HINT_NOT_TAKEN: Self = Self(1 << 29);
    /// Emit the 3Eh branch-tracking prefix on a near indirect CALL or JMP.
    pub const NOTRACK: Self = Self(1 << 30);
    /// Require an APX EVEX encoding, like the `{evex}` pseudo prefix. The
    /// selector chooses the ordinary operation, width and direction first.
    /// It keeps an EVEX choice already implied by NF, an extra destination,
    /// ZU or extended registers. Otherwise it rebuilds the same form in the
    /// promoted map. Short accumulator and embedded-register forms use their
    /// ModRM equivalents. Operations without an EVEX form fail. This flag
    /// does not request NF or an extra destination.
    pub const EVEX: Self = Self(1 << 31);
    const BRANCH: u32 = Self::BRANCH16.0 | Self::BRANCH32.0 | Self::BRANCH64.0;
    const HINTS: u32 = Self::HINT_TAKEN.0 | Self::HINT_NOT_TAKEN.0 | Self::NOTRACK.0;
    /// One segment override on memory, including string sources and XLAT. These flags
    /// exclude branch hints and the NOTRACK interpretation of DS.
    pub const ES: Self = Self(1 << 13);
    pub const CS: Self = Self(1 << 14);
    pub const SS: Self = Self(1 << 15);
    // Bit 16 belongs to the CCMP/CTEST default CF.
    pub const DS: Self = Self(1 << 17);
    pub const FS: Self = Self(1 << 18);
    pub const GS: Self = Self(1 << 19);
    /// Stack operand size for PUSH/POP, PUSHF/POPF and ENTER/LEAVE.
    /// This does not select the stack address size. A register or explicit
    /// memory operand must agree with the requested width.
    pub const STACK16: Self = Self(1 << 24);
    /// 32-bit stack operand, available in legacy modes.
    pub const STACK32: Self = Self(1 << 25);
    /// 64-bit stack operand, available in long mode.
    pub const STACK64: Self = Self(1 << 26);
    const STACK: u32 = Self::STACK16.0 | Self::STACK32.0 | Self::STACK64.0;
    const SEGMENTS: u32 =
        Self::ES.0 | Self::CS.0 | Self::SS.0 | Self::DS.0 | Self::FS.0 | Self::GS.0;
    const STRING: u32 = Self::REP.0 | Self::REPNE.0 | Self::ADDRESS_OVERRIDE.0;
    const DEFAULTS: u32 = (CF | ZF | SF | OF) << 16;
    /// RFLAGS to use when the CCMP or CTEST predicate fails.
    pub const fn default_flags(flags: u32) -> Result<Self> {
        if flags & !(CF | ZF | SF | OF) != 0 {
            return Err(Error::Operand);
        }
        Ok(Self(flags << 16))
    }
    pub const fn from_bits(bits: u32) -> Result<Self> {
        // All 32 bits now have assignments. The selector checks whether
        // each requested option applies to the operation and its operands.
        if (bits & Self::BRANCH).count_ones() <= 1
            && (bits & (Self::SEGMENTS | Self::HINTS)).count_ones() <= 1
            && (bits & Self::STACK).count_ones() <= 1
        {
            Ok(Self(bits))
        } else {
            Err(Error::Operand)
        }
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
    /// The options that rebuild an instruction with `op`, usually from
    /// [Mnemonic::of]: APX controls including an EVEX request, LOCK and
    /// HLE hints, BND, repeat prefixes, stack, branch and far-pointer
    /// widths, address size and segment overrides, and the CCMP or CTEST
    /// default flags. Selecting with them reproduces the form ID except
    /// where several encodings share the operands, for example a redundant
    /// REX2 prefix or an undocumented duplicate.
    pub fn of(i: &Instruction<'_>, op: Mnemonic) -> Self {
        let mods = i.modifiers;
        let mut flags = Self::NONE;
        for (bit, flag) in [(NF, Self::NF), (ZU, Self::ZU), (LOCK, Self::LOCK)] {
            if mods & bit != 0 {
                flags = flags | flag;
            }
        }
        if mods & EVEX != 0 {
            flags = flags | Self::EVEX;
        }
        if let Some((_, dfv)) = conditional_compare(i) {
            flags = flags | Self(dfv << 16);
        }
        flags = flags
            | match hle(i) {
                Some(Hle::Xacquire) => Self::XACQUIRE,
                Some(Hle::Xrelease) => Self::XRELEASE,
                None => Self::NONE,
            };
        if has_bnd_prefix(i) {
            flags = flags | Self::BND;
        }
        let embedded = matches!(op, Nop | Xchg) && matches!(i.code & 0x3ff, 0x90 | 0x290);
        if (embedded || matches!(op, StringForm(..) | Ret | PadLock(_))) && mods & HINT_F3 != 0 {
            flags = flags | Self::REP;
        }
        if (embedded || matches!(op, StringForm(..))) && mods & HINT_F2 != 0 {
            flags = flags | Self::REPNE;
        }
        let bits = width(i);
        if matches!(op, Push | Pop | Pushf | Popf | Leave | Enter) {
            flags = flags | stack_width(bits);
        }
        if matches!(op, Descriptor(_))
            && matches!(i.operands[0], Operand::Mem(_))
            && matches!((i.profile.mode, bits), (16, 32) | (32 | 64, 16))
        {
            flags = flags | Self::OPERAND_OVERRIDE;
        }
        if matches!(i.operands[0], Operand::Target(_)) && op != Jmpabs {
            if bits > 8 && matches!(op, Jmp | Jcc(_)) {
                flags = flags | Self::NEAR;
            }
            let ip = if op == Xbegin {
                bits
            } else {
                u16::from(branch_bits(i.profile, (bits / 8) as u8, mods))
            };
            flags = flags | branch_width(ip);
        }
        if (matches!(op, CallFar | JmpFar | Historical(HistoricalOp::Jmpe))
            && matches!(i.operands[0], Operand::Imm(_)))
            || matches!(op, Retf | Ret)
        {
            flags = flags | branch_width(bits);
        }
        let sized = matches!(op, Fixed(o) if o.address_sized())
            || matches!(
                op,
                StringForm(..) | Xlatb | PadLock(_) | Loop | Loopne | Loope
            )
            || i.operands()
                .iter()
                .any(|o| matches!(o, Operand::Mem(x) if x.base == 0 && x.index == 0));
        if sized && mods & ADDR_OVERRIDE != 0 {
            flags = flags | Self::ADDRESS_OVERRIDE;
        }
        let implicit = matches!(
            op,
            Xlatb
                | Fixed(Fixed01::Monitor | Fixed01::Monitorx | Fixed01::Clzero)
                | StateForm(StateOp::Umonitor)
                | StringForm(
                    StringOp::Movs | StringOp::Cmps | StringOp::Lods | StringOp::Outs,
                    _
                )
        );
        let memory = op != Lea && i.operands().iter().any(|o| matches!(o, Operand::Mem(_)));
        flags
            | match ((mods & SEGMENT_MASK) >> 8, op) {
                (0x3e, Call | Jmp)
                    if matches!(i.operands[0], Operand::Mem(_) | Operand::Reg(_)) =>
                {
                    Self::NOTRACK
                }
                (0x3e, Jcc(_)) => Self::HINT_TAKEN,
                (0x2e, Jcc(_)) => Self::HINT_NOT_TAKEN,
                (seg, _) if seg != 0 && (memory || implicit) => match seg {
                    0x26 => Self::ES,
                    0x2e => Self::CS,
                    0x36 => Self::SS,
                    0x3e => Self::DS,
                    0x64 => Self::FS,
                    0x65 => Self::GS,
                    _ => Self::NONE,
                },
                _ => Self::NONE,
            }
    }
    fn has(self, opt: Self) -> bool {
        self.0 & opt.0 != 0
    }
}
impl core::ops::BitOr for Modifiers {
    type Output = Self;
    fn bitor(self, r: Self) -> Self {
        Self(self.0 | r.0)
    }
}

fn gpr(o: Operand<'_>) -> Result<Register> {
    match o {
        Operand::Reg(id @ 1..=132) => Register::from_id(id),
        _ => Err(Error::Operand),
    }
}
fn size(o: Operand<'_>) -> Result<u8> {
    match o {
        Operand::Mem(m) if matches!(m.width, 8 | 16 | 32 | 64) => Ok((m.width / 8) as u8),
        _ => Ok((gpr(o)?.bits() / 8) as u8),
    }
}
fn is_acc(o: Operand<'_>) -> bool {
    gpr(o).is_ok_and(|r| r.index() == 0 && !r.high_byte())
}

// Both register fields denote word selectors. Accept the decoded dword
// spelling as a pair, without mixing widths. Use the mode's native width
// so the encoding does not need a redundant operand-size prefix.
fn arpl(p: Profile, dst: Operand<'_>, src: Operand<'_>) -> Result<Instruction<'static>> {
    if p.mode == 64 {
        return Err(Error::Profile);
    }
    let r = gpr(src)?;
    if !matches!(r.bits(), 16 | 32) {
        return Err(Error::Operand);
    }
    let natural = |reg: Register| Register::gpr(reg.index(), p.mode as u16).map(Register::operand);
    let d = match dst {
        Operand::Mem(m) if m.width == 16 => dst,
        Operand::Reg(_) if gpr(dst)?.bits() == r.bits() => natural(gpr(dst)?)?,
        _ => return Err(Error::Operand),
    };
    make(
        p,
        forms::ARPL,
        NONE,
        (p.mode / 8) as u8,
        0,
        &[d, natural(r)?],
    )
}

fn arithmetic(
    p: Profile,
    op: Alu,
    args: &[Operand<'_>],
    flags: Modifiers,
) -> Result<Instruction<'static>> {
    let (dst, left, right) = match *args {
        [a, b] => (None, a, b),
        [d, a, b] if op != Alu::Cmp => (Some(gpr(d)?), a, b),
        _ => return Err(Error::Operand),
    };
    let s = size(left)?;
    let nf = flags.has(Modifiers::NF);
    if nf && matches!(op, Alu::Cmp | Alu::Adc | Alu::Sbb) {
        return Err(Error::Operand);
    }
    // A promoted CMP encoding is CCMP. Select that by name instead.
    if op == Alu::Cmp && flags.has(Modifiers::EVEX) {
        return Err(Error::Operand);
    }
    let lock = flags.has(Modifiers::LOCK);
    if lock && (op == Alu::Cmp || nf || dst.is_some() || !matches!(left, Operand::Mem(_))) {
        return Err(Error::Operand);
    }
    let full = flags.has(Modifiers::FULL_IMMEDIATE);
    let evex = flags.has(Modifiers::EVEX);
    // Any APX bit also rules out the short accumulator forms below.
    let mods = if lock { LOCK } else { 0 }
        | if nf { EVEX | NF } else { 0 }
        | if dst.is_some() { EVEX | NDD } else { 0 }
        | if evex { EVEX } else { 0 };
    let (opcode, group, rhs) = if matches!(right, Operand::Imm(_) | Operand::Signed(_)) {
        let value = Immediate::new(right, s)?;
        let short = s != 1 && value.short(full);
        let immediate = value.operand(short || s == 8);
        if !short && mods == 0 && is_acc(left) {
            (8 * op as u16 + 4 + u16::from(s != 1), NONE, immediate)
        } else {
            (
                if s == 1 {
                    0x80
                } else if short {
                    0x83
                } else {
                    0x81
                },
                op as u8,
                immediate,
            )
        }
    } else {
        if full {
            return Err(Error::Operand);
        }
        if !lock {
            let i = alu(p, op, dst, left, right, nf)?;
            return if evex { evex_form(p, i) } else { Ok(i) };
        }
        (8 * op as u16 + u16::from(s != 1), NONE, right)
    };
    if let Some(d) = dst {
        make(p, opcode, group, s, mods, &[d.into(), left, rhs])
    } else {
        make(p, opcode, group, s, mods, &[left, rhs])
    }
}

fn multiply(
    p: Profile,
    d: Operand<'_>,
    src: Operand<'_>,
    imm: Operand<'_>,
    full: bool,
    mods: u64,
) -> Result<Instruction<'static>> {
    let s = size(d)?;
    if s == 1 {
        return Err(Error::Operand);
    }
    let value = Immediate::new(imm, s)?;
    let short = value.short(full);
    make(
        p,
        if short { 0x6b } else { 0x69 },
        NONE,
        s,
        mods,
        &[d, src, value.operand(short || s == 8)],
    )
}

fn unary(p: Profile, op: Mnemonic, dst: Operand<'_>, mods: u64) -> Result<Instruction<'static>> {
    let s = size(dst)?;
    let wide = u16::from(s != 1);
    let (key, g) = match op {
        Inc | Dec if s != 1 && p.mode != 64 && matches!(dst, Operand::Reg(_)) => {
            (if op == Inc { 0x40 } else { 0x48 }, NONE)
        }
        Inc | Dec => (0xfe + wide, u8::from(op == Dec)),
        Not | Neg | Mul | Imul | Div | Idiv => {
            let group = match op {
                Not => 2,
                Neg => 3,
                Mul => 4,
                Imul => 5,
                Div => 6,
                _ => 7,
            };
            (0xf6 + wide, group)
        }
        Bswap if s >= 2 => (0x1c8, NONE),
        Push => (0xff, 6),
        Pop => (0x8f, 0),
        Jmp | Call if p.mode != 64 || s == 8 || s == 2 && p.options & AMD_BRANCHES != 0 => {
            (0xff, if op == Call { 2 } else { 4 })
        }
        _ => return Err(Error::Operand),
    };
    make(p, key, g, s, mods, &[dst])
}

fn stack_width(bits: u16) -> Modifiers {
    match bits {
        16 => Modifiers::STACK16,
        32 => Modifiers::STACK32,
        64 => Modifiers::STACK64,
        _ => Modifiers::NONE,
    }
}

fn branch_width(bits: u16) -> Modifiers {
    match bits {
        16 => Modifiers::BRANCH16,
        32 => Modifiers::BRANCH32,
        64 => Modifiers::BRANCH64,
        _ => Modifiers::NONE,
    }
}

fn alu_op(op: Mnemonic) -> Option<Alu> {
    Some(match op {
        Add => Alu::Add,
        Or => Alu::Or,
        Adc => Alu::Adc,
        Sbb => Alu::Sbb,
        And => Alu::And,
        Sub => Alu::Sub,
        Xor => Alu::Xor,
        Cmp => Alu::Cmp,
        _ => return None,
    })
}

fn group2(op: Mnemonic) -> Option<u8> {
    Some(match op {
        Rol => 0,
        Ror => 1,
        Rcl => 2,
        Rcr => 3,
        Shl => 4,
        Shr => 5,
        SalR6 => 6,
        Sar => 7,
        _ => return None,
    })
}

/// Rebuild an ordinary choice in the APX promoted map. The form ID keeps
/// its opcode key, group and width and gains the EVEX bit. A REX2 prefix
/// is redundant once EVEX carries the register extensions.
fn evex_form(p: Profile, i: Instruction<'static>) -> Result<Instruction<'static>> {
    if i.modifiers & EVEX != 0 {
        return Ok(i);
    }
    let mods = (i.modifiers & !REX2) | EVEX;
    let apx = (NF | NDD | REX2 | EVEX) as u32;
    let code = (i.code & !(apx << 18)) | ((mods & u64::from(apx)) as u32) << 18;
    let j = from_code(p, code, mods, i.operands()).map_err(|e| match e {
        Error::Profile => e,
        _ => Error::Operand,
    })?;
    // In map 4, TEST and CMP opcodes mean CTEST and CCMP.
    if j.mnemonic != i.mnemonic {
        return Err(Error::Operand);
    }
    Ok(j)
}

/// Select a legal scalar form before a final IP or branch destination is known.
/// Direct transfers take an absolute `Operand::Target`. The layout layer may
/// widen a short branch. Use `from_code` to request an exact form instead.
pub fn select(
    p: Profile,
    op: Mnemonic,
    args: &[Operand<'_>],
    flags: Modifiers,
) -> Result<Instruction<'static>> {
    if !flags.has(Modifiers::EVEX) {
        return select_any(p, op, args, flags);
    }
    // These operations choose a promoted opcode or skip an accumulator
    // form while selecting. The others promote their ordinary choice.
    let direct = group2(op).is_some()
        || alu_op(op).is_some()
        || matches!(
            op,
            Imul | Popcnt | Tzcnt | Lzcnt | Shld | Shrd | Setcc(_) | Rorx
        );
    let rest = if direct {
        flags
    } else {
        Modifiers(flags.0 & !Modifiers::EVEX.0)
    };
    evex_form(p, select_any(p, op, args, rest)?)
}

fn select_any(
    p: Profile,
    op: Mnemonic,
    args: &[Operand<'_>],
    flags: Modifiers,
) -> Result<Instruction<'static>> {
    let branch = Modifiers(flags.0 & Modifiers::BRANCH);
    if branch.0.count_ones() > 1 {
        return Err(Error::Operand);
    }
    let hint = Modifiers(flags.0 & Modifiers::HINTS);
    if hint != Modifiers::NONE {
        let prefix = match (hint, op, args) {
            (Modifiers::HINT_TAKEN, Jcc(_), [Operand::Target(_)]) => 0x3e,
            (Modifiers::HINT_NOT_TAKEN, Jcc(_), [Operand::Target(_)]) => 0x2e,
            (Modifiers::NOTRACK, Call | Jmp, [Operand::Reg(_) | Operand::Mem(_)]) => 0x3e,
            _ => return Err(Error::Operand),
        };
        if flags.0 & Modifiers::SEGMENTS != 0 {
            return Err(Error::Operand);
        }
        let i = select(p, op, args, Modifiers(flags.0 & !Modifiers::HINTS))?;
        return from_code(p, i.code, i.modifiers | prefix << 8, i.operands());
    }
    let segment = Modifiers(flags.0 & Modifiers::SEGMENTS);
    if segment != Modifiers::NONE {
        // For strings the override applies to the source. Fixed ES
        // destinations and the address-only LEA have no segment choice.
        let implicit = matches!(
            op,
            Xlatb
                | Fixed(Fixed01::Monitor | Fixed01::Monitorx | Fixed01::Clzero)
                | StateForm(StateOp::Umonitor)
                | StringForm(
                    StringOp::Movs | StringOp::Cmps | StringOp::Outs | StringOp::Lods,
                    _
                )
        );
        if !implicit
            && (!args.iter().any(|a| matches!(a, Operand::Mem(_)))
                || matches!(op, StringForm(..) | PadLock(_) | Lea))
            || segment == Modifiers::DS && matches!(op, Call | Jmp)
        {
            return Err(Error::Operand);
        }
        let prefix: u64 = match segment {
            Modifiers::ES => 0x26,
            Modifiers::CS => 0x2e,
            Modifiers::SS => 0x36,
            Modifiers::DS => 0x3e,
            Modifiers::FS => 0x64,
            Modifiers::GS => 0x65,
            _ => return Err(Error::Operand),
        };
        let i = select(p, op, args, Modifiers(flags.0 & !Modifiers::SEGMENTS))?;
        return from_code(p, i.code, i.modifiers | prefix << 8, i.operands());
    }
    if let ReservedNop(byte) = op {
        let [dst, src] = args else {
            return Err(Error::Operand);
        };
        if flags.0 & !(Modifiers::STRING | Modifiers::OPERAND_OVERRIDE.0) != 0 {
            return Err(Error::Operand);
        }
        // Prefixes participate in assignment (e.g. CLDEMOTE and ENDBR).
        // Pass them into the checked recipe together with the operands.
        let mut mods = match (flags.has(Modifiers::REP), flags.has(Modifiers::REPNE)) {
            (false, false) => 0,
            (true, false) => HINT_F3,
            (false, true) => HINT_F2,
            (true, true) => return Err(Error::Operand),
        };
        if flags.has(Modifiers::ADDRESS_OVERRIDE) {
            mods |= ADDR_OVERRIDE;
        }
        if flags.has(Modifiers::OPERAND_OVERRIDE) {
            match (p.mode, size(*dst)?) {
                (16, 4) | (32 | 64, 2) => {} // already implied by the width
                (64, 8) => mods |= HINT_66,
                _ => return Err(Error::Operand),
            }
        }
        return construct::reserved_nop_with(p, byte, *dst, gpr(*src)?, mods, true);
    }
    if flags.has(Modifiers::ADDRESS_OVERRIDE)
        && !matches!(op, StringForm(..) | PadLock(_) | Xlatb)
        && (matches!(op, Loop | Loope | Loopne)
            || construct::absolute(args).is_some()
            || p.mode == 64
                && args
                    .iter()
                    .any(|a| matches!(a, Operand::Mem(m) if m.target.is_some())))
    {
        let i = select(
            p,
            op,
            args,
            Modifiers(flags.0 & !Modifiers::ADDRESS_OVERRIDE.0),
        )?;
        return from_code(p, i.code, i.modifiers | ADDR_OVERRIDE, i.operands());
    }
    if flags.has(Modifiers::OPERAND_OVERRIDE) {
        return match (op, args, flags) {
            (Descriptor(kind), [arg], Modifiers::OPERAND_OVERRIDE) => {
                kind.build_with_size(p, *arg, true)
            }
            _ => Err(Error::Operand),
        };
    }
    if p.extensions_2 & EARLY_LOCK != 0 && flags.has(Modifiers::LOCK) {
        // Select the ordinary operation first, including its width and
        // immediate form. Re-run the checked builder with the prefix.
        let i = select(p, op, args, Modifiers(flags.0 & !Modifiers::LOCK.0))?;
        return from_code(p, i.code, i.modifiers | LOCK, i.operands());
    }
    if matches!(op, CallFar | JmpFar) {
        return match args {
            [Operand::Mem(mem)] if flags == Modifiers::NONE => far_indirect(p, op == CallFar, *mem),
            [a @ Operand::Imm(_)] if flags == branch => {
                let bits = match branch {
                    Modifiers::BRANCH16 => 16,
                    Modifiers::BRANCH32 => 32,
                    Modifiers::NONE if p.mode == 16 => 16,
                    Modifiers::NONE => 32,
                    _ => return Err(Error::Operand),
                };
                let pointer = FarPointer::unpack(*a, bits)?;
                if op == CallFar {
                    far_call(p, pointer)
                } else {
                    far_jmp(p, pointer)
                }
            }
            _ => Err(Error::Operand),
        };
    }
    if op == Retf && branch != Modifiers::NONE {
        let size = match branch {
            Modifiers::BRANCH16 => 2,
            Modifiers::BRANCH32 => 4,
            Modifiers::BRANCH64 if p.mode == 64 => 8,
            _ => return Err(Error::Profile),
        };
        if flags != branch {
            return Err(Error::Operand);
        }
        let release = match args {
            [] => None,
            [Operand::Imm(n)] => Some(u16::try_from(*n).map_err(|_| Error::Range)?),
            _ => return Err(Error::Operand),
        };
        return retf(p, size * 8, release);
    }
    if op == Xlatb {
        if flags.0 & !Modifiers::ADDRESS_OVERRIDE.0 != 0 {
            return Err(Error::Operand);
        }
        let m = if flags.has(Modifiers::ADDRESS_OVERRIDE) {
            ADDR_OVERRIDE
        } else {
            0
        };
        return if args.is_empty() {
            make(p, 0xd7, NONE, 1, m, &[strings::xlat(address_bits(p, m))])
        } else {
            make(p, 0xd7, NONE, 1, m, args)
        };
    }
    let msr = match op {
        Urdmsr => Some(MsrOp::Urdmsr),
        Uwrmsr => Some(MsrOp::Uwrmsr),
        System(SystemOp::Rdmsr) if !args.is_empty() => Some(MsrOp::Rdmsr),
        Fixed(Fixed01::Wrmsrns) if !args.is_empty() => Some(MsrOp::Wrmsrns),
        _ => None,
    };
    if let Some(kind) = msr {
        if flags != Modifiers::NONE {
            return Err(Error::Operand);
        }
        return kind.build(p, args);
    }
    if let Fixed(kind) = op {
        return match (args, flags) {
            ([], Modifiers::NONE) => kind.build(p),
            ([], Modifiers::ADDRESS_OVERRIDE) if kind.address_sized() => {
                kind.build_address(p, address_bits(p, ADDR_OVERRIDE))
            }
            _ => Err(Error::Operand),
        };
    }
    if op == Loadall {
        check(p)?;
        if flags != Modifiers::NONE || !args.is_empty() {
            return Err(Error::Operand);
        }
        use HistoricalOp::{Loadall286, Loadall386};
        let kind = match (Loadall286.active(p), Loadall386.active(p)) {
            (true, false) => Loadall286,
            (false, true) => Loadall386,
            (false, false) => return Err(Error::Profile),
            (true, true) => return Err(Error::Context),
        };
        return kind.build(p, 0, 0, args);
    }
    if op == Historical(HistoricalOp::Jmpe)
        && matches!(args, [Operand::Imm(_)])
        && matches!(flags, Modifiers::BRANCH16 | Modifiers::BRANCH32)
    {
        return HistoricalOp::Jmpe.build(
            p,
            if branch == Modifiers::BRANCH16 {
                16
            } else {
                32
            },
            0,
            args,
        );
    }
    if let Historical(kind) = op {
        let bits = match args {
            [] => 0,
            [Operand::Imm(_)] if kind == HistoricalOp::Jmpe => p.mode as u16,
            [first, ..] => u16::from(size(*first)?) * 8,
        };
        let mods = match flags {
            Modifiers::NONE => 0,
            Modifiers::LOCK if kind == HistoricalOp::Cmpxchg486 => LOCK,
            _ => return Err(Error::Operand),
        };
        return kind.build(p, bits, mods, args);
    }
    if let Cyrix(kind) = op {
        if flags != Modifiers::NONE {
            return Err(Error::Operand);
        }
        let kind = if kind == CyrixOp::Smint
            && p.extensions_hi & (CYRIX_SMM | CYRIX_SMINT_0F7E) == CYRIX_SMINT_0F7E
        {
            CyrixOp::Smint0f7e
        } else {
            kind
        };
        return kind.build(p, args);
    }
    if let Mpx(kind) = op {
        return if flags == Modifiers::NONE {
            kind.build(p, args)
        } else {
            Err(Error::Operand)
        };
    }
    if let StateForm(kind) = op {
        return match args {
            [arg] if flags == Modifiers::NONE => kind.build(p, *arg),
            _ => Err(Error::Operand),
        };
    }
    if let KeyLocker(kind) = op {
        return if flags == Modifiers::NONE {
            kind.build(p, args)
        } else {
            Err(Error::Operand)
        };
    }
    if matches!(op, D3Now(_) | Femms) {
        return match (op, flags) {
            (D3Now(D3NowOp::Pmulhrw), Modifiers::NONE) if p.extensions_hi & CYRIX_EMMI != 0 => {
                CyrixOp::Pmulhrw.build(p, args)
            }
            (D3Now(kind), Modifiers::NONE) => kind.build(p, args),
            (Femms, Modifiers::NONE) => make(p, d3now::FEMMS, NONE, 8, 0, args),
            _ => Err(Error::Operand),
        };
    }
    if matches!(op, StringForm(..) | PadLock(_)) {
        if flags.0 & !Modifiers::STRING != 0
            || flags.has(Modifiers::REP) && flags.has(Modifiers::REPNE)
        {
            return Err(Error::Operand);
        }
        let mut mods = if flags.has(Modifiers::ADDRESS_OVERRIDE) {
            ADDR_OVERRIDE
        } else {
            0
        };
        if flags.has(Modifiers::REP) {
            mods |= HINT_F3;
        }
        if flags.has(Modifiers::REPNE) {
            mods |= HINT_F2;
        }
        let i = match op {
            StringForm(kind, bits) => string(p, kind, bits, mods)?,
            PadLock(kind) if args.is_empty() => return kind.build(p, mods),
            _ => return Err(Error::Operand),
        };
        return if args.is_empty() || args == i.operands() {
            Ok(i)
        } else {
            Err(Error::Operand)
        };
    }
    if matches!(op, Xbegin | Xabort | Xend | Xtest) {
        return match (op, args, flags) {
            (Xbegin, &[Operand::Target(t)], Modifiers::NONE) => {
                xbegin(p, t, if p.mode == 16 { 16 } else { 32 })
            }
            (Xbegin, &[Operand::Target(t)], Modifiers::BRANCH16) => xbegin(p, t, 16),
            (Xbegin, &[Operand::Target(t)], Modifiers::NEAR | Modifiers::BRANCH32) => {
                xbegin(p, t, 32)
            }
            (Xabort, &[Operand::Imm(_)], Modifiers::NONE) => make(p, 0xc6, 7, 1, 0, args),
            (Xend | Xtest, [], Modifiers::NONE) => {
                construct::make_with_subop(p, 0x101, 2, 1, 0, args, if op == Xend { 5 } else { 6 })
            }
            _ => Err(Error::Operand),
        };
    }
    if flags.has(Modifiers::BND)
        || branch != Modifiers::NONE
        || op == Ret && flags == Modifiers::REP
    {
        let bnd = flags.has(Modifiers::BND);
        let bits = match branch {
            Modifiers::BRANCH16 => 16,
            Modifiers::BRANCH32 => 32,
            Modifiers::BRANCH64 => 64,
            _ => 0,
        };
        let rep = flags.has(Modifiers::REP);
        if flags.0
            & !((Modifiers::BND | Modifiers::NEAR | Modifiers::REP).bits() | Modifiers::BRANCH)
            != 0
            || rep && (bnd || op != Ret)
            || !matches!(
                op,
                Call | Ret | Jmp | Jcc(_) | Loop | Loope | Loopne | Jcxz | Jecxz | Jrcxz
            )
        {
            return Err(Error::Operand);
        }
        if bits == 16 && p.mode == 64 && p.options & AMD_BRANCHES == 0
            || bits == 32 && p.mode == 64
            || bits == 64 && p.mode != 64
        {
            return Err(Error::Profile);
        }
        let near =
            flags.has(Modifiers::NEAR) || bnd && op == Jmp && matches!(args, [Operand::Target(_)]);
        let i = select_base(
            p,
            op,
            args,
            if near {
                Modifiers::NEAR
            } else {
                Modifiers::NONE
            },
        )?;
        let mut m = i.modifiers
            | if bnd {
                HINT_F2
            } else if rep {
                HINT_F3
            } else {
                0
            };
        let key = forms::key(i.code);
        let group = ((i.code >> 10) & 15) as u8;
        if bnd && !hints::bnd_form(key, group) {
            return Err(Error::Operand);
        }
        if bits != 0 {
            if forms::short_relative(key) {
                if p.mode != bits {
                    m |= REL_IP_OVERRIDE;
                }
            } else if bits != 64 {
                return make(p, key, group, (bits / 8) as u8, m, i.operands());
            } else if width(&i) == 16 {
                return Err(Error::Operand);
            }
        }
        return from_code(p, i.code, m, i.operands());
    }
    if matches!(flags, Modifiers::REP | Modifiers::REPNE)
        && matches!(
            (op, args),
            (Nop, []) | (Xchg, [Operand::Reg(_), Operand::Reg(_)])
        )
    {
        // Only the embedded-register forms 90..97. Memory XCHG has
        // separate HLE controls. On 90 the checked encoder distinguishes
        // F3 REX.B under NO_PAUSE from PAUSE and the REX2 restriction.
        let i = select_base(p, op, args, Modifiers::NONE)?;
        let prefix = if flags == Modifiers::REP {
            HINT_F3
        } else {
            HINT_F2
        };
        match forms::key(i.code) {
            0x90 if prefix == HINT_F2 || p.extensions_hi & NO_PAUSE != 0 => {}
            forms::XCHG_ACC => {}
            _ => return Err(Error::Operand),
        }
        return from_code(p, i.code, i.modifiers | prefix, i.operands());
    }
    if flags.0 & Modifiers::STRING != 0 {
        return Err(Error::Operand);
    }
    let mask = Modifiers::XACQUIRE | Modifiers::XRELEASE;
    let mut i = select_base(p, op, args, Modifiers(flags.0 & !mask.0))?;
    if flags.has(mask) {
        if flags.has(Modifiers::XACQUIRE) && flags.has(Modifiers::XRELEASE) {
            return Err(Error::Operand);
        }
        i.modifiers |= if flags.has(Modifiers::XACQUIRE) {
            HINT_F2
        } else {
            HINT_F3
        };
        hle(&i).ok_or(Error::Operand)?;
        return from_code(p, i.code, i.modifiers, i.operands());
    }
    Ok(i)
}

// Stack operand width is independent of address size and the physical
// immediate field. A segment selector is always a word, even if its slot
// on the stack occupies four or eight bytes.
fn stack_size(p: Profile, op: Mnemonic, args: &[Operand<'_>], flags: Modifiers) -> Result<u8> {
    let n = match Modifiers(flags.0 & Modifiers::STACK) {
        Modifiers::NONE => return Ok((p.mode / 8) as u8),
        Modifiers::STACK16 => 2,
        Modifiers::STACK32 => 4,
        Modifiers::STACK64 => 8,
        _ => return Err(Error::Operand),
    };
    if !matches!(op, Push | Pop | Pushf | Popf | Enter | Leave) {
        return Err(Error::Operand);
    }
    if n != 2 && (p.mode == 64) != (n == 8) {
        return Err(Error::Profile);
    }
    if let &[arg @ (Operand::Reg(_) | Operand::Mem(_))] = args
        && !matches!(arg, Operand::Reg(id) if Register::from_id(id)?.is_segment())
        && size(arg)? != n
    {
        return Err(Error::Operand);
    }
    Ok(n)
}

fn select_base(
    p: Profile,
    op: Mnemonic,
    args: &[Operand<'_>],
    flags: Modifiers,
) -> Result<Instruction<'static>> {
    use Operand::{Imm, Mem, Reg, Signed, Target as To};
    check(p)?;
    let natural = stack_size(p, op, args, flags)?;
    let flags = Modifiers(flags.0 & !Modifiers::STACK);
    let near = flags.has(Modifiers::NEAR);
    let full = flags.has(Modifiers::FULL_IMMEDIATE);
    let lock = flags.has(Modifiers::LOCK);
    let nf = flags.has(Modifiers::NF);
    let zu = flags.has(Modifiers::ZU) || matches!(op, Imulzu | Setzucc(_));
    if zu
        && !(matches!(op, Setcc(_) | Setzucc(_))
            || matches!(op, Imul | Imulzu) && matches!(args.last(), Some(Imm(_) | Signed(_))))
    {
        return Err(Error::Operand);
    }
    let evex = flags.has(Modifiers::EVEX);
    let mods = if lock { LOCK } else { 0 }
        | if nf { EVEX | NF } else { 0 }
        | if zu { EVEX | ZU } else { 0 }
        | if evex { EVEX } else { 0 };
    if near && (!matches!(op, Jmp | Jcc(_)) || !matches!(args, [To(_)]))
        || flags.0 & Modifiers::DEFAULTS != 0 && !matches!(op, Ccmp(_) | Ctest(_))
        || lock && !matches!(args.first(), Some(Mem(_)))
    {
        return Err(Error::Operand);
    }
    if let Alu82(a) = op {
        if p.mode == 64 {
            return Err(Error::Profile);
        }
        let &[dst, value @ (Imm(_) | Signed(_))] = args else {
            return Err(Error::Operand);
        };
        if flags.0 & !(Modifiers::FULL_IMMEDIATE | Modifiers::LOCK).bits() != 0
            || lock && a == Alu::Cmp
            || size(dst)? != 1
        {
            return Err(Error::Operand);
        }
        let imm = Immediate::new(value, 1)?.operand(false);
        return make(p, 0x82, a as u8, 1, mods, &[dst, imm]);
    }
    if let Some(a) = alu_op(op) {
        return arithmetic(p, a, args, flags);
    }
    if nf
        && !matches!(
            op,
            Inc | Dec
                | Neg
                | Mul
                | Imul
                | Imulzu
                | Idiv
                | Div
                | Rol
                | Ror
                | Shl
                | SalR6
                | Shr
                | Sar
                | Shld
                | Shrd
                | Lzcnt
                | Tzcnt
                | Popcnt
                | Andn
                | Bextr
                | Blsi
                | Blsmsk
                | Blsr
                | Bzhi
        )
        || lock
            && !matches!(
                op,
                Inc | Dec
                    | Neg
                    | Not
                    | Xchg
                    | Xadd
                    | Cmpxchg
                    | Cmpxchg8b
                    | Cmpxchg16b
                    | Bts
                    | Btr
                    | Btc
            )
        || full
            && (!matches!(op, Imul | Imulzu | Mov | Push) && group2(op).is_none()
                || !matches!(args.last(), Some(Imm(_) | Signed(_))))
    {
        return Err(Error::Operand);
    }
    let wide = |s| u16::from(s != 1);
    if let Some(group) = group2(op) {
        let (&[d, count] | &[d, _, count]) = args else {
            return Err(Error::Operand);
        };
        let s = size(d)?;
        let (key, c) = match count {
            Imm(1) | Signed(1) if !full => (0xd0, Imm(1)),
            Reg(_) => (0xd2, count),
            Imm(n) if n <= 255 => (0xc0, Imm(n)),
            Signed(n) if (0..256).contains(&n) => (0xc0, Imm(n as u64)),
            Imm(_) | Signed(_) => return Err(Error::Range),
            _ => return Err(Error::Operand),
        };
        return if args.len() == 3 {
            make(
                p,
                key + wide(s),
                group,
                s,
                mods | EVEX | NDD,
                &[d, args[1], c],
            )
        } else {
            make(p, key + wide(s), group, s, mods, &[d, c])
        };
    }
    let build = |key, g, s| make(p, key, g, s, mods, args);
    // Keep legacy or VEX encodings whenever all operands fit. The same
    // scalar recipes support APX registers in the data and address slots.
    let promotion = || if apx::egpr(args) { EVEX } else { 0 };
    match (op, args) {
        (X87(operation), _) => x87::select(p, operation, args),
        (Aad | Aam, []) => make(
            p,
            if op == Aad { 0xd5 } else { 0xd4 },
            NONE,
            1,
            0,
            &[Imm(10)],
        ),
        (Aad | Aam | Hreset | Int, &[arg @ (Imm(_) | Signed(_))]) => {
            let byte = match arg {
                Imm(n) if n < 256 => arg,
                Signed(n) if (0..256).contains(&n) => Imm(n as u64),
                _ => return Err(Error::Range),
            };
            if op == Hreset {
                return Simd3a::Hreset.build(p, VectorEncoding::Legacy, 8, &[byte]);
            }
            // CD 03 and CC have distinct interrupt semantics.
            let key = if op == Aad {
                0xd5
            } else if op == Aam {
                0xd4
            } else {
                0xcd
            };
            make(p, key, NONE, 1, 0, &[byte])
        }
        (Arpl, &[dst, src]) => arpl(p, dst, src),
        (Les | Lds, &[dst @ Reg(_), Mem(_)]) => {
            build(if op == Les { 0xc4 } else { 0xc5 }, NONE, size(dst)?)
        }
        (Lfence | Mfence | Sfence, []) | (Movnti, [Mem(_), Reg(_)]) => {
            let operation = match op {
                Lfence => Simd0f::LFENCE,
                Mfence => Simd0f::MFENCE,
                Sfence => Simd0f::SFENCE,
                _ => Simd0f::MOVNTI,
            };
            operation.build(p, VectorEncoding::Legacy, args)
        }
        (Enter, &[Imm(_), Imm(_)]) => build(0xc8, NONE, natural),
        (Daa, &[]) => build(0x27, NONE, 1),
        (Das, &[]) => build(0x2f, NONE, 1),
        (Aaa, &[]) => build(0x37, NONE, 2),
        (Aas, &[]) => build(0x3f, NONE, 2),
        (Pusha | Pushad, &[]) => build(0x60, NONE, if op == Pusha { 2 } else { 4 }),
        (Popa | Popad, &[]) => build(0x61, NONE, if op == Popa { 2 } else { 4 }),
        (Bound, &[a, Mem(_)]) => build(0x62, NONE, size(a)?),
        (Into, &[]) => build(0xce, NONE, 1),
        (Int1, &[]) => build(0xf1, NONE, 1),
        (Retf, &[]) => build(0xcb, NONE, natural.min(4)),
        (Retf, &[Imm(_)]) => build(0xca, NONE, natural.min(4)),
        (Iret, &[]) => build(0xcf, NONE, 2),
        (Iretd, &[]) => build(0xcf, NONE, 4),
        (Iretq, &[]) => build(0xcf, NONE, 8),
        (In, &[acc, port]) | (Out, &[port, acc]) => {
            let s = size(acc)?;
            if !matches!(s, 1 | 2 | 4) {
                return Err(Error::Operand);
            }
            let base = match port {
                Imm(_) => 0xe4,
                Reg(r) if r == Register::DX.id() => 0xec,
                _ => return Err(Error::Operand),
            };
            build(base + 2 * u16::from(op == Out) + wide(s), NONE, s)
        }
        (Nop, &[arg]) => build(0x11f, 0, size(arg)?),
        (Salc | Udb, &[]) => {
            construct::make_with_subop(p, 0xd6, NONE, 1, mods, args, u8::from(op == Udb))
        }
        (Cmpxchg8b | Cmpxchg16b, &[Mem(_)]) => {
            build(0x1c7, 1, if op == Cmpxchg8b { 8 } else { 16 })
        }
        (Rdsspd | Rdsspq, &[Reg(_)]) => build(0x11e, 1, if op == Rdsspd { 4 } else { 8 }),
        (Ibhf, &[]) => build(0x11e, 7, 8),
        (
            Prefetch | Prefetchw | Prefetchwt1 | Prefetchnta | Prefetcht0 | Prefetcht1 | Prefetcht2
            | Prefetchrst2 | Prefetchit0 | Prefetchit1 | Cldemote,
            &[Mem(_)],
        ) => {
            let (opcode, group) = match op {
                Prefetch => (0x10d, 0),
                Prefetchw => (0x10d, 1),
                Prefetchwt1 => (0x10d, 2),
                Prefetchnta => (0x118, 0),
                Prefetcht0 => (0x118, 1),
                Prefetcht1 => (0x118, 2),
                Prefetcht2 => (0x118, 3),
                Prefetchrst2 => (0x118, 4),
                Prefetchit0 => (0x118, 7),
                Prefetchit1 => (0x118, 6),
                _ => (0x11c, 0),
            };
            build(opcode, group, 1)
        }
        (Mov, &[d, v @ (Imm(_) | Signed(_))]) => {
            let s = size(d)?;
            let n = Immediate::new(v, s)?;
            if s == 8 && (!full || matches!(d, Mem(_))) && i32::try_from(n.signed).is_ok() {
                make(p, 0xc7, 0, s, 0, &[d, n.operand(true)])
            } else {
                mov(p, d, n.operand(s == 8 && matches!(d, Mem(_))))
            }
        }
        (Mov, &[d, v]) => mov(p, d, v),
        (Lea, &[d, Mem(m)]) => lea(p, gpr(d)?, m),
        (Movzx | Movsx | Movsxd, &[d, v]) => {
            let s = size(d)?;
            let r = size(v)?;
            // The same-width forms are encodable, including opcode 63
            // without REX.W in long mode. Retain the requested opcode.
            if op == Movsxd && matches!((s, r), (2, 2) | (4 | 8, 4)) {
                return build(0x63, NONE, s);
            }
            if op == Movsxd || !(s > r || s == 2 && r == 2) || r > 2 {
                return Err(Error::Operand);
            }
            build(
                (if op == Movzx { 0x1b6 } else { 0x1be }) + u16::from(r == 2),
                NONE,
                s,
            )
        }
        (Test | TestR1, &[d, v @ (Imm(_) | Signed(_))]) => {
            let s = size(d)?;
            let imm = Immediate::new(v, s)?.operand(s == 8);
            let (k, g) = if op == TestR1 {
                (0xf6, 1)
            } else if is_acc(d) {
                (0xa8, NONE)
            } else {
                (0xf6, 0)
            };
            make(p, k + wide(s), g, s, 0, &[d, imm])
        }
        (Test | Xchg, &[a, b]) => {
            let (d, v) = if matches!(b, Mem(_)) { (b, a) } else { (a, b) };
            let s = size(d)?;
            if op == Xchg && s > 1 && matches!((d, v), (Reg(_), Reg(_))) && is_acc(d) != is_acc(v) {
                let operands = if is_acc(d) { [v, d] } else { [d, v] };
                return make(p, forms::XCHG_ACC, NONE, s, 0, &operands);
            }
            make(
                p,
                (if op == Test { 0x84 } else { 0x86 }) + wide(s),
                NONE,
                s,
                mods,
                &[d, v],
            )
        }
        (Xadd | Cmpxchg, &[d, _]) => {
            let s = size(d)?;
            build((if op == Xadd { 0x1c0 } else { 0x1b0 }) + wide(s), NONE, s)
        }
        (Imul | Imulzu, &[d, imm @ (Imm(_) | Signed(_))]) => multiply(p, d, d, imm, full, mods),
        (Imul | Imulzu, &[d, src, imm @ (Imm(_) | Signed(_))]) => {
            multiply(p, d, src, imm, full, mods)
        }
        (Imul, &[d, _, _]) => make(p, 0x4af, 0, size(d)?, mods | EVEX | NDD, args),
        (Adcx | Adox, &[d, _] | &[d, _, _]) => make(
            p,
            0x466,
            if op == Adcx { 1 } else { 2 },
            size(d)?,
            if args.len() == 3 {
                EVEX | NDD
            } else {
                promotion()
            },
            args,
        ),
        (Mask(kind, bits), _) => kind.select(p, bits, args),
        (XopForm(kind), _) => kind.build(p, args),
        (Amx(kind), _) if flags == Modifiers::NONE => kind.build(p, args),
        (System(kind), _) if flags == Modifiers::NONE => kind.build(p, args),
        (Descriptor(kind), [a]) if flags == Modifiers::NONE => kind.build(p, *a),
        (Bextr, [_, _, Imm(_) | Signed(_)]) => {
            if nf {
                return Err(Error::Operand);
            }
            Xop::BEXTR.build(p, args)
        }
        (Kmovb | Kmovw | Kmovd | Kmovq, &[d, v]) => {
            let s = match op {
                Kmovb => 1,
                Kmovw => 2,
                Kmovd => 4,
                _ => 8,
            };
            let (key, g) = match (d, v) {
                (Mem(_), _) => (0x591, 0),
                (_, Mem(_)) => (0x590, 1),
                (Reg(r), Reg(_)) if !Register::from_id(r)?.is_opmask() => (0x593, 0),
                (Reg(_), Reg(r)) if !Register::from_id(r)?.is_opmask() => (0x592, 0),
                _ => (0x590, 0),
            };
            make(p, key, g, s, promotion(), args)
        }
        (Cmpccxadd(cc), &[d @ Mem(_), _, _]) => {
            make(p, 0x5e0 + cc as u16, 1, size(d)?, promotion(), args)
        }
        (Blsi | Blsmsk | Blsr, &[d, _]) => {
            let g = match op {
                Blsi => 3,
                Blsmsk => 2,
                _ => 1,
            };
            make(p, 0x5f3, g, size(d)?, mods | promotion(), args)
        }
        (Andn | Bextr | Bzhi | Pext | Pdep | Mulx | Sarx | Shlx | Shrx | Rorx, &[d, _, _]) => {
            let (key, g) = match op {
                Andn => (0x5f2, 0),
                Bextr => (0x5f7, 0),
                Bzhi => (0x5f5, 0),
                Pext => (0x5f5, 2),
                Pdep => (0x5f5, 3),
                Mulx => (0x5f6, 3),
                Sarx => (0x5f7, 2),
                Shlx => (0x5f7, 1),
                Shrx => (0x5f7, 3),
                _ => (0x5f0, 3),
            };
            let s = size(d)?;
            if promotion() != 0 || nf || evex {
                make(p, key, g, s, mods | EVEX, args)
            } else if op == Rorx {
                make(
                    p,
                    map3a::VEX | 0xf0,
                    3 | (u8::from(s == 8) << 2),
                    s,
                    mods,
                    args,
                )
            } else {
                make(p, key, g, s, mods, args)
            }
        }
        (Movbe, &[d, v]) => make(
            p,
            if matches!(v, Mem(_)) { 0x460 } else { 0x461 },
            0,
            size(d)?,
            if matches!((d, v), (Reg(_), Reg(_))) {
                EVEX
            } else {
                promotion()
            },
            args,
        ),
        (Crc32, &[d, v]) => {
            let s = size(v)?;
            make(
                p,
                if s == 1 { 0x4f0 } else { 0x4f1 },
                0,
                if s == 1 { size(d)? } else { s },
                promotion(),
                args,
            )
        }
        (Movrs, &[d, Mem(_)]) => {
            let s = size(d)?;
            make(p, 0x48a + wide(s), 0, s, promotion(), args)
        }
        (
            Aadd | Aand | Axor | Aor | Movdiri | Wrssd | Wrssq | Wrussd | Wrussq,
            &[d @ Mem(_), _],
        ) => {
            let (key, g, s) = match op {
                Aadd => (0x4fc, 0, size(d)?),
                Aand => (0x4fc, 1, size(d)?),
                Axor => (0x4fc, 2, size(d)?),
                Aor => (0x4fc, 3, size(d)?),
                Movdiri => (0x4f9, 0, size(d)?),
                Wrssd => (0x466, 0, 4),
                Wrssq => (0x466, 0, 8),
                Wrussd => (0x465, 1, 4),
                _ => (0x465, 1, 8),
            };
            make(p, key, g, s, promotion(), args)
        }
        (Invept | Invvpid | Invpcid, &[_, Mem(_)]) => {
            let key = match op {
                Invept => 0x4f0,
                Invvpid => 0x4f1,
                _ => 0x4f2,
            };
            make(p, key, 2, natural.max(4), promotion(), args)
        }
        (Movdir64b | Enqcmd | Enqcmds, &[d, Mem(_)]) => {
            let g = match op {
                Movdir64b => 1,
                Enqcmds => 2,
                _ => 3,
            };
            let s = size(d)?;
            make(
                p,
                0x4f8,
                g,
                s,
                promotion() | if s != natural { ADDR_OVERRIDE } else { 0 },
                args,
            )
        }
        (Imul | Popcnt | Tzcnt | Lzcnt, &[d, _]) if nf || evex => {
            let key = match op {
                Imul => 0x4af,
                Popcnt => 0x488,
                Tzcnt => 0x4f4,
                _ => 0x4f5,
            };
            make(p, key, 0, size(d)?, mods, args)
        }
        (Imul | Bsf | Bsr | Popcnt | Tzcnt | Lzcnt, &[d, _]) => {
            let key = match op {
                Imul => 0x1af,
                Bsf => 0x1bc,
                Bsr => 0x1bd,
                Popcnt => forms::POP_COUNT,
                Tzcnt => forms::TRAILING,
                _ => forms::LEADING,
            };
            build(key, NONE, size(d)?)
        }
        (Inc | Dec | Not | Neg, &[d, _]) => {
            let s = size(d)?;
            let (key, g) = match op {
                Inc => (0xfe, 0),
                Dec => (0xfe, 1),
                Not => (0xf6, 2),
                _ => (0xf6, 3),
            };
            make(p, key + wide(s), g, s, mods | EVEX | NDD, args)
        }
        (Shld | Shrd, &[d, _, count] | &[d, _, _, count]) => {
            if args.len() == 3 && !nf && !evex {
                let key = if op == Shld { 0x1a4 } else { 0x1ac };
                return build(key + u16::from(matches!(count, Reg(_))), NONE, size(d)?);
            }
            let key = match (op, count) {
                (Shld, Reg(_)) => 0x4a5,
                (Shrd, Reg(_)) => 0x4ad,
                (Shld, _) => 0x424,
                _ => 0x42c,
            };
            make(
                p,
                key,
                0,
                size(d)?,
                mods | EVEX | if args.len() == 4 { NDD } else { 0 },
                args,
            )
        }
        (Bt | Bts | Btr | Btc, &[d, index]) => {
            let s = size(d)?;
            let k = match op {
                Bt => 0,
                Bts => 1,
                Btr => 2,
                _ => 3,
            };
            match index {
                Reg(_) => build(0x1a3 + u16::from(k) * 8, NONE, s),
                Imm(_) | Signed(_) => make(
                    p,
                    0x1ba,
                    4 + k,
                    s,
                    mods,
                    &[d, Immediate::new(index, 1)?.operand(false)],
                ),
                _ => Err(Error::Operand),
            }
        }
        (Cmovcc(cc), &[d, s]) => cmov(p, cc, gpr(d)?, s),
        (Cfcmovcc(cc), &[d, v]) => cfcmov(p, cc, d, v),
        (Cmovcc(cc) | Cfcmovcc(cc), &[d, a, b]) => {
            cmov_ndd(p, cc, gpr(d)?, gpr(a)?, b, matches!(op, Cfcmovcc(_)))
        }
        (Setcc(cc) | Setzucc(cc), &[d]) if zu => setzu(p, cc, d),
        (Setcc(cc), &[d]) if evex => make(p, 0x440 + cc as u16, 4, 1, mods, &[d]),
        (Setcc(cc), &[d]) => setcc(p, cc, d),
        (Ccmp(cc), &[a, b]) => ccmp(p, cc, flags.0 >> 16, a, b),
        (Ctest(cc), &[a, b]) => ctest(p, cc, flags.0 >> 16, a, b),
        (Push, &[v @ (Imm(_) | Signed(_))]) => {
            let n = Immediate::new(v, natural)?;
            let short = n.short(full);
            make(
                p,
                if short { 0x6a } else { 0x68 },
                NONE,
                natural,
                0,
                &[n.operand(short || natural == 8)],
            )
        }
        (Push | Pop, &[Reg(id)]) if Register::from_id(id)?.is_segment() => {
            segment_stack(p, Register::from_id(id)?, op == Pop, natural * 8)
        }
        (Push | Pop | Pushp | Popp, &[r @ Reg(_)]) => {
            let f = match op {
                Push => push,
                Pop => pop,
                Pushp => pushp,
                _ => popp,
            };
            f(p, gpr(r)?)
        }
        (Push2 | Pop2 | Push2p | Pop2p, &[a, b]) => {
            let f = match op {
                Push2 => push2,
                Pop2 => pop2,
                Push2p => push2p,
                _ => pop2p,
            };
            f(p, gpr(a)?, gpr(b)?)
        }
        (
            Inc | Dec | Not | Neg | Mul | Imul | Div | Idiv | Bswap | Push | Pop | Jmp | Call,
            &[d @ (Reg(_) | Mem(_))],
        ) => unary(p, op, d, mods),
        (Call, &[To(t)]) => call(p, t),
        (Jmpabs, &[To(t)]) => jmpabs(p, t),
        (Jmp | Jcc(_), &[To(t)]) => {
            let mut i = if let Jcc(cc) = op {
                jcc(p, cc, t)?
            } else {
                jump(p, t)?
            };
            if near && !promote(&mut i) {
                return Err(Error::Operand);
            }
            Ok(i)
        }
        (Loop | Loope | Loopne, &[To(_)]) => build(
            match op {
                Loopne => 0xe0,
                Loope => 0xe1,
                _ => 0xe2,
            },
            NONE,
            1,
        ),
        (Jcxz | Jecxz | Jrcxz, &[To(_)]) => {
            let w = match op {
                Jcxz => 16,
                Jecxz => 32,
                _ => 64,
            };
            let m = if w == p.mode { 0 } else { ADDR_OVERRIDE };
            if u32::from(address_bits(p, m)) != w {
                return Err(Error::Profile);
            }
            make(p, 0xe3, NONE, 1, m, args)
        }
        (Ret, &[Imm(n)]) if n <= u16::MAX as u64 => build(0xc2, NONE, natural),
        (Ret, &[Signed(n)]) if (0..=u16::MAX as i64).contains(&n) => {
            make(p, 0xc2, NONE, natural, 0, &[Imm(n as u64)])
        }
        (Ret, &[Signed(_) | Imm(_)]) => Err(Error::Range),
        (_, []) => {
            let (k, s) = match op {
                Ret => (0xc3, natural),
                Leave => (0xc9, natural),
                Pushf => (0x9c, natural),
                Popf => (0x9d, natural),
                Nop => (0x90, 1),
                Cpuid => (0x1a2, 1),
                Rdtsc => (0x131, 1),
                Hlt => (0xf4, 1),
                Cli => (0xfa, 1),
                Sti => (0xfb, 1),
                Int3 => (0xcc, 1),
                Endbr32 => (forms::ENDBR32, 1),
                Endbr64 => (forms::ENDBR64, 1),
                Pause => (forms::PAUSE, 1),
                Clc => (0xf8, 1),
                Stc => (0xf9, 1),
                Cmc => (0xf5, 1),
                Cld => (0xfc, 1),
                Std => (0xfd, 1),
                Lahf => (0x9f, 1),
                Sahf => (0x9e, 1),
                Cbw => (0x98, 2),
                Cwde => (0x98, 4),
                Cdqe => (0x98, 8),
                Cwd => (0x99, 2),
                Cdq => (0x99, 4),
                Cqo => (0x99, 8),
                _ => return Err(Error::Operand),
            };
            build(k, NONE, s)
        }
        _ => Err(Error::Operand),
    }
}
