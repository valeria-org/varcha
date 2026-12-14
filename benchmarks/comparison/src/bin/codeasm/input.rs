//! Convert fixture arguments into public typed requests, with no dependency
//! on Varcha opcodes or selected form IDs.
use super::*;
use varcha::Memory;

pub(super) fn number(text: &str) -> u64 {
    let n = ["i32", "u32", "i64", "u64"]
        .into_iter()
        .find_map(|s| text.strip_suffix(s))
        .unwrap_or(text);
    let absolute = n.trim_start_matches('-');
    let value = if let Some(hex) = absolute.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).unwrap()
    } else {
        absolute.parse().unwrap()
    };
    if n.starts_with('-') {
        value.wrapping_neg()
    } else {
        value
    }
}

fn register(text: &str, mode: u32) -> Register {
    let index = || text.as_bytes().last().unwrap() - b'0';
    let sys = if mode == 64 { 64 } else { 32 };
    match text {
        "al" => Register::AL,
        "cl" => Register::CL,
        "dl" => Register::gpr(2, 8).unwrap(),
        "bl" => Register::gpr(3, 8).unwrap(),
        "ax" => Register::AX,
        "bx" => Register::gpr(3, 16).unwrap(),
        "dx" => Register::DX,
        "si" => Register::SI,
        "di" => Register::DI,
        "eax" => Register::EAX,
        "ebx" => Register::EBX,
        "ecx" => Register::ECX,
        "edx" => Register::EDX,
        "esp" => Register::ESP,
        "esi" => Register::ESI,
        "edi" => Register::EDI,
        "rax" => Register::RAX,
        "rbx" => Register::RBX,
        "rcx" => Register::RCX,
        "rdx" => Register::RDX,
        "rsp" => Register::RSP,
        "rsi" => Register::RSI,
        "rdi" => Register::RDI,
        "cs" => Register::CS,
        "ds" => Register::DS,
        "es" => Register::ES,
        "fs" => Register::FS,
        "gs" => Register::GS,
        "ss" => Register::SS,
        "cr2" => Register::cr(2, sys).unwrap(),
        "dr1" => Register::dr(1, sys).unwrap(),
        "tr1" => Register::tr(1).unwrap(),
        _ => match &text[..text.len() - 1] {
            "k" => Register::opmask(index()),
            "mm" => Register::mm(index()),
            "st" => Register::st(index()),
            "bnd" => Register::bnd(index()),
            "tmm" => Register::tmm(index()),
            "xmm" => Register::xmm(index()),
            "ymm" => Register::ymm(index()),
            "zmm" => Register::zmm(index()),
            _ => panic!("unknown register {text}"),
        }
        .unwrap(),
    }
}

fn operand(text: &str, mode: u32, branch: bool) -> Operand<'static> {
    let text = text.strip_suffix(".k1()").unwrap_or(text);
    if text == "lbl" {
        return Operand::Target(0);
    }
    if branch {
        return Operand::Target(number(text));
    }
    if let Some((kind, addr)) = text.split_once('(') {
        let addr = addr.strip_suffix(')').unwrap();
        let width = match kind {
            "ptr" => 0,
            "byte_ptr" => 8,
            "word_ptr" | "word_bcst" => 16,
            "dword_ptr" | "dword_bcst" => 32,
            "fword_ptr" => 48,
            "qword_ptr" | "qword_bcst" => 64,
            "tword_ptr" => 80,
            "xmmword_ptr" => 128,
            "ymmword_ptr" => 256,
            "zmmword_ptr" => 512,
            _ => panic!("unknown {kind}"),
        };
        let mut m = Memory {
            width,
            scale: 1,
            ..Default::default()
        };
        if addr.starts_with("0x") {
            m.displacement = number(addr) as i64;
        } else {
            let mut terms = addr.split('+');
            m.base = register(terms.next().unwrap(), mode).id();
            if let Some(index) = terms.next() {
                let (name, scale) = index.split_once('*').unwrap_or((index, "1"));
                m.index = register(name, mode).id();
                m.scale = scale.parse().unwrap();
            }
            assert!(terms.next().is_none());
        }
        Operand::Mem(m)
    } else if text.starts_with('-') {
        Operand::Signed(number(text) as i64)
    } else if text.as_bytes()[0].is_ascii_digit() {
        Operand::Imm(number(text))
    } else {
        register(text, mode).operand()
    }
}

pub(super) fn profile(mode: u32, flags: &str) -> (Profile, u32) {
    let mut p = Profile { mode, ..DEFAULT };
    let (option, hi) = match flags
        .split_once("DecoderOptions::")
        .map(|(_, x)| x.trim_end_matches(");"))
        .unwrap_or("NONE")
    {
        "NONE" => (D::NONE, 0),
        "FORCE_RESERVED_NOP" => (D::FORCE_RESERVED_NOP, FORCE_RESERVED_NOP),
        "MOV_TR" => (D::MOV_TR, MOV_TR),
        "MPX" => (D::MPX, MPX),
        "CYRIX" => (D::CYRIX, CYRIX),
        "CYRIX_DMI" => (D::CYRIX_DMI, CYRIX_DMI),
        "CYRIX_SMINT_0F7E" => (D::CYRIX_SMINT_0F7E, CYRIX_SMINT_0F7E),
        "UMOV" => (D::UMOV, UMOV),
        "XBTS" => (D::XBTS, XBTS),
        "OLD_FPU" => (D::OLD_FPU, OLD_FPU),
        "JMPE" => (D::JMPE, JMPE),
        "UDBG" => (D::UDBG, UDBG),
        "PCOMMIT" => (D::PCOMMIT, PCOMMIT),
        "ALTINST" => (D::ALTINST, ALTINST),
        "CL1INVMB" => (D::CL1INVMB, CL1INVMB),
        "LOADALL386" => (D::LOADALL386, LOADALL386),
        "NO_INVALID_CHECK" => (D::NO_INVALID_CHECK, 0),
        "AMD" => {
            p.options |= AMD_BRANCHES;
            p.extensions |= ALT_MOV_CR8 | SHORT_UD0;
            (D::AMD, AMD_SEGMENT_LOAD)
        }
        v => panic!("option {v}"),
    };
    (p.with_extensions_hi(p.extensions_hi | hi), option)
}

fn spelling<'a>(method: &'a str, mode: u32, args: &[Operand<'_>]) -> &'a str {
    let s = method.trim_end_matches('_');
    let s = s
        .rsplit_once('_')
        .filter(|(_, end)| matches!(*end, "1" | "2" | "3" | "4"))
        .map(|(stem, _)| stem)
        .unwrap_or(s);
    // iced overloads near and far transfers, Varcha uses distinct mnemonics.
    let far = matches!(args,[Operand::Mem(m)] if matches!(m.width,48|80)||m.width==32&&mode==16);
    match s {
        "call" if far => "lcall",
        "jmp" if far => "ljmp",
        // Pinned fork names for the same PadLock/GMI encodings.
        "ccs_encrypt" => "sm4",
        "ccs_hash" => "sm3",
        "xsha512_alt" => "xsha384",
        "xstore_alt" => "xrng2",
        _ => s,
    }
}

impl Row<'_> {
    pub(super) fn build(
        &self,
        request: &mut Request,
        index: &VectorIndex<'_>,
        args: &[Operand<'_>],
        bits: u16,
    ) -> Result<Instruction<'static>> {
        let (mut p, _) = profile(self.mode, self.flags);
        if self.expected.is_empty() && self.method.starts_with("bnd") {
            p.extensions_hi |= MPX;
        }
        let mut mnemonic = spelling(self.method, self.mode, args);
        let waiting;
        if self.flags.contains("FWAIT") {
            waiting = format!("fn{}", &mnemonic[1..]);
            mnemonic = &waiting;
        }
        request.profile = p;
        request.name = mnemonic.to_owned();
        request.api = if self.flags.contains("FWAIT") {
            "wait"
        } else {
            "scalar"
        };
        if let Some(byte) = mnemonic.strip_prefix("reservednop_0f") {
            request.api = "reserved_nop";
            let [dest, Operand::Reg(src)] = args else {
                return Err(Error::Operand);
            };
            let explicit = reserved_nop(
                p,
                u8::from_str_radix(byte, 16).unwrap(),
                *dest,
                Register::from_id(*src)?,
            );
            let named = select(p, Mnemonic::named(mnemonic)?, args, Modifiers::NONE);
            assert_eq!(named, explicit, "{mnemonic} {args:?}");
            return named;
        }
        if args.is_empty() {
            if matches!(
                mnemonic,
                "pushf" | "pushfd" | "pushfq" | "popf" | "popfd" | "popfq"
            ) {
                request.api = "flags"
            }
            match mnemonic {
                "pushf" => return push_flags(p, 16),
                "popf" => return pop_flags(p, 16),
                "pushfd" => return push_flags(p, 32),
                "popfd" => return pop_flags(p, 32),
                "pushfq" => return push_flags(p, 64),
                "popfq" => return pop_flags(p, 64),
                _ => {}
            }
        }
        if mnemonic == "retf" && self.mode == 64 {
            request.api = "retf";
            return match args {
                [] => retf(p, 64, None),
                [Operand::Imm(n)] => {
                    retf(p, 64, Some(u16::try_from(*n).map_err(|_| Error::Range)?))
                }
                _ => Err(Error::Operand),
            };
        }
        if mnemonic == "mov" && self.args.contains("ptr(0x") && self.mode != 64 {
            request.api = "moffs";
            return mov_moffs(p, args[0], args[1], self.mode as u8);
        }
        let mut opt = VectorOptions {
            bits,
            ..Default::default()
        };
        if self.args.contains(".k1()") {
            opt.evex.mask = 1
        }
        opt.evex.broadcast = self.args.contains("_bcst(");
        opt.prefix = if self.flags.contains("PREFER_EVEX") {
            VectorPrefix::Evex
        } else if self.flags.contains("PREFER_VEX") {
            VectorPrefix::Vex
        } else {
            VectorPrefix::Auto
        };
        if let Ok(op) = index.named(mnemonic) {
            let got = select_vector(p, op, args, opt);
            if got.is_ok() || Mnemonic::named(mnemonic).is_err() {
                request.api = "vector";
                request.vector = opt;
                return got;
            }
        }
        let scalar = Mnemonic::named(mnemonic)?;
        let flags = if self.flags.contains("PREFER_NEAR_BRANCH") {
            Modifiers::NEAR
        } else {
            Modifiers::NONE
        };
        request.flags = flags.bits();
        let inst = select(p, scalar, args, flags)?;
        if matches!((mnemonic, self.mode), ("jecxz", 16) | ("jcxz", 32)) {
            request.edits = REL_IP_OVERRIDE;
            return from_code(
                p,
                inst.code,
                inst.modifiers | REL_IP_OVERRIDE,
                inst.operands(),
            );
        }
        Ok(inst)
    }
    pub(super) fn operands(&self) -> Vec<Operand<'static>> {
        if self.method == "jmpe" && self.flags.contains("BRANCH") {
            // Unrelocated CS offset. iced retains FIRST_LABEL_ID verbatim.
            return vec![Operand::Imm(if self.args == "lbl" {
                1
            } else {
                number(self.args)
            })];
        }
        self.args
            .split(", ")
            .filter(|s| !s.is_empty())
            .map(|s| operand(s, self.mode, self.flags.contains("BRANCH")))
            .collect()
    }
}
