//! Register and memory operands that have no ordinary operand slot.
use super::*;

impl Uses<'_> {
    fn regs(&mut self, access: Access, regs: &[R]) {
        for &r in regs {
            self.implicit_reg(r, access);
        }
    }

    pub(super) fn indirect(&mut self, base: R, seg: R, width: u16, access: Access) {
        self.segment_use(
            seg,
            None,
            matches!(access, ConditionalRead | ConditionalWrite),
        );
        self.mem(MemoryUse {
            memory: base.memory(0, width),
            access,
            role: UseRole::Implicit,
            operand: None,
            segment: Some(seg),
            address_bits: base.bits() as u8,
            vsib_bits: 0,
        });
    }

    pub(super) fn implicit(&mut self) -> Result<()> {
        let i = self.i;
        let size = width(i);
        let mode = self.mode();
        let a = |n| R::gpr(n, size);
        let bits = self.bits;
        let addr = |n| R::gpr(n, bits.into());
        // None of the family queries below applies to a fast form.
        if !self.fast {
            if let Some(info) = padlock_info(i) {
                return self.padlock(info);
            }
            if let Some(op) = historical_op(i) {
                return self.historical(op);
            }
            if self.op == cyrix::OP {
                return self.cyrix();
            }
            if let Some(s) = loaded_segment(i) {
                self.implicit_reg(s, Write);
            }
            if let Some(k) = legacy38_implicit(i) {
                if k.reads_eax {
                    self.implicit_reg(R::EAX, Read);
                }
                for j in 0..8 {
                    if let Some(access) = Access::from_masks(
                        k.xmm_reads & (1 << j) != 0,
                        k.xmm_writes & (1 << j) != 0,
                    ) {
                        self.implicit_reg(R::xmm(j)?, access);
                    }
                }
            }
            match bsr_access(i) {
                Some(BsrAccess::ReadGroups { .. }) => self.implicit_reg(R::BSR0, Read),
                Some(BsrAccess::Initialize) => self.implicit_reg(R::BSR0, Write),
                _ => {}
            }
            if let Some([_, high]) = ace_source_pair(i) {
                self.implicit_reg(high, Read);
            }
            if let Some([_, high]) = amx_destination_pair(i) {
                self.implicit_reg(high, Write);
            }
        }
        match (self.op, self.g) {
            (0x27 | 0x2f, _) => self.implicit_reg(R::AL, ReadWrite),
            (0x37 | 0x3f | 0xd5, _) => self.implicit_reg(R::AX, ReadWrite),
            (0x98, _) => {
                self.implicit_reg(R::gpr(0, size / 2)?, Read);
                self.implicit_reg(if size == 16 { R::AH } else { a(0)? }, Write);
            }
            (0x99, _) => {
                self.implicit_reg(a(0)?, Read);
                self.implicit_reg(a(2)?, Write);
            }
            (0x9e, _) => self.implicit_reg(R::AH, Read),
            (0x9f, _) => self.implicit_reg(R::AH, Write),
            (0xc6, 7) => {
                // Inactive XABORT is a NOP. The active path rolls back to
                // the outermost XBEGIN and overwrites EAX with abort status.
                self.implicit_reg(R::EAX, ConditionalWrite);
                self.dynamic_stack();
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_CONDITION;
            }
            (0xc7, 7) => self.implicit_reg(R::EAX, ConditionalWrite), // XBEGIN abort status
            (0xd4, _) => {
                self.implicit_reg(R::AL, Read);
                self.implicit_reg(R::AX, Write);
            }
            (0xd6, _) if mode != 64 => self.implicit_reg(R::AL, Write),
            (0xd7, _) => self.implicit_reg(R::AL, Write),
            (0xe0..=0xe3, _) => {
                self.implicit_reg(addr(1)?, if self.op == 0xe3 { Read } else { ReadWrite })
            }
            (0xf6 | 0xf7, 4 | 5) => {
                self.implicit_reg(a(0)?, Read);
                if size == 8 {
                    self.implicit_reg(R::AX, Write);
                } else {
                    self.regs(Write, &[a(0)?, a(2)?]);
                }
            }
            (0xf6 | 0xf7, 6 | 7) => {
                if size == 8 {
                    self.implicit_reg(R::AX, ReadWrite);
                } else {
                    self.regs(ReadWrite, &[a(0)?, a(2)?]);
                }
            }
            (0x5f6, _) => self.implicit_reg(a(2)?, Read), // MULX
            (0x1b0 | 0x1b1, _) => self.implicit_reg(a(0)?, ReadConditionalWrite),
            (0x1c7, 1) => {
                let r = |n| R::gpr(n, size / 2);
                self.regs(ReadConditionalWrite, &[r(0)?, r(2)?]);
                self.regs(ConditionalRead, &[r(1)?, r(3)?]);
            }
            (0x1a2, _) => {
                self.implicit_reg(R::EAX, Read);
                self.implicit_reg(R::ECX, ConditionalRead);
                self.regs(Write, &[R::EAX, R::EBX, R::ECX, R::EDX]);
            }
            (0x4f8, _) => {
                let Operand::Reg(id) = i.operands[0] else {
                    return Err(Error::Operand);
                };
                self.indirect(R::from_id(id)?, R::ES, 512, Write);
            }
            (0xd8..=0xdf, _) => self.x87()?,
            (0xcc..=0xce | 0xf1, _) => {
                self.dynamic_stack();
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            }
            (0x100..=0x109 | 0x120..=0x126 | 0x130..=0x137 | 0x1ae | 0x1c7 | 0x1aa, _) => {
                self.system()?
            }
            // extended() matches only names and opcodes outside the fast forms.
            _ if self.fast => {}
            _ => self.extended()?,
        }
        Ok(())
    }

    fn x87(&mut self) -> Result<()> {
        // Register references use pre-instruction TOP numbering. The
        // companion x87_stack query describes TOP movement and pushes.
        let st = R::ST0;
        match self.name {
            "fnstenv" | "fldenv" | "fnstcw" | "fnstsw" | "fldcw" | "fld" | "fild" | "fbld" => {}
            "fnsave" | "frstor" => {
                let access = if self.name == "fnsave" { Read } else { Write };
                for n in 0..8 {
                    self.implicit_reg(R::st(n)?, access);
                    self.implicit_reg(R::mm(n)?, access);
                }
            }
            "fst" | "fstp" | "fstpnce" | "fist" | "fistp" | "fisttp" | "fbstp" | "ftst"
            | "fxam" => self.implicit_reg(st, Read),
            "fptan" | "fsincos" | "fsin" | "fcos" => self.implicit_reg(st, ReadConditionalWrite),
            "fyl2x" | "fyl2xp1" | "fpatan" => {
                self.implicit_reg(st, Read);
                self.implicit_reg(R::st(1)?, ReadWrite);
            }
            "fprem" | "fprem1" | "fscale" => {
                self.implicit_reg(st, ReadWrite);
                self.implicit_reg(R::st(1)?, Read);
            }
            "fcompp" | "fucompp" => self.regs(Read, &[st, R::st(1)?]),
            "fchs" | "fabs" | "f2xm1" | "fxtract" | "fsqrt" | "frndint" => {
                self.implicit_reg(st, ReadWrite)
            }
            "fcom" | "fcomp" | "ficom" | "ficomp" if self.g < 8 => self.implicit_reg(st, Read),
            _ if self.g < 8 => self.implicit_reg(st, ReadWrite),
            _ => {}
        }
        Ok(())
    }

    fn extended(&mut self) -> Result<()> {
        if matches!(self.op, 0x752 | 0x753 | 0x79a | 0x79b | 0x7aa | 0x7ab) && self.g == 11 {
            // VP4DPWSSD[S] and V4F[N]MADD{PS,SS} read a four-register block.
            if let Operand::Reg(id) = self.i.operands[1] {
                let first = R::from_id(id)?;
                for n in 0..4 {
                    let j = (first.index() & !3) + n;
                    if j != first.index() {
                        self.implicit_reg(R::field(j, (first.bits() / 8) as u8, true), Read);
                    }
                }
            }
        }
        match self.name {
            "vzeroall" | "vzeroupper" => {
                for n in 0..if self.mode() == 64 { 16 } else { 8 } {
                    if self.name == "vzeroupper" {
                        self.implicit_reg(R::xmm(n)?, Read);
                    }
                    self.implicit_reg(R::zmm(n)?, Write);
                }
            }
            "ldtilecfg" | "tilerelease" => {
                for n in 0..8 {
                    self.implicit_reg(R::tmm(n)?, Write);
                }
            }
            "pcmpestri" | "pcmpestri64" | "pcmpistri" | "pcmpistrm" | "pcmpestrm"
            | "pcmpestrm64" | "vpcmpestri" | "vpcmpestri64" | "vpcmpistri" | "vpcmpistrm"
            | "vpcmpestrm" | "vpcmpestrm64" => {
                let len = if self.name.ends_with("64") { 64 } else { 32 };
                if self.name.contains("estr") {
                    self.regs(Read, &[R::gpr(0, len)?, R::gpr(2, len)?]);
                }
                self.implicit_reg(
                    if self.name.contains("stri") {
                        R::ECX
                    } else {
                        R::xmm(0)?
                    },
                    Write,
                );
            }
            "vp2intersectd" | "vp2intersectq" => {
                let Operand::Reg(id) = self.i.operands[0] else {
                    return Err(Error::Operand);
                };
                self.implicit_reg(R::opmask(R::from_id(id)?.index() ^ 1)?, Write);
            }
            "llwpcb" => {
                let Operand::Reg(id) = self.i.operands[0] else {
                    return Err(Error::Operand);
                };
                self.indirect(R::from_id(id)?, R::DS, 0, Read);
                self.summary.unknown |= UNKNOWN_MEMORY;
            }
            "lwpins" | "lwpval" => self.summary.unknown |= UNKNOWN_MEMORY,
            "hreset" => self.implicit_reg(R::EAX, Read),
            "bndldx" | "bndstx" => self.summary.unknown |= UNKNOWN_MEMORY,
            "undoc" => {
                self.summary.unknown |=
                    UNKNOWN_REGISTERS | UNKNOWN_MEMORY | UNKNOWN_CONDITION | UNKNOWN_WIDTH
            }
            _ => {}
        }
        Ok(())
    }

    // Intel SDM Vol. 1 section 13.5. EDX:EAX and XCR0 (plus IA32_XSS for
    // supervisor forms) select components at run time. Visit the union
    // of named registers that can contribute to the image or be restored.
    fn xstate(&mut self, access: Access) -> Result<()> {
        self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_CONDITION | UNKNOWN_WIDTH;
        let p = self.i.profile;
        let wide = p.options & AVX512F != 0 || p.extensions_hi & AVX10 != 0;
        for n in 0..8 {
            if p.options & NO_X87 == 0 {
                self.implicit_reg(R::st(n)?, access);
            }
            if p.options & MMX != 0 {
                self.implicit_reg(R::mm(n)?, access);
            }
            if wide {
                self.implicit_reg(R::opmask(n)?, access);
            }
            if p.extensions & AMX_TILE != 0 {
                self.implicit_reg(R::tmm(n)?, access);
            }
        }
        // State components 1, 2 and 6 can select independent parts of
        // one register. Report its widest possible alias once. Component
        // 7 (the entire high bank) is accessible in 64-bit mode only.
        let count = if p.mode != 64 {
            8
        } else if wide {
            32
        } else {
            16
        };
        for n in 0..count {
            let reg = if wide {
                R::zmm(n)?
            } else if p.options & (AVX | AVX2) != 0 {
                R::ymm(n)?
            } else {
                R::xmm(n)?
            };
            self.implicit_reg(reg, access);
        }
        if p.extensions_hi & MPX != 0 {
            for n in 0..4 {
                self.implicit_reg(R::bnd(n)?, access);
            }
        }
        // APX 355828-007 section 3.1.4.1. All EGPRs participate even in legacy
        // modes, independently of the address registers in the encoding.
        if p.options & APX != 0 {
            for n in 16..32 {
                self.implicit_reg(R::gpr(n, 64)?, access);
            }
        }
        Ok(())
    }

    fn system(&mut self) -> Result<()> {
        let mode = self.mode();
        let addr = R::gpr(0, self.bits.into())?;
        let native = |index| R::gpr(index, if mode == 64 { 64 } else { 32 });
        let pair = [R::EAX, R::EDX];
        let trio = [R::EAX, R::ECX, R::EDX];
        match self.name {
            "rdtsc" => self.regs(Write, &pair),
            "rdtscp" => self.regs(Write, &trio),
            "rdmsr" | "rdpmc" | "xgetbv" | "rdpkru" | "rdpru" => {
                self.implicit_reg(R::ECX, Read);
                self.regs(Write, &pair);
            }
            "xsetbv" | "wrmsr" | "wrmsrns" | "wrpkru" => self.regs(Read, &trio),
            "clts" | "lmsw" | "smsw" => self.implicit_reg(
                R::cr(0, native(0)?.bits())?,
                if self.name == "smsw" { Read } else { ReadWrite },
            ),
            "monitor" | "monitorx" => {
                self.segment_use(self.segment(R::DS)?, None, false);
                self.regs(Read, &[addr, R::ECX, R::EDX]);
            }
            "mwait" | "mwaitx" => {
                self.regs(Read, &[R::EAX, R::ECX]);
                if self.name == "mwaitx" {
                    self.implicit_reg(R::EBX, ConditionalRead);
                }
            }
            "umwait" | "tpause" => self.regs(Read, &pair),
            "umonitor" => {
                let Operand::Reg(id) = self.i.operands[0] else {
                    return Err(Error::Operand);
                };
                // Intel specifies permission and ordering semantics of a byte load.
                self.indirect(R::from_id(id)?, self.segment(R::DS)?, 8, Read);
            }
            "clzero" => {
                self.implicit_reg(addr, Read);
                self.segment_use(self.segment(R::DS)?, None, false);
                self.summary.unknown |= UNKNOWN_MEMORY | UNKNOWN_WIDTH;
            }
            "rsm" => {
                // Intel SDM Vol. 3C, Tables 32-1 and 32-3. A legacy-mode
                // handler can restore a wider state. Report the common GPR
                // portions and selectors, leaving the full map unspecified.
                for j in 0..if mode == 64 { 16 } else { 8 } {
                    self.implicit_reg(native(j)?, Write);
                }
                self.regs(Write, &[R::ES, R::CS, R::SS, R::DS, R::FS, R::GS]);
                self.dynamic_stack();
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            }
            "syscall" => {
                self.regs(Write, &[R::CS, R::SS]);
                if mode == 64 {
                    self.regs(Write, &[R::RCX, native(11)?]);
                } else {
                    self.implicit_reg(R::ECX, Write);
                }
                self.summary.unknown |= UNKNOWN_REGISTERS;
            }
            "sysret" | "sysretq" => {
                self.implicit_reg(R::gpr(1, width(self.i))?, Read);
                if mode == 64 {
                    self.implicit_reg(R::gpr(11, 32)?, Read);
                }
                self.regs(Write, &[R::CS, R::SS]);
            }
            "sysenter" | "sysexit" | "sysexitq" => {
                if self.name != "sysenter" {
                    let size = width(self.i);
                    self.regs(Read, &[R::gpr(1, size)?, R::gpr(2, size)?]);
                }
                self.regs(Write, &[R::CS, R::SS]);
                self.implicit_reg(native(4)?, Write);
                self.dynamic_stack();
                self.summary.unknown |= UNKNOWN_REGISTERS;
            }
            "xsave" | "xsave64" | "xsaveopt" | "xsaveopt64" | "xsavec" | "xsavec64" | "xsaves"
            | "xsaves64" | "xrstor" | "xrstor64" | "xrstors" | "xrstors64" => {
                self.regs(Read, &pair);
                self.xstate(if self.name.starts_with("xsave") {
                    ConditionalRead
                } else {
                    ConditionalWrite
                })?;
            }
            "fxsave" | "fxsave64" | "fxrstor" | "fxrstor64" => {
                // OSFXSR and the active floating-point state determine
                // which members of this nominal register image are live.
                self.summary.unknown |= UNKNOWN_CONDITION;
                let access = if self.name.starts_with("fxsave") {
                    Read
                } else {
                    Write
                };
                for n in 0..8 {
                    self.implicit_reg(R::st(n)?, access);
                    self.implicit_reg(R::mm(n)?, access);
                }
                for n in 0..if mode == 64 { 16 } else { 8 } {
                    self.implicit_reg(R::xmm(n)?, access);
                }
            }
            "getsec" | "getsecq" | "skinit" => {
                self.implicit_reg(R::EAX, Read);
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
                if self.name == "skinit" {
                    // AMD 24593 Table 14-1 and section 15.27. The visible
                    // register bank is reinitialized as for INIT, except
                    // for the loader entry values. CR0 retains CD and NW.
                    let bits = native(0)?.bits();
                    for j in 0..if mode == 64 { 16 } else { 8 } {
                        self.implicit_reg(native(j)?, Write);
                    }
                    self.regs(Write, &[R::ES, R::CS, R::SS, R::DS, R::FS, R::GS]);
                    self.implicit_reg(R::cr(0, bits)?, ReadWrite);
                    for j in [2, 3, 4] {
                        self.implicit_reg(R::cr(j, bits)?, Write);
                    }
                    for j in [0, 1, 2, 3, 6, 7] {
                        self.implicit_reg(R::dr(j, bits)?, Write);
                    }
                    self.dynamic_stack();
                }
            }
            "vmlaunch" | "vmresume" | "vmrun" | "vmcall" | "vmmcall" | "vmgexit" | "seamcall"
            | "seamret" | "tdcall" => {
                // A context transfer can replace the active SP. It has no
                // ordinary call frame or fixed arithmetic stack adjustment.
                self.dynamic_stack();
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY | UNKNOWN_CONDITION;
                match self.name {
                    "vmlaunch" | "vmresume" => {
                        // Intel SDM Vol. 3C 27.3.2.2–3. VM entry may fail.
                        self.regs(
                            ConditionalWrite,
                            &[native(4)?, R::ES, R::CS, R::SS, R::DS, R::FS, R::GS],
                        );
                    }
                    "vmrun" => {
                        // AMD APM Vol. 2 15.5. Address size selects the
                        // pointer input independently of the saved state.
                        let ax = native(0)?;
                        if ax != addr {
                            self.implicit_reg(addr, Read);
                        }
                        self.regs(
                            ReadConditionalWrite,
                            &[ax, native(4)?, R::ES, R::CS, R::SS, R::DS],
                        );
                    }
                    "seamcall" => self.implicit_reg(R::RAX, Read),
                    _ => {}
                }
            }
            "vmload" | "vmsave" => {
                self.implicit_reg(addr, Read);
                self.regs(
                    if self.name == "vmload" { Write } else { Read },
                    &[R::FS, R::GS],
                );
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            }
            "invlpga" => self.regs(Read, &[addr, R::ECX]),
            "invlpgb" => self.regs(Read, &[addr, R::ECX, R::EDX]),
            "pvalidate" => {
                self.regs(Read, &[addr, R::ECX, R::EDX]);
                self.implicit_reg(R::EAX, Write);
                self.summary.unknown |= UNKNOWN_MEMORY;
            }
            "vmfunc" => {
                self.regs(Read, &[R::EAX, R::ECX]);
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            }
            "seamops" => {
                self.implicit_reg(R::RAX, ReadWrite);
                self.regs(ConditionalRead, &[R::RCX, R::RDX, native(8)?, native(9)?]);
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            }
            "pconfig" | "encls" | "enclv" | "enclu" => {
                self.implicit_reg(
                    R::EAX,
                    if self.name == "pconfig" {
                        ReadWrite
                    } else {
                        ReadConditionalWrite
                    },
                );
                self.regs(ConditionalReadWrite, &[native(1)?, native(2)?, native(3)?]);
                self.segment_use(R::DS, None, true);
                self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY;
            }
            "psmash" | "rmpadjust" | "rmpupdate" | "rmpquery" => {
                self.implicit_reg(R::RAX, ReadWrite);
                match self.name {
                    "rmpadjust" => self.regs(Read, &[R::RCX, R::RDX]),
                    "rmpupdate" => {
                        self.implicit_reg(R::RCX, Read);
                        self.indirect(R::RCX, self.segment(R::DS)?, 128, Read);
                    }
                    "rmpquery" => {
                        self.implicit_reg(R::gpr(2, 8)?, Read);
                        self.regs(Write, &[R::RCX, R::RDX]);
                    }
                    _ => {}
                }
                self.summary.unknown |= UNKNOWN_MEMORY;
            }
            "rdmsrlist" | "wrmsrlist" => {
                self.implicit_reg(R::RCX, ReadConditionalWrite);
                self.regs(ConditionalRead, &[native(6)?, native(7)?]);
                self.indirect(native(6)?, R::DS, 0, ConditionalRead);
                self.indirect(
                    native(7)?,
                    R::ES,
                    0,
                    if self.name == "rdmsrlist" {
                        ConditionalWrite
                    } else {
                        ConditionalRead
                    },
                );
                self.summary.unknown |= UNKNOWN_MEMORY;
            }
            "pbndkb" => {
                self.implicit_reg(R::RAX, Write);
                self.regs(Read, &[R::RBX, R::RCX]);
                self.indirect(R::RBX, R::DS, 0, Read);
                self.indirect(R::RCX, R::DS, 0, Write);
            }
            "uiret" | "eretu" | "erets" => {} // handled with the other stack returns
            // These touch hidden bases, flags or transactional state. They
            // do not introduce a data-memory access on the successful path.
            "swapgs" | "stgi" | "clgi" | "testui" | "clui" | "stui" | "xsusldtrk" | "xresldtrk" => {
                self.summary.unknown |= UNKNOWN_REGISTERS
            }
            "mcommit" | "tlbsync" => {} // barriers, no implicit operands
            "xend" | "xtest" | "lfence" | "sfence" | "mfence" | "clflush" | "clflushopt"
            | "clwb" | "rdrand" | "rdseed" | "rdpid" | "rdgsbase" | "rdfsbase" | "wrgsbase"
            | "wrfsbase" | "verr" | "verw" | "lgdt" | "lidt" | "lldt" | "ltr" | "sgdt" | "sidt"
            | "sldt" | "str" | "invlpg" | "lkgs" | "lar" | "lsl" | "mov" | "ldmxcsr"
            | "stmxcsr" | "ptwrite" | "wbinvd" | "wbnoinvd" | "invd" | "serialize" | "clac"
            | "stac" => {}
            _ => self.summary.unknown |= UNKNOWN_REGISTERS | UNKNOWN_MEMORY,
        }
        Ok(())
    }
}
