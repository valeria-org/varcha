//! CPUID support for selected scalar opcode families and AMD 3DNow!.
//! See CPUID-SCALAR.md for the pinned XED checks and exceptions.
use super::*;
mod legacy;

const EXT: u32 = 0x8000_0001;
const CET_SS_BIT: CpuidTest = bit(7, 0, Ecx, 7);
const VMX_BIT: CpuidTest = bit(1, 0, Ecx, 5);
const RTM_BIT: CpuidTest = bit(7, 0, Ebx, 11);
const HLE_BIT: CpuidTest = bit(7, 0, Ebx, 4);
const UINTR_BIT: CpuidTest = bit(7, 0, Edx, 5);

pub(super) fn requirements(i: &Instruction<'_>, f: forms::Form) -> Option<Requirements> {
    let test = match (f.op, f.g) {
        (d3now::FEMMS, _) => bit(EXT, 0, Edx, 31),
        (d3now::ESCAPE, _) => match d3now_op(i)?.extensions() {
            D3NOW => bit(EXT, 0, Edx, 31),
            D3NOWEXT => bit(EXT, 0, Edx, 30),
            _ => return None, // Cyrix selectors have no established AMD bit.
        },
        (0x9e | 0x9f, _) if i.profile.mode == 64 => bit(EXT, 0, Ecx, 0),
        (0x140..=0x14f, _) => bit(1, 0, Edx, 15), // CMOVcc
        (0xda | 0xdb, 8..=11) | (0xdb | 0xdf, 13 | 14) => {
            // FCMOVcc and F[U]COMI[P] need CMOV and the x87 FPU.
            return Some(Requirements::single(&[
                bit(1, 0, Edx, 15),
                bit(1, 0, Edx, 0),
            ]));
        }
        // FISTTP belongs to SSE3. Preserve the unsupported distinction
        // for dedicated 287XL and 387SL escapes and 8087/287 no-op aliases.
        (0xdb | 0xdd | 0xdf, 1) => bit(1, 0, Ecx, 0),
        (0xdb, 12) if matches!(f.subop, 0 | 1 | 4 | 5) => return None,
        (0xdf, 12) if matches!(f.subop, 1 | 2) => return None,
        (0xd8..=0xdf, _) => bit(1, 0, Edx, 0),
        (0x1c7, 1) if f.size == 8 => bit(1, 0, Edx, 8), // CMPXCHG8B
        (0x1c7, 1) => bit(1, 0, Ecx, 13),               // CMPXCHG16B
        (forms::POP_COUNT, _) => bit(1, 0, Ecx, 23),
        (forms::LEADING, _) => bit(EXT, 0, Ecx, 5),
        (forms::TRAILING, _) => bit(7, 0, Ebx, 3),
        (0x810 | 0x901 | 0x902, _) => bit(EXT, 0, Ecx, 21), // TBM
        (0x812 | 0x912, _) => bit(EXT, 0, Ecx, 15),         // LWP
        // Legacy CRC32 requires SSE4.2. The APX table for its promotion
        // lists only APX_F. RORX is the sole BMI2 operation on VEX map 3.
        (0x4f0 | 0x4f1, 0) => bit(1, 0, Ecx, 20),
        (0xbf0, _) => bit(7, 0, Ebx, 8),
        (map3a::HRESET_OP, _) => bit(7, 1, Eax, 22),
        (0x4fc | msr::REG | msr::USER | msr::SYSTEM, _) => supplementary(f)?,
        (op, _) if apx::custom(op) && apx::unpromoted(f, i.profile.mode) => supplementary(f)?,
        (0x105 | 0x107, _) => bit(EXT, 0, Edx, 11), // SYSCALL and SYSRET
        (0x109, 2) => bit(0x8000_0008, 0, Ebx, 9),  // WBNOINVD
        (0x130 | 0x132, _) => bit(1, 0, Edx, 5),    // WRMSR and RDMSR
        (0x131, _) => bit(1, 0, Edx, 4),            // RDTSC
        (0x134 | 0x135, _) => bit(1, 0, Edx, 11),   // SYSENTER and SYSEXIT
        (0x137, _) => bit(1, 0, Ecx, 6),            // GETSEC
        (0x178 | 0x179, _) => VMX_BIT,
        (0x100, 6) => bit(7, 1, Eax, 18), // LKGS
        (0x101, 5) | (0x11e, 1) => CET_SS_BIT,
        (forms::ENDBR32 | forms::ENDBR64, _) => bit(7, 0, Edx, 20), // CET_IBT
        (0x11c, 0) => bit(7, 0, Ecx, 25),                           // CLDEMOTE
        (0x118, 4) => bit(7, 1, Eax, 31),                           // PREFETCHRST2
        (0x10d, 1) => bit(EXT, 0, Ecx, 8),                          // PREFETCHW
        (0x10d, 2) if f.subop == 0 => bit(7, 0, Ecx, 0),            // PREFETCHWT1
        (op, g) if mpx::kind(op, g).is_some() => bit(7, 0, Ebx, 14),
        (0x11e, 7) => bit(7, 2, Edx, 4),      // IBHF
        (0x118, 6 | 7) => bit(7, 1, Edx, 14), // PREFETCHIT0/1
        (0x118, 0..=3) | (0x2ae, 7) => return Some(legacy::mmx_ext()),
        (0x2ae, 5 | 6) | (0x2c3, 0 | 4) => bit(1, 0, Edx, 26), // LFENCE, MFENCE, MOVNTI
        (0xc6 | 0xc7, 7) => RTM_BIT,
        (0x101, 2) if f.subop == 5 => RTM_BIT, // XEND
        (0x101, 2) if f.subop == 6 => {
            // XTEST also accepts HLE alone.
            return Some(Requirements::either(&[RTM_BIT], &[HLE_BIT]));
        }
        (0x101, 8..=15) => return fixed(fixed01_op(i)?),
        (op, g) if state::contains(op, g) => return state_bits(state_op(i)?),
        _ => return legacy::requirements(i, f),
    };
    Some(Requirements::single(&[test]))
}

fn xsave_bits() -> Requirements {
    Requirements::single(&[bit(1, 0, Ecx, 26), bit(1, 0, Ecx, 27)])
}

fn state_bits(op: StateOp) -> Option<Requirements> {
    use StateOp::*;
    let test = match op {
        Fxsave | Fxrstor => bit(1, 0, Edx, 24),
        Fxsave64 | Fxrstor64 => {
            return Some(Requirements::single(&[
                bit(1, 0, Edx, 24),
                bit(EXT, 0, Edx, 29),
            ]));
        }
        Xsave | Xsave64 | Xrstor | Xrstor64 => return Some(xsave_bits()),
        Xsaveopt | Xsaveopt64 => bit(0xd, 1, Eax, 0),
        Xsavec | Xsavec64 => bit(0xd, 1, Eax, 1),
        Xsaves | Xsaves64 | Xrstors | Xrstors64 => bit(0xd, 1, Eax, 3),
        Ptwrite => {
            return Some(Requirements::single(&[
                bit(7, 0, Ebx, 25),
                bit(0x14, 0, Ebx, 4),
            ]));
        }
        Clflush => bit(1, 0, Edx, 19),
        Clflushopt => bit(7, 0, Ebx, 23),
        Clwb => bit(7, 0, Ebx, 24),
        Rdfsbase | Rdgsbase | Wrfsbase | Wrgsbase => bit(7, 0, Ebx, 0),
        Clrssbsy | Incsspd | Incsspq => CET_SS_BIT,
        Umonitor | Umwait | Tpause => bit(7, 0, Ecx, 5),
        Rdrand => bit(1, 0, Ecx, 30),
        Rdseed => bit(7, 0, Ebx, 18),
        Rdpid => bit(7, 0, Ecx, 22),
        Senduipi => UINTR_BIT,
        Vmptrld | Vmptrst | Vmclear | Vmxon => VMX_BIT,
    };
    Some(Requirements::single(&[test]))
}

fn fixed(op: Fixed01) -> Option<Requirements> {
    use Fixed01::*;
    let test = match op {
        Pbndkb => bit(7, 1, Ebx, 1),
        Encls | Enclu => bit(7, 0, Ebx, 2),
        Xgetbv | Xsetbv => return Some(xsave_bits()),
        Rdpkru | Wrpkru => {
            return Some(Requirements::single(&[
                bit(7, 0, Ecx, 3),
                bit(7, 0, Ecx, 4),
            ]));
        }
        Vmrun | Vmmcall | Vmload | Vmsave | Clgi | Invlpga => bit(EXT, 0, Ecx, 2),
        Vmgexit | VmgexitF2 => {
            return Some(Requirements::single(&[
                bit(EXT, 0, Ecx, 2),
                bit(0x8000_001f, 0, Eax, 3),
            ]));
        }
        Stgi | Skinit => {
            // SVM itself, independent SKINIT/DEV support, or SVM Lock.
            return Some(Requirements::three(
                &[bit(EXT, 0, Ecx, 2)],
                &[bit(EXT, 0, Ecx, 12)],
                &[bit(0x8000_000a, 0, Edx, 2)],
            ));
        }
        Invlpgb | Tlbsync => bit(0x8000_0008, 0, Ebx, 3),
        Psmash | Pvalidate | Rmpadjust | Rmpupdate => bit(0x8000_001f, 0, Eax, 4),
        Vmcall | Vmlaunch | Vmresume | Vmxoff => VMX_BIT,
        Pconfig => bit(7, 0, Edx, 18),
        Wrmsrns => bit(7, 1, Eax, 19),
        Rdmsrlist | Wrmsrlist => bit(7, 1, Eax, 27),
        Monitor | Mwait => bit(1, 0, Ecx, 3),
        Clac | Stac => bit(7, 0, Ebx, 20),
        Erets | Eretu => bit(7, 1, Eax, 17),
        Serialize => bit(7, 0, Edx, 14),
        Xsusldtrk | Xresldtrk => bit(7, 0, Edx, 16),
        Setssbsy | Saveprevssp => CET_SS_BIT,
        Uiret | Testui | Clui | Stui => UINTR_BIT,
        Rdtscp => bit(EXT, 0, Edx, 27),
        Monitorx | Mwaitx => bit(EXT, 0, Ecx, 29),
        Mcommit => bit(0x8000_0008, 0, Ebx, 8),
        Clzero => bit(0x8000_0008, 0, Ebx, 0),
        Rdpru => bit(0x8000_0008, 0, Ebx, 4),
        Rmpquery => bit(0x8000_001f, 0, Eax, 6),
        _ => return None,
    };
    Some(Requirements::single(&[test]))
}
