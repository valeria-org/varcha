//! Zero-operand legacy 0F 01 encodings. Fixed selector bytes have no
//! register fields, even when REX extends the apparent ModRM fields.
use super::*;
use forms::{Form, Slot};

/// Supplementary system features in Profile::extensions_1.
pub const OSS: u64 = 1 << 1;
/// Enables PCONFIG (0F 01 C5).
pub const PCONFIG: u64 = 1 << 2;
/// Enables MONITOR and MWAIT (0F 01 C8 and C9).
pub const MONITOR: u64 = 1 << 3;
/// Supervisor-mode access prevention: enables CLAC and STAC (0F 01 CA and CB).
pub const SMAP: u64 = 1 << 4;
/// Enables the SGX leaf instructions ENCLS and ENCLU (0F 01 CF and D7).
pub const SGX1: u64 = 1 << 5;
/// AMD secure virtual machine: enables VMRUN, VMMCALL, VMLOAD, VMSAVE, CLGI,
/// INVLPGA, STGI and SKINIT. Without [`SEV_ES`], F2 and F3 before VMMCALL are
/// ignored prefixes.
pub const SVM: u64 = 1 << 6;
/// Enables STGI and SKINIT (0F 01 DC and DE) without the rest of [`SVM`].
pub const SKINIT: u64 = 1 << 7;
/// Protection keys: enables RDPKRU and WRPKRU (0F 01 EE and EF).
pub const PKU: u64 = 1 << 8;
/// Enables RDTSCP (0F 01 F9).
pub const RDTSCP: u64 = 1 << 9;
/// Enables AMD MONITORX and MWAITX (0F 01 FA and FB).
pub const MONITORX: u64 = 1 << 10;
/// Enables AMD CLZERO (0F 01 FC).
pub const CLZERO: u64 = 1 << 11;
/// Enables AMD RDPRU (0F 01 FD).
pub const RDPRU: u64 = 1 << 12;
/// Enables AMD INVLPGB and TLBSYNC (0F 01 FE and FF).
pub const INVLPGB: u64 = 1 << 13;
/// AMD SEV-ES: enables VMGEXIT, F3 or F2 0F 01 D9.
pub const SEV_ES: u64 = 1 << 14;
/// AMD SEV-SNP: enables RMPUPDATE, RMPADJUST, PVALIDATE and PSMASH.
pub const SEV_SNP: u64 = 1 << 15;
/// Enables AMD RMPQUERY (F3 0F 01 FD).
pub const RMPQUERY: u64 = 1 << 16;
/// Enables AMD MCOMMIT (F3 0F 01 FA).
pub const MCOMMIT: u64 = 1 << 17;
/// Flexible return and event delivery: enables ERETS and ERETU (F2 and F3 0F 01 CA).
pub const FRED: u64 = 1 << 18;
/// Enables RDMSRLIST and WRMSRLIST (F2 and F3 0F 01 C6).
pub const MSRLIST: u64 = 1 << 19;
/// Enables WRMSRNS (0F 01 C6).
pub const WRMSRNS: u64 = 1 << 20;
/// Total storage encryption: enables PBNDKB (0F 01 C7).
pub const TSE: u64 = 1 << 21;
/// Trust domain extensions: enables TDCALL, SEAMRET, SEAMOPS and SEAMCALL.
pub const TDX: u64 = 1 << 22;
/// Enables SERIALIZE (0F 01 E8).
pub const SERIALIZE: u64 = 1 << 23;
/// TSX suspend load address tracking: enables XSUSLDTRK and XRESLDTRK.
pub const TSXLDTRK: u64 = 1 << 24;
pub(super) const EXTENSIONS: u64 = OSS
    | PCONFIG
    | MONITOR
    | SMAP
    | SGX1
    | SVM
    | SKINIT
    | PKU
    | RDTSCP
    | MONITORX
    | CLZERO
    | RDPRU
    | INVLPGB
    | SEV_ES
    | SEV_SNP
    | RMPQUERY
    | MCOMMIT
    | FRED
    | MSRLIST
    | WRMSRNS
    | TSE
    | TDX
    | SERIALIZE
    | TSXLDTRK;

/// User-interrupt state is distinct from RFLAGS.IF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UifAccess {
    /// TESTUI reads UIF.
    Read,
    /// UIRET and STUI set UIF.
    Set,
    /// CLUI clears UIF.
    Clear,
}

/// Fixed 0F 01 recipes. XEND and XTEST keep their original RTM recipes.
/// A separate variant keeps VMGEXIT's F2 encoding distinct from F3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Fixed01 {
    /// ENCLV (0F 01 C0): SGX virtualization leaf functions.
    Enclv,
    /// VMCALL (0F 01 C1): call to the VM monitor.
    Vmcall,
    /// VMLAUNCH (0F 01 C2): launch the virtual machine of the current VMCS.
    Vmlaunch,
    /// VMRESUME (0F 01 C3): resume the virtual machine of the current VMCS.
    Vmresume,
    /// VMXOFF (0F 01 C4): leave VMX operation.
    Vmxoff,
    /// PCONFIG (0F 01 C5): platform configuration.
    Pconfig,
    /// WRMSRNS (0F 01 C6): non-serializing write to the MSR selected by ECX.
    Wrmsrns,
    /// RDMSRLIST (F2 0F 01 C6): read a list of MSRs.
    Rdmsrlist,
    /// WRMSRLIST (F3 0F 01 C6): write a list of MSRs.
    Wrmsrlist,
    /// PBNDKB (0F 01 C7): platform bind key to block.
    Pbndkb,
    /// MONITOR (0F 01 C8): arm address monitoring at the implicit rAX address.
    Monitor,
    /// MWAIT (0F 01 C9): wait for a monitored store or an event.
    Mwait,
    /// CLAC (0F 01 CA): clear RFLAGS.AC.
    Clac,
    /// ERETS (F2 0F 01 CA): FRED return to supervisor mode.
    Erets,
    /// ERETU (F3 0F 01 CA): FRED return to user mode.
    Eretu,
    /// STAC (0F 01 CB): set RFLAGS.AC.
    Stac,
    /// TDCALL (66 0F 01 CC): call from a trust domain to the TDX module.
    Tdcall,
    /// SEAMRET (66 0F 01 CD): return from the TDX module to the VMM.
    Seamret,
    /// SEAMOPS (66 0F 01 CE): TDX module operations.
    Seamops,
    /// ENCLS (0F 01 CF): SGX supervisor leaf functions.
    Encls,
    /// SEAMCALL (66 0F 01 CF): call from the VMM to the TDX module.
    Seamcall,
    /// XGETBV (0F 01 D0): read the extended control register selected by ECX.
    Xgetbv,
    /// XSETBV (0F 01 D1): write the extended control register selected by ECX.
    Xsetbv,
    /// VMFUNC (0F 01 D4): invoke the VM function selected by EAX.
    Vmfunc,
    /// ENCLU (0F 01 D7): SGX user leaf functions.
    Enclu,
    /// VMRUN (0F 01 D8): run the guest whose VMCB address is in rAX.
    Vmrun,
    /// VMMCALL (0F 01 D9): call to the VM monitor.
    Vmmcall,
    /// VMGEXIT (F3 0F 01 D9): SEV-ES guest exit to the hypervisor.
    Vmgexit,
    /// VMGEXIT with the alternative F2 prefix (F2 0F 01 D9).
    VmgexitF2,
    /// VMLOAD (0F 01 DA): load guest state from the VMCB at rAX.
    Vmload,
    /// VMSAVE (0F 01 DB): save guest state to the VMCB at rAX.
    Vmsave,
    /// STGI (0F 01 DC): set the global interrupt flag.
    Stgi,
    /// CLGI (0F 01 DD): clear the global interrupt flag.
    Clgi,
    /// SKINIT (0F 01 DE): secure init and jump with attestation.
    Skinit,
    /// INVLPGA (0F 01 DF): invalidate a TLB entry in a specified ASID.
    Invlpga,
    /// SERIALIZE (0F 01 E8): serialize instruction execution.
    Serialize,
    /// XSUSLDTRK (F2 0F 01 E8): suspend tracking load addresses.
    Xsusldtrk,
    /// SETSSBSY (F3 0F 01 E8): mark the shadow stack pointed to by IA32_PL0_SSP busy.
    Setssbsy,
    /// XRESLDTRK (F2 0F 01 E9): resume tracking load addresses.
    Xresldtrk,
    /// SAVEPREVSSP (F3 0F 01 EA): save the previous shadow stack pointer.
    Saveprevssp,
    /// UIRET (F3 0F 01 EC): return from a user interrupt handler.
    Uiret,
    /// TESTUI (F3 0F 01 ED): copy the user interrupt flag to CF.
    Testui,
    /// RDPKRU (0F 01 EE): read PKRU into EAX.
    Rdpkru,
    /// CLUI (F3 0F 01 EE): clear the user interrupt flag.
    Clui,
    /// WRPKRU (0F 01 EF): write EAX to PKRU.
    Wrpkru,
    /// STUI (F3 0F 01 EF): set the user interrupt flag.
    Stui,
    /// SWAPGS (0F 01 F8): exchange the GS base with IA32_KERNEL_GS_BASE.
    Swapgs,
    /// RDTSCP (0F 01 F9): read the time-stamp counter and IA32_TSC_AUX.
    Rdtscp,
    /// MONITORX (0F 01 FA): AMD address monitoring at the implicit rAX address.
    Monitorx,
    /// MCOMMIT (F3 0F 01 FA): AMD commit stores to memory.
    Mcommit,
    /// MWAITX (0F 01 FB): AMD wait with an optional timeout.
    Mwaitx,
    /// CLZERO (0F 01 FC): AMD zero the cache line at the implicit rAX address.
    Clzero,
    /// RDPRU (0F 01 FD): AMD read the processor register selected by ECX.
    Rdpru,
    /// RMPQUERY (F3 0F 01 FD): AMD query an RMP entry.
    Rmpquery,
    /// INVLPGB (0F 01 FE): AMD broadcast TLB invalidation.
    Invlpgb,
    /// RMPUPDATE (F2 0F 01 FE): AMD update an RMP entry.
    Rmpupdate,
    /// RMPADJUST (F3 0F 01 FE): AMD adjust RMP permissions.
    Rmpadjust,
    /// TLBSYNC (0F 01 FF): AMD wait for broadcast TLB invalidations to complete.
    Tlbsync,
    /// PVALIDATE (F2 0F 01 FF): AMD validate or rescind a guest page.
    Pvalidate,
    /// PSMASH (F3 0F 01 FF): AMD split a 2 MB page entry in the RMP.
    Psmash,
}
use Fixed01::*;

impl Fixed01 {
    /// Every operation in discriminant order, so `Fixed01::ALL[op as usize] == op`.
    /// An entry does not imply availability on a profile.
    pub const ALL: [Self; 60] = [
        Enclv,
        Vmcall,
        Vmlaunch,
        Vmresume,
        Vmxoff,
        Pconfig,
        Wrmsrns,
        Rdmsrlist,
        Wrmsrlist,
        Pbndkb,
        Monitor,
        Mwait,
        Clac,
        Erets,
        Eretu,
        Stac,
        Tdcall,
        Seamret,
        Seamops,
        Encls,
        Seamcall,
        Xgetbv,
        Xsetbv,
        Vmfunc,
        Enclu,
        Vmrun,
        Vmmcall,
        Vmgexit,
        VmgexitF2,
        Vmload,
        Vmsave,
        Stgi,
        Clgi,
        Skinit,
        Invlpga,
        Serialize,
        Xsusldtrk,
        Setssbsy,
        Xresldtrk,
        Saveprevssp,
        Uiret,
        Testui,
        Rdpkru,
        Clui,
        Wrpkru,
        Stui,
        Swapgs,
        Rdtscp,
        Monitorx,
        Mcommit,
        Mwaitx,
        Clzero,
        Rdpru,
        Rmpquery,
        Invlpgb,
        Rmpupdate,
        Rmpadjust,
        Tlbsync,
        Pvalidate,
        Psmash,
    ];

    /// Canonical mnemonic, without the implicit address-size override.
    pub const fn mnemonic(self) -> &'static str {
        self.recipe().2
    }

    const fn recipe(self) -> (u8, u8, &'static str) {
        match self {
            Enclv => (0xc0, 0, "enclv"),
            Vmcall => (0xc1, 0, "vmcall"),
            Vmlaunch => (0xc2, 0, "vmlaunch"),
            Vmresume => (0xc3, 0, "vmresume"),
            Vmxoff => (0xc4, 0, "vmxoff"),
            Pconfig => (0xc5, 0, "pconfig"),
            Wrmsrns => (0xc6, 0, "wrmsrns"),
            Rdmsrlist => (0xc6, 0xf2, "rdmsrlist"),
            Wrmsrlist => (0xc6, 0xf3, "wrmsrlist"),
            Pbndkb => (0xc7, 0, "pbndkb"),
            Monitor => (0xc8, 0, "monitor"),
            Mwait => (0xc9, 0, "mwait"),
            Clac => (0xca, 0, "clac"),
            Erets => (0xca, 0xf2, "erets"),
            Eretu => (0xca, 0xf3, "eretu"),
            Stac => (0xcb, 0, "stac"),
            Tdcall => (0xcc, 0x66, "tdcall"),
            Seamret => (0xcd, 0x66, "seamret"),
            Seamops => (0xce, 0x66, "seamops"),
            Encls => (0xcf, 0, "encls"),
            Seamcall => (0xcf, 0x66, "seamcall"),
            Xgetbv => (0xd0, 0, "xgetbv"),
            Xsetbv => (0xd1, 0, "xsetbv"),
            Vmfunc => (0xd4, 0, "vmfunc"),
            Enclu => (0xd7, 0, "enclu"),
            Vmrun => (0xd8, 0, "vmrun"),
            Vmmcall => (0xd9, 0, "vmmcall"),
            Vmgexit => (0xd9, 0xf3, "vmgexit"),
            VmgexitF2 => (0xd9, 0xf2, "vmgexit"),
            Vmload => (0xda, 0, "vmload"),
            Vmsave => (0xdb, 0, "vmsave"),
            Stgi => (0xdc, 0, "stgi"),
            Clgi => (0xdd, 0, "clgi"),
            Skinit => (0xde, 0, "skinit"),
            Invlpga => (0xdf, 0, "invlpga"),
            Serialize => (0xe8, 0, "serialize"),
            Xsusldtrk => (0xe8, 0xf2, "xsusldtrk"),
            Setssbsy => (0xe8, 0xf3, "setssbsy"),
            Xresldtrk => (0xe9, 0xf2, "xresldtrk"),
            Saveprevssp => (0xea, 0xf3, "saveprevssp"),
            Uiret => (0xec, 0xf3, "uiret"),
            Testui => (0xed, 0xf3, "testui"),
            Rdpkru => (0xee, 0, "rdpkru"),
            Clui => (0xee, 0xf3, "clui"),
            Wrpkru => (0xef, 0, "wrpkru"),
            Stui => (0xef, 0xf3, "stui"),
            Swapgs => (0xf8, 0, "swapgs"),
            Rdtscp => (0xf9, 0, "rdtscp"),
            Monitorx => (0xfa, 0, "monitorx"),
            Mcommit => (0xfa, 0xf3, "mcommit"),
            Mwaitx => (0xfb, 0, "mwaitx"),
            Clzero => (0xfc, 0, "clzero"),
            Rdpru => (0xfd, 0, "rdpru"),
            Rmpquery => (0xfd, 0xf3, "rmpquery"),
            Invlpgb => (0xfe, 0, "invlpgb"),
            Rmpupdate => (0xfe, 0xf2, "rmpupdate"),
            Rmpadjust => (0xfe, 0xf3, "rmpadjust"),
            Tlbsync => (0xff, 0, "tlbsync"),
            Pvalidate => (0xff, 0xf2, "pvalidate"),
            Psmash => (0xff, 0xf3, "psmash"),
        }
    }

    /// Whether the address-size attribute selects an implicit register width.
    pub const fn address_sized(self) -> bool {
        matches!(
            self,
            Monitor | Vmrun | Vmload | Vmsave | Invlpga | Monitorx | Clzero | Invlpgb | Pvalidate
        )
    }
    /// Known ring-zero requirements. A false result leaves runtime
    /// restrictions open, including control bits and VM intercept policy.
    pub const fn requires_ring0(self) -> bool {
        matches!(
            self,
            Enclv
                | Vmlaunch
                | Vmresume
                | Vmxoff
                | Pconfig
                | Wrmsrns
                | Rdmsrlist
                | Wrmsrlist
                | Pbndkb
                | Clac
                | Erets
                | Eretu
                | Stac
                | Tdcall
                | Seamret
                | Seamops
                | Seamcall
                | Encls
                | Xsetbv
                | Vmrun
                | Vmload
                | Vmsave
                | Stgi
                | Clgi
                | Skinit
                | Invlpga
                | Setssbsy
                | Swapgs
                | Rmpquery
                | Invlpgb
                | Rmpupdate
                | Rmpadjust
                | Tlbsync
                | Pvalidate
                | Psmash
        )
    }
    /// UIF access separate from the architectural RFLAGS masks in Effects.
    pub const fn uif(self) -> Option<UifAccess> {
        match self {
            Uiret | Stui => Some(UifAccess::Set),
            Clui => Some(UifAccess::Clear),
            Testui => Some(UifAccess::Read),
            _ => None,
        }
    }
    pub(super) fn long_only(self) -> bool {
        matches!(
            self,
            Rdmsrlist
                | Wrmsrlist
                | Pbndkb
                | Erets
                | Eretu
                | Seamret
                | Seamops
                | Seamcall
                | Uiret
                | Testui
                | Clui
                | Stui
                | Swapgs
                | Rmpquery
                | Rmpupdate
                | Rmpadjust
                | Psmash
        )
    }
    fn size(self, addr: u8) -> u8 {
        if self.address_sized() { addr / 8 } else { 1 }
    }
    fn rep_ignored(self, p: Profile) -> bool {
        matches!(
            self,
            Vmrun | Vmload | Vmsave | Stgi | Clgi | Skinit | Invlpga | Swapgs | Rdtscp | Clzero
        ) || self == Vmmcall && p.extensions_1 & SVM != 0 && p.extensions_1 & SEV_ES == 0
    }

    /// Build the instruction with the profile's default address size.
    #[cfg(feature = "encode")]
    pub fn build(self, p: Profile) -> Result<Instruction<'static>> {
        self.make(p, 0)
    }
    /// Select a 16-, 32- or 64-bit implicit address register. Only the
    /// nine address-sensitive operations accept this constructor.
    #[cfg(feature = "encode")]
    pub fn build_address(self, p: Profile, bits: u8) -> Result<Instruction<'static>> {
        let mods = if u32::from(bits) == p.mode {
            0
        } else {
            ADDR_OVERRIDE
        };
        if !self.address_sized() || address_bits(p, mods) != bits {
            return Err(Error::Operand);
        }
        self.make(p, mods)
    }
    #[cfg(feature = "encode")]
    fn make(self, p: Profile, mods: u64) -> Result<Instruction<'static>> {
        let n = self as u8;
        construct::make_with_subop(
            p,
            0x101,
            8 | (n >> 3),
            self.size(address_bits(p, mods)),
            mods,
            &[],
            n & 7,
        )
    }
}

pub(super) fn contains(op: u16, g: u8) -> bool {
    op == 0x101 && (8..=15).contains(&g)
}
pub(super) fn applies(mr: u8) -> bool {
    matches!(mr,0xc0..=0xd4|0xd7..=0xdf|0xe8..=0xef|0xf8..=0xff)
}

pub(super) fn selector(p: Profile, mr: u8, os: bool, rep: u8, mods: &mut u64) -> Result<u8> {
    let prefix = match (rep, os) {
        (0, true) => 0x66,
        _ => rep,
    };
    let op = match (mr, prefix) {
        (0xc0, 0) => Enclv,
        (0xc1, 0) => Vmcall,
        (0xc2, 0) => Vmlaunch,
        (0xc3, 0) => Vmresume,
        (0xc4, 0) => Vmxoff,
        (0xc5, 0) => Pconfig,
        (0xc6, 0) => Wrmsrns,
        (0xc6, 0xf2) => Rdmsrlist,
        (0xc6, 0xf3) => Wrmsrlist,
        (0xc7, 0) => Pbndkb,
        (0xc8, 0) => Monitor,
        (0xc9, 0) => Mwait,
        (0xca, 0) => Clac,
        (0xca, 0xf2) => Erets,
        (0xca, 0xf3) => Eretu,
        (0xcb, 0) => Stac,
        (0xcc, 0x66) => Tdcall,
        (0xcd, 0x66) => Seamret,
        (0xce, 0x66) => Seamops,
        (0xcf, 0) => Encls,
        (0xcf, 0x66) => Seamcall,
        (0xd0, 0) => Xgetbv,
        (0xd1, 0) => Xsetbv,
        (0xd4, 0) => Vmfunc,
        (0xd7, 0) => Enclu,
        (0xd8, _) => Vmrun,
        // AMD APM volume 3, VMMCALL and VMGEXIT. A processor with SVM
        // but no SEV-ES treats F2 and F3 as ignored VMMCALL prefixes.
        (0xd9, _) if Vmmcall.rep_ignored(p) => Vmmcall,
        (0xd9, 0xf3) => Vmgexit,
        (0xd9, 0xf2) => VmgexitF2,
        (0xd9, _) => Vmmcall,
        (0xda, _) => Vmload,
        (0xdb, _) => Vmsave,
        (0xdc, _) => Stgi,
        (0xdd, _) => Clgi,
        (0xde, _) => Skinit,
        (0xdf, _) => Invlpga,
        (0xe8, 0) => Serialize,
        (0xe8, 0xf2) => Xsusldtrk,
        (0xe8, 0xf3) => Setssbsy,
        (0xe9, 0xf2) => Xresldtrk,
        (0xea, 0xf3) => Saveprevssp,
        (0xec, 0xf3) => Uiret,
        (0xed, 0xf3) => Testui,
        (0xee, 0) => Rdpkru,
        (0xee, 0xf3) => Clui,
        (0xef, 0) => Wrpkru,
        (0xef, 0xf3) => Stui,
        (0xf8, _) => Swapgs,
        (0xf9, _) => Rdtscp,
        (0xfa, 0) => Monitorx,
        (0xfa, 0xf3) => Mcommit,
        (0xfb, 0) => Mwaitx,
        (0xfc, _) => Clzero,
        (0xfd, 0) => Rdpru,
        (0xfd, 0xf3) => Rmpquery,
        (0xfe, 0) => Invlpgb,
        (0xfe, 0xf2) => Rmpupdate,
        (0xfe, 0xf3) => Rmpadjust,
        (0xff, 0) => Tlbsync,
        (0xff, 0xf2) => Pvalidate,
        (0xff, 0xf3) => Psmash,
        _ => return Err(Error::Invalid),
    };
    if !op.address_sized() {
        *mods &= !ADDR_OVERRIDE;
    }
    if op.rep_ignored(p) {
        *mods |= match rep {
            0xf2 => HINT_F2,
            0xf3 => HINT_F3,
            _ => 0,
        };
    }
    Ok(op as u8)
}

// Keep the low eight groups for memory, SMSW/LMSW and RTM.
fn kind(g: u8, subop: u8) -> Option<Fixed01> {
    if !(8..=15).contains(&g) || subop > 7 {
        return None;
    }
    Fixed01::ALL
        .get(usize::from(((g & 7) << 3) | subop))
        .copied()
}
/// Identify a fixed selector by form ID, independent of availability.
pub fn fixed01_op(i: &Instruction<'_>) -> Option<Fixed01> {
    if i.profile.target != Target::X86 || forms::key(i.code) != 0x101 {
        return None;
    }
    kind(((i.code >> 10) & 15) as u8, ((i.code >> 27) & 7) as u8)
}

pub(super) fn size(g: u8, subop: u8, addr: u8) -> Result<u8> {
    Ok(kind(g, subop).ok_or(Error::Invalid)?.size(addr))
}
pub(super) fn form(g: u8, subop: u8, size: u8, addr: u8) -> Result<Form> {
    let op = kind(g, subop).ok_or(Error::Invalid)?;
    if size != op.size(addr) {
        return Err(Error::Operand);
    }
    Ok(Form {
        op: 0x101,
        g,
        subop,
        size,
        name: op.mnemonic(),
        slots: [Slot::Empty; 3],
    })
}
#[cfg(feature = "encode")]
pub(super) fn encoding(f: Form) -> Result<(u8, u8, &'static str)> {
    Ok(kind(f.g, f.subop).ok_or(Error::Operand)?.recipe())
}
pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    let op = kind(f.g, f.subop).ok_or(Error::Invalid)?;
    let rep = mods & (HINT_F2 | HINT_F3);
    if mods & !(REX2 | ADDR_OVERRIDE | SEGMENT_MASK | HINT_F2 | HINT_F3) != 0
        || p.mode != 64 && (mods & REX2 != 0 || op.long_only() && p.options & STRICT_ENCODING != 0)
        || mods & ADDR_OVERRIDE != 0 && !op.address_sized()
        || rep != 0 && (!op.rep_ignored(p) || rep == HINT_F2 | HINT_F3)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn available(f: Form, p: Profile, mods: u64) -> bool {
    if mods & REX2 != 0 && p.options & APX == 0 {
        return false;
    }
    let Some(op) = kind(f.g, f.subop) else {
        return false;
    };
    // The complete fixed selector identifies the instruction independently
    // of mode. Retain the selector for inspection, but never emit it here.
    if p.mode != 64 && op.long_only() {
        return false;
    }
    let mask = match op {
        Vmcall | Vmlaunch | Vmresume | Vmxoff | Vmfunc => return p.options & VMX != 0,
        Setssbsy | Saveprevssp => return p.options & CET_SS != 0,
        Xgetbv | Xsetbv => return p.extensions & XSAVE != 0,
        Uiret | Testui | Clui | Stui => return p.extensions & UINTR != 0,
        Swapgs => return true,
        Enclv => OSS,
        Pconfig => PCONFIG,
        Wrmsrns => WRMSRNS,
        Rdmsrlist | Wrmsrlist => MSRLIST,
        Pbndkb => TSE,
        Monitor | Mwait => MONITOR,
        Clac | Stac => SMAP,
        Erets | Eretu => FRED,
        Tdcall | Seamret | Seamops | Seamcall => TDX,
        Encls | Enclu => SGX1,
        Vmrun | Vmmcall | Vmload | Vmsave | Clgi | Invlpga => SVM,
        Stgi | Skinit => SVM | SKINIT,
        Vmgexit | VmgexitF2 => SEV_ES,
        Serialize => SERIALIZE,
        Xsusldtrk | Xresldtrk => TSXLDTRK,
        Rdpkru | Wrpkru => PKU,
        Rdtscp => RDTSCP,
        Monitorx | Mwaitx => MONITORX,
        Mcommit => MCOMMIT,
        Clzero => CLZERO,
        Rdpru => RDPRU,
        Rmpquery => RMPQUERY,
        Invlpgb | Tlbsync => INVLPGB,
        Rmpupdate | Rmpadjust | Pvalidate | Psmash => SEV_SNP,
    };
    p.extensions_1 & mask != 0
}

pub(super) fn flow(f: Form) -> Flow {
    match kind(f.g, f.subop) {
        Some(
            Vmcall | Vmlaunch | Vmresume | Tdcall | Seamcall | Vmrun | Vmmcall | Vmgexit
            | VmgexitF2,
        ) => Flow::Call,
        Some(Erets | Eretu | Uiret | Seamret) => Flow::Return,
        Some(Skinit) => Flow::Indirect,
        _ => Flow::Next,
    }
}
pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let mut e = Effects::default();
    let status = STATUS | AC | DF | IF;
    match fixed01_op(i) {
        Some(Enclv | Encls | Enclu | Vmfunc | Pvalidate) => e.written = STATUS,
        Some(Vmcall | Vmxoff | Seamret) => {
            e.written = CF | ZF;
            e.cleared = STATUS & !(CF | ZF);
        }
        // VMfail writes CF or ZF and clears the other status flags. A VM
        // entry loads RFLAGS from the guest-state area (SDM Vol. 3C 27.3.2.3).
        Some(Vmlaunch | Vmresume) => e.written = status,
        Some(Pconfig | Pbndkb | Seamops) => {
            e.written = ZF;
            e.cleared = STATUS & !ZF;
        }
        Some(Seamcall | Testui | Mcommit | Rdpru) => {
            e.written = CF;
            e.cleared = STATUS & !CF;
        }
        Some(Rmpquery | Rmpupdate | Rmpadjust | Psmash) => e.written = STATUS & !CF,
        Some(Clac) => e.cleared = AC,
        Some(Stac) => e.set = AC,
        Some(Erets | Eretu) => e.written = status,
        Some(Uiret) => e.written = status & !IF,
        Some(Skinit) => e.cleared = status,
        // VMRUN saves the host RFLAGS and loads the guest RFLAGS from the
        // VMCB (AMD APM Vol. 2 15.5.1).
        Some(Vmrun) => {
            e.read = status;
            e.written = status;
        }
        Some(Saveprevssp) => e.read = CF,
        _ => {}
    }
    e
}
