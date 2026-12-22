//! Power ISA 3.1C Book III, Table 5.1 and pp. 1105–1107. Names distinguish
//! access paths even when two numbers refer to the same hardware register.
use super::*;

/// A defined access path, including the architected no-op selectors.
/// Read and write permissions are independent. None means unassigned.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spr {
    /// Architectural 10-bit SPR number.
    pub number: u16,
    /// Lowercase selector name. Empty for numeric no-op selectors.
    pub name: &'static str,
    /// Register length in the reference, zero for no-ops.
    pub bits: u8,
    /// Required privilege for `mfspr`, or `None` if unreadable.
    pub read: Option<Privilege>,
    /// Required privilege for `mtspr`, or `None` if unwritable.
    pub write: Option<Privilege>,
}

impl Spr {
    /// Look up an SPR definition by architectural 10-bit number.
    pub fn from_number(number: u16) -> Option<Self> {
        SPRS.binary_search_by_key(&number, |s| s.number)
            .ok()
            .map(|n| SPRS[n])
    }

    /// Match a selector name in the requested direction, e.g. "ctrl"
    /// selects 136 on read and 152 on write.
    pub fn select(name: &str, write: bool) -> Option<Self> {
        if name.is_empty() {
            return None;
        }
        sprs().find(|s| s.name.eq_ignore_ascii_case(name) && s.access(write).is_some())
    }

    /// Return the required privilege class for reading (`write = false`) or writing (`write = true`).
    pub const fn access(self, write: bool) -> Option<Privilege> {
        if write { self.write } else { self.read }
    }

    /// True if the reference supplies a mnemonic for this direction.
    pub fn has_alias(self, write: bool) -> bool {
        !self.name.is_empty()
            && self.access(write).is_some()
            && !(matches!(self.number, 752..=754 | 784..=798) && (!write || self.number == 785))
    }

    /// Assemble `mfspr`/`mtspr` for this SPR and GPR under `p`.
    #[cfg(feature = "asm")]
    pub fn assemble(
        self,
        p: Profile,
        ip: u64,
        write: bool,
        gpr: u8,
    ) -> Result<Instruction<'static>> {
        let reg = Reg(gpr.into());
        let n = Imm(self.number.into());
        let (code, args) = if write {
            (MTSPR, [n, reg])
        } else {
            (MFSPR, [reg, n])
        };
        Op::from_code(code).unwrap().assemble(p, ip, &args)
    }
}

/// All explicitly assigned numeric paths, in ascending order.
pub fn sprs() -> impl ExactSizeIterator<Item = Spr> {
    SPRS.iter().copied()
}

const N: Option<Privilege> = None;
const U: Option<Privilege> = Some(Privilege::Problem);
const P: Option<Privilege> = Some(Privilege::Supervisor);
const H: Option<Privilege> = Some(Privilege::Hypervisor);
const V: Option<Privilege> = Some(Privilege::Ultravisor);
const HV: Option<Privilege> = Some(Privilege::HypervisorOrUltravisor);
const fn s(
    number: u16,
    name: &'static str,
    bits: u8,
    read: Option<Privilege>,
    write: Option<Privilege>,
) -> Spr {
    Spr {
        number,
        name,
        bits,
        read,
        write,
    }
}

// Access aliases use the table's non-privileged "u" convention. For
// numbers with only privileged numeric access in one direction, keep
// the register name for selection but consult has_alias before printing.
const SPRS: &[Spr] = &[
    s(1, "xer", 64, U, U),
    s(3, "udscr", 64, U, U),
    s(8, "lr", 64, U, U),
    s(9, "ctr", 64, U, U),
    s(13, "uamr", 64, U, U),
    s(17, "dscr", 64, P, P),
    s(18, "dsisr", 32, P, P),
    s(19, "dar", 64, P, P),
    s(22, "dec", 64, P, P),
    s(26, "srr0", 64, P, P),
    s(27, "srr1", 64, P, P),
    s(28, "cfar", 64, P, P),
    s(29, "amr", 64, P, P),
    s(48, "pidr", 32, P, P),
    s(61, "iamr", 64, P, P),
    s(136, "ctrl", 32, U, N),
    s(152, "ctrl", 32, N, P),
    s(153, "fscr", 64, P, P),
    s(157, "uamor", 64, P, P),
    s(158, "", 0, N, P),
    s(159, "pspb", 32, P, P),
    s(176, "dpdes", 64, P, H),
    s(180, "dawr0", 64, HV, HV),
    s(181, "dawr1", 64, HV, HV),
    s(186, "rpr", 64, H, H),
    s(187, "ciabr", 64, HV, HV),
    s(188, "dawrx0", 32, HV, HV),
    s(189, "dawrx1", 32, HV, HV),
    s(190, "hfscr", 64, H, H),
    s(256, "vrsave", 32, U, U),
    s(259, "usprg3", 64, U, N),
    s(268, "tb", 64, U, N),
    s(269, "tbu", 32, U, N),
    s(272, "sprg0", 64, P, P),
    s(273, "sprg1", 64, P, P),
    s(274, "sprg2", 64, P, P),
    s(275, "sprg3", 64, P, P),
    s(284, "tbl", 32, N, H),
    s(285, "tbu", 32, N, H),
    s(286, "tbu40", 64, N, H),
    s(287, "pvr", 32, P, N),
    s(304, "hsprg0", 64, H, H),
    s(305, "hsprg1", 64, H, H),
    s(306, "hdsisr", 32, H, H),
    s(307, "hdar", 64, H, H),
    s(308, "spurr", 64, P, H),
    s(309, "purr", 64, P, H),
    s(310, "hdec", 64, H, H),
    s(313, "hrmor", 64, H, H),
    s(314, "hsrr0", 64, H, H),
    s(315, "hsrr1", 64, H, H),
    s(318, "lpcr", 64, H, H),
    s(319, "lpidr", 32, H, H),
    s(336, "hmer", 64, H, H),
    s(337, "hmeer", 64, H, H),
    s(338, "pcr", 64, H, H),
    s(339, "heir", 64, H, H),
    s(349, "amor", 64, H, H),
    s(446, "tir", 64, P, N),
    s(455, "uhdexcr", 32, U, N),
    s(464, "ptcr", 64, H, HV),
    s(468, "hashkeyr", 64, P, P),
    s(469, "hashpkeyr", 64, H, H),
    s(471, "hdexcr", 64, H, H),
    s(496, "usprg0", 64, V, V),
    s(497, "usprg1", 64, V, V),
    s(505, "urmor", 64, V, V),
    s(506, "usrr0", 64, V, V),
    s(507, "usrr1", 64, V, V),
    s(511, "smfctrl", 64, V, V),
    s(736, "usier2", 64, U, N),
    s(737, "usier3", 64, U, N),
    s(738, "ummcr3", 64, U, N),
    s(752, "sier2", 64, P, P),
    s(753, "sier3", 64, P, P),
    s(754, "mmcr3", 64, P, P),
    s(768, "usier", 64, U, N),
    s(769, "ummcr2", 64, U, U),
    s(770, "ummcra", 64, U, U),
    s(771, "upmc1", 32, U, U),
    s(772, "upmc2", 32, U, U),
    s(773, "upmc3", 32, U, U),
    s(774, "upmc4", 32, U, U),
    s(775, "upmc5", 32, U, U),
    s(776, "upmc6", 32, U, U),
    s(779, "ummcr0", 64, U, U),
    s(780, "usiar", 64, U, N),
    s(781, "usdar", 64, U, N),
    s(782, "ummcr1", 64, U, N),
    s(784, "sier", 64, P, P),
    s(785, "mmcr2", 64, P, P),
    s(786, "mmcra", 64, P, P),
    s(787, "pmc1", 32, P, P),
    s(788, "pmc2", 32, P, P),
    s(789, "pmc3", 32, P, P),
    s(790, "pmc4", 32, P, P),
    s(791, "pmc5", 32, P, P),
    s(792, "pmc6", 32, P, P),
    s(795, "mmcr0", 64, P, P),
    s(796, "siar", 64, P, P),
    s(797, "sdar", 64, P, P),
    s(798, "mmcr1", 64, P, P),
    s(800, "bescrs", 64, U, U),
    s(801, "bescrsu", 32, U, U),
    s(802, "bescrr", 64, U, U),
    s(803, "bescrru", 32, U, U),
    s(804, "ebbhr", 64, U, U),
    s(805, "ebbrr", 64, U, U),
    s(806, "bescr", 64, U, U),
    s(808, "", 0, U, U),
    s(809, "", 0, U, U),
    s(810, "", 0, U, U),
    s(811, "", 0, U, U),
    s(812, "udexcr", 32, U, N),
    s(815, "tar", 64, U, U),
    s(816, "asdr", 64, H, H),
    s(823, "psscr", 64, P, P),
    s(828, "dexcr", 64, P, P),
    s(848, "ic", 64, P, H),
    s(849, "vtb", 64, P, H),
    s(855, "hpsscr", 64, H, H),
    s(896, "ppr", 64, U, U),
    s(898, "ppr32", 32, U, U),
    s(1023, "pir", 32, P, N),
];
