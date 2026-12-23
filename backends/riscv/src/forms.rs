//! Stable RISC-V instruction form identifiers and metadata.
//!
//! Form discriminants are append-only and locked by `FORMS.psv`. Never reuse
//! or renumber an existing variant.

use crate::ext;
use varcha_core::{Flow, Profile};

/// Extension requirement for a decoded or assembled RISC-V instruction form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ExtReq {
    I = 0,
    M = 1,
    A = 2,
    F = 3,
    D = 4,
    Q = 5,
    Zicsr = 6,
    Zifencei = 7,
    Zca = 8,
    Zcf = 9,
    Zcd = 10,
    Zcb = 11,
    ZcbM = 12,
    ZcbZbb = 13,
    Zba = 14,
    Zbb = 15,
    ZbbOrZbkb = 16,
    Zbc = 17,
    ZbcOrZbkc = 18,
    Zbs = 19,
    Zicond = 20,
    Zawrs = 21,
    Zfh = 22,
    ZfhZfa = 23,
    ZfaF = 24,
    ZfaD = 25,
    ZfaQ = 26,
    Zbkb = 27,
    Zbkx = 28,
    Zknd = 29,
    Zkne = 30,
    ZkndOrZkne = 31,
    Zknh = 32,
    Zksed = 33,
    Zksh = 34,
}

const _: () = assert!(ExtReq::Zksh as usize == 34);

const ALL_EXT_REQS: [ExtReq; 35] = [
    ExtReq::I,
    ExtReq::M,
    ExtReq::A,
    ExtReq::F,
    ExtReq::D,
    ExtReq::Q,
    ExtReq::Zicsr,
    ExtReq::Zifencei,
    ExtReq::Zca,
    ExtReq::Zcf,
    ExtReq::Zcd,
    ExtReq::Zcb,
    ExtReq::ZcbM,
    ExtReq::ZcbZbb,
    ExtReq::Zba,
    ExtReq::Zbb,
    ExtReq::ZbbOrZbkb,
    ExtReq::Zbc,
    ExtReq::ZbcOrZbkc,
    ExtReq::Zbs,
    ExtReq::Zicond,
    ExtReq::Zawrs,
    ExtReq::Zfh,
    ExtReq::ZfhZfa,
    ExtReq::ZfaF,
    ExtReq::ZfaD,
    ExtReq::ZfaQ,
    ExtReq::Zbkb,
    ExtReq::Zbkx,
    ExtReq::Zknd,
    ExtReq::Zkne,
    ExtReq::ZkndOrZkne,
    ExtReq::Zknh,
    ExtReq::Zksed,
    ExtReq::Zksh,
];

/// Pack all 35 `ExtReq::satisfied(profile)` flags into bits `0..35` of a `u64`.
#[inline]
pub(crate) const fn satisfied_ext_mask(profile: &Profile) -> u64 {
    let mut mask = 0u64;
    let mut i = 0usize;
    while i < ALL_EXT_REQS.len() {
        let req = ALL_EXT_REQS[i];
        if req.satisfied(profile) {
            mask |= 1u64 << (req as u32);
        }
        i += 1;
    }
    mask
}

/// Dynamic flow tag stored in the high byte of `FORM_INFO` for `jal`.
pub(crate) const FLOW_TAG_JAL: u16 = 8;
/// Dynamic flow tag stored in the high byte of `FORM_INFO` for `jalr`.
pub(crate) const FLOW_TAG_JALR: u16 = 9;
/// Dynamic flow tag stored in the high byte of `FORM_INFO` for `c.jr`.
pub(crate) const FLOW_TAG_CJR: u16 = 10;

const _: () = {
    assert!(Flow::Next as u8 == 0);
    assert!(Flow::Branch as u8 == 1);
    assert!(Flow::Conditional as u8 == 2);
    assert!(Flow::Call as u8 == 3);
    assert!(Flow::Return as u8 == 4);
    assert!(Flow::Indirect as u8 == 5);
    assert!(Flow::Trap as u8 == 6);
    assert!(Flow::Stop as u8 == 7);
};

const fn form_flow_tag(form: Form) -> u16 {
    match form {
        Form::Jal => FLOW_TAG_JAL,
        Form::Jalr => FLOW_TAG_JALR,
        Form::CJr => FLOW_TAG_CJR,
        _ => form.flow(0) as u16,
    }
}

impl ExtReq {
    #[inline]
    pub(crate) const fn satisfied(self, profile: &Profile) -> bool {
        let e = profile.extensions;
        match self {
            Self::I => true,
            Self::M => e & ext::M != 0,
            Self::A => e & ext::A != 0,
            Self::F => e & ext::F != 0,
            Self::D => e & ext::D != 0,
            Self::Q => e & ext::Q != 0,
            Self::Zicsr => e & ext::ZICSR != 0,
            Self::Zifencei => e & ext::ZIFENCEI != 0,
            Self::Zca => e & (ext::C | ext::ZCA) != 0,
            Self::Zcf => {
                profile.mode == 32 && (e & ext::ZCF != 0 || (e & ext::C != 0 && e & ext::F != 0))
            }
            Self::Zcd => e & ext::ZCD != 0 || (e & ext::C != 0 && e & ext::D != 0),
            Self::Zcb => e & ext::ZCB != 0,
            Self::ZcbM => e & ext::ZCB != 0 && e & ext::M != 0,
            Self::ZcbZbb => e & ext::ZCB != 0 && e & ext::ZBB != 0,
            Self::Zba => e & ext::ZBA != 0,
            Self::Zbb => e & ext::ZBB != 0,
            Self::ZbbOrZbkb => e & (ext::ZBB | ext::ZBKB) != 0,
            Self::Zbc => e & ext::ZBC != 0,
            Self::ZbcOrZbkc => e & (ext::ZBC | ext::ZBKC) != 0,
            Self::Zbs => e & ext::ZBS != 0,
            Self::Zicond => e & ext::ZICOND != 0,
            Self::Zawrs => e & ext::ZAWRS != 0,
            Self::Zfh => e & ext::ZFH != 0,
            Self::ZfhZfa => e & ext::ZFA != 0 && e & ext::ZFH != 0,
            Self::ZfaF => e & ext::ZFA != 0 && e & ext::F != 0,
            Self::ZfaD => e & ext::ZFA != 0 && e & ext::D != 0,
            Self::ZfaQ => e & ext::ZFA != 0 && e & ext::Q != 0,
            Self::Zbkb => e & ext::ZBKB != 0,
            Self::Zbkx => e & ext::ZBKX != 0,
            Self::Zknd => e & ext::ZKND != 0,
            Self::Zkne => e & ext::ZKNE != 0,
            Self::ZkndOrZkne => e & (ext::ZKND | ext::ZKNE) != 0,
            Self::Zknh => e & ext::ZKNH != 0,
            Self::Zksed => e & ext::ZKSED != 0,
            Self::Zksh => e & ext::ZKSH != 0,
        }
    }
}

/// Bitmask indicating which modes (`32` and/or `64`) support a form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModeReq {
    Any,
    Rv32,
    Rv64,
}

impl ModeReq {
    #[inline]
    pub(crate) const fn allows(self, mode: u32) -> bool {
        match self {
            Self::Any => mode == 32 || mode == 64,
            Self::Rv32 => mode == 32,
            Self::Rv64 => mode == 64,
        }
    }
}

macro_rules! define_forms {
    ( $( $variant:ident = $id:expr => $name:literal, $ext:ident, $mode:ident, $len:expr; )* ) => {
        /// Stable architectural instruction form ID for RISC-V.
        ///
        /// Stored in [`varcha_core::Instruction::code`] as `form as u32`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u16)]
        pub enum Form {
            $(
                #[doc = concat!("`", $name, "` form.")]
                $variant = $id,
            )*
        }

        impl Form {
            /// Convert a raw [`varcha_core::Instruction::code`] back into a [`Form`].
            pub const fn from_code(code: u32) -> Option<Self> {
                match code {
                    $( $id => Some(Self::$variant), )*
                    _ => None,
                }
            }

            /// Canonical mnemonic for this instruction form.
            #[inline]
            pub const fn mnemonic(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )*
                }
            }

            /// Encoded byte length of this form (`2` or `4`).
            #[inline]
            pub const fn len(self) -> usize {
                match self {
                    $( Self::$variant => $len, )*
                }
            }

            /// Always `false` because every RISC-V instruction is 2 or 4 bytes long.
            #[inline]
            pub const fn is_empty(self) -> bool {
                false
            }

            /// True when this form is a 16-bit compressed instruction.
            #[inline]
            pub const fn is_compressed(self) -> bool {
                self.len() == 2
            }

            #[inline]
            pub(crate) const fn ext_req(self) -> ExtReq {
                match self {
                    $( Self::$variant => ExtReq::$ext, )*
                }
            }

            #[inline]
            pub(crate) const fn mode_req(self) -> ModeReq {
                match self {
                    $( Self::$variant => ModeReq::$mode, )*
                }
            }

            /// Whether this form is available on `profile`.
            #[inline]
            pub const fn available_on(self, profile: Profile) -> bool {
                self.available_on_ref(&profile)
            }

            #[inline]
            pub(crate) const fn available_on_ref(self, profile: &Profile) -> bool {
                self.mode_req().allows(profile.mode) && self.ext_req().satisfied(profile)
            }
        }

        /// All defined RISC-V forms in ID order (used by identity lock tests).
        pub const ALL_FORMS: &[Form] = &[
            $( Form::$variant, )*
        ];

        /// Packed metadata indexed by `form as usize` (`1..=407`; slot `0` unused).
        /// Low byte holds `ExtReq as u8` (`0..35`); high byte holds fixed `Flow`
        /// (`0..=7`) or dynamic tag (`8 = Jal`, `9 = Jalr`, `10 = CJr`).
        pub(crate) const FORM_INFO: [u16; 408] = {
            let mut table = [0u16; 408];
            $(
                table[$id] = (ExtReq::$ext as u16) | (form_flow_tag(Form::$variant) << 8);
            )*
            table
        };

        /// Pack `(form, flow_tag, ext_req)` into a positive `u32` (`bit 31 == 0`, `!= 0`).
        #[inline(always)]
        pub(crate) const fn entry_of(form: Form) -> u32 {
            let info = FORM_INFO[form as usize];
            (form as u32) | (((info >> 8) as u32) << 16) | (((info & 63) as u32) << 24)
        }
    };
}

define_forms! {
    // --- RV32I / RV64I Base Integer (1..=53) ---
    Lui = 1 => "lui", I, Any, 4;
    Auipc = 2 => "auipc", I, Any, 4;
    Jal = 3 => "jal", I, Any, 4;
    Jalr = 4 => "jalr", I, Any, 4;
    Beq = 5 => "beq", I, Any, 4;
    Bne = 6 => "bne", I, Any, 4;
    Blt = 7 => "blt", I, Any, 4;
    Bge = 8 => "bge", I, Any, 4;
    Bltu = 9 => "bltu", I, Any, 4;
    Bgeu = 10 => "bgeu", I, Any, 4;
    Lb = 11 => "lb", I, Any, 4;
    Lh = 12 => "lh", I, Any, 4;
    Lw = 13 => "lw", I, Any, 4;
    Lbu = 14 => "lbu", I, Any, 4;
    Lhu = 15 => "lhu", I, Any, 4;
    Lwu = 16 => "lwu", I, Rv64, 4;
    Ld = 17 => "ld", I, Rv64, 4;
    Sb = 18 => "sb", I, Any, 4;
    Sh = 19 => "sh", I, Any, 4;
    Sw = 20 => "sw", I, Any, 4;
    Sd = 21 => "sd", I, Rv64, 4;
    Addi = 22 => "addi", I, Any, 4;
    Slti = 23 => "slti", I, Any, 4;
    Sltiu = 24 => "sltiu", I, Any, 4;
    Xori = 25 => "xori", I, Any, 4;
    Ori = 26 => "ori", I, Any, 4;
    Andi = 27 => "andi", I, Any, 4;
    Slli = 28 => "slli", I, Any, 4;
    Srli = 29 => "srli", I, Any, 4;
    Srai = 30 => "srai", I, Any, 4;
    Add = 31 => "add", I, Any, 4;
    Sub = 32 => "sub", I, Any, 4;
    Sll = 33 => "sll", I, Any, 4;
    Slt = 34 => "slt", I, Any, 4;
    Sltu = 35 => "sltu", I, Any, 4;
    Xor = 36 => "xor", I, Any, 4;
    Srl = 37 => "srl", I, Any, 4;
    Sra = 38 => "sra", I, Any, 4;
    Or = 39 => "or", I, Any, 4;
    And = 40 => "and", I, Any, 4;
    Fence = 41 => "fence", I, Any, 4;
    FenceTso = 42 => "fence.tso", I, Any, 4;
    Ecall = 43 => "ecall", I, Any, 4;
    Ebreak = 44 => "ebreak", I, Any, 4;
    Addiw = 45 => "addiw", I, Rv64, 4;
    Slliw = 46 => "slliw", I, Rv64, 4;
    Srliw = 47 => "srliw", I, Rv64, 4;
    Sraiw = 48 => "sraiw", I, Rv64, 4;
    Addw = 49 => "addw", I, Rv64, 4;
    Subw = 50 => "subw", I, Rv64, 4;
    Sllw = 51 => "sllw", I, Rv64, 4;
    Srlw = 52 => "srlw", I, Rv64, 4;
    Sraw = 53 => "sraw", I, Rv64, 4;

    // --- Zifencei (54) ---
    FenceI = 54 => "fence.i", Zifencei, Any, 4;

    // --- Zicsr (55..=60) ---
    Csrrw = 55 => "csrrw", Zicsr, Any, 4;
    Csrrs = 56 => "csrrs", Zicsr, Any, 4;
    Csrrc = 57 => "csrrc", Zicsr, Any, 4;
    Csrrwi = 58 => "csrrwi", Zicsr, Any, 4;
    Csrrsi = 59 => "csrrsi", Zicsr, Any, 4;
    Csrrci = 60 => "csrrci", Zicsr, Any, 4;

    // --- Privileged (61..=69) ---
    Uret = 61 => "uret", I, Any, 4;
    Sret = 62 => "sret", I, Any, 4;
    Mret = 63 => "mret", I, Any, 4;
    Dret = 64 => "dret", I, Any, 4;
    Wfi = 65 => "wfi", I, Any, 4;
    SfenceVma = 66 => "sfence.vma", I, Any, 4;
    SinvalVma = 67 => "sinval.vma", I, Any, 4;
    SfenceWInval = 68 => "sfence.w.inval", I, Any, 4;
    SfenceInvalIr = 69 => "sfence.inval.ir", I, Any, 4;

    // --- M (70..=82) ---
    Mul = 70 => "mul", M, Any, 4;
    Mulh = 71 => "mulh", M, Any, 4;
    Mulhsu = 72 => "mulhsu", M, Any, 4;
    Mulhu = 73 => "mulhu", M, Any, 4;
    Div = 74 => "div", M, Any, 4;
    Divu = 75 => "divu", M, Any, 4;
    Rem = 76 => "rem", M, Any, 4;
    Remu = 77 => "remu", M, Any, 4;
    Mulw = 78 => "mulw", M, Rv64, 4;
    Divw = 79 => "divw", M, Rv64, 4;
    Divuw = 80 => "divuw", M, Rv64, 4;
    Remw = 81 => "remw", M, Rv64, 4;
    Remuw = 82 => "remuw", M, Rv64, 4;

    // --- A (83..=104) ---
    LrW = 83 => "lr.w", A, Any, 4;
    ScW = 84 => "sc.w", A, Any, 4;
    AmoswapW = 85 => "amoswap.w", A, Any, 4;
    AmoaddW = 86 => "amoadd.w", A, Any, 4;
    AmoxorW = 87 => "amoxor.w", A, Any, 4;
    AmoandW = 88 => "amoand.w", A, Any, 4;
    AmoorW = 89 => "amoor.w", A, Any, 4;
    AmominW = 90 => "amomin.w", A, Any, 4;
    AmomaxW = 91 => "amomax.w", A, Any, 4;
    AmominuW = 92 => "amominu.w", A, Any, 4;
    AmomaxuW = 93 => "amomaxu.w", A, Any, 4;
    LrD = 94 => "lr.d", A, Rv64, 4;
    ScD = 95 => "sc.d", A, Rv64, 4;
    AmoswapD = 96 => "amoswap.d", A, Rv64, 4;
    AmoaddD = 97 => "amoadd.d", A, Rv64, 4;
    AmoxorD = 98 => "amoxor.d", A, Rv64, 4;
    AmoandD = 99 => "amoand.d", A, Rv64, 4;
    AmoorD = 100 => "amoor.d", A, Rv64, 4;
    AmominD = 101 => "amomin.d", A, Rv64, 4;
    AmomaxD = 102 => "amomax.d", A, Rv64, 4;
    AmominuD = 103 => "amominu.d", A, Rv64, 4;
    AmomaxuD = 104 => "amomaxu.d", A, Rv64, 4;

    // --- F (105..=134) ---
    Flw = 105 => "flw", F, Any, 4;
    Fsw = 106 => "fsw", F, Any, 4;
    FmaddS = 107 => "fmadd.s", F, Any, 4;
    FmsubS = 108 => "fmsub.s", F, Any, 4;
    FnmsubS = 109 => "fnmsub.s", F, Any, 4;
    FnmaddS = 110 => "fnmadd.s", F, Any, 4;
    FaddS = 111 => "fadd.s", F, Any, 4;
    FsubS = 112 => "fsub.s", F, Any, 4;
    FmulS = 113 => "fmul.s", F, Any, 4;
    FdivS = 114 => "fdiv.s", F, Any, 4;
    FsqrtS = 115 => "fsqrt.s", F, Any, 4;
    FsgnjS = 116 => "fsgnj.s", F, Any, 4;
    FsgnjnS = 117 => "fsgnjn.s", F, Any, 4;
    FsgnjxS = 118 => "fsgnjx.s", F, Any, 4;
    FminS = 119 => "fmin.s", F, Any, 4;
    FmaxS = 120 => "fmax.s", F, Any, 4;
    FcvtWS = 121 => "fcvt.w.s", F, Any, 4;
    FcvtWuS = 122 => "fcvt.wu.s", F, Any, 4;
    FmvXW = 123 => "fmv.x.w", F, Any, 4;
    FeqS = 124 => "feq.s", F, Any, 4;
    FltS = 125 => "flt.s", F, Any, 4;
    FleS = 126 => "fle.s", F, Any, 4;
    FclassS = 127 => "fclass.s", F, Any, 4;
    FcvtSW = 128 => "fcvt.s.w", F, Any, 4;
    FcvtSWu = 129 => "fcvt.s.wu", F, Any, 4;
    FmvWX = 130 => "fmv.w.x", F, Any, 4;
    FcvtLS = 131 => "fcvt.l.s", F, Rv64, 4;
    FcvtLuS = 132 => "fcvt.lu.s", F, Rv64, 4;
    FcvtSL = 133 => "fcvt.s.l", F, Rv64, 4;
    FcvtSLu = 134 => "fcvt.s.lu", F, Rv64, 4;

    // --- D (135..=166) ---
    Fld = 135 => "fld", D, Any, 4;
    Fsd = 136 => "fsd", D, Any, 4;
    FmaddD = 137 => "fmadd.d", D, Any, 4;
    FmsubD = 138 => "fmsub.d", D, Any, 4;
    FnmsubD = 139 => "fnmsub.d", D, Any, 4;
    FnmaddD = 140 => "fnmadd.d", D, Any, 4;
    FaddD = 141 => "fadd.d", D, Any, 4;
    FsubD = 142 => "fsub.d", D, Any, 4;
    FmulD = 143 => "fmul.d", D, Any, 4;
    FdivD = 144 => "fdiv.d", D, Any, 4;
    FsqrtD = 145 => "fsqrt.d", D, Any, 4;
    FsgnjD = 146 => "fsgnj.d", D, Any, 4;
    FsgnjnD = 147 => "fsgnjn.d", D, Any, 4;
    FsgnjxD = 148 => "fsgnjx.d", D, Any, 4;
    FminD = 149 => "fmin.d", D, Any, 4;
    FmaxD = 150 => "fmax.d", D, Any, 4;
    FcvtSD = 151 => "fcvt.s.d", D, Any, 4;
    FcvtDS = 152 => "fcvt.d.s", D, Any, 4;
    FeqD = 153 => "feq.d", D, Any, 4;
    FltD = 154 => "flt.d", D, Any, 4;
    FleD = 155 => "fle.d", D, Any, 4;
    FclassD = 156 => "fclass.d", D, Any, 4;
    FcvtWD = 157 => "fcvt.w.d", D, Any, 4;
    FcvtWuD = 158 => "fcvt.wu.d", D, Any, 4;
    FcvtDW = 159 => "fcvt.d.w", D, Any, 4;
    FcvtDWu = 160 => "fcvt.d.wu", D, Any, 4;
    FcvtLD = 161 => "fcvt.l.d", D, Rv64, 4;
    FcvtLuD = 162 => "fcvt.lu.d", D, Rv64, 4;
    FmvXD = 163 => "fmv.x.d", D, Rv64, 4;
    FcvtDL = 164 => "fcvt.d.l", D, Rv64, 4;
    FcvtDLu = 165 => "fcvt.d.lu", D, Rv64, 4;
    FmvDX = 166 => "fmv.d.x", D, Rv64, 4;

    // --- Q (167..=198) ---
    Flq = 167 => "flq", Q, Any, 4;
    Fsq = 168 => "fsq", Q, Any, 4;
    FmaddQ = 169 => "fmadd.q", Q, Any, 4;
    FmsubQ = 170 => "fmsub.q", Q, Any, 4;
    FnmsubQ = 171 => "fnmsub.q", Q, Any, 4;
    FnmaddQ = 172 => "fnmadd.q", Q, Any, 4;
    FaddQ = 173 => "fadd.q", Q, Any, 4;
    FsubQ = 174 => "fsub.q", Q, Any, 4;
    FmulQ = 175 => "fmul.q", Q, Any, 4;
    FdivQ = 176 => "fdiv.q", Q, Any, 4;
    FsqrtQ = 177 => "fsqrt.q", Q, Any, 4;
    FsgnjQ = 178 => "fsgnj.q", Q, Any, 4;
    FsgnjnQ = 179 => "fsgnjn.q", Q, Any, 4;
    FsgnjxQ = 180 => "fsgnjx.q", Q, Any, 4;
    FminQ = 181 => "fmin.q", Q, Any, 4;
    FmaxQ = 182 => "fmax.q", Q, Any, 4;
    FcvtSQ = 183 => "fcvt.s.q", Q, Any, 4;
    FcvtQS = 184 => "fcvt.q.s", Q, Any, 4;
    FcvtDQ = 185 => "fcvt.d.q", Q, Any, 4;
    FcvtQD = 186 => "fcvt.q.d", Q, Any, 4;
    FeqQ = 187 => "feq.q", Q, Any, 4;
    FltQ = 188 => "flt.q", Q, Any, 4;
    FleQ = 189 => "fle.q", Q, Any, 4;
    FclassQ = 190 => "fclass.q", Q, Any, 4;
    FcvtWQ = 191 => "fcvt.w.q", Q, Any, 4;
    FcvtWuQ = 192 => "fcvt.wu.q", Q, Any, 4;
    FcvtQW = 193 => "fcvt.q.w", Q, Any, 4;
    FcvtQWu = 194 => "fcvt.q.wu", Q, Any, 4;
    FcvtLQ = 195 => "fcvt.l.q", Q, Rv64, 4;
    FcvtLuQ = 196 => "fcvt.lu.q", Q, Rv64, 4;
    FcvtQL = 197 => "fcvt.q.l", Q, Rv64, 4;
    FcvtQLu = 198 => "fcvt.q.lu", Q, Rv64, 4;

    // --- Zfh (199..=234) ---
    Flh = 199 => "flh", Zfh, Any, 4;
    Fsh = 200 => "fsh", Zfh, Any, 4;
    FmaddH = 201 => "fmadd.h", Zfh, Any, 4;
    FmsubH = 202 => "fmsub.h", Zfh, Any, 4;
    FnmsubH = 203 => "fnmsub.h", Zfh, Any, 4;
    FnmaddH = 204 => "fnmadd.h", Zfh, Any, 4;
    FaddH = 205 => "fadd.h", Zfh, Any, 4;
    FsubH = 206 => "fsub.h", Zfh, Any, 4;
    FmulH = 207 => "fmul.h", Zfh, Any, 4;
    FdivH = 208 => "fdiv.h", Zfh, Any, 4;
    FsqrtH = 209 => "fsqrt.h", Zfh, Any, 4;
    FsgnjH = 210 => "fsgnj.h", Zfh, Any, 4;
    FsgnjnH = 211 => "fsgnjn.h", Zfh, Any, 4;
    FsgnjxH = 212 => "fsgnjx.h", Zfh, Any, 4;
    FminH = 213 => "fmin.h", Zfh, Any, 4;
    FmaxH = 214 => "fmax.h", Zfh, Any, 4;
    FcvtSH = 215 => "fcvt.s.h", Zfh, Any, 4;
    FcvtHS = 216 => "fcvt.h.s", Zfh, Any, 4;
    FcvtDH = 217 => "fcvt.d.h", Zfh, Any, 4;
    FcvtHD = 218 => "fcvt.h.d", Zfh, Any, 4;
    FcvtQH = 219 => "fcvt.q.h", Zfh, Any, 4;
    FcvtHQ = 220 => "fcvt.h.q", Zfh, Any, 4;
    FeqH = 221 => "feq.h", Zfh, Any, 4;
    FltH = 222 => "flt.h", Zfh, Any, 4;
    FleH = 223 => "fle.h", Zfh, Any, 4;
    FclassH = 224 => "fclass.h", Zfh, Any, 4;
    FcvtWH = 225 => "fcvt.w.h", Zfh, Any, 4;
    FcvtWuH = 226 => "fcvt.wu.h", Zfh, Any, 4;
    FmvXH = 227 => "fmv.x.h", Zfh, Any, 4;
    FcvtHW = 228 => "fcvt.h.w", Zfh, Any, 4;
    FcvtHWu = 229 => "fcvt.h.wu", Zfh, Any, 4;
    FmvHX = 230 => "fmv.h.x", Zfh, Any, 4;
    FcvtLH = 231 => "fcvt.l.h", Zfh, Rv64, 4;
    FcvtLuH = 232 => "fcvt.lu.h", Zfh, Rv64, 4;
    FcvtHL = 233 => "fcvt.h.l", Zfh, Rv64, 4;
    FcvtHLu = 234 => "fcvt.h.lu", Zfh, Rv64, 4;

    // --- Zfa (235..=267) ---
    FliS = 235 => "fli.s", ZfaF, Any, 4;
    FliD = 236 => "fli.d", ZfaD, Any, 4;
    FliQ = 237 => "fli.q", ZfaQ, Any, 4;
    FliH = 238 => "fli.h", ZfhZfa, Any, 4;
    FminmS = 239 => "fminm.s", ZfaF, Any, 4;
    FminmD = 240 => "fminm.d", ZfaD, Any, 4;
    FminmQ = 241 => "fminm.q", ZfaQ, Any, 4;
    FminmH = 242 => "fminm.h", ZfhZfa, Any, 4;
    FmaxmS = 243 => "fmaxm.s", ZfaF, Any, 4;
    FmaxmD = 244 => "fmaxm.d", ZfaD, Any, 4;
    FmaxmQ = 245 => "fmaxm.q", ZfaQ, Any, 4;
    FmaxmH = 246 => "fmaxm.h", ZfhZfa, Any, 4;
    FroundS = 247 => "fround.s", ZfaF, Any, 4;
    FroundD = 248 => "fround.d", ZfaD, Any, 4;
    FroundQ = 249 => "fround.q", ZfaQ, Any, 4;
    FroundH = 250 => "fround.h", ZfhZfa, Any, 4;
    FroundnxS = 251 => "froundnx.s", ZfaF, Any, 4;
    FroundnxD = 252 => "froundnx.d", ZfaD, Any, 4;
    FroundnxQ = 253 => "froundnx.q", ZfaQ, Any, 4;
    FroundnxH = 254 => "froundnx.h", ZfhZfa, Any, 4;
    FcvtmodWD = 255 => "fcvtmod.w.d", ZfaD, Any, 4;
    FmvhXD = 256 => "fmvh.x.d", ZfaD, Rv32, 4;
    FmvpDX = 257 => "fmvp.d.x", ZfaD, Rv32, 4;
    FmvhXQ = 258 => "fmvh.x.q", ZfaQ, Rv64, 4;
    FmvpQX = 259 => "fmvp.q.x", ZfaQ, Rv64, 4;
    FleqS = 260 => "fleq.s", ZfaF, Any, 4;
    FleqD = 261 => "fleq.d", ZfaD, Any, 4;
    FleqQ = 262 => "fleq.q", ZfaQ, Any, 4;
    FleqH = 263 => "fleq.h", ZfhZfa, Any, 4;
    FltqS = 264 => "fltq.s", ZfaF, Any, 4;
    FltqD = 265 => "fltq.d", ZfaD, Any, 4;
    FltqQ = 266 => "fltq.q", ZfaQ, Any, 4;
    FltqH = 267 => "fltq.h", ZfhZfa, Any, 4;

    // --- C / Zca / Zcf / Zcd (268..=309) ---
    CAddi4spn = 268 => "c.addi4spn", Zca, Any, 2;
    CFld = 269 => "c.fld", Zcd, Any, 2;
    CLw = 270 => "c.lw", Zca, Any, 2;
    CFlw = 271 => "c.flw", Zcf, Rv32, 2;
    CLd = 272 => "c.ld", Zca, Rv64, 2;
    CFsd = 273 => "c.fsd", Zcd, Any, 2;
    CSw = 274 => "c.sw", Zca, Any, 2;
    CFsw = 275 => "c.fsw", Zcf, Rv32, 2;
    CSd = 276 => "c.sd", Zca, Rv64, 2;
    CNop = 277 => "c.nop", Zca, Any, 2;
    CAddi = 278 => "c.addi", Zca, Any, 2;
    CJal = 279 => "c.jal", Zca, Rv32, 2;
    CAddiw = 280 => "c.addiw", Zca, Rv64, 2;
    CLi = 281 => "c.li", Zca, Any, 2;
    CAddi16sp = 282 => "c.addi16sp", Zca, Any, 2;
    CLui = 283 => "c.lui", Zca, Any, 2;
    CSrli = 284 => "c.srli", Zca, Any, 2;
    CSrai = 285 => "c.srai", Zca, Any, 2;
    CAndi = 286 => "c.andi", Zca, Any, 2;
    CSub = 287 => "c.sub", Zca, Any, 2;
    CXor = 288 => "c.xor", Zca, Any, 2;
    COr = 289 => "c.or", Zca, Any, 2;
    CAnd = 290 => "c.and", Zca, Any, 2;
    CSubw = 291 => "c.subw", Zca, Rv64, 2;
    CAddw = 292 => "c.addw", Zca, Rv64, 2;
    CJ = 293 => "c.j", Zca, Any, 2;
    CBeqz = 294 => "c.beqz", Zca, Any, 2;
    CBnez = 295 => "c.bnez", Zca, Any, 2;
    CSlli = 296 => "c.slli", Zca, Any, 2;
    CFldsp = 297 => "c.fldsp", Zcd, Any, 2;
    CLwsp = 298 => "c.lwsp", Zca, Any, 2;
    CFlwsp = 299 => "c.flwsp", Zcf, Rv32, 2;
    CLdsp = 300 => "c.ldsp", Zca, Rv64, 2;
    CJr = 301 => "c.jr", Zca, Any, 2;
    CMv = 302 => "c.mv", Zca, Any, 2;
    CEbreak = 303 => "c.ebreak", Zca, Any, 2;
    CJalr = 304 => "c.jalr", Zca, Any, 2;
    CAdd = 305 => "c.add", Zca, Any, 2;
    CFsdsp = 306 => "c.fsdsp", Zcd, Any, 2;
    CSwsp = 307 => "c.swsp", Zca, Any, 2;
    CFswsp = 308 => "c.fswsp", Zcf, Rv32, 2;
    CSdsp = 309 => "c.sdsp", Zca, Rv64, 2;

    // --- Zcb (310..=321) ---
    CLbu = 310 => "c.lbu", Zcb, Any, 2;
    CLhu = 311 => "c.lhu", Zcb, Any, 2;
    CLh = 312 => "c.lh", Zcb, Any, 2;
    CSb = 313 => "c.sb", Zcb, Any, 2;
    CSh = 314 => "c.sh", Zcb, Any, 2;
    CZextB = 315 => "c.zext.b", Zcb, Any, 2;
    CSextB = 316 => "c.sext.b", ZcbZbb, Any, 2;
    CZextH = 317 => "c.zext.h", ZcbZbb, Any, 2;
    CSextH = 318 => "c.sext.h", ZcbZbb, Any, 2;
    CZextW = 319 => "c.zext.w", Zcb, Rv64, 2;
    CNot = 320 => "c.not", Zcb, Any, 2;
    CMul = 321 => "c.mul", ZcbM, Any, 2;

    // --- Zba (322..=329) ---
    AddUw = 322 => "add.uw", Zba, Rv64, 4;
    Sh1add = 323 => "sh1add", Zba, Any, 4;
    Sh1addUw = 324 => "sh1add.uw", Zba, Rv64, 4;
    Sh2add = 325 => "sh2add", Zba, Any, 4;
    Sh2addUw = 326 => "sh2add.uw", Zba, Rv64, 4;
    Sh3add = 327 => "sh3add", Zba, Any, 4;
    Sh3addUw = 328 => "sh3add.uw", Zba, Rv64, 4;
    SlliUw = 329 => "slli.uw", Zba, Rv64, 4;

    // --- Zbb / shared Zbkb (330..=355) ---
    Andn = 330 => "andn", ZbbOrZbkb, Any, 4;
    Orn = 331 => "orn", ZbbOrZbkb, Any, 4;
    Xnor = 332 => "xnor", ZbbOrZbkb, Any, 4;
    Clz = 333 => "clz", Zbb, Any, 4;
    Clzw = 334 => "clzw", Zbb, Rv64, 4;
    Ctz = 335 => "ctz", Zbb, Any, 4;
    Ctzw = 336 => "ctzw", Zbb, Rv64, 4;
    Cpop = 337 => "cpop", Zbb, Any, 4;
    Cpopw = 338 => "cpopw", Zbb, Rv64, 4;
    Max = 339 => "max", Zbb, Any, 4;
    Maxu = 340 => "maxu", Zbb, Any, 4;
    Min = 341 => "min", Zbb, Any, 4;
    Minu = 342 => "minu", Zbb, Any, 4;
    SextB = 343 => "sext.b", Zbb, Any, 4;
    SextH = 344 => "sext.h", Zbb, Any, 4;
    ZextH32 = 345 => "zext.h", ZbbOrZbkb, Rv32, 4;
    ZextH64 = 346 => "zext.h", ZbbOrZbkb, Rv64, 4;
    Rol = 347 => "rol", ZbbOrZbkb, Any, 4;
    Rolw = 348 => "rolw", ZbbOrZbkb, Rv64, 4;
    Ror = 349 => "ror", ZbbOrZbkb, Any, 4;
    Rori = 350 => "rori", ZbbOrZbkb, Any, 4;
    Roriw = 351 => "roriw", ZbbOrZbkb, Rv64, 4;
    Rorw = 352 => "rorw", ZbbOrZbkb, Rv64, 4;
    OrcB = 353 => "orc.b", Zbb, Any, 4;
    Rev8_32 = 354 => "rev8", ZbbOrZbkb, Rv32, 4;
    Rev8_64 = 355 => "rev8", ZbbOrZbkb, Rv64, 4;

    // --- Zbc / shared Zbkc (356..=358) ---
    Clmul = 356 => "clmul", ZbcOrZbkc, Any, 4;
    Clmulh = 357 => "clmulh", ZbcOrZbkc, Any, 4;
    Clmulr = 358 => "clmulr", Zbc, Any, 4;

    // --- Zbs (359..=366) ---
    Bclr = 359 => "bclr", Zbs, Any, 4;
    Bclri = 360 => "bclri", Zbs, Any, 4;
    Bext = 361 => "bext", Zbs, Any, 4;
    Bexti = 362 => "bexti", Zbs, Any, 4;
    Binv = 363 => "binv", Zbs, Any, 4;
    Binvi = 364 => "binvi", Zbs, Any, 4;
    Bset = 365 => "bset", Zbs, Any, 4;
    Bseti = 366 => "bseti", Zbs, Any, 4;

    // --- Zicond (367..=368) ---
    CzeroEqz = 367 => "czero.eqz", Zicond, Any, 4;
    CzeroNez = 368 => "czero.nez", Zicond, Any, 4;

    // --- Zawrs (369..=370) ---
    WrsNto = 369 => "wrs.nto", Zawrs, Any, 4;
    WrsSto = 370 => "wrs.sto", Zawrs, Any, 4;

    // --- Zbkb (371..=376) ---
    Pack = 371 => "pack", Zbkb, Any, 4;
    Packh = 372 => "packh", Zbkb, Any, 4;
    Packw = 373 => "packw", Zbkb, Rv64, 4;
    Brev8 = 374 => "brev8", Zbkb, Any, 4;
    Zip = 375 => "zip", Zbkb, Rv32, 4;
    Unzip = 376 => "unzip", Zbkb, Rv32, 4;

    // --- Zbkx (377..=378) ---
    Xperm4 = 377 => "xperm4", Zbkx, Any, 4;
    Xperm8 = 378 => "xperm8", Zbkx, Any, 4;

    // --- Zknd / Zkne (379..=389) ---
    Aes32dsi = 379 => "aes32dsi", Zknd, Rv32, 4;
    Aes32dsmi = 380 => "aes32dsmi", Zknd, Rv32, 4;
    Aes64ds = 381 => "aes64ds", Zknd, Rv64, 4;
    Aes64dsm = 382 => "aes64dsm", Zknd, Rv64, 4;
    Aes64im = 383 => "aes64im", Zknd, Rv64, 4;
    Aes64ks1i = 384 => "aes64ks1i", ZkndOrZkne, Rv64, 4;
    Aes64ks2 = 385 => "aes64ks2", ZkndOrZkne, Rv64, 4;
    Aes32esi = 386 => "aes32esi", Zkne, Rv32, 4;
    Aes32esmi = 387 => "aes32esmi", Zkne, Rv32, 4;
    Aes64es = 388 => "aes64es", Zkne, Rv64, 4;
    Aes64esm = 389 => "aes64esm", Zkne, Rv64, 4;

    // --- Zknh (390..=403) ---
    Sha256sig0 = 390 => "sha256sig0", Zknh, Any, 4;
    Sha256sig1 = 391 => "sha256sig1", Zknh, Any, 4;
    Sha256sum0 = 392 => "sha256sum0", Zknh, Any, 4;
    Sha256sum1 = 393 => "sha256sum1", Zknh, Any, 4;
    Sha512sig0 = 394 => "sha512sig0", Zknh, Rv64, 4;
    Sha512sig0h = 395 => "sha512sig0h", Zknh, Rv32, 4;
    Sha512sig0l = 396 => "sha512sig0l", Zknh, Rv32, 4;
    Sha512sig1 = 397 => "sha512sig1", Zknh, Rv64, 4;
    Sha512sig1h = 398 => "sha512sig1h", Zknh, Rv32, 4;
    Sha512sig1l = 399 => "sha512sig1l", Zknh, Rv32, 4;
    Sha512sum0 = 400 => "sha512sum0", Zknh, Rv64, 4;
    Sha512sum0r = 401 => "sha512sum0r", Zknh, Rv32, 4;
    Sha512sum1 = 402 => "sha512sum1", Zknh, Rv64, 4;
    Sha512sum1r = 403 => "sha512sum1r", Zknh, Rv32, 4;

    // --- Zksed (404..=405) ---
    Sm4ed = 404 => "sm4ed", Zksed, Any, 4;
    Sm4ks = 405 => "sm4ks", Zksed, Any, 4;

    // --- Zksh (406..=407) ---
    Sm3p0 = 406 => "sm3p0", Zksh, Any, 4;
    Sm3p1 = 407 => "sm3p1", Zksh, Any, 4;
}

impl Form {
    /// Structural control flow derived from the form and its raw instruction word.
    #[inline]
    pub(crate) const fn flow(self, word: u32) -> Flow {
        match self {
            Self::Jal => {
                if ((word >> 7) & 0x1f) == 0 {
                    Flow::Branch
                } else {
                    Flow::Call
                }
            }
            Self::Jalr => {
                let rd = (word >> 7) & 0x1f;
                let rs1 = (word >> 15) & 0x1f;
                let imm = word >> 20;
                if rd == 0 && rs1 == 1 && imm == 0 {
                    Flow::Return
                } else if rd != 0 {
                    Flow::Call
                } else {
                    Flow::Indirect
                }
            }
            Self::CJr => {
                let rs1 = (word >> 7) & 0x1f;
                if rs1 == 1 {
                    Flow::Return
                } else {
                    Flow::Indirect
                }
            }
            Self::CJalr | Self::CJal => Flow::Call,
            Self::CJ => Flow::Branch,
            Self::Beq
            | Self::Bne
            | Self::Blt
            | Self::Bge
            | Self::Bltu
            | Self::Bgeu
            | Self::CBeqz
            | Self::CBnez => Flow::Conditional,
            Self::Ecall | Self::Ebreak | Self::CEbreak => Flow::Trap,
            Self::Uret | Self::Sret | Self::Mret | Self::Dret => Flow::Return,
            _ => Flow::Next,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use varcha_core::Target;

    #[test]
    fn form_info_and_sat_mask_match_ref() {
        let ext_sets: [u64; 24] = [
            0,
            ext::C,
            ext::ZCA,
            ext::ZCF,
            ext::ZCD,
            ext::ZCB,
            ext::M,
            ext::ZCB | ext::M,
            ext::ZBB,
            ext::ZCB | ext::ZBB,
            ext::ZBKB,
            ext::ZBC,
            ext::ZBKC,
            ext::A,
            ext::F,
            ext::C | ext::F,
            ext::D,
            ext::C | ext::D,
            ext::Q,
            ext::ZFA | ext::F | ext::D | ext::Q | ext::ZFH,
            ext::ZKND,
            ext::ZKNE,
            ext::GC,
            ext::MASK,
        ];
        let opts: [u64; 2] = [0, crate::opt::STRICT];
        let modes: [u32; 2] = [32, 64];
        let words: [u32; 6] = [
            0x0000_006f, // jal x0, ...
            0x0000_00ef, // jal ra, ...
            0x0000_8067, // jalr x0, ra, 0 (ret)
            0x0003_0067, // jalr x0, t1, 0 (jr)
            0x0003_00ef, // jalr ra, t1, 0 (call)
            0x8082,      // c.jr ra (ret)
        ];

        for &mode in &modes {
            for &extensions in &ext_sets {
                for &options in &opts {
                    let profile = Profile::new(Target::Riscv, mode)
                        .with_extensions(extensions)
                        .with_options(options);
                    let sat_mask = satisfied_ext_mask(&profile);
                    for &form in ALL_FORMS {
                        let info = FORM_INFO[form as usize];
                        let req = (info & 63) as u32;
                        assert_eq!(
                            ((sat_mask >> req) & 1) != 0,
                            form.ext_req().satisfied(&profile),
                            "ext_req mismatch: form={form:?} mode={mode} ext={extensions:#x}"
                        );
                        if form.mode_req().allows(mode) {
                            assert_eq!(
                                ((sat_mask >> req) & 1) != 0,
                                form.available_on_ref(&profile),
                                "avail mismatch: form={form:?} mode={mode} ext={extensions:#x}"
                            );
                        }
                        let ftag = info >> 8;
                        if ftag < 8 {
                            for &w in &words {
                                assert_eq!(
                                    ftag as u8,
                                    form.flow(w) as u8,
                                    "flow mismatch: form={form:?} w={w:#x}"
                                );
                            }
                        } else {
                            assert!(
                                matches!(
                                    (ftag, form),
                                    (FLOW_TAG_JAL, Form::Jal)
                                        | (FLOW_TAG_JALR, Form::Jalr)
                                        | (FLOW_TAG_CJR, Form::CJr)
                                ),
                                "unexpected dynamic tag {ftag} for {form:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
