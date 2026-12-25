//! Explicit operand descriptors in the dialect's numeric opcode order.
use varcha_core::Flow;

/// Operand role descriptor for one encoded instruction field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Field is absent or unused in this form.
    Unused,
    /// Destination register written by the instruction.
    Destination,
    /// Source register read by the instruction.
    Register,
    /// Register both read and written by the instruction.
    InOut,
    /// Constant-pool index read by the instruction.
    Constant,
    /// Upvalue index read by the instruction.
    Upvalue,
    /// Upvalue index written by the instruction.
    SetUpvalue,
    /// Direct child prototype index.
    Prototype,
    /// Unsigned literal immediate or count.
    Literal,
    /// Signed integer immediate.
    Signed,
    /// Register-or-constant operand (`RK` encoding).
    Rk,
    /// Signed PC-relative word offset from the following word.
    Relative,
    /// Unsigned forward word offset from the following word.
    Forward,
    /// Unsigned backward word offset from the following word.
    Backward,
    /// Unsigned forward loop-skip word offset (`offset + 1` words).
    SkipLoop,
}

use Kind::{
    Backward, Constant as K, Destination as D, Forward, InOut as W, Literal as I, Prototype as P,
    Register as R, Relative as J, Rk as X, SetUpvalue as V, Signed as S, SkipLoop, Unused as N,
    Upvalue as U,
};

/// Instruction word field layout family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    /// Split `A`, `B`, `C` (and `k` flag in Lua 5.4) fields.
    Abc,
    /// Two-operand `A`, `Bx`/`D` layout.
    Wide,
    /// Single wide `Ax`/`sJ` operand layout.
    Ax,
}

/// Static descriptor for one opcode slot in a Lua or LuaJIT dialect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form {
    /// Canonical uppercase mnemonic.
    pub name: &'static str,
    /// Operand roles in encoded field order (`[A, B, C, k]`).
    pub fields: [Kind; 4],
    /// Word layout shape.
    pub shape: Shape,
    /// Default structural control-flow class.
    pub flow: Flow,
}

const fn quad(name: &'static str, a: Kind, b: Kind, c: Kind, k: Kind) -> Form {
    Form {
        name,
        fields: [a, b, c, k],
        shape: Shape::Abc,
        flow: Flow::Next,
    }
}
const fn abc(name: &'static str, a: Kind, b: Kind, c: Kind) -> Form {
    quad(name, a, b, c, N)
}
const fn wide(name: &'static str, a: Kind, d: Kind) -> Form {
    Form {
        shape: Shape::Wide,
        ..abc(name, a, d, N)
    }
}
const fn ax(name: &'static str, x: Kind) -> Form {
    Form {
        shape: Shape::Ax,
        ..abc(name, x, N, N)
    }
}
impl Form {
    const fn condition(self) -> Self {
        Form {
            flow: Flow::Conditional,
            ..self
        }
    }
    const fn branch(self) -> Self {
        Form {
            flow: Flow::Branch,
            ..self
        }
    }
    const fn call(self) -> Self {
        Form {
            flow: Flow::Call,
            ..self
        }
    }
    const fn ret(self) -> Self {
        Form {
            flow: Flow::Return,
            ..self
        }
    }
}

const MOVE: Form = abc("MOVE", D, R, N);
const LOADK: Form = wide("LOADK", D, K);
const LOADKX: Form = wide("LOADKX", D, N);
const LOADBOOL: Form = abc("LOADBOOL", D, I, I);
const LOADNIL: Form = abc("LOADNIL", D, I, N);
const GETUPVAL: Form = abc("GETUPVAL", D, U, N);
const SETUPVAL: Form = abc("SETUPVAL", R, V, N);
const GETTABUP: Form = abc("GETTABUP", D, U, X);
const GETTABLE: Form = abc("GETTABLE", D, R, X);
const SETTABUP: Form = abc("SETTABUP", V, X, X);
const SETTABLE: Form = abc("SETTABLE", R, X, X);
const NEWTABLE: Form = abc("NEWTABLE", D, I, I);
const SELF: Form = abc("SELF", D, R, X);
const UNM: Form = abc("UNM", D, R, N);
const NOT: Form = abc("NOT", D, R, N);
const LEN: Form = abc("LEN", D, R, N);
const CONCAT: Form = abc("CONCAT", D, R, R);
const JMP: Form = wide("JMP", I, J).branch();
const EQ: Form = abc("EQ", I, X, X).condition();
const LT: Form = abc("LT", I, X, X).condition();
const LE: Form = abc("LE", I, X, X).condition();
const TEST: Form = abc("TEST", R, N, I).condition();
const TESTSET: Form = abc("TESTSET", D, R, I).condition();
const CALL: Form = abc("CALL", W, I, I).call();
const TAILCALL: Form = abc("TAILCALL", R, I, I).ret();
const RETURN: Form = abc("RETURN", R, I, N).ret();
const FORLOOP: Form = wide("FORLOOP", W, J).condition();
const FORPREP: Form = wide("FORPREP", W, J).branch();
const TFORCALL: Form = abc("TFORCALL", R, N, I).call();
const TFORLOOP: Form = wide("TFORLOOP", W, J).condition();
const SETLIST: Form = abc("SETLIST", R, I, I);
const CLOSE: Form = abc("CLOSE", R, N, N);
const CLOSURE: Form = wide("CLOSURE", D, P);
const VARARG: Form = abc("VARARG", D, I, N);
const EXTRAARG: Form = ax("EXTRAARG", I);
const fn binary(n: &'static str) -> Form {
    abc(n, D, X, X)
}
const fn arith(n: &'static str) -> Form {
    abc(n, D, R, R).condition()
}
const fn arith_k(n: &'static str) -> Form {
    abc(n, D, R, K).condition()
}

#[rustfmt::skip]
const V51:[Form;38]=[
    MOVE,LOADK,LOADBOOL,abc("LOADNIL",D,D,N),GETUPVAL,wide("GETGLOBAL",D,K),GETTABLE,
    wide("SETGLOBAL",R,K),SETUPVAL,SETTABLE,NEWTABLE,SELF,
    binary("ADD"),binary("SUB"),binary("MUL"),binary("DIV"),binary("MOD"),binary("POW"),
    UNM,NOT,LEN,CONCAT,wide("JMP",N,J).branch(),EQ,LT,LE,TEST,TESTSET,
    CALL,TAILCALL,RETURN,FORLOOP,FORPREP,abc("TFORLOOP",R,N,I).condition(),
    SETLIST,CLOSE,CLOSURE,VARARG,
];
#[rustfmt::skip]
const V52:[Form;40]=[
    MOVE,LOADK,LOADKX,LOADBOOL,LOADNIL,GETUPVAL,GETTABUP,GETTABLE,SETTABUP,SETUPVAL,
    SETTABLE,NEWTABLE,SELF,binary("ADD"),binary("SUB"),binary("MUL"),binary("DIV"),
    binary("MOD"),binary("POW"),UNM,NOT,LEN,CONCAT,JMP,EQ,LT,LE,TEST,TESTSET,
    CALL,TAILCALL,RETURN,FORLOOP,FORPREP,TFORCALL,TFORLOOP,SETLIST,CLOSURE,VARARG,EXTRAARG,
];
#[rustfmt::skip]
const V53:[Form;47]=[
    MOVE,LOADK,LOADKX,LOADBOOL,LOADNIL,GETUPVAL,GETTABUP,GETTABLE,SETTABUP,SETUPVAL,
    SETTABLE,NEWTABLE,SELF,binary("ADD"),binary("SUB"),binary("MUL"),binary("MOD"),
    binary("POW"),binary("DIV"),binary("IDIV"),binary("BAND"),binary("BOR"),binary("BXOR"),
    binary("SHL"),binary("SHR"),UNM,abc("BNOT",D,R,N),NOT,LEN,CONCAT,JMP,EQ,LT,LE,TEST,TESTSET,
    CALL,TAILCALL,RETURN,FORLOOP,FORPREP,TFORCALL,TFORLOOP,SETLIST,CLOSURE,VARARG,EXTRAARG,
];
#[rustfmt::skip]
pub(crate) const V54:[Form;83]=[
    MOVE,wide("LOADI",D,S),wide("LOADF",D,S),LOADK,LOADKX,abc("LOADFALSE",D,N,N),
    abc("LFALSESKIP",D,N,N).branch(),abc("LOADTRUE",D,N,N),LOADNIL,GETUPVAL,SETUPVAL,
    abc("GETTABUP",D,U,K),abc("GETTABLE",D,R,R),abc("GETI",D,R,I),abc("GETFIELD",D,R,K),
    abc("SETTABUP",V,K,X),abc("SETTABLE",R,R,X),abc("SETI",R,I,X),abc("SETFIELD",R,K,X),
    quad("NEWTABLE",D,I,I,I),SELF,abc("ADDI",D,R,S).condition(),
    arith_k("ADDK"),arith_k("SUBK"),arith_k("MULK"),arith_k("MODK"),arith_k("POWK"),
    arith_k("DIVK"),arith_k("IDIVK"),arith_k("BANDK"),arith_k("BORK"),arith_k("BXORK"),
    abc("SHRI",D,R,S).condition(),abc("SHLI",D,R,S).condition(),
    arith("ADD"),arith("SUB"),arith("MUL"),arith("MOD"),arith("POW"),arith("DIV"),
    arith("IDIV"),arith("BAND"),arith("BOR"),arith("BXOR"),arith("SHL"),arith("SHR"),
    abc("MMBIN",R,R,I).call(),quad("MMBINI",R,S,I,I).call(),quad("MMBINK",R,K,I,I).call(),
    UNM,abc("BNOT",D,R,N),NOT,LEN,abc("CONCAT",W,I,N),CLOSE,abc("TBC",R,N,N),
    ax("JMP",J).branch(),quad("EQ",R,R,N,I).condition(),quad("LT",R,R,N,I).condition(),
    quad("LE",R,R,N,I).condition(),quad("EQK",R,K,N,I).condition(),
    quad("EQI",R,S,I,I).condition(),quad("LTI",R,S,I,I).condition(),
    quad("LEI",R,S,I,I).condition(),quad("GTI",R,S,I,I).condition(),quad("GEI",R,S,I,I).condition(),
    quad("TEST",R,N,N,I).condition(),quad("TESTSET",D,R,N,I).condition(),
    CALL,quad("TAILCALL",R,I,I,I).ret(),quad("RETURN",R,I,I,I).ret(),
    abc("RETURN0",N,N,N).ret(),abc("RETURN1",R,N,N).ret(),wide("FORLOOP",W,Backward).condition(),
    wide("FORPREP",W,SkipLoop).condition(),wide("TFORPREP",R,Forward).branch(),
    TFORCALL,wide("TFORLOOP",W,Backward).condition(),quad("SETLIST",R,I,I,I),
    CLOSURE,abc("VARARG",D,N,I),abc("VARARGPREP",I,N,N),EXTRAARG,
];

const fn jit_bin(n: &'static str) -> Form {
    abc(n, D, R, R)
}
const fn jit_num(n: &'static str) -> Form {
    abc(n, D, R, K)
}
const fn cmp(n: &'static str, right: Kind) -> Form {
    wide(n, R, right).condition()
}

#[rustfmt::skip]
const JIT:[Form;89]=[
    cmp("ISLT",R),cmp("ISGE",R),cmp("ISLE",R),cmp("ISGT",R),cmp("ISEQV",R),cmp("ISNEV",R),
    cmp("ISEQS",K),cmp("ISNES",K),cmp("ISEQN",K),cmp("ISNEN",K),cmp("ISEQP",I),cmp("ISNEP",I),
    wide("ISTC",D,R).condition(),wide("ISFC",D,R).condition(),wide("IST",N,R).condition(),
    wide("ISF",N,R).condition(),wide("ISTYPE",R,I),wide("ISNUM",R,I),
    wide("MOV",D,R),wide("NOT",D,R),wide("UNM",D,R),wide("LEN",D,R),
    jit_num("ADDVN"),jit_num("SUBVN"),jit_num("MULVN"),jit_num("DIVVN"),jit_num("MODVN"),
    jit_num("ADDNV"),jit_num("SUBNV"),jit_num("MULNV"),jit_num("DIVNV"),jit_num("MODNV"),
    jit_bin("ADDVV"),jit_bin("SUBVV"),jit_bin("MULVV"),jit_bin("DIVVV"),jit_bin("MODVV"),
    jit_bin("POW"),jit_bin("CAT"),wide("KSTR",D,K),wide("KCDATA",D,K),wide("KSHORT",D,S),
    wide("KNUM",D,K),wide("KPRI",D,I),wide("KNIL",D,D),wide("UGET",D,U),wide("USETV",V,R),
    wide("USETS",V,K),wide("USETN",V,K),wide("USETP",V,I),wide("UCLO",R,J).branch(),
    wide("FNEW",D,P),wide("TNEW",D,I),wide("TDUP",D,K),wide("GGET",D,K),wide("GSET",R,K),
    abc("TGETV",D,R,R),abc("TGETS",D,R,K),abc("TGETB",D,R,I),abc("TGETR",D,R,R),
    abc("TSETV",R,R,R),abc("TSETS",R,R,K),abc("TSETB",R,R,I),wide("TSETM",R,K),abc("TSETR",R,R,R),
    abc("CALLM",W,I,I).call(),CALL,wide("CALLMT",R,I).ret(),wide("CALLT",R,I).ret(),
    abc("ITERC",W,I,I).call(),abc("ITERN",W,I,I).call(),abc("VARG",D,I,I),
    wide("ISNEXT",R,J).condition(),wide("RETM",R,I).ret(),wide("RET",R,I).ret(),
    wide("RET0",R,I).ret(),wide("RET1",R,I).ret(),wide("FORI",W,J).condition(),
    wide("JFORI",W,J).condition(),wide("FORL",W,J).condition(),wide("IFORL",W,J).condition(),
    wide("JFORL",W,I).condition(),wide("ITERL",W,J).condition(),wide("IITERL",W,J).condition(),
    wide("JITERL",W,I).condition(),wide("LOOP",R,J),wide("ILOOP",R,J),wide("JLOOP",R,I),
    wide("JMP",R,J).branch(),
];
#[rustfmt::skip]
const BITOPS:[Form;7]=[
    wide("BNOT",D,R),jit_bin("BAND"),jit_bin("BOR"),jit_bin("BXOR"),jit_bin("BSHL"),
    jit_bin("BSHR"),jit_bin("BSAR"),
];
#[rustfmt::skip]
const PROLOGUE:[Form;8]=[
    wide("FUNCF",R,N),wide("IFUNCF",R,N),wide("JFUNCF",R,I),wide("FUNCV",R,N),
    wide("IFUNCV",R,N),wide("JFUNCV",R,I),wide("FUNCC",R,N),wide("FUNCCW",R,N),
];

pub fn lookup(mode: u32, code: u32) -> Option<&'static Form> {
    let n = code as usize;
    match mode {
        51 => V51.get(n),
        52 => V52.get(n),
        53 => V53.get(n),
        54 => V54.get(n),
        210 | 211 if n < 89 => JIT.get(n),
        210 => PROLOGUE.get(n - 89),
        211 if n < 96 => BITOPS.get(n - 89),
        211 => PROLOGUE.get(n - 96),
        _ => None,
    }
}

#[cfg(feature = "asm")]
pub(crate) const fn count(mode: u32) -> u8 {
    match mode {
        51 => V51.len() as u8,
        52 => V52.len() as u8,
        53 => V53.len() as u8,
        54 => V54.len() as u8,
        210 => (JIT.len() + PROLOGUE.len()) as u8,
        211 => (JIT.len() + BITOPS.len() + PROLOGUE.len()) as u8,
        _ => 0,
    }
}
