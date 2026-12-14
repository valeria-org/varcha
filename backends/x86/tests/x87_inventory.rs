//! Independent, optional comparison. LLVM assembles the input list, then both
//! Intel and AT&T renderings of the decoded records must assemble identically.
#![cfg(all(feature = "encode", feature = "format"))]
mod llvm;
use llvm::assemble;
use varcha_core::Syntax;
use varcha_x86::{DEFAULT, decode_fields, encode, format};

fn inputs() -> Vec<String> {
    let mut cases = Vec::new();
    for op in [
        "wait",
        "fnstsw ax",
        "fninit",
        "fnclex",
        "fnop",
        "fcompp",
        "fucompp",
        "fchs",
        "fabs",
        "ftst",
        "fxam",
        "fld1",
        "fldl2t",
        "fldl2e",
        "fldpi",
        "fldlg2",
        "fldln2",
        "fldz",
        "f2xm1",
        "fyl2x",
        "fptan",
        "fpatan",
        "fxtract",
        "fprem1",
        "fdecstp",
        "fincstp",
        "fprem",
        "fyl2xp1",
        "fsqrt",
        "fsincos",
        "frndint",
        "fscale",
        "fsin",
        "fcos",
    ] {
        cases.push(op.into());
    }
    for st in 0..8 {
        for op in [
            "fld", "fst", "fstp", "fxch", "ffree", "ffreep", "fcom", "fcomp", "fucom", "fucomp",
        ] {
            cases.push(format!("{op} st({st})"));
        }
        for op in ["fadd", "fmul", "fsub", "fsubr", "fdiv", "fdivr"] {
            cases.push(format!("{op} st(0), st({st})"));
            if st != 0 {
                cases.push(format!("{op} st({st}), st(0)"));
            }
            cases.push(format!("{op}p st({st}), st(0)"));
        }
        for op in [
            "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
            "fcomi", "fcomip", "fucomi", "fucomip",
        ] {
            cases.push(format!("{op} st(0), st({st})"));
        }
    }
    for addr in [
        "rax",
        "r13",
        "r12+r9*4-128",
        "rip+4",
        "r28+r29*4+32",
        "edx+esi*8+128",
    ] {
        for op in ["fldenv", "fnstenv", "fnsave", "frstor"] {
            cases.push(format!("{op} [{addr}]"));
        }
        for op in ["fldcw", "fnstcw", "fnstsw"] {
            cases.push(format!("{op} word ptr [{addr}]"));
        }
        for op in [
            "fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr", "fld", "fst", "fstp",
        ] {
            for size in ["dword", "qword"] {
                cases.push(format!("{op} {size} ptr [{addr}]"));
            }
        }
        for op in [
            "fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr", "fild",
            "fist", "fistp", "fisttp",
        ] {
            for size in ["word", "dword"] {
                cases.push(format!("{op} {size} ptr [{addr}]"));
            }
        }
        for op in ["fild", "fistp", "fisttp"] {
            cases.push(format!("{op} qword ptr [{addr}]"));
        }
        for op in ["fld", "fstp", "fbld", "fbstp"] {
            cases.push(format!("{op} tbyte ptr [{addr}]"));
        }
    }
    cases
}
#[test]
#[ignore = "Requires LLVM MC with x86 APX addressing support"]
fn llvm_x87_inventory() {
    let lines = inputs();
    assert_eq!(lines.len(), 708);
    let expected = assemble(&lines, Syntax::Intel);
    for syntax in [Syntax::Intel, Syntax::Gas] {
        let mut printed = Vec::new();
        for (src, b) in lines.iter().zip(&expected) {
            let (i, _) =
                decode_fields(DEFAULT, b, 0, true).unwrap_or_else(|e| panic!("{src}: {e:?}"));
            assert_eq!(i.bytes, b, "{src}");
            let mut out = [0; 15];
            let n = encode(&i, 0, &mut out).unwrap();
            assert_eq!(&out[..n], b, "{src}");
            #[cfg(feature = "asm")]
            if syntax == Syntax::Intel {
                use varcha_x86::{Mnemonic, Modifiers, select};
                let name = Mnemonic::named(src.split_ascii_whitespace().next().unwrap()).unwrap();
                let selected = select(DEFAULT, name, i.operands(), Modifiers::NONE)
                    .unwrap_or_else(|e| panic!("select {src}: {e:?}"));
                assert_eq!(selected.effects, i.effects);
                let n = encode(&selected, 0, &mut out).unwrap();
                assert_eq!(&out[..n], b, "selector {src}");
            }
            let mut text = String::new();
            format(&i, syntax, &mut text).unwrap();
            printed.push(text);
        }
        let reassembled = assemble(&printed, syntax);
        for (n, result) in reassembled.iter().enumerate() {
            assert_eq!(
                result, &expected[n],
                "{} printed as {}",
                lines[n], printed[n]
            );
        }
        println!(
            "{} x87 and WAIT cases matched LLVM MC for {syntax:?}",
            lines.len()
        );
    }
}
