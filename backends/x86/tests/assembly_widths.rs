//! Static cases from iced InstructionInfos64 and Intel XED 65b44ab.
//! Check the spelling independently of a toolchain's preferred encoding.
#![cfg(feature = "format")]

use varcha_core::{
    Instruction, Operand, Profile,
    Syntax::{self, *},
    printing::{Options, Printer, Role},
};
use varcha_x86::{DEFAULT, Register, decode_fields, render};

fn decoded(mode: u32, bytes: &[u8]) -> Instruction<'_> {
    let i = decode_fields(Profile { mode, ..DEFAULT }, bytes, 0, true)
        .unwrap()
        .0;
    assert_eq!(i.bytes, bytes);
    assert!(i.available);
    i
}

fn listing(i: &Instruction<'_>, syntax: Syntax, no_aliases: bool) -> (String, Vec<(u8, String)>) {
    let mut text = String::new();
    let mut tokens = Vec::new();
    let options = Options {
        syntax,
        no_aliases,
        ..Options::default()
    };
    render(
        i,
        &mut Printer::new(&mut text, options, None, Some(&mut |t| tokens.push(t))),
    )
    .unwrap();
    let names = tokens
        .into_iter()
        .filter(|t| t.role == Role::Register)
        .map(|t| {
            (
                t.operand.unwrap(),
                text[t.offset..t.offset + t.len].to_string(),
            )
        })
        .collect();
    (text, names)
}

#[test]
fn wig_gprs_keep_their_slot_on_alias_and_edit() {
    for (bytes, slot, name) in [
        (&[0x62, 0xf1, 0xcd, 8, 0xc4, 0xd3, 0xa5][..], 2, "vpinsrw"),
        (&[0x62, 0xf1, 0xfd, 8, 0xc5, 0xd3, 0xa5], 0, "vpextrw"),
        (&[0x62, 0xf3, 0xfd, 8, 0x14, 0xd3, 0xa5], 0, "vpextrb"),
        (&[0x62, 0xf3, 0xfd, 8, 0x15, 0xd3, 0xa5], 0, "vpextrw"),
        (&[0x62, 0xf3, 0xfd, 8, 0x17, 0xd3, 0xa5], 0, "vextractps"),
        (&[0x62, 0xf3, 0xcd, 8, 0x20, 0xd3, 0xa5], 2, "vpinsrb"),
        (&[0x62, 0xf5, 0xfd, 8, 0x6e, 0xd3], 1, "vmovw"),
        (&[0x62, 0xf5, 0xfd, 8, 0x7e, 0xd3], 0, "vmovw"),
    ] {
        let i = decoded(64, bytes);
        assert_eq!(i.mnemonic, name);
        let (wide, narrow) = if bytes[4] == 0xc5 {
            ("rdx", "edx")
        } else {
            ("rbx", "ebx")
        };
        let Operand::Reg(id) = i.operands[slot] else {
            panic!()
        };
        assert_eq!(Register::from_id(id).unwrap().bits(), 64);
        for syntax in [Default, Intel, Gas, Nasm, Masm, Fast] {
            for exact in [false, true] {
                let (text, names) = listing(&i, syntax, exact);
                assert_eq!(text.starts_with("db "), syntax == Masm && exact, "{text}");
                let reg = if exact || syntax == Fast {
                    wide
                } else {
                    narrow
                };
                let prefix = if syntax == Gas { "%" } else { "" };
                assert!(
                    names.contains(&(slot as u8, format!("{prefix}{reg}"))),
                    "{text}"
                );
            }
        }
        let mut edit = i;
        edit.operands[slot] = Operand::Reg(Register::gpr(12, 64).unwrap().id());
        for syntax in [Masm, Intel] {
            let (text, names) = listing(&edit, syntax, false);
            assert!(
                text.starts_with(name) && names.contains(&(slot as u8, "r12d".to_owned())),
                "{text}"
            );
        }
        assert!(listing(&edit, Masm, true).0.starts_with("{unsupported} "));
        #[cfg(feature = "encode")]
        {
            use varcha_x86::{encode, from_code};
            let mut out = [0; 15];
            assert_eq!(encode(&i, 0, &mut out), Ok(bytes.len()));
            assert_eq!(&out[..bytes.len()], bytes);
            let fresh =
                from_code(edit.profile, edit.code, edit.modifiers, edit.operands()).unwrap();
            assert_eq!(listing(&fresh, Masm, false), listing(&edit, Masm, false));
            let n = encode(&fresh, 0, &mut out).unwrap();
            assert_ne!(out[2] & 0x80, 0);
            let changed = decoded(64, &out[..n]);
            assert_eq!(
                (changed.code, changed.operands()),
                (i.code, edit.operands())
            );
            assert!(listing(&changed, Masm, true).0.starts_with("db "));
        }
    }
}

#[test]
fn selectors_wait_controls_and_real_qwords() {
    for (mode, raw, expected, literal) in [
        (32, &[0x63, 0xce][..], "arpl si, cx", "arpl esi, ecx"),
        (
            32,
            &[0x63, 0x18],
            "arpl word ptr [eax], bx",
            "arpl word ptr [eax], ebx",
        ),
        (
            16,
            &[0x66, 0x63, 0x18],
            "arpl word ptr [bx + si], bx",
            "arpl word ptr [bx + si], ebx",
        ),
        (
            64,
            &[0x66, 0x48, 0x0f, 0xae, 0xf5],
            "tpause ebp",
            "tpause rbp",
        ),
        (
            64,
            &[0xf2, 0x48, 0x0f, 0xae, 0xf5],
            "umwait ebp",
            "umwait rbp",
        ),
        (
            64,
            &[0x48, 0x0f, 0x50, 0xcd],
            "movmskps ecx, xmm5",
            "movmskps rcx, xmm5",
        ),
        (
            64,
            &[0x48, 0x0f, 0xd7, 0xcd],
            "pmovmskb ecx, mm5",
            "pmovmskb rcx, mm5",
        ),
        (
            64,
            &[0x66, 0x48, 0x0f, 0x7e, 0xcd],
            "movq rbp, xmm1",
            "movq rbp, xmm1",
        ),
        (
            64,
            &[0x48, 0x63, 0xca],
            "movsxd rcx, edx",
            "movsxd rcx, edx",
        ),
        (
            64,
            &[0x62, 0xf5, 0xce, 8, 0x7b, 0xd3],
            "vcvtusi2sh xmm2, xmm6, rbx",
            "vcvtusi2sh xmm2, xmm6, rbx",
        ),
    ] {
        let i = decoded(mode, raw);
        assert_eq!(listing(&i, Default, false).0, expected);
        assert_eq!(listing(&i, Intel, true).0, literal);
    }
}
