//! Knights Corner selection by published name. The assembly ledger
//! (crates/disasm/tests/x86_assembly_ledger.rs) reaches every named form.
#![cfg(feature = "asm")]
use varcha_core::{Error, Operand, Operand::*};
use varcha_x86::*;

fn z(n: u8) -> Operand<'static> {
    Register::zmm(n).unwrap().operand()
}
fn k(n: u8) -> Operand<'static> {
    Register::opmask(n).unwrap().operand()
}

fn bytes(i: &varcha_core::Instruction<'_>) -> Vec<u8> {
    let mut out = [0; 15];
    let n = encode(i, 0, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn documented_swizzle_example() {
    let options = MvexOptions {
        mask: 3,
        transform: MvexTransform::Register(Swizzle::Cdab),
        eviction: false,
    };
    let args = [z(2), z(6), z(3)];
    let i = select_knc(KNIGHTS_CORNER, "VADDPS", &args, options).unwrap();
    assert_eq!(bytes(&i), [0x62, 0xf1, 0x48, 0x1b, 0x58, 0xd3]);
    let form = KncForm::named("vaddps").next().unwrap();
    assert_eq!(i, form.build(KNIGHTS_CORNER, &args, options).unwrap());
}

#[test]
fn operands_choose_direction_and_register_class() {
    let p = KNIGHTS_CORNER;
    let none = MvexOptions::default();
    let mem = Mem(Register::RBX.memory(0, 512));
    let load = select_knc(p, "vmovaps", &[z(1), mem], none).unwrap();
    let store = select_knc(p, "vmovaps", &[mem, z(1)], none).unwrap();
    assert_ne!(load.code, store.code);
    assert_eq!(knc_form(&store).unwrap().opcode(), 0x29);
    // KMOV between masks and to or from a GPR are separate forms.
    let codes: Vec<u32> = [
        [k(1), k(2)],
        [k(1), Register::EDX.operand()],
        [Register::ECX.operand(), k(2)],
    ]
    .iter()
    .map(|args| select_knc(p, "kmov", args, none).unwrap().code)
    .collect();
    assert_eq!(codes.len(), 3);
    assert!(codes[0] != codes[1] && codes[1] != codes[2] && codes[0] != codes[2]);
}

#[test]
fn mask_branches_take_the_short_form() {
    let i = select_knc(
        KNIGHTS_CORNER,
        "jkzd",
        &[k(1), Target(0x40)],
        MvexOptions::default(),
    )
    .unwrap();
    assert_eq!(knc_form(&i).unwrap().opcode_map(), 0);
    // The short form needs no final address at selection time.
    assert!(
        select_knc(
            KNIGHTS_CORNER,
            "jkzd",
            &[k(1), Target(1 << 40)],
            MvexOptions::default()
        )
        .is_ok()
    );
}

#[test]
fn refusals_are_explicit() {
    let p = KNIGHTS_CORNER;
    let none = MvexOptions::default();
    assert_eq!(
        select_knc(p, "undoc", &[z(1), z(2)], none),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select_knc(p, "vaddpd_x", &[z(1), z(2), z(3)], none),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select_knc(p, "vaddps", &[z(1), z(2)], none),
        Err(Error::Operand)
    );
    // A writemask is out of range, and the modern profile has no KNC forms.
    let bad = MvexOptions { mask: 8, ..none };
    assert!(select_knc(p, "vaddps", &[z(1), z(2), z(3)], bad).is_err());
    assert!(select_knc(DEFAULT, "vaddps", &[z(1), z(2), z(3)], none).is_err());
}
