#![cfg(feature = "asm")]
use std::collections::{BTreeMap, BTreeSet};
use varcha_core::{Error, Instruction, Memory, Operand, Profile, Syntax, Target};
use varcha_x86::{Register as R, *};

#[allow(dead_code)]
#[path = "../examples/check_decoder/fixture.rs"]
mod fixture;
mod llvm;
#[path = "vector_select/reference.rs"]
mod reference;

#[test]
fn catalog_and_index() {
    let mut codes = BTreeSet::new();
    let mut names = BTreeMap::<_, Vec<_>>::new();
    let mut counts = [0; 5];
    for c in VectorCandidate::all() {
        assert!(codes.insert(c.code()), "{c:?}");
        assert_eq!(VectorCandidate::from_code(c.code()), Some(c));
        counts[c.prefix() as usize] += 1;
        names.entry(c.mnemonic()).or_default().push(c.code());
    }
    assert_eq!(counts, [0, 406, 877, 2256, 75]);
    assert_eq!((codes.len(), names.len()), (3614, 1344));
    assert_eq!(names.values().map(Vec::len).max(), Some(10));
    for f in VectorForm::all() {
        let c = VectorCandidate::from_code(f.code()).unwrap();
        assert_eq!((c.mnemonic(), c.bits()), (f.mnemonic(), f.bits()));
        assert!(codes.contains(&c.code()));
    }
    assert!(matches!(
        VectorIndex::build(&mut []),
        Err(Error::Scratch(3614))
    ));
    let mut storage = vec![0; codes.len()];
    let index = VectorIndex::build(&mut storage).unwrap();
    let mut table = VectorIndexStorage::empty();
    assert!(table.get().is_none());
    assert_eq!(VectorIndexStorage::CAPACITY, codes.len());
    let first = table.get_or_build().unwrap().named("vaddps").unwrap();
    assert_eq!(table.get_or_build().unwrap().named("VADDPS"), Ok(first));
    let owned = table.get().unwrap();
    for (name, mut ids) in names {
        ids.sort_unstable();
        let op = index.named(&name.to_ascii_uppercase()).unwrap();
        assert_eq!(owned.named(name), Ok(op));
        assert_eq!(op.name(), name);
        assert_eq!(
            op.candidates()
                .map(VectorCandidate::code)
                .collect::<Vec<_>>(),
            ids
        );
    }
    for text in [
        "VPSRLW",
        "VmOvD",
        "vucomiss",
        "vaddps",
        "paddb",
        "bsrinit",
        "vpermil2ps",
        "vprotd",
    ] {
        assert_eq!(
            index.named(text).unwrap(),
            VectorMnemonic::named(text).unwrap()
        );
    }
    for text in ["", "add", "vmov", "vmovap", "vaddps ", "🎵"] {
        assert_eq!(index.named(text), Err(Error::Unsupported));
        assert_eq!(owned.named(text), Err(Error::Unsupported));
    }
    for code in [0, u32::MAX, 0x90, 0x0f] {
        assert_eq!(VectorCandidate::from_code(code), None);
    }
}

#[test]
fn ambiguity_width_direction_and_rejections() {
    let mut storage = vec![0; 3614];
    let index = VectorIndex::build(&mut storage).unwrap();
    let emit = |name: &str, args: &[Operand<'_>], options| {
        select_vector(DEFAULT, index.named(name).unwrap(), args, options)
    };
    let auto = VectorOptions::default();
    let vex = VectorOptions {
        prefix: VectorPrefix::Vex,
        ..auto
    };
    let ev = VectorOptions {
        prefix: VectorPrefix::Evex,
        ..auto
    };
    let bcst = evex(0, false, true, None);
    assert_eq!(
        emit("vcvtpd2ps", &[x(2), mem(64, 0)], bcst),
        Err(Error::Context)
    );
    assert_eq!(
        emit(
            "vfpclassps",
            &[R::opmask(1).unwrap().operand(), mem(32, 0), Operand::Imm(0)],
            bcst
        ),
        Err(Error::Context)
    );
    let y_args = [y(2), y(3), y(4)];
    let k1 = R::opmask(1).unwrap().operand();
    assert!(emit("kmovw", &[k1, k1], evex(1, false, false, None)).is_err());
    assert!(emit("kandw", &[k1, k1, k1], ev).is_err());
    assert_eq!(
        emit("kandw", &[k1, k1, k1], VectorOptions { bits: 16, ..auto })
            .unwrap()
            .mnemonic,
        "kandw"
    );
    let with_override = emit(
        "maskmovdqu",
        &[x(2), x(3)],
        VectorOptions {
            address: ADDR_OVERRIDE | 0x6400,
            ..auto
        },
    )
    .unwrap();
    assert!(
        matches!(with_override.operands[0], Operand::Mem(m) if m.base==R::gpr(7,32).unwrap().id() && m.width==128)
    );
    assert_eq!(with_override.modifiers, ADDR_OVERRIDE | 0x6400);
    let _ = bytes(&with_override);
    for options in [
        VectorOptions { bits: 64, ..auto },
        VectorOptions { bits: 192, ..auto },
        VectorOptions { bits: 512, ..auto },
        VectorOptions {
            address: LOCK,
            ..auto
        },
        VectorOptions {
            address: ADDR_OVERRIDE,
            ..auto
        },
        VectorOptions {
            prefix: VectorPrefix::Legacy,
            ..auto
        },
        VectorOptions {
            prefix: VectorPrefix::Xop,
            ..auto
        },
        VectorOptions {
            prefix: VectorPrefix::Vex,
            ..evex(1, false, false, None)
        },
        evex(8, false, false, None),
        evex(0, true, false, None),
        evex(2, false, false, Some(Rounding::Down)),
        bcst,
    ] {
        assert_eq!(
            emit("vaddps", &y_args, options),
            Err(Error::Operand),
            "{options:?}"
        );
    }
    for args in [
        vec![x(2), y(3), y(4)],
        vec![mm(2), mm(3), mm(4)],
        vec![y(2), y(3), mem(128, 0)],
        vec![y(2), y(3)],
        vec![y(2), y(3), Operand::Reg(u16::MAX)],
        vec![y(2), y(3), y(4), Operand::Imm(1)],
        vec![y(2), y(3), Operand::None],
    ] {
        assert_eq!(emit("vaddps", &args, auto), Err(Error::Operand), "{args:?}");
    }
    assert_eq!(
        emit("vpslld", &[y(0), y(1), Operand::Imm(256)], auto),
        Err(Error::Range)
    );
    assert!(emit("vaddps", &[x(19), x(1), x(2)], vex).is_err());
    assert!(emit("addps", &[x(19), x(1)], auto).is_err());
    assert!(emit("vpcmov", &[x(2), x(3), x(4), x(5)], ev).is_err());
    assert!(emit("vmovss", &[x(0), x(1)], auto).is_err());
    assert!(emit("vmovss", &[x(0), x(1), mem(32, 0)], auto).is_err());
    assert!(emit("vmovaps", &[mem(256, 0), y(1)], evex(2, true, false, None)).is_err());

    // Masked and unmasked gathers have different operand contracts.
    let gather = Operand::Mem(Memory {
        base: R::RAX.id(),
        scale: 4,
        width: 32,
        index: R::zmm(2).unwrap().id(),
        ..Memory::default()
    });
    assert!(emit("vpgatherdd", &[z(3), gather], ev).is_err());
    assert!(emit("vpgatherdd", &[z(2), gather], evex(3, false, false, None)).is_err());
    assert!(emit("vpgatherdd", &[z(3), gather], evex(3, true, false, None)).is_err());
}

#[test]
fn profile_gates_and_late_addresses() {
    let add = VectorMnemonic::named("vaddps").unwrap();
    let auto = VectorOptions::default();
    let vex = VectorOptions {
        prefix: VectorPrefix::Vex,
        ..auto
    };
    let ev = VectorOptions {
        prefix: VectorPrefix::Evex,
        ..auto
    };
    let y_args = [y(2), y(3), y(4)];
    let avx = DEFAULT.with_extensions_hi(0).with_options(AVX);
    let avx512 = DEFAULT
        .with_extensions_hi(0)
        .with_options(AVX512F | AVX512VL);
    assert_eq!(select_vector(avx, add, &y_args, ev), Err(Error::Profile));
    assert_eq!(
        select_vector(avx, add, &[y(0), x(1), y(2)], auto),
        Err(Error::Operand)
    );
    assert_eq!(
        select_vector(avx512, add, &y_args, vex),
        Err(Error::Profile)
    );
    assert_eq!(
        bytes(&select_vector(avx512, add, &y_args, auto).unwrap()),
        fixture::hex("62f1642858d4")
    );
    assert_eq!(
        bytes(&select_vector(avx, add, &[y(2), y(3), mem(256, 2048)], auto).unwrap()),
        fixture::hex("c5e4589000080000")
    );
    assert_eq!(
        select_vector(
            DEFAULT.with_extensions_hi(0).with_options(AVX512F),
            add,
            &y_args,
            auto
        ),
        Err(Error::Profile)
    );
    assert!(
        select_vector(
            DEFAULT.with_extensions_hi(0).with_options(AVX512F),
            add,
            &[z(2), z(3), z(4)],
            auto
        )
        .is_ok()
    );
    assert_eq!(
        select_vector(Profile::new(Target::Arm, 64), add, &y_args, auto),
        Err(Error::Profile)
    );
    assert_eq!(
        select_vector(KNIGHTS_CORNER, add, &y_args, auto),
        Err(Error::Profile)
    );
    for mode in [16, 32] {
        let p = Profile { mode, ..DEFAULT };
        assert!(select_vector(p, add, &y_args, auto).is_ok());
        assert!(select_vector(p, add, &[x(8), x(2), x(3)], auto).is_err());
    }
    let bsr = VectorMnemonic::named("bsrinit").unwrap();
    assert_eq!(
        bytes(&select_vector(DEFAULT, bsr, &[], auto).unwrap()),
        fixture::hex("c4e2fb49c0")
    );
    assert!(select_vector(DEFAULT.with_extensions_hi(0), bsr, &[], auto).is_err());
    assert!(select_vector(DEFAULT, bsr, &[], ev).is_err());
    let promoted = Operand::Mem(Memory {
        base: R::gpr(24, 64).unwrap().id(),
        width: 256,
        scale: 1,
        ..Memory::default()
    });
    let egpr = [y(2), y(3), promoted];
    let p = select_vector(DEFAULT, add, &egpr, auto).unwrap();
    assert_eq!(bytes(&p)[0], 0x62);
    assert!(select_vector(avx512, add, &egpr, auto).is_err());

    let label = Operand::Mem(Memory {
        target: Some(1 << 44),
        width: 256,
        ..Memory::default()
    });
    let i = select_vector(DEFAULT, add, &[y(2), y(3), label], auto).unwrap();
    let mut buf = [0; 15];
    assert_eq!(encode(&i, 0, &mut buf), Err(Error::Range));
    let (n, _) = encode_fields(&i, 1 << 44, &mut buf).unwrap();
    let (fresh, _) = decode_fields(DEFAULT, &buf[..n], 1 << 44, true).unwrap();
    assert!(matches!(fresh.operands[2],Operand::Mem(m) if m.target==Some(1<<44)));
    let addr = Operand::Mem(Memory {
        base: R::gpr(0, 32).unwrap().id(),
        scale: 1,
        width: 256,
        ..Memory::default()
    });
    let i = select_vector(
        DEFAULT,
        add,
        &[y(2), y(3), addr],
        VectorOptions {
            address: 0x6400,
            ..auto
        },
    )
    .unwrap();
    assert_eq!(i.modifiers, 0x6400 | ADDR_OVERRIDE);
    assert_eq!(&bytes(&i)[..2], &[0x64, 0x67]);
}

fn bytes(i: &Instruction<'_>) -> Vec<u8> {
    let mut scratch = [0; 15];
    let (n, _) = encode_fields(i, 4096, &mut scratch).unwrap();
    scratch[..n].to_vec()
}

fn x(n: u8) -> Operand<'static> {
    R::xmm(n).unwrap().operand()
}
fn y(n: u8) -> Operand<'static> {
    R::ymm(n).unwrap().operand()
}
fn z(n: u8) -> Operand<'static> {
    R::zmm(n).unwrap().operand()
}
fn mm(n: u8) -> Operand<'static> {
    R::mm(n).unwrap().operand()
}
fn mem(width: u16, displacement: i64) -> Operand<'static> {
    Operand::Mem(Memory {
        base: R::RAX.id(),
        scale: 1,
        width,
        displacement,
        ..Memory::default()
    })
}
fn evex(mask: u8, zeroing: bool, broadcast: bool, rounding: Option<Rounding>) -> VectorOptions {
    VectorOptions {
        evex: EvexOptions {
            mask,
            zeroing,
            broadcast,
            rounding,
        },
        ..VectorOptions::default()
    }
}

struct Case(
    &'static str,
    Vec<Operand<'static>>,
    VectorOptions,
    &'static str,
);
impl Case {
    fn build(&self, index: &VectorIndex<'_>) -> Instruction<'static> {
        let name = self
            .0
            .trim_start_matches("{evex} ")
            .split_ascii_whitespace()
            .next()
            .unwrap();
        select_vector(DEFAULT, index.named(name).unwrap(), &self.1, self.2)
            .unwrap_or_else(|e| panic!("{} {e}", self.0))
    }
}

// Independent LLVM MC 21.1.0 examples. The explicit {evex} on the second
// memory spelling checks our shorter automatic choice independently of LLVM's policy.
fn cases() -> Vec<Case> {
    use Operand::Imm;
    let auto = VectorOptions::default();
    let ev = VectorOptions {
        prefix: VectorPrefix::Evex,
        ..auto
    };
    let vex = VectorOptions {
        prefix: VectorPrefix::Vex,
        ..auto
    };
    let bcst = evex(0, false, true, None);
    let k = |n| R::opmask(n).unwrap().operand();
    let d = R::gpr(19, 32).unwrap().operand();
    let q = R::gpr(19, 64).unwrap().operand();
    let m = |width| R::gpr(24, 64).unwrap().memory(0, width);
    vec![
        Case(
            "vaddps ymm2, ymm3, ymm4",
            vec![y(2), y(3), y(4)],
            auto,
            "c5e458d4",
        ),
        Case(
            "{evex} vaddps ymm2, ymm3, ymm4",
            vec![y(2), y(3), y(4)],
            ev,
            "62f1642858d4",
        ),
        Case(
            "vaddps ymm2, ymm3, ymmword ptr [rax+2048]",
            vec![y(2), y(3), mem(256, 2048)],
            vex,
            "c5e4589000080000",
        ),
        Case(
            "{evex} vaddps ymm2, ymm3, ymmword ptr [rax+2048]",
            vec![y(2), y(3), mem(256, 2048)],
            auto,
            "62f16428585040",
        ),
        Case("vmovaps xmm0, xmm8", vec![x(0), x(8)], auto, "c57829c0"),
        Case("vmovaps xmm8, xmm0", vec![x(8), x(0)], auto, "c57828c0"),
        Case(
            "vaddps zmm2{k3}{z}, zmm3, zmm4, {rn-sae}",
            vec![z(2), z(3), z(4)],
            evex(3, true, false, Some(Rounding::Nearest)),
            "62f1649b58d4",
        ),
        Case(
            "vaddps xmm19, xmm20, xmm21",
            vec![x(19), x(20), x(21)],
            auto,
            "62a15c0058dd",
        ),
        Case(
            "vaddps zmm2{k4}, zmm3, dword ptr [rax+16]{1to16}",
            vec![z(2), z(3), mem(32, 16)],
            evex(4, false, true, None),
            "62f1645c585004",
        ),
        Case(
            "vcvtpd2ps xmm2, qword ptr [rax]{1to2}",
            vec![x(2), mem(64, 0)],
            VectorOptions { bits: 128, ..bcst },
            "62f1fd185a10",
        ),
        Case(
            "vcvtpd2ps xmm2, qword ptr [rax]{1to4}",
            vec![x(2), mem(64, 0)],
            VectorOptions { bits: 256, ..bcst },
            "62f1fd385a10",
        ),
        Case(
            "vfpclassps k1, dword ptr [rax]{1to16}, 4",
            vec![R::opmask(1).unwrap().operand(), mem(32, 0), Imm(4)],
            VectorOptions { bits: 512, ..bcst },
            "62f37d58660804",
        ),
        Case(
            "vpgatherdd zmm4{k3}, dword ptr [rax+4*zmm2]",
            vec![
                z(4),
                Operand::Mem(Memory {
                    base: R::RAX.id(),
                    index: R::zmm(2).unwrap().id(),
                    width: 32,
                    scale: 4,
                    ..Memory::default()
                }),
            ],
            evex(3, false, false, None),
            "62f27d4b902490",
        ),
        Case("paddb mm2, mm3", vec![mm(2), mm(3)], auto, "0ffcd3"),
        Case("paddb xmm2, xmm3", vec![x(2), x(3)], auto, "660ffcd3"),
        Case(
            "vpslld ymm2, ymm3, 5",
            vec![y(2), y(3), Imm(5)],
            auto,
            "c5ed72f305",
        ),
        Case(
            "vpslld ymm2, ymm3, xmm4",
            vec![y(2), y(3), x(4)],
            auto,
            "c5e5f2d4",
        ),
        Case(
            "vpcmov xmm2, xmm3, xmm4, xmm5",
            vec![x(2), x(3), x(4), x(5)],
            auto,
            "8fe860a2d450",
        ),
        Case(
            "vpermil2ps xmm2, xmm3, xmm4, xmm5, 6",
            vec![x(2), x(3), x(4), x(5), Imm(6)],
            auto,
            "c4e36148d456",
        ),
        Case("vzeroupper", vec![], auto, "c5f877"),
        Case(
            "vmovss xmm2, dword ptr [rax]",
            vec![x(2), mem(32, 0)],
            auto,
            "c5fa1010",
        ),
        Case(
            "vmovss xmm2, xmm3, xmm4",
            vec![x(2), x(3), x(4)],
            auto,
            "c5e210d4",
        ),
        Case("vpmovdb xmm2, zmm3", vec![x(2), z(3)], auto, "62f27e4831da"),
        Case(
            "vfmadd132pd zmm2, zmm3, zmm4",
            vec![z(2), z(3), z(4)],
            auto,
            "62f2e54898d4",
        ),
        Case(
            "vaddss xmm2, xmm3, xmm4, {rz-sae}",
            vec![x(2), x(3), x(4)],
            evex(0, false, false, Some(Rounding::TowardZero)),
            "62f1667858d4",
        ),
        Case(
            "vprotd xmm0, xmm2, 1",
            vec![x(0), x(2), Imm(1)],
            auto,
            "8fe878c2c201",
        ),
        Case(
            "vldmxcsr dword ptr [rax]",
            vec![mem(32, 0)],
            auto,
            "c5f8ae10",
        ),
        Case(
            "vstmxcsr dword ptr [rax]",
            vec![mem(32, 0)],
            auto,
            "c5f8ae18",
        ),
        Case("vmaskmovdqu xmm2, xmm3", vec![x(2), x(3)], auto, "c5f9f7d3"),
        Case("maskmovq mm2, mm3", vec![mm(2), mm(3)], auto, "0ff7d3"),
        // APX KMOV promotions are separate from the VEX forms in iced.
        Case("kmovb k3, r19d", vec![k(3), d], auto, "62f97d0892db"),
        Case("kmovb r19d, k3", vec![d, k(3)], auto, "62e17d0893db"),
        Case(
            "kmovb k5, byte ptr [r24]",
            vec![k(5), Operand::Mem(m(8))],
            auto,
            "62d97d089028",
        ),
        Case(
            "kmovb byte ptr [r24], k5",
            vec![Operand::Mem(m(8)), k(5)],
            auto,
            "62d97d089128",
        ),
        Case("{evex} kmovb k4, k5", vec![k(4), k(5)], ev, "62f17d0890e5"),
        Case("kmovw k3, r19d", vec![k(3), d], auto, "62f97c0892db"),
        Case("kmovw r19d, k3", vec![d, k(3)], auto, "62e17c0893db"),
        Case(
            "kmovw k5, word ptr [r24]",
            vec![k(5), Operand::Mem(m(16))],
            auto,
            "62d97c089028",
        ),
        Case(
            "kmovw word ptr [r24], k5",
            vec![Operand::Mem(m(16)), k(5)],
            auto,
            "62d97c089128",
        ),
        Case("{evex} kmovw k4, k5", vec![k(4), k(5)], ev, "62f17c0890e5"),
        Case("kmovd k3, r19d", vec![k(3), d], auto, "62f97f0892db"),
        Case("kmovd r19d, k3", vec![d, k(3)], auto, "62e17f0893db"),
        Case(
            "kmovd k5, dword ptr [r24]",
            vec![k(5), Operand::Mem(m(32))],
            auto,
            "62d9fd089028",
        ),
        Case(
            "kmovd dword ptr [r24], k5",
            vec![Operand::Mem(m(32)), k(5)],
            auto,
            "62d9fd089128",
        ),
        Case("{evex} kmovd k4, k5", vec![k(4), k(5)], ev, "62f1fd0890e5"),
        Case("kmovq k3, r19", vec![k(3), q], auto, "62f9ff0892db"),
        Case("kmovq r19, k3", vec![q, k(3)], auto, "62e1ff0893db"),
        Case(
            "kmovq k5, qword ptr [r24]",
            vec![k(5), Operand::Mem(m(64))],
            auto,
            "62d9fc089028",
        ),
        Case(
            "kmovq qword ptr [r24], k5",
            vec![Operand::Mem(m(64)), k(5)],
            auto,
            "62d9fc089128",
        ),
        Case("{evex} kmovq k4, k5", vec![k(4), k(5)], ev, "62f1fc0890e5"),
    ]
}

#[test]
fn fixed_assembler_examples() {
    let mut storage = vec![0; 3614];
    let index = VectorIndex::build(&mut storage).unwrap();
    assert_eq!(cases().len(), 50);
    for case in cases() {
        let i = case.build(&index);
        let b = bytes(&i);
        assert_eq!(b, fixture::hex(case.3), "{}", case.0);
        let (d, _) = decode_fields(DEFAULT, &b, 4096, true).unwrap();
        assert!(d.available);
        assert_eq!(d.operands(), i.operands(), "{}", case.0);
        assert_eq!(d.modifiers, i.modifiers);
        assert_eq!(d.effects, i.effects);
        assert_eq!(bytes(&exact(&d, d.operands()).unwrap()), b);
    }
}

#[test]
#[ignore = "requires LLVM MC 21.1"]
fn llvm_vector_selection() {
    let data = cases();
    let mut storage = vec![0; 3614];
    let index = VectorIndex::build(&mut storage).unwrap();
    let lines = data
        .iter()
        .map(|case| case.0.to_owned())
        .collect::<Vec<_>>();
    for (case, expected) in data.iter().zip(llvm::assemble(&lines, Syntax::Intel)) {
        assert_eq!(bytes(&case.build(&index)), expected, "{}", case.0);
    }
}
