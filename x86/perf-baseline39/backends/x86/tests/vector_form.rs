use std::collections::{BTreeMap, BTreeSet};
use varcha_x86::*;

#[test]
fn catalog_round_trip_and_unique_fields() {
    let mut codes = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut counts = BTreeMap::new();
    for f in VectorForm::all() {
        assert_eq!(VectorForm::from_code(f.code()), Some(f));
        assert!(codes.insert(f.code()));
        assert!(matches!(f.bits(), 0 | 128 | 256 | 512));
        assert_eq!(f.bits() == 0, f.mnemonic() == "bsrinit");
        names.insert(f.mnemonic());
        *counts
            .entry(f.avx10_version().unwrap_or_default())
            .or_insert(0usize) += 1;
        assert!(VectorForm::from_code(f.code() | 1 << 27).is_none());
    }
    println!("{counts:?}, {} names, {} codes", names.len(), codes.len());
    assert_eq!(
        counts,
        BTreeMap::from([(0, 43), (1, 28), (2, 262), (3, 171)])
    );
    assert_eq!((codes.len(), names.len()), (504, 195));
    for code in [0, u32::MAX, 0x90, 0x0f] {
        assert_eq!(VectorForm::from_code(code), None);
    }
}

#[cfg(feature = "encode")]
#[test]
fn both_directions_and_features() {
    let args = [
        Register::xmm(2).unwrap().operand(),
        Register::xmm(3).unwrap().operand(),
    ];
    let mut seen = BTreeSet::new();
    for f in VectorForm::all().filter(|f| f.mnemonic() == "vmovd") {
        let i = f.build(DEFAULT, &args, EvexOptions::default()).unwrap();
        assert_eq!(VectorForm::of(&i), Some(f));
        let mut bytes = [0; 15];
        let n = encode(&i, 0, &mut bytes).unwrap();
        seen.insert(bytes[..n].to_vec());
        assert!(
            f.build(
                DEFAULT.with_extensions_hi(AVX10),
                &args,
                EvexOptions::default()
            )
            .is_err()
        );
    }
    assert_eq!(
        seen,
        BTreeSet::from([
            vec![0x62, 0xf1, 0x7e, 0x08, 0x7e, 0xd3],
            vec![0x62, 0xf1, 0x7d, 0x08, 0xd6, 0xda]
        ])
    );
}
