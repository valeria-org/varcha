use varcha_core::{Error, Target};
use varcha_x86::*;

#[test]
fn lookup_and_mode_are_explicit() {
    assert_eq!(processor("unknown"), Err(Error::Profile));
    for (n, &cpu) in PROCESSORS.iter().enumerate() {
        assert_eq!(processor(cpu.name), Ok(cpu));
        assert!(PROCESSORS[..n].iter().all(|other| other.name != cpu.name));
        assert_eq!(cpu.profile(8), Err(Error::Profile));
        assert_eq!(cpu.options & (APX | STRICT_ENCODING), 0);
        assert_eq!(cpu.vendor == Vendor::Amd, cpu.options & AMD_PREFETCH != 0);
        for mode in [16, 32, 64] {
            let p = cpu.profile(mode).unwrap();
            assert_eq!(p.target, Target::X86);
            assert_eq!(p.mode, mode);
            let i = decode_fields(p, &[0xf0, 0x0f, 0x0d, 8], 0, true).unwrap().0;
            assert_eq!(diagnostics(&i, None).unwrap().lock, LockUse::Forbidden);
            assert_eq!(i.advance, 4);
        }
    }
}

#[test]
fn selecting_hardware_does_not_conflate_evidence_sources() {
    let a = processor("intel-i9-9980xe").unwrap();
    let b = processor("intel-xeon-silver-4110").unwrap();
    assert_eq!(a.options, b.options);
    assert_eq!(a.archive, Some("isa-9980xe.zip"));
    assert_eq!(b.archive, None);
    let mul = decode_fields(a.profile(64).unwrap(), &[0xf7, 0xe2], 0, true)
        .unwrap()
        .0;
    let left = flags_for(&mul, a.flags, None);
    let right = flags_for(&mul, b.flags, None);
    assert_eq!(left.architectural, right.architectural);
    assert!(left.observation.is_none());
    assert!(right.observation.is_some());
    let intel = processor("intel-i7-9750h").unwrap();
    let amd = processor("amd-ryzen-7-7700x").unwrap();
    for model in [intel, amd] {
        let p = model.profile(64).unwrap();
        let mem = decode_fields(p, &[15, 13, 16], 0, true).unwrap().0;
        assert_eq!(
            mem.mnemonic,
            if model == amd {
                "prefetch"
            } else {
                "prefetchwt1"
            }
        );
        assert_eq!(mem.available, model == amd);
        let reg = decode_fields(p, &[15, 13, 200], 0, true).unwrap().0;
        let d = diagnostics(&reg, None).unwrap();
        assert_eq!(d.hint, Some(HintStatus::InvalidOperand));
        assert_eq!(d.fault, (model == amd).then_some(Exception::InvalidOpcode));
    }
}
