#![cfg(any(feature = "x86", feature = "arm", feature = "wip-evm"))]
//! The direct output-slot projection commits only complete records.
use varcha::*;

fn compare_reuse(
    profile: Profile,
    data: &[u8],
    expected_count: usize,
    end: Result<bool>,
) -> Checkpoint {
    let base = if profile.target == Target::Arm && profile.mode == 64 {
        0xfffc
    } else {
        0xfffe
    };
    let mut by_value = Decoder::with_ip(profile, data, base).unwrap();
    let mut reuse = by_value.clone();
    let mut slot = Instruction::new(profile, 42, &[0], u32::MAX, "previous");
    slot.operands = [Operand::Imm(u64::MAX); 5];
    slot.effects.written = u32::MAX;
    slot.available = false;
    for _ in 0..expected_count {
        let start = by_value.checkpoint();
        let full = by_value.try_decode().unwrap().unwrap();
        assert_eq!(full.origin(), start);
        assert!(reuse.decode_into(&mut slot).unwrap());
        assert_eq!(slot, full.edit());
        assert!(core::ptr::eq(slot.bytes, full.bytes));
        assert_eq!(reuse.checkpoint(), by_value.checkpoint());
    }
    let at = reuse.checkpoint();
    let saved = slot;
    for _ in 0..2 {
        assert_eq!(reuse.decode_into(&mut slot), end);
        assert_eq!(by_value.try_decode().map(|v| v.is_some()), end);
        assert_eq!(reuse.checkpoint(), at);
        assert_eq!(by_value.checkpoint(), at);
        assert_eq!(slot, saved);
        assert!(core::ptr::eq(slot.bytes, saved.bytes));
    }
    at
}

#[cfg(feature = "x86")]
#[test]
fn scalar_and_vector_records_survive_retry() {
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode);
        let data = [0x31, 0xc0, 0x90, 0xeb, 0, 0x0f];
        compare_reuse(p, &data[..5], 3, Ok(false));
        let at = compare_reuse(p, &data, 3, Err(Error::Truncated));
        assert_eq!(at.position, 5);
        assert_eq!(at.ip, if mode == 16 { 3 } else { 0x10003 });
    }
    let data = [0xc5, 0xfc, 0x58, 0xc2, 0xf0, 0x90];
    compare_reuse(x86::DEFAULT, &data, 2, Ok(false));
    let strict = x86::DEFAULT.with_options(x86::DEFAULT.options | x86::STRICT_ENCODING);
    compare_reuse(strict, &data, 1, Err(Error::Invalid));
}

#[cfg(feature = "wip-arm32")]
#[test]
fn thumb_commits_state_before_reusing_slot() {
    let at = compare_reuse(
        arm::THUMB,
        &[0x18, 0xbf, 0x01, 0x20, 0x70],
        2,
        Err(Error::Truncated),
    );
    assert_eq!(
        (at.position, at.ip, at.state),
        (4, 0x10002, State::default())
    );
}

#[cfg(feature = "wip-evm")]
#[test]
fn push_padding_commits_logical_advance() {
    let at = compare_reuse(evm::DEFAULT, &[0x60, 0, 0x61, 0xab], 2, Ok(false));
    assert_eq!((at.position, at.ip), (4, 0x10003));
}

#[cfg(feature = "arm")]
#[test]
fn a64_reuse_commits_whole_words_only() {
    let end = compare_reuse(
        arm::A64,
        &[0x1f, 0x20, 3, 0xd5, 0xc0, 3, 0x5f, 0xd6, 0],
        2,
        Err(Error::Truncated),
    );
    assert_eq!(end.position, 8);
}
