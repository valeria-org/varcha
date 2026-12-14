#![cfg(all(feature = "wip-mips", feature = "layout"))]
use varcha::*;

const P: Profile = mips::MIPS32.with_options(mips::R6);
const BEQC: &[u8] = &[1, 0, 0x64, 0x20];
const LL: &[u8] = &[0x36, 0xfc, 0x83, 0x7c];
const JIC: &[u8] = &[0, 0, 0x1f, 0xd8];

fn one(bytes: &[u8], ip: u64) -> Instruction<'_> {
    step(P, bytes, ip, State::default(), true).unwrap().0
}

#[test]
fn resolved_fallthrough_crosses_labels_and_empty_data() {
    let a = one(BEQC, 0x1000);
    let b = one(JIC, 0x1004);
    let label = Label(1);
    let body = [
        Statement::Reference(a, 2, label),
        Statement::Bind(label),
        Statement::Data(&[]),
        Statement::Align {
            alignment: 4,
            fill: 0,
        },
        Statement::Instruction(b),
    ];
    let mut map = [Mapping::default(); 5];
    let mut out = [0xaa; 12];
    let block = Block {
        base: 0x2000,
        statements: &body,
    };
    assert_eq!(
        assemble(&[block], &mut map, &mut out),
        Err(Failure {
            statement: 0,
            reason: Error::Context
        })
    );
    assert_eq!(out, [0xaa; 12]);
    let mut aligned = body;
    aligned[3] = Statement::Align {
        alignment: 8,
        fill: 0,
    };
    assert_eq!(
        assemble(
            &[Block {
                statements: &aligned,
                ..block
            }],
            &mut map,
            &mut out
        ),
        Ok(12)
    );
    assert_eq!(map[0].group_len, 0);
    assert_eq!(&out[4..8], &[0; 4]);
    assert_eq!(&out[8..], JIC);
}

#[test]
fn address_order_is_independent_of_block_order() {
    let a = one(BEQC, 0);
    let b = one(JIC, 4);
    let successor = [Statement::Instruction(b)];
    let predecessor = [Statement::Instruction(a)];
    let mut map = [Mapping::default(); 2];
    let mut out = [0xaa; 8];
    let first = Block {
        base: 0xffff_fffc,
        statements: &predecessor,
    };
    let second = Block {
        base: 0,
        statements: &successor,
    };
    assert_eq!(
        assemble(&[second, first], &mut map, &mut out),
        Err(Failure {
            statement: 1,
            reason: Error::Context
        })
    );
    assert_eq!(out, [0xaa; 8]);
    assert_eq!(
        assemble(&[first, Block { base: 4, ..second }], &mut map, &mut out),
        Ok(8)
    );
    assert_eq!(&out[4..], JIC);
}

#[test]
fn seek_rebuilds_an_actual_slot_only() {
    let mut data = [0u8; 8];
    data[..4].copy_from_slice(&0x1860_0002u32.to_le_bytes()); // BLEZ
    data[4..].copy_from_slice(LL);
    let mut d = Decoder::with_ip(P, &data, 0xffff_fffc).unwrap();
    d.seek(4).unwrap();
    let pending = d.checkpoint();
    assert_eq!(pending.ip, 0);
    assert_ne!(pending.state, State::default());
    assert_eq!(d.seek(3), Err(Error::Alignment));
    assert_eq!(pending, d.checkpoint());
    let slot = d.try_decode().unwrap().unwrap();
    assert_eq!(mips::delay_slot(&slot).unwrap().origin, 0xffff_fffc);
    assert_eq!(
        step(mips::MIPS32, LL, 0, pending.state, true).unwrap_err(),
        Error::Context
    );
    d.seek(0).unwrap();
    assert_eq!(d.checkpoint().state, State::default());
    data[..4].copy_from_slice(BEQC);
    let mut d = Decoder::new(P, &data).unwrap();
    d.seek(4).unwrap();
    assert_eq!(d.checkpoint().state, State::default());
    let ll = d.try_decode().unwrap().unwrap();
    assert!(mips::delay_slot(&ll).is_none());
    let mut replay = [0; 4];
    assert_eq!(ll.replay(4, &mut replay), Ok(4));
    assert_eq!(&replay, LL);
}

#[cfg(feature = "relocate")]
#[test]
fn compact_moves_without_owning_the_next_record() {
    let mut data = [0; 12];
    data[..4].copy_from_slice(BEQC);
    data[4..8].copy_from_slice(LL);
    data[8..].copy_from_slice(JIC);
    let mut slots = [Statement::Data(&[]); 3];
    let mut map = [Mapping::default(); 3];
    let mut out = [0; 12];
    let source = CodeBlock {
        profile: P,
        bytes: &data,
        ip: 0x1000,
        base: 0x8000,
    };
    let moved = relocate(source, &mut slots, &mut map, &mut out).unwrap();
    assert_eq!(moved.bytes, 12);
    assert_eq!(out, data);
    assert!(map.iter().all(|m| m.group_len == 0));
    let blocked = CodeBlock {
        bytes: &[1, 0, 0x64, 0x20, 0x40, 1, 0, 0],
        ..source
    }; // BEQC then PAUSE
    assert_eq!(
        relocate(blocked, &mut slots, &mut map, &mut out)
            .unwrap_err()
            .reason,
        Error::Context
    );
    assert_eq!(out, data);
}
