include!("forms.rs");
use crate::{BASE, BRANCH, END, GENERIC, IMM, LAYOUT, MIXED, REG, Work};
use api::{Block, Error, Failure, Label, Mapping, Options, Statement, arm::A64};

pub fn run<const MODE: u8>(work: &mut Work, input: Input) -> usize {
    if MODE == LAYOUT {
        return api::assemble(
            &[Block {
                base: BASE,
                statements: &work.slots,
            }],
            &mut work.map,
            &mut work.out,
        )
        .unwrap();
    }
    let mut a = Assembler::with_storage(A64, &mut work.slots).unwrap();
    match MODE {
        REG => registers(&mut a, input),
        IMM => immediates(&mut a, input),
        BRANCH => branches(&mut a, input),
        MIXED | END => mixed(&mut a, input),
        GENERIC => generic(&mut a, input),
        _ => unreachable!(),
    }
    .unwrap();
    if MODE == END {
        a.assemble_into(BASE, &mut work.map, &mut work.out, Options::default())
            .unwrap()
    } else {
        a.len()
    }
}

pub fn emit(work: &mut Work, n: usize) -> usize {
    let block = Block {
        base: BASE,
        statements: &work.slots[..n],
    };
    // Capacity refusal must not emit a partial byte stream.
    let bytes = if n == 18 {
        64
    } else if matches!(work.slots[0], Statement::Bind(_)) {
        16
    } else {
        24
    };
    let mut short = [0xa5; 64];
    let failure = api::assemble(&[block], &mut work.map, &mut short[..bytes - 1]).unwrap_err();
    assert_eq!(failure.reason, Error::Capacity(bytes));
    assert_eq!(short, [0xa5; 64]);
    api::assemble(&[block], &mut work.map, &mut work.out).unwrap()
}

pub fn errors() -> [Failure; 11] {
    let mut slots = [Statement::Data(&[]); 3];
    let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
    a.add(X(1), X(1), X(0)).unwrap();
    let failures = [
        a.add(W(32), W(1), W(2)).unwrap_err(),
        a.add(X(0), X(2), W(3)).unwrap_err(),
        a.add(X(0), X(2), 4097).unwrap_err(),
        a.sub(W(0), W(2), 1 << 24).unwrap_err(),
        a.cmp(W(1), X(3)).unwrap_err(),
        a.tbz(W(0), 32, Label(0)).unwrap_err(),
        a.tbnz(X(2), 64, Label(0)).unwrap_err(),
        a.tbz(Sp, 2, Label(0)).unwrap_err(),
        a.adds(Wsp, Wsp, 1).unwrap_err(),
        Failure {
            statement: 1,
            reason: Error::Unbound,
        },
        Failure {
            statement: 3,
            reason: Error::Scratch(4),
        },
    ];
    assert!(failures[..9].iter().all(|e| e.statement == 1));
    assert_eq!(a.len(), 1);
    a.tbz(W(2), 31, Label(7)).unwrap();
    let mut bytes = [0xaa; 8];
    let mut map = [Mapping::default(); 3];
    let failure = a
        .assemble_into(BASE, &mut map, &mut bytes, Options::default())
        .unwrap_err();
    assert_eq!(bytes, [0xaa; 8]);
    assert_eq!(failure, failures[9]);
    a.bind(Label(7)).unwrap();
    assert_eq!(a.subs(W(3), W(4), 1).unwrap_err(), failures[10]);
    assert_eq!(a.len(), 3);
    failures
}
