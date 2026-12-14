//! Independent, untimed check for one pinned C++ corpus, only when requested.
//! Keep all 48,669 instructions and require every known rejection to persist.
use std::fmt::Write as _;
use yaxpeax_arch::{Decoder as _, Reader, U8Reader};
use yaxpeax_x86::long_mode::{DecodeError, InstDecoder};

pub(super) fn check(code: &[u8], widths: &[u8]) {
    assert_eq!((code.len(), widths.len()), (230_418, 48_669));
    let mut ice = iced::Decoder::new(64, code, iced::DecoderOptions::NONE);
    let decoder = InstDecoder::default();
    let mut log = String::from("offset,bytes,iced,yaxpeax\n");
    for &width in widths {
        let start = ice.position();
        let instr = ice.decode();
        assert!(!instr.is_invalid());
        let end = ice.position();
        assert_eq!(end, start + usize::from(width));
        // Give every boundary the same remainder as a sequential walk.
        // On a rejection, resume at the next independently verified start.
        let mut reader = U8Reader::new(&code[start..]);
        match decoder.decode(&mut reader) {
            Ok(_) => assert_eq!(
                Reader::<u64, u8>::total_offset(&mut reader) as usize,
                usize::from(width),
                "yaxpeax length at {start:#x}"
            ),
            Err(DecodeError::InvalidOpcode) => {
                write!(log, "{start:#x},").unwrap();
                for b in &code[start..end] {
                    write!(log, "{b:02x}").unwrap();
                }
                writeln!(log, ",{:?},InvalidOpcode", instr.code()).unwrap();
            }
            Err(other) => panic!("unexpected yaxpeax failure at {start:#x} {other:?}"),
        }
    }
    assert_eq!(ice.position(), code.len());
    assert_eq!(log, include_str!("masks.csv").replace("\r\n", "\n"));
    println!("cpp512.bin only, verified 15 pinned yaxpeax rejections. Skipping its timing.");
}
