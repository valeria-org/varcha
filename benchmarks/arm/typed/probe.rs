//! Linked size controls. These files are inspected, never run by the harness.
#![allow(dead_code)]
type Input = (u8, u32, u32, u8);
mod entry {
    use varcha as api;
    include!("forms.rs");
    #[unsafe(no_mangle)]
    #[inline(never)]
    pub fn typed_probe(slots: &mut [api::Statement<'static>], input: Input) -> Outcome<usize> {
        let mut a = Assembler::with_storage(api::arm::A64, slots).unwrap();
        #[cfg(probe_mixed)]
        mixed(&mut a, input)?;
        #[cfg(probe_registers)]
        registers(&mut a, input)?;
        #[cfg(probe_generic)]
        generic(&mut a, input)?;
        Ok(a.len())
    }
}
fn main() {
    use std::hint::black_box;
    let mut slots = [varcha::Statement::Data(&[]); 18];
    let _ = black_box(entry::typed_probe(&mut slots, black_box((0, 3, 41, 20))));
    black_box(&slots);
}
