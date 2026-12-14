//! The same selector can copy register and immediate fields into caller
//! slots or discard them, allowing optimized builds to elide unused extraction.
//! The compact reader's selection also discards the name and access counts.
use super::*;

pub(in crate::a64) trait Slots {
    /// Whether the row records the name and the access counts.
    const DESCRIBED: bool = true;
    fn copy(&mut self, values: &[Operand<'static>]);
}

impl Slots for () {
    #[inline(always)]
    fn copy(&mut self, _: &[Operand<'static>]) {}
}

/// Form ID, modifiers and availability alone.
pub(in crate::a64) struct Brief;

impl Slots for Brief {
    const DESCRIBED: bool = false;
    #[inline(always)]
    fn copy(&mut self, _: &[Operand<'static>]) {}
}

impl Slots for &mut [Operand<'_>; 5] {
    #[inline(always)]
    fn copy(&mut self, values: &[Operand<'static>]) {
        self[..values.len()].copy_from_slice(values);
    }
}

pub(in crate::a64) struct Row<T> {
    pub options: u64,
    pub available: bool,
    pub modifiers: u64,
    pub code: u32,
    pub name: &'static str,
    pub reads: u8,
    pub writes: u8,
    pub slots: T,
}

#[inline(always)]
pub(in crate::a64) fn set<T: Slots>(
    row: &mut Row<T>,
    code: u32,
    name: &'static str,
    operands: &[Operand<'static>],
    reads: u8,
    writes: u8,
) {
    row.code = code;
    if T::DESCRIBED {
        row.name = name;
        row.reads = reads;
        row.writes = writes;
    }
    row.slots.copy(operands);
}
