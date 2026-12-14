//! Borrowed LuaJIT version 2 binary dumps. Serialized prototypes are in
//! postorder. The final prototype is the root, and code offsets omit PC 0.
mod code;
#[cfg(feature = "encode")]
mod debug;
mod read;
mod snapshot;

#[cfg(feature = "encode")]
pub use crate::chunk::DebugPolicy;
pub use code::{ForKind, ForLoop};
#[cfg(feature = "encode")]
pub use debug::DebugInfo;
pub use read::{DebugLocal, GcConstant, Number, Table, Upvalue};
pub use snapshot::{Patch, PatchKind, TraceStart, patch, recover_snapshot};
use varcha_core::{Error, Profile, Result};

pub const STRIP: u8 = 2;
pub const FFI: u8 = 4;
pub const FR2: u8 = 8;
pub const BITOP: u8 = 16;
pub const P_CHILD: u8 = 1;
pub const P_VARARG: u8 = 2;
pub const P_FFI: u8 = 4;
pub const P_BITOP: u8 = 128;
const MAX_BC: usize = 1 << 26;

#[derive(Clone, Copy, Debug)]
pub struct Chunk<'a> {
    pub profile: Profile,
    pub flags: u8,
    pub name: Option<&'a [u8]>,
    pub prototype_count: usize,
    bytes: &'a [u8],
    first: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Prototype<'a> {
    pub index: usize,
    pub profile: Profile,
    pub flags: u8,
    pub num_params: u8,
    pub max_stack: u8,
    pub upvalue_count: usize,
    pub num_gc: usize,
    pub num_numbers: usize,
    pub child_count: usize,
    pub code_offset: usize,
    pub code: &'a [u8],
    pub first_line: usize,
    pub line_span: usize,
    pub local_count: usize,
    chunk: Chunk<'a>,
    // Index in the LuaJIT loader's prototype stack immediately after popping children.
    base: usize,
    uv: &'a [u8],
    gc: &'a [u8],
    numbers: &'a [u8],
    lines: &'a [u8],
    names: &'a [u8],
    locals: &'a [u8],
    // File offsets of length, body, code count, debug data and end.
    wire: [usize; 5],
}

#[derive(Default, Clone, Copy)]
struct Needs {
    slots: u8,
    upvalues: u8,
    flags: u8,
}

impl<'a> Chunk<'a> {
    /// Validate one entire version 2 dump. The header determines endianness,
    /// frame layout and whether the compiler used the bit-operator extension.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut chunk = read::Reader::new(bytes).header()?;
        // A prototype consumes a suffix of the pending child stack. Keep
        // just the requirements on its eventual parent. Very wide chunks
        // are checked in extra passes instead of imposing a sibling limit.
        const PAGE: usize = 512;
        let mut pending = [Needs::default(); PAGE];
        let mut high = 0;
        let mut start = 0;
        loop {
            let mut last = None;
            let mut count = 0;
            for record in chunk.prototypes() {
                let p = record?;
                if start == 0 {
                    high = high.max(p.base + 1);
                    p.check_code(p.code, &[])?;
                    for line in p.word_lines() {
                        line?;
                    }
                }
                let end = (p.base + p.child_count).min(start + PAGE);
                for slot in p.base.max(start)..end {
                    let child = pending[slot - start];
                    if child.slots > p.max_stack
                        || usize::from(child.upvalues) > p.upvalue_count
                        || child.flags & !p.flags != 0
                    {
                        return Err(Error::Context);
                    }
                }
                if (start..start + PAGE).contains(&p.base) {
                    let mut need = Needs {
                        flags: p.flags & (P_BITOP | P_FFI),
                        ..Needs::default()
                    };
                    for item in p.upvalues() {
                        let uv = item?;
                        let bound = if uv.in_stack {
                            &mut need.slots
                        } else {
                            &mut need.upvalues
                        };
                        *bound = (*bound).max(uv.index + 1);
                    }
                    pending[p.base - start] = need;
                }
                last = Some((p.base, p.flags));
                count += 1;
            }
            let Some((0, root)) = last else {
                return Err(Error::Context);
            };
            if (root & P_FFI != 0) != (chunk.flags & FFI != 0)
                || (root & P_BITOP != 0) != (chunk.flags & BITOP != 0)
            {
                return Err(Error::Context);
            }
            chunk.prototype_count = count;
            start += PAGE;
            if start >= high {
                return Ok(chunk);
            }
        }
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn root(&self) -> Result<Prototype<'a>> {
        self.prototype(self.prototype_count.checked_sub(1).ok_or(Error::Range)?)
    }

    pub fn prototype(&self, index: usize) -> Result<Prototype<'a>> {
        self.prototypes().nth(index).ok_or(Error::Range)?
    }

    pub fn prototypes(&self) -> impl Iterator<Item = Result<Prototype<'a>>> + use<'a> {
        let chunk = *self;
        let mut reader = read::Reader::new(chunk.bytes);
        reader.pos = chunk.first;
        let mut top = 0usize;
        let mut index = 0;
        let mut done = false;
        core::iter::from_fn(move || {
            if done {
                return None;
            }
            let record = reader.record(chunk, index).and_then(|item| {
                let Some(mut p) = item else {
                    return Ok(None);
                };
                p.base = top.checked_sub(p.child_count).ok_or(Error::Context)?;
                top = p.base + 1;
                index += 1;
                Ok(Some(p))
            });
            done = !matches!(record, Ok(Some(_)));
            record.transpose()
        })
    }
}

impl<'a> Prototype<'a> {
    /// The first subsequent record to consume this stack slot is the parent.
    pub fn parent(&self) -> Result<Option<usize>> {
        let mut reader = read::Reader::new(self.chunk.bytes);
        reader.pos = self.wire[4];
        let mut depth = 0;
        let mut index = self.index;
        loop {
            index = index.checked_add(1).ok_or(Error::Overflow)?;
            let Some(p) = reader.record(self.chunk, index)? else {
                return Ok(None);
            };
            if p.child_count > depth {
                return Ok(Some(index));
            }
            depth = depth - p.child_count + 1;
        }
    }

    /// Direct child in declaration order. GC constants can be interspersed
    /// with children, so an FNEW operand is generally not this ordinal.
    pub fn child(&self, n: usize) -> Result<Self> {
        if n >= self.child_count {
            return Err(Error::Range);
        }
        let slot = self.base.checked_add(n).ok_or(Error::Overflow)?;
        let mut found = None;
        for record in self.chunk.prototypes().take(self.index) {
            let p = record?;
            if p.base == slot {
                found = Some(p);
            }
        }
        found.ok_or(Error::Context)
    }

    /// Resolve an instruction's GC index to the referenced child prototype.
    pub fn resolve_child(&self, gc_index: usize) -> Result<Self> {
        if gc_index >= self.num_gc {
            return Err(Error::Range);
        }
        let mut n = self.child_count;
        for constant in self.gc_constants() {
            let (j, value) = constant?;
            if matches!(value, GcConstant::Child) {
                n = n.checked_sub(1).ok_or(Error::Context)?;
                if j == gc_index {
                    return self.child(n);
                }
            } else if j == gc_index {
                return Err(Error::Operand);
            }
        }
        Err(Error::Range)
    }
}

#[cfg(feature = "encode")]
fn uleb(mut n: usize, buf: &mut [u8; 5]) -> Result<&[u8]> {
    if n > u32::MAX as usize {
        return Err(Error::Overflow);
    }
    for i in 0..5 {
        let byte = (n & 127) as u8;
        n >>= 7;
        buf[i] = if n == 0 { byte } else { byte | 128 };
        if n == 0 {
            return Ok(&buf[..=i]);
        }
    }
    Err(Error::Overflow)
}

#[cfg(feature = "encode")]
impl Chunk<'_> {
    /// Replace the selected body after validation. DropLocations removes that
    /// prototype's packed debug section, including local and upvalue names.
    pub fn rewrite(
        &self,
        index: usize,
        code: &[u8],
        policy: DebugPolicy,
        out: &mut [u8],
    ) -> Result<usize> {
        let p = self.prototype(index)?;
        let drop = policy == DebugPolicy::DropLocations;
        if !drop && p.has_debug() && code.len() != p.code.len() {
            return Err(Error::Context);
        }
        p.check_code(code, &[])?;
        p.write_original_debug(code, drop, out)
    }
}
