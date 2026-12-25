//! Instruction boundaries, captures and references in the enclosing frame.
use super::frame::{Tags, Tags54, abc, check_span, check_span_54};
use super::{ChildCursor, Dialect, Error, Profile, Prototype, Result, unpack};
use crate::{Kind, decode, metamethod_companion};
use varcha_core::{Instruction, Operand, State};

// Compiler-style open results form an uninterrupted chain. Read the actual
// fields because unused operands disappear from decoded instructions (e.g.
// VARARG uses B in 5.1–5.3 and C in 5.4). TAILCALL always leaves an open top,
// even when its 5.4 C field holds the variadic frame adjustment.
fn open_top(d: Dialect, name: &str, word: u32) -> (bool, bool) {
    let (_, b, c) = abc(d, word);
    let consumes = b == 0 && matches!(name, "CALL" | "TAILCALL" | "RETURN" | "SETLIST");
    let produces = match name {
        "TAILCALL" => true,
        "CALL" => c == 0,
        "VARARG" if d == Dialect::Lua54 => c == 0,
        "VARARG" => b == 0,
        _ => false,
    };
    (consumes, produces)
}

/// Capture a register in the enclosing frame, or one of its upvalues.
/// Lua 5.4 also stores an upvalue kind. Earlier versions use zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    /// `true` if capturing a local register of the parent frame, `false` if inheriting an upvalue.
    pub in_stack: bool,
    /// Parent register slot or parent upvalue index.
    pub index: u8,
    /// Lua 5.4 upvalue kind (`0..=3`); always `0` in Lua 5.1–5.3.
    pub kind: u8,
}

impl Capture {
    pub(crate) fn from_word(profile: Profile, binding: &[u8]) -> Result<Self> {
        let word = unpack(profile, binding);
        let in_stack = match word & 63 {
            0 => true,  // MOVE
            4 => false, // GETUPVAL
            _ => return Err(Error::Context),
        };
        let index = u8::try_from(word >> 23).map_err(|_| Error::Range)?;
        Ok(Self {
            in_stack,
            index,
            kind: 0,
        })
    }

    /// Build a canonical Lua 5.1 CLOSURE binding in the selected byte order.
    #[cfg(feature = "encode")]
    pub fn binding_word(self, profile: Profile) -> Result<[u8; 4]> {
        if crate::dialect(profile)? != Dialect::Lua51 || self.kind != 0 {
            return Err(Error::Profile);
        }
        let opcode = if self.in_stack { 0 } else { 4 };
        Ok(crate::pack(profile, u32::from(self.index) << 23 | opcode))
    }
}

/// Logical instructions in byte order. The first error ends iteration.
pub struct Instructions<'p, 'a> {
    prototype: &'p Prototype<'a>,
    offset: usize,
    children: ChildCursor,
}

impl<'a> Iterator for Instructions<'_, 'a> {
    type Item = Result<Instruction<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let p = self.prototype;
        if self.offset >= p.code.len() {
            return None;
        }
        let item = p.decode_group(p.code, self.offset, &mut self.children);
        self.offset = match &item {
            Ok(i) => self.offset + i.bytes.len(),
            Err(_) => p.code.len(),
        };
        Some(item)
    }
}

impl<'a> Prototype<'a> {
    /// Resolve a capture descriptor in a 5.2, 5.3 or 5.4 function.
    /// For Lua 5.1 use closure_capture on the parent instead.
    pub fn capture(&self, n: usize) -> Result<Capture> {
        if n >= self.upvalue_count {
            return Err(Error::Range);
        }
        let stride = match self.format.dialect {
            Dialect::Lua51 => return Err(Error::Context),
            Dialect::Lua54 => 3,
            _ => 2,
        };
        let item = self
            .upvalues
            .chunks_exact(stride)
            .nth(n)
            .ok_or(Error::Range)?;
        Ok(Capture {
            in_stack: item[0] == 1,
            index: item[1],
            kind: item.get(2).copied().unwrap_or(0),
        })
    }

    /// Read binding n at a CLOSURE site in the parent, in any supported version.
    pub fn closure_capture(&self, offset: usize, n: usize) -> Result<Capture> {
        let i = self.instruction(offset)?;
        let ("CLOSURE", Operand::Index(child)) = (i.mnemonic, i.operands[1]) else {
            return Err(Error::Operand);
        };
        if self.format.dialect == Dialect::Lua51 {
            let Operand::Bytes(data) = i.operands[2] else {
                return Err(Error::Range);
            };
            let word = data.as_chunks::<4>().0.get(n).ok_or(Error::Range)?;
            Capture::from_word(self.profile(), word)
        } else {
            self.child(child as usize)?.capture(n)
        }
    }

    /// Decode from zero, preserving all words of grouped instructions.
    pub fn instructions(&self) -> Instructions<'_, 'a> {
        Instructions {
            prototype: self,
            offset: 0,
            children: ChildCursor::default(),
        }
    }

    /// Decode at a byte boundary. Inline data and closure bindings are not entry points.
    pub fn instruction(&self, offset: usize) -> Result<Instruction<'a>> {
        self.check_boundary(self.code, offset)?;
        self.decode_group(self.code, offset, &mut ChildCursor::default())
    }

    fn decode_group<'b>(
        &self,
        code: &'b [u8],
        offset: usize,
        children: &mut ChildCursor,
    ) -> Result<Instruction<'b>> {
        let bytes = code.get(offset..).ok_or(Error::Range)?;
        let (mut i, _) = decode(self.profile(), bytes, offset as u64, State::default(), true)?;
        if self.format.dialect == Dialect::Lua51 && i.code as u8 == 36 {
            let Operand::Index(child) = i.operands[1] else {
                return Err(Error::Operand);
            };
            let count = self.child_at(child as usize, children)?.upvalue_count;
            if count > 0 {
                let group = bytes.get(..4 + count * 4).ok_or(Error::Truncated)?;
                let bindings = &group[4..];
                for item in bindings.as_chunks::<4>().0 {
                    let capture = Capture::from_word(self.profile(), item)?;
                    let bound = if capture.in_stack {
                        usize::from(self.stack_size)
                    } else {
                        self.upvalue_count
                    };
                    if usize::from(capture.index) >= bound {
                        return Err(Error::Range);
                    }
                }
                i.bytes = group;
                i.advance = group.len() as u64;
                i.operands[2] = Operand::Bytes(bindings);
                i.effects.reads |= 4;
            }
        }
        Ok(i)
    }

    pub(super) fn word(&self, code: &[u8], offset: usize) -> Result<u32> {
        let bytes = code
            .get(offset..)
            .and_then(|b| b.get(..4))
            .ok_or(Error::Range)?;
        Ok(unpack(self.profile(), bytes))
    }

    // A raw SETLIST word can itself look like SETLIST. Count the preceding
    // run of possible introducers so the next real instruction stays legal.
    fn list_payload(&self, code: &[u8], mut at: usize) -> Result<bool> {
        let mut payload = false;
        while at >= 4 {
            at -= 4;
            let word = self.word(code, at)?;
            if word & 63 != 34 || (word >> 14) & 511 != 0 {
                break;
            }
            payload = !payload;
        }
        Ok(payload)
    }

    pub(super) fn check_boundary(&self, code: &[u8], offset: usize) -> Result<u8> {
        if offset & 3 != 0 {
            return Err(Error::Alignment);
        }
        let d = self.format.dialect;
        let opcode = (self.word(code, offset)? & ((1 << d.opcode_bits()) - 1)) as u8;
        if d.extra_code() == Some(opcode) {
            return Err(Error::Context);
        }
        if d == Dialect::Lua51 {
            if self.list_payload(code, offset)? {
                return Err(Error::Context);
            }
            // Only MOVE and GETUPVAL can be a binding. The capture count
            // occupies one byte, so this lookback needs at most 255 words.
            if matches!(opcode, 0 | 4) {
                for n in 1..=(offset / 4).min(255) {
                    let at = offset - 4 * n;
                    let word = self.word(code, at)?;
                    match word & 63 {
                        0 | 4 => continue,
                        36 if !self.list_payload(code, at)?
                            && n <= self.child((word >> 14) as usize)?.upvalue_count =>
                        {
                            return Err(Error::Context);
                        }
                        _ => {}
                    }
                    break;
                }
            }
        }
        Ok(opcode)
    }

    // Open consumers, arithmetic fallback words and iterator continuations
    // remain inspectable but cannot be entered without their predecessors.
    fn check_target(&self, code: &[u8], offset: usize) -> Result<()> {
        let op = self.check_boundary(code, offset)?;
        let d = self.format.dialect;
        let name = d.form(op).ok_or(Error::Invalid)?.name;
        if open_top(d, name, self.word(code, offset)?).0
            || matches!(
                (d, op),
                (Dialect::Lua54, 46..=48 | 77) | (Dialect::Lua52, 35) | (Dialect::Lua53, 42)
            )
            || d == Dialect::Lua51
                && op == 22
                && offset >= 4
                && self.word(code, offset - 4)? & 63 == 33
                && !self.list_payload(code, offset - 4)?
        {
            return Err(Error::Context);
        }
        Ok(())
    }

    /// Structural checks for replacement code in the original frame and table context.
    /// Checks fixed register windows and the required kinds of constant keys
    /// and arithmetic inputs. The caller still owns data flow, capture lifetimes
    /// and dynamic register ranges.
    pub fn check_code(&self, code: &[u8]) -> Result<()> {
        self.check_code_with_cuts(code, &[])
    }

    fn check_code_with_cuts(&self, code: &[u8], cuts: &[usize]) -> Result<()> {
        if self.format.dialect == Dialect::Lua54 && cuts.is_empty() {
            return self.check_code_lua54(code);
        }
        self.check_code_generic(code, cuts)
    }

    #[inline]
    fn check_target_54(&self, code: &[u8], offset: usize, be: bool) -> Result<()> {
        if offset & 3 != 0 {
            return Err(Error::Alignment);
        }
        let bytes = code.get(offset..offset + 4).ok_or(Error::Range)?;
        let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let word = if be {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        };
        let op = (word & 0x7f) as u8;
        if op == 82 {
            return Err(Error::Context);
        }
        if op >= 83 {
            return Err(Error::Invalid);
        }
        let b = (word >> 16) & 255;
        if (b == 0 && matches!(op, 68..=70 | 78)) || matches!(op, 46..=48 | 77) {
            return Err(Error::Context);
        }
        Ok(())
    }

    fn check_code_lua54(&self, code: &[u8]) -> Result<()> {
        if code.is_empty() || code.len() & 3 != 0 {
            return Err(Error::Invalid);
        }
        let be = self.format.profile.options & super::BIG_ENDIAN != 0;
        let stack = u32::from(self.stack_size);
        let n_consts = self.constant_count as u64;
        let n_upvals = self.upvalue_count as u64;
        let n_protos = self.child_count as u64;
        let mut offset = 0usize;
        let mut expected = None;
        let mut open = false;
        let mut last_op = 255u8;
        let mut tags = Tags54::new();
        while offset < code.len() {
            let b4 = &code[offset..offset + 4];
            let raw = [b4[0], b4[1], b4[2], b4[3]];
            let word = if be {
                u32::from_be_bytes(raw)
            } else {
                u32::from_le_bytes(raw)
            };
            let op = (word & 0x7f) as u8;
            if op == 82 {
                return Err(Error::Context);
            }
            let form = crate::forms::V54.get(op as usize).ok_or(Error::Invalid)?;
            let extra_const = op == 4;
            let extra_ax = op == 19 || (op == 78 && word & 0x8000 != 0);
            let step = if extra_const || extra_ax {
                let p4 = code.get(offset + 4..offset + 8).ok_or(Error::Truncated)?;
                let praw = [p4[0], p4[1], p4[2], p4[3]];
                let payload = if be {
                    u32::from_be_bytes(praw)
                } else {
                    u32::from_le_bytes(praw)
                };
                if (payload & 0x7f) != 82 {
                    return Err(Error::Invalid);
                }
                if extra_const && u64::from(payload >> 7) >= n_consts {
                    return Err(Error::Range);
                }
                8
            } else {
                4
            };
            let a = (word >> 7) & 255;
            let b = (word >> 16) & 255;
            let c = word >> 24;
            let consumes = b == 0 && matches!(op, 68..=70 | 78);
            let produces = match op {
                69 => true,
                68 | 80 => c == 0,
                _ => false,
            };
            if consumes != open {
                return Err(Error::Context);
            }
            open = produces;
            let fields = crate::layout(Dialect::Lua54, form.shape);
            let mut slot = 0usize;
            for (field, kind) in fields.into_iter().zip(form.fields) {
                if kind == Kind::Unused {
                    continue;
                }
                let val = (word >> field.0) & field.mask();
                match kind {
                    Kind::Destination | Kind::Register | Kind::InOut => {
                        let empty_ret = op == 70 && slot == 0 && b == 1;
                        if val >= stack && !(empty_ret && val == stack) {
                            return Err(Error::Range);
                        }
                    }
                    Kind::Rk => {
                        if word & 0x8000 != 0 {
                            if u64::from(val) >= n_consts {
                                return Err(Error::Range);
                            }
                        } else if val >= stack {
                            return Err(Error::Range);
                        }
                    }
                    Kind::Constant => {
                        if u64::from(val) >= n_consts {
                            return Err(Error::Range);
                        }
                    }
                    Kind::Upvalue | Kind::SetUpvalue => {
                        if u64::from(val) >= n_upvals {
                            return Err(Error::Range);
                        }
                    }
                    Kind::Prototype => {
                        if u64::from(val) >= n_protos {
                            return Err(Error::Range);
                        }
                    }
                    Kind::Relative | Kind::Forward | Kind::Backward | Kind::SkipLoop => {
                        let delta = match kind {
                            Kind::Relative => i64::from(val) - i64::from(field.mask() / 2),
                            Kind::Forward => i64::from(val),
                            Kind::Backward => -i64::from(val),
                            _ => i64::from(val) + 1,
                        };
                        let dest_ip = (offset as u64).wrapping_add_signed(4 + delta * 4);
                        let dest = usize::try_from(dest_ip).map_err(|_| Error::Range)?;
                        self.check_target_54(code, dest, be)?;
                    }
                    _ => {}
                }
                slot += 1;
            }
            check_span_54(op, a, b, c, stack)?;
            tags.check_key_54(self, op, word)?;
            if expected.is_some_and(|required| op != required) || (op == 80 && !self.vararg) {
                return Err(Error::Context);
            }
            if matches!(op, 73..=77) {
                self.check_loop(code, offset)?;
            }
            if (matches!(op, 46..=48) && expected != Some(op))
                || (op == 81) != (self.vararg && offset == 0)
                || (op == 81 && a != u32::from(self.parameters))
            {
                return Err(Error::Context);
            }
            match op {
                6 => {
                    self.check_target_54(code, offset + 8, be)?;
                }
                21..=45 => self.check_arithmetic_54(code, offset, word, be, &mut tags)?,
                _ => {}
            }
            expected = match op {
                57..=67 => Some(56),
                76 => Some(77),
                21 | 32 | 33 => Some(47),
                22..=31 => Some(48),
                34..=45 => Some(46),
                _ => None,
            };
            offset += step;
            last_op = op;
        }
        if expected.is_some() || open || !matches!(last_op, 56 | 70..=72) {
            return Err(Error::Context);
        }
        Ok(())
    }

    fn check_code_generic(&self, code: &[u8], cuts: &[usize]) -> Result<()> {
        if code.is_empty() || code.len() & 3 != 0 {
            return Err(Error::Invalid);
        }
        let d = self.format.dialect;
        let mut offset = 0;
        let mut expected = None;
        let mut open = false;
        let mut last = "";
        let mut children = ChildCursor::default();
        let mut tags = Tags::new();
        while offset < code.len() {
            let i = self.decode_group(code, offset, &mut children)?;
            let word = unpack(self.profile(), i.bytes);
            let (consumes, produces) = open_top(d, i.mnemonic, word);
            if consumes != open {
                return Err(Error::Context);
            }
            open = produces;
            let op = i.code as u8;
            let fields = d.form(op).ok_or(Error::Invalid)?.fields;
            let mut roles = fields.into_iter().filter(|k| *k != Kind::Unused);
            for (slot, &operand) in i.operands().iter().enumerate() {
                let role = roles.next().unwrap_or(Kind::Constant);
                match operand {
                    Operand::Reg(r) => {
                        // A zero-value RETURN may refer to the first free slot.
                        let empty =
                            i.mnemonic == "RETURN" && slot == 0 && i.operands[1] == Operand::Imm(1);
                        if r >= u16::from(self.stack_size)
                            && !(empty && r == u16::from(self.stack_size))
                        {
                            return Err(Error::Range);
                        }
                    }
                    Operand::Index(n) => {
                        let bound = match role {
                            Kind::Upvalue | Kind::SetUpvalue => self.upvalue_count,
                            Kind::Prototype => self.child_count,
                            _ => self.constant_count,
                        };
                        if n as u64 >= bound as u64 {
                            return Err(Error::Range);
                        }
                    }
                    Operand::Target(ip) => {
                        let dest = usize::try_from(ip).map_err(|_| Error::Range)?;
                        self.check_target(code, dest)?;
                    }
                    _ => {}
                }
            }
            check_span(d, i.mnemonic, word, self.stack_size)?;
            tags.check_key(self, &i)?;
            if expected.is_some_and(|required| op != required)
                || (i.mnemonic == "VARARG" && !self.vararg)
            {
                return Err(Error::Context);
            }
            if matches!(
                i.mnemonic,
                "FORPREP" | "FORLOOP" | "TFORPREP" | "TFORCALL" | "TFORLOOP"
            ) {
                self.check_loop(code, offset)?;
            }
            expected = if d == Dialect::Lua54 {
                if (matches!(op, 46..=48) && expected != Some(op))
                    || (op == 81) != (self.vararg && offset == 0)
                    || (op == 81 && i.operands[0] != Operand::Imm(self.parameters.into()))
                {
                    return Err(Error::Context);
                }
                match op {
                    6 => {
                        self.check_target(code, offset + 8)?;
                    }
                    21..=45 => self.check_arithmetic(code, offset, &mut tags)?,
                    _ => {}
                }
                match op {
                    57..=67 => Some(56), // comparisons consume the next JMP
                    76 => Some(77),      // TFORCALL and TFORLOOP
                    _ => metamethod_companion(&i),
                }
            } else {
                if i.mnemonic == "LOADBOOL" && i.operands[2] != Operand::Imm(0) {
                    self.check_target(code, offset + 8)?;
                }
                match (d, op) {
                    (Dialect::Lua51, 23..=27 | 33) => Some(22),
                    (Dialect::Lua52, 24..=28) => Some(23),
                    (Dialect::Lua53, 31..=35) => Some(30),
                    (Dialect::Lua52, 34) => Some(35),
                    (Dialect::Lua53, 41) => Some(42),
                    _ => None,
                }
            };
            let end = offset + i.bytes.len();
            let linked = expected.is_some()
                || open
                || i.mnemonic == "LFALSESKIP"
                || (i.mnemonic == "LOADBOOL" && i.operands[2] != Operand::Imm(0));
            if cuts
                .iter()
                .any(|&cut| (offset < cut && cut < end) || (cut == end && linked))
            {
                return Err(Error::Context);
            }
            offset = end;
            last = i.mnemonic;
        }
        if expected.is_some() || open || !matches!(last, "JMP" | "RETURN" | "RETURN0" | "RETURN1") {
            return Err(Error::Context);
        }
        Ok(())
    }

    /// Replace a byte range of complete instructions and move the surviving direct jumps.
    /// New bytes are already linked at the insertion address. Existing targets follow
    /// their old instruction on insertion. Lua 5.4 numeric exits and all loop back
    /// edges stay immediately after the associated step and prep respectively.
    /// A target at the start of a replaced range follows its first replacement.
    /// Removing any other live target is an error.
    ///
    /// Scratch may be modified on failure. Pass the successful slice to Chunk::rewrite
    /// with the appropriate debug policy. This does not update register lifetimes.
    #[cfg(feature = "relocate")]
    pub fn splice<'s>(
        &self,
        range: core::ops::Range<usize>,
        replacement: &[u8],
        scratch: &'s mut [u8],
    ) -> Result<&'s [u8]> {
        if range.start > range.end || range.end > self.code.len() {
            return Err(Error::Range);
        }
        if (range.start | range.end | replacement.len()) & 3 != 0 {
            return Err(Error::Alignment);
        }
        self.check_code_with_cuts(self.code, &[range.start, range.end])?;
        let size = (self.code.len() - range.len())
            .checked_add(replacement.len())
            .ok_or(Error::Overflow)?;
        let out = scratch.get_mut(..size).ok_or(Error::Scratch(size))?;
        let after = range.start + replacement.len();
        out[..range.start].copy_from_slice(&self.code[..range.start]);
        out[range.start..after].copy_from_slice(replacement);
        out[after..].copy_from_slice(&self.code[range.end..]);
        let map = |old: usize| {
            if old < range.start {
                Ok(old)
            } else if old >= range.end {
                Ok(after + (old - range.end))
            } else if old == range.start && !replacement.is_empty() {
                Ok(range.start)
            } else {
                Err(Error::Context)
            }
        };
        let mut after_iterator51 = false;
        for item in self.instructions() {
            let mut i = item?;
            let iterator_jump = after_iterator51;
            after_iterator51 = self.format.dialect == Dialect::Lua51 && i.mnemonic == "TFORLOOP";
            if range.contains(&(i.ip as usize)) {
                continue;
            }
            let mut branch = false;
            // Lua 5.4 FORPREP skips the associated FORLOOP word. Loop
            // back edges resume right after the associated prep. Preserve
            // those boundaries even when the first body/exit word changes.
            let after_partner = iterator_jump
                || matches!(i.mnemonic, "FORLOOP" | "TFORLOOP")
                || self.format.dialect == Dialect::Lua54 && i.mnemonic == "FORPREP";
            for operand in &mut i.operands {
                if let Operand::Target(ip) = operand {
                    let old = *ip as usize;
                    *ip = if after_partner {
                        map(old.checked_sub(4).ok_or(Error::Context)?)? + 4
                    } else {
                        map(old)?
                    } as u64;
                    branch = true;
                }
            }
            if branch {
                let at = map(i.ip as usize)?;
                crate::encode(&i, at as u64, &mut out[at..])?;
            }
        }
        self.check_code_with_cuts(out, &[range.start, after])?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use crate::chunk::Chunk;

    #[test]
    fn check_code_lua54_matches_generic_across_opcodes_and_mutations() {
        extern crate alloc;
        use alloc::vec;
        use alloc::vec::Vec;
        for big in [false, true] {
            let word = if big {
                u32::to_be_bytes
            } else {
                u32::to_le_bytes
            };
            let mut file = Vec::from(*b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n\x04\x08\x08");
            if big {
                file.extend(0x5678i64.to_be_bytes());
                file.extend(370.5f64.to_be_bytes());
            } else {
                file.extend(0x5678i64.to_le_bytes());
                file.extend(370.5f64.to_le_bytes());
            }
            // root_captures=1, source=None, lines 0..0, params=0, vararg=1, stack=8, 2 words (VARARGPREP 0; RETURN0)
            file.extend([1, 0x80, 0x80, 0x80, 0, 1, 8, 0x82]);
            file.extend(word(81));
            file.extend(word(71));
            // 4 constants: nil, int 7, short string "ab", float 1.5
            file.extend([0x84, 0, 3]);
            file.extend(if big {
                7i64.to_be_bytes()
            } else {
                7i64.to_le_bytes()
            });
            file.extend([4, 0x83, b'a', b'b', 19]);
            file.extend(if big {
                1.5f64.to_be_bytes()
            } else {
                1.5f64.to_le_bytes()
            });
            // 1 upvalue (in_stack=1, idx=0, kind=0), 0 children, empty debug
            file.extend([0x81, 1, 0, 0, 0x80, 0x80, 0x80, 0x80, 0x80]);
            let chunk = Chunk::parse(&file).unwrap();
            let p = chunk.prototype(0).unwrap();

            let check_eq = |code: &[u8]| {
                assert_eq!(
                    p.check_code_lua54(code),
                    p.check_code_generic(code, &[]),
                    "big={big} code={code:02x?}"
                );
            };
            // Empty and unaligned
            check_eq(&[]);
            check_eq(&[0, 1, 2]);
            // Every single opcode 0..=85 followed by RETURN0 (and with VARARGPREP prefix)
            for op in 0u32..=85 {
                let mut c = vec![];
                c.extend(word(81));
                c.extend(word(op));
                c.extend(word(71));
                check_eq(&c);
                // Direct start without VARARGPREP
                check_eq(&[word(op), word(71)].concat());
                // Companion words / truncated companion
                for extra in [82u32, 0, 82 | (9 << 7)] {
                    let mut c2 = vec![];
                    c2.extend(word(81));
                    c2.extend(word(op | (1 << 15)));
                    c2.extend(word(extra));
                    c2.extend(word(71));
                    check_eq(&c2);
                }
            }
            // Specific edge cases: LOADKX, NEWTABLE, SETLIST, RETURN empty, CONCAT, LFALSESKIP, SELF, JMP, arithmetic
            let cases: &[&[u32]] = &[
                &[81, 4, 82 | (2 << 7), 71],
                &[81, 4, 82 | (4 << 7), 71],
                &[81, 4, 0, 71],
                &[81, 4],
                &[81, 19, 82, 71],
                &[81, 19, 71],
                &[81, 78 | (1 << 15) | (1 << 16), 82, 71],
                &[81, 78 | (1 << 15) | (1 << 16), 0, 71],
                &[81, 70 | (8 << 7) | (1 << 16)],
                &[81, 70 | (9 << 7) | (1 << 16)],
                &[81, 53 | (1 << 16), 71],
                &[81, 53 | (2 << 16), 71],
                &[81, 53 | (7 << 7) | (2 << 16), 71],
                &[81, 6, 71, 71],
                &[81, 6, 82, 71],
                &[81, 20 | (1 << 15) | (2 << 24), 71],
                &[81, 20 | (1 << 15) | (1 << 24), 71],
                &[81, 56 | (0xff_ffff << 7), 71],
                &[81, 56 | ((0xff_ffff + 1) << 7), 71],
                &[81, 56 | ((0xff_ffff - 1) << 7), 71],
                &[
                    81,
                    21 | (1 << 7) | (128 << 24),
                    47 | (128 << 16) | (6 << 24),
                    71,
                ],
                &[
                    81,
                    22 | (1 << 7) | (1 << 24),
                    48 | (1 << 16) | (7 << 24),
                    71,
                ],
                &[
                    81,
                    22 | (1 << 7) | (2 << 24),
                    48 | (2 << 16) | (7 << 24),
                    71,
                ],
                &[
                    81,
                    34 | (1 << 7) | (1 << 24),
                    46 | (1 << 16) | (6 << 24),
                    71,
                ],
                &[81, 80 | (2 << 24), 71],
                &[81, 80, 68 | (1 << 16), 71],
                &[81, 80, 68, 71],
                &[81, 68, 71],
                &[81, 71, 46],
                &[81, 1],
            ];
            for words in cases {
                let mut bytes = Vec::with_capacity(words.len() * 4);
                for &w in *words {
                    bytes.extend(word(w));
                }
                check_eq(&bytes);
            }
        }
    }
}
