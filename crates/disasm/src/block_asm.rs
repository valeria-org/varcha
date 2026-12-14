//! Label allocation, caller-owned or growing storage and block placement
//! shared by the two typed assemblers.
use crate::{
    Block, Error, Failure, Label, Mapping, Memory, Operand, Options, Outcome, Profile, Statement,
    assemble_with, check_profile,
};

enum Storage<'buf, 'data> {
    Fixed(&'buf mut [Statement<'data>]),
    #[cfg(feature = "alloc")]
    Owned(alloc::vec::Vec<Statement<'data>>),
}

/// Common storage for the typed assemblers. Use the `arm::Assembler` and
/// `x86::Assembler` aliases to select an instruction family. The constant
/// is the numeric target ID. Construction requires a matching, enabled profile.
/// All emission errors carry the originating statement.
/// An unsuccessful emission neither advances the builder nor changes the
/// next operation's modifiers. Use `with_storage` without an allocator.
pub struct Builder<'buf, 'data, const ISA: u16> {
    pub(crate) profile: Profile,
    storage: Storage<'buf, 'data>,
    count: usize,
    next_label: u32,
}

#[cfg(feature = "alloc")]
impl<'data, const ISA: u16> Builder<'data, 'data, ISA> {
    /// Grow the statements as needed. The borrowed data passed to `data`
    /// must live for the duration of assembly.
    pub fn new(profile: Profile) -> crate::Result<Self> {
        Self::new_with_label_base(profile, 0)
    }
    /// Choose a disjoint label range when building several owned blocks.
    pub fn new_with_label_base(profile: Profile, first: u32) -> crate::Result<Self> {
        Self::start(profile, Storage::Owned(alloc::vec::Vec::new()), first)
    }
}
impl<'buf, 'data, const ISA: u16> Builder<'buf, 'data, ISA> {
    fn start(
        profile: Profile,
        storage: Storage<'buf, 'data>,
        next_label: u32,
    ) -> crate::Result<Self> {
        if profile.target as u16 != ISA {
            return Err(Error::Profile);
        }
        // This verifies the mode and option bits using the same backend
        // profile check as every instruction, including the empty-block case.
        check_profile(profile)?;
        Ok(Self {
            profile,
            storage,
            count: 0,
            next_label,
        })
    }
    pub fn with_storage(
        profile: Profile,
        slots: &'buf mut [Statement<'data>],
    ) -> crate::Result<Self> {
        Self::with_label_base(profile, slots, 0)
    }
    pub fn with_label_base(
        profile: Profile,
        slots: &'buf mut [Statement<'data>],
        first: u32,
    ) -> crate::Result<Self> {
        Self::start(profile, Storage::Fixed(slots), first)
    }
    pub const fn profile(&self) -> Profile {
        self.profile
    }
    pub const fn len(&self) -> usize {
        self.count
    }
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    pub(crate) fn error(&self, reason: Error) -> Failure {
        Failure {
            statement: self.count,
            reason,
        }
    }
    pub(crate) fn append(&mut self, statement: Statement<'data>) -> Outcome<()> {
        let at = self.count;
        let next = at
            .checked_add(1)
            .ok_or_else(|| self.error(Error::Overflow))?;
        match &mut self.storage {
            Storage::Fixed(slots) => {
                *slots.get_mut(at).ok_or(Failure {
                    statement: at,
                    reason: Error::Scratch(next),
                })? = statement;
            }
            #[cfg(feature = "alloc")]
            Storage::Owned(items) => {
                items.try_reserve(1).map_err(|_| Failure {
                    statement: at,
                    reason: Error::Overflow,
                })?;
                items.push(statement);
            }
        }
        self.count = next;
        Ok(())
    }
    pub fn label(&mut self) -> Outcome<Label> {
        let id = self.next_label;
        self.next_label = id
            .checked_add(1)
            .ok_or_else(|| self.error(Error::Overflow))?;
        Ok(Label(id))
    }
    pub fn bind(&mut self, label: Label) -> Outcome<()> {
        self.append(Statement::Bind(label))
    }
    pub fn align(&mut self, alignment: u32, fill: u8) -> Outcome<()> {
        self.push(Statement::Align { alignment, fill })
    }
    pub fn data(&mut self, data: &'data [u8]) -> Outcome<()> {
        self.append(Statement::Data(data))
    }

    /// Append a statement without dropping source bytes. Unlike exact
    /// construction, decoded instructions retain their original location
    /// and participate in source mapping and internal target resolution.
    /// The input must remain live through assembly. Operand encoding and
    /// displacement checks use final placement.
    pub fn push(&mut self, statement: Statement<'data>) -> Outcome<()> {
        match &statement {
            Statement::Instruction(i) | Statement::Reference(i, ..) => {
                if i.profile != self.profile {
                    return Err(self.error(Error::Profile));
                }
                if let Statement::Reference(_, slot, _) = &statement {
                    self.check_reference(i, *slot)?;
                }
            }
            Statement::Align { alignment, .. } if !alignment.is_power_of_two() => {
                return Err(self.error(Error::Alignment));
            }
            _ => {}
        }
        self.append(statement)
    }
    pub(crate) fn check_reference(
        &self,
        i: &crate::Instruction<'_>,
        operand: usize,
    ) -> Outcome<()> {
        let absolute = match i.profile.target {
            // An absolute memory address, an address immediate or a far
            // pointer offset takes the label's address in its own field.
            #[cfg(feature = "x86")]
            crate::Target::X86 => crate::x86::address_operand(i, operand).is_some(),
            _ => false,
        };
        if absolute
            || matches!(
                i.operands().get(operand),
                Some(
                    Operand::Target(_)
                        | Operand::Mem(Memory {
                            target: Some(_),
                            ..
                        })
                )
            )
        {
            Ok(())
        } else {
            Err(self.error(Error::Operand))
        }
    }
    pub fn block(&self, base: u64) -> Block<'_> {
        let statements = match &self.storage {
            Storage::Fixed(slots) => &slots[..self.count],
            #[cfg(feature = "alloc")]
            Storage::Owned(items) => items.as_slice(),
        };
        Block { base, statements }
    }
    /// Layout into caller buffers. Supply one mapping per statement.
    pub fn assemble_into(
        &self,
        base: u64,
        map: &mut [Mapping],
        out: &mut [u8],
        options: Options<'_>,
    ) -> Outcome<usize> {
        assemble_with(&[self.block(base)], map, out, options)
    }
    #[cfg(feature = "alloc")]
    pub fn assemble(&self, base: u64) -> Outcome<Assembled> {
        self.assemble_with(base, Options::default())
    }
    #[cfg(feature = "alloc")]
    pub fn assemble_with(&self, base: u64, options: Options<'_>) -> Outcome<Assembled> {
        let blocks = [self.block(base)];
        let (bytes, map) = crate::assemble_owned_with(&blocks, options)?;
        let mut records = alloc::vec::Vec::new();
        crate::visit_layout(&blocks, &map, &bytes, |r| records.push(r))?;
        Ok(Assembled {
            base,
            bytes,
            map,
            records,
        })
    }
}

#[cfg(feature = "alloc")]
#[derive(Debug, Clone)]
pub struct Assembled {
    pub base: u64,
    pub bytes: alloc::vec::Vec<u8>,
    pub map: alloc::vec::Vec<Mapping>,
    pub records: alloc::vec::Vec<crate::Record>,
}
