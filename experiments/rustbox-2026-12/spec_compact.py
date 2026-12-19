REP = [
("""impl CompactDecoder {
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        Ok(Self { profile })
    }
    pub const fn profile(&self) -> Profile {""", """impl CompactDecoder {
    /// A reader for `profile`. Returns [`Error::Profile`] when
    /// [`check_profile`] rejects it.
    pub fn new(profile: Profile) -> Result<Self> {
        check_profile(profile)?;
        Ok(Self { profile })
    }
    /// The profile this reader decodes with.
    pub const fn profile(&self) -> Profile {"""),
("""impl<'a> CompactInstruction<'a> {
    pub const fn profile(&self) -> &'a Profile {
        self.profile
    }
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub const fn len(&self) -> usize {
        self.bytes().len()
    }
    pub const fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }
    pub const fn code(&self) -> u32 {
        self.code
    }
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    pub const fn flow(&self) -> Flow {
        self.flow
    }
    pub const fn is_available(&self) -> bool {""", """impl<'a> CompactInstruction<'a> {
    /// The decoder's profile.
    pub const fn profile(&self) -> &'a Profile {
        self.profile
    }
    /// Address of the instruction.
    pub const fn ip(&self) -> u64 {
        self.ip
    }
    /// The encoded bytes, borrowed from the input. A64 uses four.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Encoded length in bytes, four for A64.
    pub const fn len(&self) -> usize {
        self.bytes().len()
    }
    /// Always false. A decoded instruction has at least one byte.
    pub const fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }
    /// Form ID.
    pub const fn code(&self) -> u32 {
        self.code
    }
    /// Decoder modifiers.
    pub const fn modifiers(&self) -> u64 {
        self.modifiers
    }
    /// Structural control flow.
    pub const fn flow(&self) -> Flow {
        self.flow
    }
    /// Whether the decoding profile supports this form.
    pub const fn is_available(&self) -> bool {"""),
("""    pub fn summary(&self, position: usize) -> Summary {""", """    /// The summary of this view, equal to what [`CompactDecoder::scan`]
    /// returns for the same input. `position` is the instruction's offset
    /// in the caller's input.
    pub fn summary(&self, position: usize) -> Summary {"""),
("""    pub fn mnemonic(&self) -> &'static str {
        if self.kind == Kind::Extended {""", """    /// Mnemonic in lower case. Extension forms decode the word again to
    /// find it.
    pub fn mnemonic(&self) -> &'static str {
        if self.kind == Kind::Extended {"""),
]
