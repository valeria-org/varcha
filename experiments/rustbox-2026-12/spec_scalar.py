REP = [
("""pub struct Info {
    pub registers: super::Effects,
    pub effects: varcha_core::Effects,""", """pub struct Info {
    /// Backing V and general-purpose registers read and written.
    pub registers: super::Effects,
    /// The instruction's operand and flag effects, narrowed to the taken
    /// path of FCSEL, FCCMP or FCCMPE when NZCV is known.
    pub effects: varcha_core::Effects,"""),
]
