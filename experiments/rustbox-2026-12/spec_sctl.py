REP = [
("""pub enum FpcrRead {
    None = 0,
    /// Only the passing path of an unresolved conditional compare uses FPCR.
    Conditional = 1,
    Always = 2,
}""", """pub enum FpcrRead {
    /// The operation does not read FPCR, as for FMOV, FCSEL or a failed
    /// FCCMP condition.
    None = 0,
    /// Only the passing path of an unresolved conditional compare uses FPCR.
    Conditional = 1,
    /// The operation reads FPCR.
    Always = 2,
}"""),
("""    pub available: bool,
    pub fpcr_read: FpcrRead,
    /// Conservative union""", """    pub available: bool,
    /// Use of FPCR by the operation.
    pub fpcr_read: FpcrRead,
    /// Conservative union"""),
]
