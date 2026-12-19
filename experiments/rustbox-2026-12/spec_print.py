REP = [
("""pub fn format(i: &Instruction<'_>, syntax: varcha_core::Syntax, o: &mut dyn Write) -> Fmt {
    render(i, &mut Printer::plain(o, syntax))
}
pub fn render(""", """/// Write the listing of an A64 instruction with default options. A64 has
/// one assembly syntax, so `syntax` does not change the text. Returns an
/// error for another target or mode, or when `o` fails.
pub fn format(i: &Instruction<'_>, syntax: varcha_core::Syntax, o: &mut dyn Write) -> Fmt {
    render(i, &mut Printer::plain(o, syntax))
}
/// Render through a printer with the shared options. Spans, operand slots
/// and symbol resolution follow the printing contract. Radix, case and
/// alias options apply; the syntax option applies only to x86. Returns an
/// error for another target or mode, or when the output fails.
pub fn render("""),
]
