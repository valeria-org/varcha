//! Ordered and atomic transfers. Match the names used by decoding and
//! printing, then use each family's checked encoder for the actual choice.
use super::*;

fn store_operands<'a>(args: &[Operand<'a>], bits: u8) -> Result<[Operand<'a>; 3]> {
    let [source, address] = args else {
        return Err(Error::Operand);
    };
    Ok([*source, Reg(if bits == 64 { XZR } else { WZR }), *address])
}

pub(super) fn candidates(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
    mut consider: impl FnMut(Result<Instruction<'static>>) -> Result<()>,
) -> Result<()> {
    let Some(prefix) = name.as_bytes().first_chunk::<2>() else {
        return Ok(());
    };
    let prefix = prefix.map(|c| c.to_ascii_lowercase());
    let is = |s: &str| name.eq_ignore_ascii_case(s);
    // None of these instructions has a condition field. Only a recognized
    // spelling can produce an operand error.
    let mut offer = |result| {
        if cc.is_some() {
            consider(Err(Error::Operand))
        } else {
            consider(result)
        }
    };
    match &prefix {
        b"rc" => {
            for f in rcw::forms().filter(|f| is(f.mnemonic())) {
                offer(rcw::assemble(p, ip, f, args))?;
            }
            return Ok(());
        }
        b"ld" | b"st" => {
            for f in fpatomic::forms().filter(|f| is(f.mnemonic())) {
                offer(fpatomic::assemble(p, ip, f, args))?;
            }
            // Writeback changes the base as well as accessing memory.
            // Never infer it from a displacement supplied to a plain mnemonic.
            for f in ordered::forms().filter(|f| !f.writeback() && is(f.mnemonic())) {
                offer(f.assemble(p, ip, args))?;
            }
        }
        b"ca" | b"sw" => {}
        _ => return Ok(()),
    }
    for f in lsui::forms().filter(|f| !f.writeback()) {
        if is(f.mnemonic()) {
            offer(f.assemble(p, ip, args))?;
        } else if lsui::store_name(f).is_some_and(is) {
            offer(store_operands(args, f.element_bits()).and_then(|ops| f.assemble(p, ip, &ops)))?;
        }
    }
    for f in atomic::forms() {
        let code = f.code()?;
        if is(atomic::mnemonic(f, code)) {
            offer(atomic::assemble(p, ip, f, args))?;
        } else if atomic::store_name(code).is_some_and(is) {
            offer(
                store_operands(args, f.element_bits())
                    .and_then(|ops| atomic::assemble(p, ip, f, &ops)),
            )?;
        }
    }
    Ok(())
}
