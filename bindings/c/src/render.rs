//! C bindings for inline address names and semantic formatting spans.
use super::*;
use e::printing::{Options, Part, Printer, Radix, Reference, Symbol};

#[repr(C)]
pub struct Token {
    offset: usize,
    len: usize,
    role: u8,
    operand: i8,
}
#[repr(C)]
pub struct AddressName {
    address: u64,
    addend: i64,
    name: Name,
}
#[repr(C)]
pub struct FormatOptions {
    size: u32,
    syntax: u32,
    radix: u32,
    flags: u32,
    names: *const AddressName,
    name_count: usize,
}
#[derive(Default)]
#[repr(C)]
pub struct Counts {
    bytes: usize,
    tokens: usize,
}

pub(super) fn syntax(id: u32) -> Option<e::Syntax> {
    use e::Syntax::*;
    Some(match id {
        0 => Default,
        1 => Intel,
        2 => Gas,
        3 => Nasm,
        4 => Masm,
        5 => Fast,
        _ => return None,
    })
}

struct Request<'a> {
    instruction: e::Instruction<'a>,
    options: Options,
    text_only: bool,
    names: &'a [(u64, Symbol<'a>)],
}

impl Request<'_> {
    fn emit(&self, out: &mut [u8], mut token: impl FnMut(usize, Token)) -> e::Result<Counts> {
        let mut buffer = e::Buffer::new(out);
        let mut count = 0;
        let mut resolve = |r: Reference| {
            self.names
                .binary_search_by_key(&r.address, |x| x.0)
                .ok()
                .map(|n| self.names[n].1)
        };
        let mut observe = |p: Part| {
            token(
                count,
                Token {
                    offset: p.offset,
                    len: p.len,
                    role: p.role as u8,
                    operand: p.operand.map_or(-1, |n| n as i8),
                },
            );
            count += 1;
        };
        let mut printer = Printer::new(
            &mut buffer,
            self.options,
            if self.names.is_empty() {
                None
            } else {
                Some(&mut resolve)
            },
            if self.text_only {
                None
            } else {
                Some(&mut observe)
            },
        );
        e::render(&self.instruction, &mut printer).map_err(|_| e::Error::Unsupported)?;
        let bytes = match buffer.finish() {
            Err(e::Error::Capacity(n)) => n,
            r => r?.len(),
        };
        Ok(Counts {
            bytes,
            tokens: count,
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn va_render(
    view: *const Instruction,
    options: *const FormatOptions,
    out: *mut u8,
    cap: usize,
    tokens: *mut Token,
    token_capacity: usize,
    counts: *mut Counts,
) -> i32 {
    if view.is_null()
        || options.is_null()
        || counts.is_null()
        || unsafe { (*view).size } as usize != size_of::<Instruction>()
        || unsafe { (*options).size } as usize != size_of::<FormatOptions>()
        || (cap != 0 && out.is_null())
        || (token_capacity != 0 && tokens.is_null())
        || cap > isize::MAX as usize
        || token_capacity > isize::MAX as usize / size_of::<Token>()
    {
        return 15;
    }
    guard(|| unsafe {
        counts.write(Counts::default());
        let opts = &*options;
        let Some(syntax) = syntax(opts.syntax) else {
            return Ok(15);
        };
        let radix = match opts.radix {
            0 => Radix::Native,
            1 => Radix::Decimal,
            2 => Radix::Hex,
            _ => return Ok(15),
        };
        if opts.flags & !15 != 0 || (opts.name_count != 0 && opts.names.is_null()) {
            return Ok(15);
        }
        let raw = input(opts.names, opts.name_count)?;
        if raw.windows(2).any(|s| s[0].address >= s[1].address) {
            return Ok(15);
        }
        let mut names = Vec::new();
        names
            .try_reserve_exact(raw.len())
            .map_err(|_| e::Error::Overflow)?;
        for entry in raw {
            if entry.name.len == 0 || entry.name.data.is_null() {
                return Ok(15);
            }
            let name = std::str::from_utf8(input(entry.name.data, entry.name.len)?)
                .map_err(|_| e::Error::Invalid)?;
            names.push((
                entry.address,
                Symbol {
                    name,
                    addend: entry.addend,
                },
            ));
        }
        let request = Request {
            instruction: (*view).printable()?,
            options: Options {
                syntax,
                radix,
                uppercase_mnemonics: opts.flags & 1 != 0,
                uppercase_registers: opts.flags & 2 != 0,
                no_aliases: opts.flags & 4 != 0,
            },
            text_only: opts.flags & 8 != 0,
            names: &names,
        };
        let needed = request.emit(&mut [], |_, _| {})?;
        let short = needed.bytes > cap || needed.tokens > token_capacity;
        let len = needed.bytes;
        counts.write(needed);
        if short {
            return Ok(8);
        }
        // Both passes use the same immutable name table, with no callbacks
        // into foreign code. The receiver can use uninitialized array storage.
        request.emit(output(out, len)?, |index, t| {
            if index < token_capacity {
                tokens.add(index).write(t);
            }
        })?;
        Ok(0)
    })
}
