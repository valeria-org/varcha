#[cfg(all(
    feature = "x86",
    feature = "asm",
    feature = "relocate",
    feature = "format",
    feature = "evm"
))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use varcha::x86::{Assembler, Mnemonic, Modifiers, Register};
    use varcha::{
        Block, Decoder, Display, Error, Mapping, Operand, State, Statement, Syntax, assemble, evm,
        step, x86,
    };
    let p = x86::DEFAULT;
    let mut slots = [Statement::Data(&[]); 5];
    let mut a = Assembler::with_storage(p, &mut slots)?;
    let exit = a.label()?;
    let r18 = Register::gpr(18, 64)?;
    a.emit(
        Mnemonic::Add,
        (r18, Register::RAX, Register::RBX),
        Modifiers::NF,
    )?;
    a.jz(exit)?;
    a.mov(Register::RCX, r18)?;
    let tail = [Statement::Bind(exit), Statement::Instruction(x86::ret(p)?)];
    let blocks = [
        a.block(0x1000),
        Block {
            base: 0x2000,
            statements: &tail,
        },
    ];
    let mut out = [0; 64];
    let mut map = [Mapping::default(); 5];
    let n = assemble(&blocks, &mut map, &mut out)?;
    for m in map.iter().filter(|m| m.len > 0) {
        let b = &out[m.offset..m.offset + m.len];
        let i = Decoder::with_ip(p, b, m.ip)?.try_decode()?.unwrap();
        println!("{:04x}  {:02x?}  {}", i.ip, b, Display(&i, Syntax::Intel));
        if m.widened {
            assert_eq!(i.operands[0], Operand::Target(0x2000))
        }
    }
    assert!(map[1].widened);
    assert_eq!(map[4].offset + 1, n);
    let partial = [0x61, 0xab];
    assert_eq!(
        step(evm::DEFAULT, &partial, 0, State::default(), false),
        Err(Error::NeedMore(1))
    );
    let i = Decoder::new(evm::DEFAULT, &partial)?.try_decode()?.unwrap();
    println!(
        "{} consumes {} bytes, advances {}",
        Display(&i, Syntax::Default),
        i.bytes.len(),
        i.advance
    );
    Ok(())
}
#[cfg(not(all(
    feature = "x86",
    feature = "asm",
    feature = "relocate",
    feature = "format",
    feature = "evm"
)))]
fn main() {
    eprintln!("Select --features all to run the tour.")
}
