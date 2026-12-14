//! One case per listing option, mirroring iced's FormatterOptions. Each
//! listing is also rendered with spans, which must cover the text exactly.
#![cfg(feature = "format")]
use varcha_core::{
    Profile, Syntax,
    Syntax::*,
    printing::{Options, Part, Printer, Reference, Role, Symbol},
};
use varcha_x86::*;

fn bytes(hex: &str) -> Vec<u8> {
    let hex: String = hex.split_whitespace().collect();
    (0..hex.len() / 2)
        .map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap())
        .collect()
}

fn listing(mode: u32, hex: &str, f: &FormatOptions<'_>) -> String {
    let raw = bytes(hex);
    let p = Profile { mode, ..DEFAULT };
    let (i, _) = decode_fields(p, &raw, 0x1000, true).unwrap();
    assert_eq!(i.bytes, raw.as_slice(), "{hex}");
    let mut plain = String::new();
    format_with(&i, f, &mut plain).unwrap();
    let mut text = String::new();
    let mut parts = Vec::<Part>::new();
    render_with(
        &i,
        f,
        &mut Printer::new(
            &mut text,
            Options::default(),
            None,
            Some(&mut |p| parts.push(p)),
        ),
    )
    .unwrap();
    assert_eq!(text, plain, "{hex}");
    let mut end = 0;
    for part in &parts {
        assert_eq!(part.offset, end, "{text}");
        assert!(part.len > 0);
        end += part.len;
    }
    assert_eq!(end, text.len(), "{text}");
    assert_eq!(
        parts.iter().filter(|p| p.role == Role::Mnemonic).count(),
        1,
        "{text}"
    );
    plain
}

fn with(syntax: Syntax, edit: impl FnOnce(&mut FormatOptions<'static>)) -> FormatOptions<'static> {
    let mut f = FormatOptions::new(syntax);
    edit(&mut f);
    f
}

fn check(mode: u32, hex: &str, f: &FormatOptions<'_>, expected: &str) {
    assert_eq!(listing(mode, hex, f), expected, "{hex} {:?}", f.syntax);
}

#[test]
fn defaults_reproduce_format_and_render() {
    let inputs = [
        "4889d8",
        "488b45f0",
        "c7444 8ee88a9cbed",
        "64f3a4",
        "62f14e9b51d3",
        "0fc2cd05",
        "8a0d78563412",
        "e800000000",
        "6aa5",
        "dec1",
    ];
    for hex in inputs {
        let raw = bytes(hex);
        let (i, _) = decode_fields(DEFAULT, &raw, 0x1000, true).unwrap();
        for syntax in [Default, Intel, Gas, Nasm, Masm, Fast] {
            let mut a = String::new();
            format(&i, syntax, &mut a).unwrap();
            assert_eq!(listing(64, hex, &FormatOptions::new(syntax)), a);
            let mut b = String::new();
            render(&i, &mut Printer::plain(&mut b, syntax)).unwrap();
            assert_eq!(a, b);
            let shared = Options {
                syntax,
                uppercase_mnemonics: true,
                ..Options::default()
            };
            let mut c = String::new();
            render(&i, &mut Printer::new(&mut c, shared, None, None)).unwrap();
            let mut d = String::new();
            format_with(&i, &FormatOptions::from_printing(&shared), &mut d).unwrap();
            assert_eq!(c, d);
        }
    }
}

#[test]
fn letter_case() {
    let rep = "64f3a4";
    check(
        64,
        rep,
        &with(Intel, |f| f.uppercase_prefixes = true),
        "REP movsb byte ptr es:[rdi], byte ptr fs:[rsi]",
    );
    check(
        64,
        rep,
        &with(Intel, |f| f.uppercase_mnemonics = true),
        "rep MOVSB byte ptr es:[rdi], byte ptr fs:[rsi]",
    );
    check(
        64,
        rep,
        &with(Intel, |f| f.uppercase_registers = true),
        "rep movsb byte ptr ES:[RDI], byte ptr FS:[RSI]",
    );
    check(
        64,
        rep,
        &with(Intel, |f| f.uppercase_keywords = true),
        "rep movsb BYTE PTR es:[rdi], BYTE PTR fs:[rsi]",
    );
    check(
        64,
        rep,
        &with(Intel, |f| *f = f.uppercase_all()),
        "REP MOVSB BYTE PTR ES:[RDI], BYTE PTR FS:[RSI]",
    );
    check(
        64,
        rep,
        &with(Gas, |f| *f = f.uppercase_all()),
        "REP MOVSB %FS:(%RSI), %ES:(%RDI)",
    );
    let sqrt = "62f14e9b51d3";
    check(
        64,
        sqrt,
        &with(Intel, |f| f.uppercase_decorators = true),
        "vsqrtss xmm2{k3}{Z}, xmm6, xmm3, {RN-SAE}",
    );
    check(
        64,
        sqrt,
        &with(Masm, |f| *f = f.uppercase_all()),
        "VSQRTSS XMM2{K3}{Z}, XMM6, XMM3{RN-SAE}",
    );
    // Numbers keep their spelling.
    check(
        64,
        "b8ffffffff",
        &with(Masm, |f| *f = f.uppercase_all()),
        "MOV EAX, 0ffffffffh",
    );
}

#[test]
fn operand_layout() {
    let mov = "0f20e1";
    check(
        64,
        mov,
        &with(Intel, |f| f.first_operand_char_index = 8),
        "mov     rcx, cr4",
    );
    check(
        64,
        mov,
        &with(Intel, |f| {
            f.first_operand_char_index = 8;
            f.tab_size = 4;
        }),
        "mov\t\trcx, cr4",
    );
    check(
        64,
        mov,
        &with(Intel, |f| f.first_operand_char_index = 2),
        "mov rcx, cr4",
    );
    check(
        64,
        mov,
        &with(Intel, |f| f.space_after_operand_separator = false),
        "mov rcx,cr4",
    );
    check(
        64,
        mov,
        &with(Fast, |f| f.space_after_operand_separator = true),
        "mov rcx, cr4",
    );
    let store = "c74448ee88a9cbed";
    check(
        64,
        store,
        &FormatOptions::new(Intel),
        "mov dword ptr [rax + rcx*2 - 0x12], 0xedcba988",
    );
    check(
        64,
        store,
        &with(Intel, |f| f.space_between_memory_add_operators = false),
        "mov dword ptr [rax+rcx*2-0x12], 0xedcba988",
    );
    check(
        64,
        store,
        &with(Intel, |f| f.space_between_memory_mul_operators = true),
        "mov dword ptr [rax + rcx * 2 - 0x12], 0xedcba988",
    );
    check(
        64,
        store,
        &with(Intel, |f| f.space_after_memory_bracket = true),
        "mov dword ptr [ rax + rcx*2 - 0x12 ], 0xedcba988",
    );
    check(
        64,
        store,
        &with(Intel, |f| f.scale_before_index = true),
        "mov dword ptr [rax + 2*rcx - 0x12], 0xedcba988",
    );
    check(
        64,
        store,
        &with(Gas, |f| f.gas_space_after_memory_operand_comma = true),
        "movl $0xedcba988, -0x12(%rax, %rcx, 2)",
    );
    check(
        64,
        store,
        &with(Gas, |f| f.space_after_memory_bracket = true),
        "movl $0xedcba988, -0x12( %rax,%rcx,2 )",
    );
    check(
        64,
        store,
        &with(Gas, |f| f.gas_naked_registers = true),
        "movl $0xedcba988, -0x12(rax,rcx,2)",
    );
    check(
        64,
        "8b0c10",
        &with(Intel, |f| f.always_show_scale = true),
        "mov ecx, dword ptr [rax + rdx*1]",
    );
    check(
        64,
        "8a4000",
        &with(Intel, |f| f.show_zero_displacements = true),
        "mov al, byte ptr [rax + 0]",
    );
    check(
        64,
        "8a4000",
        &with(Gas, |f| f.show_zero_displacements = true),
        "movb 0(%rax), %al",
    );
    check(
        16,
        "8a4000",
        &with(Nasm, |f| f.show_zero_displacements = true),
        "mov al, byte [bx + si + 0]",
    );
}

#[test]
fn segment_registers() {
    let all = |s| with(s, |f| f.always_show_segment_register = true);
    check(
        64,
        "8b0c10",
        &all(Intel),
        "mov ecx, dword ptr ds:[rax + rdx]",
    );
    check(
        64,
        "8b45f0",
        &all(Intel),
        "mov eax, dword ptr ss:[rbp - 0x10]",
    );
    check(64, "8b0c10", &all(Nasm), "mov ecx, dword [ds:rax + rdx]");
    check(64, "8b0c10", &all(Gas), "movl %ds:(%rax,%rdx,1), %ecx");
    check(64, "8b0c10", &all(Fast), "mov ecx,ds:[rax+rdx]");
    // MASM adds DS to displacement-only addresses in legacy modes.
    let ds = with(Masm, |f| f.masm_add_ds_prefix32 = true);
    check(
        32,
        "8b0d78563412",
        &FormatOptions::new(Masm),
        "mov ecx, dword ptr [12345678h]",
    );
    check(32, "8b0d78563412", &ds, "mov ecx, dword ptr ds:[12345678h]");
    check(64, "8b0c2578563412", &ds, "mov ecx, dword ptr [12345678h]");
    check(64, "26 01c8", &FormatOptions::new(Intel), "add eax, ecx");
    check(
        64,
        "26 01c8",
        &with(Intel, |f| f.show_useless_prefixes = true),
        "es add eax, ecx",
    );
    check(
        64,
        "67 01c8",
        &with(Nasm, |f| f.show_useless_prefixes = true),
        "a32 add eax, ecx",
    );
}

#[test]
fn numbers() {
    let imm = "b878563412";
    check(
        64,
        imm,
        &with(Intel, |f| f.number_base = NumberBase::Decimal),
        "mov eax, 305419896",
    );
    check(
        64,
        imm,
        &with(Intel, |f| f.number_base = NumberBase::Octal),
        "mov eax, 02215053170",
    );
    check(
        64,
        imm,
        &with(Masm, |f| f.number_base = NumberBase::Octal),
        "mov eax, 2215053170o",
    );
    check(
        64,
        imm,
        &with(Gas, |f| f.number_base = NumberBase::Octal),
        "movl $02215053170, %eax",
    );
    check(
        64,
        imm,
        &with(Nasm, |f| f.number_base = NumberBase::Octal),
        "mov eax, 0o2215053170",
    );
    check(
        64,
        imm,
        &with(Intel, |f| f.number_base = NumberBase::Binary),
        "mov eax, 0b10010001101000101011001111000",
    );
    check(
        64,
        imm,
        &with(Masm, |f| f.number_base = NumberBase::Binary),
        "mov eax, 10010001101000101011001111000b",
    );
    check(
        64,
        imm,
        &with(Gas, |f| f.number_base = NumberBase::Binary),
        "movl $0b10010001101000101011001111000, %eax",
    );
    check(
        64,
        imm,
        &with(Intel, |f| f.digit_separator = "_"),
        "mov eax, 0x1234_5678",
    );
    check(
        64,
        imm,
        &with(Intel, |f| {
            f.digit_separator = "'";
            f.number_base = NumberBase::Decimal;
        }),
        "mov eax, 305'419'896",
    );
    check(
        64,
        imm,
        &with(Intel, |f| {
            f.digit_separator = "_";
            f.hex.group = 2;
        }),
        "mov eax, 0x12_34_56_78",
    );
    check(
        64,
        imm,
        &with(Intel, |f| {
            f.hex.prefix = "";
            f.hex.suffix = "h";
        }),
        "mov eax, 12345678h",
    );
    check(
        64,
        "b8abcdef00",
        &with(Intel, |f| f.uppercase_hex = true),
        "mov eax, 0xEFCDAB",
    );
    check(
        64,
        "b8abcdef00",
        &with(Masm, |f| f.add_leading_zero_to_hex_numbers = false),
        "mov eax, efcdabh",
    );
    check(
        64,
        "83c005",
        &with(Intel, |f| f.small_hex_numbers_in_decimal = false),
        "add eax, 0x5",
    );
    check(64, "83c005", &FormatOptions::new(Intel), "add eax, 5");
    check(
        64,
        "66b83400",
        &with(Intel, |f| f.leading_zeros = true),
        "mov ax, 0x0034",
    );
    check(
        64,
        "b834000000",
        &with(Masm, |f| f.leading_zeros = true),
        "mov eax, 00000034h",
    );
    check(
        64,
        "e800000000",
        &with(Intel, |f| f.branch_leading_zeros = true),
        "call 0x0000000000001005",
    );
    check(
        32,
        "e800000000",
        &with(Masm, |f| f.branch_leading_zeros = true),
        "call 00001005h",
    );
    check(
        64,
        "8b85f0ffffff",
        &with(Intel, |f| f.displacement_leading_zeros = true),
        "mov eax, dword ptr [rbp - 0x00000010]",
    );
    check(
        64,
        "8b45f0",
        &with(Intel, |f| f.signed_memory_displacements = false),
        "mov eax, dword ptr [rbp + 0xfffffffffffffff0]",
    );
    check(
        32,
        "8b45f0",
        &with(Intel, |f| f.signed_memory_displacements = false),
        "mov eax, dword ptr [ebp + 0xfffffff0]",
    );
    check(
        16,
        "8a870080",
        &with(Intel, |f| f.signed_memory_displacements = false),
        "mov al, byte ptr [bx + 0x8000]",
    );
    check(
        16,
        "8a870080",
        &FormatOptions::new(Intel),
        "mov al, byte ptr [bx - 0x8000]",
    );
}

#[test]
fn immediates() {
    let signed = |s| with(s, |f| f.immediates = Immediates::Signed);
    check(64, "b080", &signed(Intel), "mov al, -0x80");
    check(64, "66b80080", &signed(Masm), "mov ax, -8000h");
    check(64, "b800000080", &signed(Gas), "movl $-0x80000000, %eax");
    check(
        64,
        "48b80000000000000080",
        &signed(Intel),
        "mov rax, -0x8000000000000000",
    );
    check(64, "c8000080", &signed(Intel), "enter 0, -0x80");
    check(64, "b07f", &signed(Intel), "mov al, 0x7f");
    let unsigned = with(Intel, |f| f.immediates = Immediates::Unsigned);
    check(64, "83c8ff", &unsigned, "or eax, 0xffffffff");
    check(64, "4883c8ff", &unsigned, "or rax, 0xffffffffffffffff");
    check(64, "83c8ff", &FormatOptions::new(Intel), "or eax, -1");
    check(64, "83c8ff", &FormatOptions::new(Fast), "or eax,0FFFFFFFFh");
    check(
        64,
        "83c8ff",
        &with(Fast, |f| f.immediates = Immediates::Natural),
        "or eax,-1h",
    );
    let nasm = with(Nasm, |f| f.nasm_show_sign_extended_immediate_size = true);
    check(64, "4883caa5", &nasm, "or rdx, byte -0x5b");
    check(64, "4881caa5000000", &nasm, "or rdx, dword 0xa5");
    check(64, "81caa5000000", &nasm, "or edx, 0xa5");
    check(64, "666aa5", &nasm, "push word -0x5b");
    check(64, "6aa5", &nasm, "push byte -0x5b");
    // NASM rejects `push dword` in 64-bit code.
    check(64, "685aa51234", &nasm, "push qword 0x3412a55a");
    check(64, "664f685aa51234", &nasm, "push qword 0x3412a55a");
    check(32, "685aa51234", &nasm, "push 0x3412a55a");
}

#[test]
fn memory_sizes() {
    let size = |s, m| with(s, |f| f.memory_size = m);
    check(
        64,
        "8a4001",
        &FormatOptions::new(Intel),
        "mov al, byte ptr [rax + 1]",
    );
    check(
        64,
        "8a4001",
        &size(Intel, MemorySize::Default),
        "mov al, [rax + 1]",
    );
    check(
        64,
        "8a4001",
        &size(Nasm, MemorySize::Default),
        "mov al, [rax + 1]",
    );
    check(
        64,
        "c60005",
        &size(Intel, MemorySize::Default),
        "mov byte ptr [rax], 5",
    );
    check(
        64,
        "c60005",
        &size(Intel, MemorySize::Minimal),
        "mov byte ptr [rax], 5",
    );
    check(
        64,
        "c60005",
        &size(Intel, MemorySize::Never),
        "mov [rax], 5",
    );
    check(
        64,
        "0fb600",
        &size(Intel, MemorySize::Default),
        "movzx eax, byte ptr [rax]",
    );
    // MOVZX and MOVSX take a byte or word source for one destination.
    // GNU as rejects `movzx bx, [rax]`.
    check(
        64,
        "660fb718",
        &size(Intel, MemorySize::Default),
        "movzx bx, word ptr [rax]",
    );
    check(
        64,
        "660fbf18",
        &size(Intel, MemorySize::Minimal),
        "movsx bx, word ptr [rax]",
    );
    check(
        64,
        "660f6f00",
        &size(Intel, MemorySize::Default),
        "movdqa xmm0, [rax]",
    );
    check(
        64,
        "f30f7e00",
        &size(Intel, MemorySize::Default),
        "movq xmm0, qword ptr [rax]",
    );
    check(
        64,
        "f30f7e00",
        &size(Intel, MemorySize::Minimal),
        "movq xmm0, [rax]",
    );
    // A narrowing conversion keeps the source length.
    check(
        64,
        "c5f95a00",
        &size(Intel, MemorySize::Default),
        "vcvtpd2ps xmm0, xmmword ptr [rax]",
    );
    check(64, "8b00", &FormatOptions::new(Fast), "mov eax,[rax]");
    check(
        64,
        "8b00",
        &size(Fast, MemorySize::Always),
        "mov eax,dword ptr [rax]",
    );
    check(
        64,
        "c60005",
        &FormatOptions::new(Fast),
        "mov byte ptr [rax],5h",
    );
    check(64, "c60005", &size(Fast, MemorySize::Never), "mov [rax],5h");
    check(
        64,
        "8b00",
        &size(Gas, MemorySize::Never),
        "movl (%rax), %eax",
    );
}

#[test]
fn addresses_and_branches() {
    let rip = "8a0d78563412";
    check(
        64,
        rip,
        &FormatOptions::new(Intel),
        "mov cl, byte ptr [rip + 0x12345678]",
    );
    check(
        64,
        rip,
        &with(Intel, |f| f.rip_relative_addresses = false),
        "mov cl, byte ptr [0x1234667e]",
    );
    check(
        64,
        rip,
        &with(Gas, |f| f.rip_relative_addresses = false),
        "movb 0x1234667e, %cl",
    );
    check(
        64,
        rip,
        &FormatOptions::new(Nasm),
        "mov cl, byte [rel 0x1234667e]",
    );
    check(
        64,
        rip,
        &with(Nasm, |f| f.rip_relative_addresses = true),
        "mov cl, byte [rip + 0x12345678]",
    );
    check(64, rip, &FormatOptions::new(Fast), "mov cl,[1234667Eh]");
    check(
        64,
        rip,
        &with(Fast, |f| f.rip_relative_addresses = true),
        "mov cl,[rip+12345678h]",
    );
    let size = |s| with(s, |f| f.show_branch_size = true);
    check(64, "7000", &size(Intel), "jo short 0x1002");
    check(64, "0f8000000000", &size(Intel), "jo 0x1006");
    check(64, "0f8000000000", &size(Nasm), "jo near 0x1006");
    check(64, "e900000000", &size(Nasm), "jmp 0x1005");
    check(64, "7000", &size(Masm), "jo short 1002h");
    check(64, "e900000000", &size(Masm), "jmp near ptr 1005h");
    check(64, "e800000000", &size(Masm), "call 1005h");
    check(64, "e2fe", &size(Nasm), "loop 0x1000");
    check(64, "ebfe", &size(Nasm), "jmp short 0x1000");
    check(64, "7000", &size(Gas), "jo 0x1002");
    check(
        64,
        "7000",
        &with(Intel, |f| {
            f.show_branch_size = true;
            f.uppercase_keywords = true;
        }),
        "jo SHORT 0x1002",
    );
}

#[test]
fn pseudo_operations() {
    let pseudo = |s| with(s, |f| f.use_pseudo_ops = true);
    check(64, "0fc2cd05", &pseudo(Intel), "cmpnltps xmm1, xmm5");
    check(64, "0fc2cd05", &pseudo(Gas), "cmpnltps %xmm5, %xmm1");
    check(64, "0fc2cd08", &pseudo(Intel), "cmpps xmm1, xmm5, 8");
    check(64, "f20fc2cd00", &pseudo(Intel), "cmpeqsd xmm1, xmm5");
    check(
        64,
        "c5c8c2d308",
        &pseudo(Intel),
        "vcmpeq_uqps xmm2, xmm6, xmm3",
    );
    check(
        64,
        "c5c8c2d31f",
        &pseudo(Masm),
        "vcmptrue_usps xmm2, xmm6, xmm3",
    );
    check(
        64,
        "660f3a44c101",
        &pseudo(Intel),
        "pclmulhqlqdq xmm0, xmm1",
    );
    check(64, "660f3a44c111", &pseudo(Nasm), "pclmulhqhqdq xmm0, xmm1");
    check(
        64,
        "660f3a44c102",
        &pseudo(Intel),
        "pclmulqdq xmm0, xmm1, 2",
    );
    check(64, "dec1", &pseudo(Intel), "faddp");
    check(64, "dec1", &FormatOptions::new(Intel), "faddp st(1), st");
    check(64, "d9c9", &pseudo(Intel), "fxch");
    check(64, "d9ca", &pseudo(Intel), "fxch st(2)");
    check(64, "dec2", &pseudo(Intel), "faddp st(2), st");
    check(
        64,
        "d8c3",
        &with(Intel, |f| f.prefer_st0 = true),
        "fadd st(0), st(3)",
    );
    check(64, "d8c3", &FormatOptions::new(Intel), "fadd st, st(3)");
}

#[test]
fn condition_codes() {
    let mut f = FormatOptions::new(Intel);
    f.conditions.b = ConditionB::C;
    f.conditions.e = ConditionE::Z;
    f.conditions.ne = ConditionNe::Nz;
    f.conditions.a = ConditionA::Nbe;
    f.conditions.ge = ConditionGe::Nl;
    check(64, "7200", &f, "jc 0x1002");
    check(64, "0f44c1", &f, "cmovz eax, ecx");
    check(64, "0f95c0", &f, "setnz al");
    check(64, "7700", &f, "jnbe 0x1002");
    check(64, "7d00", &f, "jnl 0x1002");
    check(64, "e1fe", &f, "loopz 0x1000");
    check(64, "e0fe", &f, "loopnz 0x1000");
    check(
        64,
        "f3a6",
        &f,
        "repz cmpsb byte ptr [rsi], byte ptr es:[rdi]",
    );
    check(64, "f2ae", &f, "repnz scasb al, byte ptr es:[rdi]");
    check(64, "7300", &f, "jae 0x1002");
    f.conditions.b = ConditionB::Nae;
    f.conditions.ae = ConditionAe::Nc;
    check(64, "7200", &f, "jnae 0x1002");
    check(64, "7300", &f, "jnc 0x1002");
    let mut g = FormatOptions::new(Gas);
    g.conditions.be = ConditionBe::Na;
    check(64, "0f46c1", &g, "cmovna %ecx, %eax");
}

#[test]
fn gas_suffixes() {
    let force = with(Gas, |f| f.gas_show_mnemonic_size_suffix = true);
    check(64, "4801ce", &force, "addq %rcx, %rsi");
    check(64, "0fa3c8", &force, "btl %ecx, %eax");
    check(64, "480fc8", &force, "bswapq %rax");
    check(64, "0f44c1", &force, "cmovel %ecx, %eax");
    check(64, "ff10", &force, "callq *(%rax)");
    check(64, "c3", &force, "retq");
    check(64, "50", &force, "pushq %rax");
    check(64, "660f6f00", &force, "movdqa (%rax), %xmm0");
    check(64, "0fa3c8", &FormatOptions::new(Gas), "bt %ecx, %eax");
}

#[test]
fn symbols() {
    let raw = bytes("e800000000");
    let (i, _) = decode_fields(DEFAULT, &raw, 0x1000, true).unwrap();
    for (show, expected) in [(false, "call target"), (true, "call target (0x1005)")] {
        let f = with(Intel, |f| f.show_symbol_address = show);
        let mut text = String::new();
        let mut resolve = |r: Reference| (r.address == 0x1005).then(|| Symbol::new("target"));
        render_with(
            &i,
            &f,
            &mut Printer::new(&mut text, Options::default(), Some(&mut resolve), None),
        )
        .unwrap();
        assert_eq!(text, expected);
    }
    let raw = bytes("8b0578563412");
    let (i, _) = decode_fields(DEFAULT, &raw, 0x1000, true).unwrap();
    for (inside, expected) in [
        (true, "mov eax, dword ptr [data+2]"),
        (false, "mov eax, dword ptr data+2"),
    ] {
        let f = with(Masm, |f| f.masm_symbol_displ_in_brackets = inside);
        let mut text = String::new();
        let mut resolve = |_| {
            Some(Symbol {
                name: "data",
                addend: 2,
            })
        };
        render_with(
            &i,
            &f,
            &mut Printer::new(&mut text, Options::default(), Some(&mut resolve), None),
        )
        .unwrap();
        assert_eq!(text, expected);
    }
    let f = with(Masm, |f| f.masm_displ_in_brackets = false);
    check(64, "8b8134120000", &f, "mov eax, dword ptr 1234h[rcx]");
}

#[test]
fn att_scale() {
    check(
        64,
        "8b0c10",
        &FormatOptions::new(Gas),
        "movl (%rax,%rdx,1), %ecx",
    );
    let short = with(Gas, |f| f.always_show_scale = false);
    check(64, "8b0c10", &short, "movl (%rax,%rdx), %ecx");
    check(64, "8b0c90", &short, "movl (%rax,%rdx,4), %ecx");
}
