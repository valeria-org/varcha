/* Test-only adapter to the independent XED kit. Not part of Varcha.
   Reads "<mode> <hex>" lines (mode 16, 32 or 64) and prints one line per
   input with XED's decoding of those bytes: identity, ISA set and its
   CPUID records, attributes, every non-zero decoder field, each operand's
   name, visibility, action, width and register, the RFLAGS record, the
   Intel listing and XED's own re-encoding of the decoded instruction.
   No byte stream is executed. See backends/x86/OPINFO.md and
   tools/check_opinfo_refs.py. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <xed/xed-interface.h>

static int nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static void hex(const uint8_t* b, unsigned n) {
    for (unsigned i = 0; i != n; ++i) printf("%02x", b[i]);
}

static void cpuid(xed_isa_set_enum_t isa) {
    int any = 0;
    for (unsigned g = 0; g != XED_MAX_CPUID_GROUPS_PER_ISA_SET; ++g) {
        const xed_cpuid_group_enum_t group = xed_get_cpuid_group_enum_for_isa_set(isa, g);
        if (group == XED_CPUID_GROUP_INVALID) break;
        if (any) putchar('|');
        any = 1;
        for (unsigned r = 0; r != XED_MAX_CPUID_RECS_PER_GROUP; ++r) {
            const xed_cpuid_rec_enum_t e = xed_get_cpuid_rec_enum_for_group(group, r);
            xed_cpuid_rec_t rec;
            if (e == XED_CPUID_REC_INVALID) break;
            if (r) putchar(',');
            if (!xed_get_cpuid_rec(e, &rec)) {
                printf("?%s", xed_cpuid_rec_enum_t2str(e));
                continue;
            }
            printf("%s:%x.%x.%s.%u-%u=%x", xed_cpuid_rec_enum_t2str(e), rec.leaf, rec.subleaf,
                   xed_reg_enum_t2str(rec.reg), rec.bit_start, rec.bit_end, rec.value);
        }
    }
    if (!any) putchar('-');
}

static void attributes(const xed_decoded_inst_t* d) {
    int any = 0;
    for (unsigned i = 0; i != xed_attribute_max(); ++i) {
        const xed_attribute_enum_t a = xed_attribute(i);
        if (!xed_decoded_inst_get_attribute(d, a)) continue;
        if (any) putchar(',');
        any = 1;
        printf("%s", xed_attribute_enum_t2str(a));
    }
    if (!any) putchar('-');
}

static void fields(const xed_decoded_inst_t* d) {
    int any = 0;
    for (unsigned i = 1; i < XED_OPERAND_LAST; ++i) {
        const xed_operand_enum_t o = (xed_operand_enum_t)i;
        uint64_t v = 0;
        /* Registers, the ICLASS and the raw displacement and immediates
           are reported elsewhere or are not field values. */
        if (o == XED_OPERAND_ICLASS || o == XED_OPERAND_DISP || o == XED_OPERAND_UIMM0 ||
            o == XED_OPERAND_UIMM1 || o == XED_OPERAND_OUTREG ||
            (o >= XED_OPERAND_REG0 && o <= XED_OPERAND_REG9) || o == XED_OPERAND_BASE0 ||
            o == XED_OPERAND_BASE1 || o == XED_OPERAND_INDEX || o == XED_OPERAND_SEG0 ||
            o == XED_OPERAND_SEG1)
            continue;
        xed3_get_generic_operand(d, o, &v);
        if (!v) continue;
        if (any) putchar(',');
        any = 1;
        printf("%s=%llu", xed_operand_enum_t2str(o), (unsigned long long)v);
    }
    if (!any) putchar('-');
}

static void operands(const xed_decoded_inst_t* d) {
    const xed_inst_t* in = xed_decoded_inst_inst(d);
    const unsigned n = xed_inst_noperands(in);
    for (unsigned i = 0; i != n; ++i) {
        const xed_operand_t* op = xed_inst_operand(in, i);
        const xed_operand_enum_t name = xed_operand_name(op);
        const char* what = "-";
        if (xed_operand_is_register(name) || name == XED_OPERAND_BASE0 ||
            name == XED_OPERAND_BASE1 || name == XED_OPERAND_SEG0 || name == XED_OPERAND_SEG1 ||
            name == XED_OPERAND_INDEX)
            what = xed_reg_enum_t2str(xed_decoded_inst_get_reg(d, name));
        if (i) putchar(';');
        printf("%s/%s/%s/%u/%s/%s/%s/%u/%s", xed_operand_enum_t2str(name),
               xed_operand_visibility_enum_t2str(xed_operand_operand_visibility(op)),
               xed_operand_action_enum_t2str(xed_decoded_inst_operand_action(d, i)),
               xed_decoded_inst_operand_length_bits(d, i), what,
               xed_operand_width_enum_t2str(xed_operand_width(op)),
               xed_operand_element_xtype_enum_t2str(xed_operand_xtype(op)),
               xed_decoded_inst_operand_elements(d, i),
               xed_nonterminal_enum_t2str(xed_operand_nonterminal_name(op)));
    }
    if (!n) putchar('-');
}

static void rflags(const xed_decoded_inst_t* d) {
    const xed_simple_flag_t* f = xed_decoded_inst_get_rflags_info(d);
    if (!f) {
        printf("-");
        return;
    }
    printf("%x.%x.%x", xed_simple_flag_get_read_flag_set(f)->flat,
           xed_simple_flag_get_written_flag_set(f)->flat,
           xed_simple_flag_get_undefined_flag_set(f)->flat);
}

int main(int argc, char** argv) {
    xed_chip_enum_t chip = XED_CHIP_ALL;
    char line[128];
    xed_tables_init();
    if (argc > 2) return 2;
    if (argc == 2) {
        chip = str2xed_chip_enum_t(argv[1]);
        if (chip == XED_CHIP_INVALID) return 2;
    }
    while (fgets(line, sizeof(line), stdin)) {
        uint8_t bytes[XED_MAX_INSTRUCTION_BYTES];
        unsigned mode = 0, n = 0;
        char* text = line;
        xed_state_t state;
        xed_decoded_inst_t d;
        xed_error_enum_t err;
        line[strcspn(line, "\r\n")] = 0;
        while (*text >= '0' && *text <= '9') mode = mode * 10 + (unsigned)(*text++ - '0');
        if (*text++ != ' ') return 3;
        for (; text[0] && text[1]; text += 2) {
            const int a = nibble(text[0]), b = nibble(text[1]);
            if (a < 0 || b < 0 || n == sizeof(bytes)) return 3;
            bytes[n++] = (uint8_t)(a * 16 + b);
        }
        if (*text || !n) return 3;
        if (mode == 16) xed_state_init2(&state, XED_MACHINE_MODE_LEGACY_16, XED_ADDRESS_WIDTH_16b);
        else if (mode == 32) xed_state_init2(&state, XED_MACHINE_MODE_LEGACY_32, XED_ADDRESS_WIDTH_32b);
        else if (mode == 64) xed_state_init2(&state, XED_MACHINE_MODE_LONG_64, XED_ADDRESS_WIDTH_64b);
        else return 3;
        xed_decoded_inst_zero_set_mode(&d, &state);
        xed_decoded_inst_set_input_chip(&d, chip);
        printf("%u\t", mode);
        hex(bytes, n);
        err = xed_decode(&d, bytes, n);
        if (err != XED_ERROR_NONE) {
            printf("\t%s\n", xed_error_enum_t2str(err));
            continue;
        }
        {
            const xed_inst_t* in = xed_decoded_inst_inst(&d);
            xed_decoded_inst_t e = d;
            uint8_t out[XED_MAX_INSTRUCTION_BYTES];
            unsigned olen = 0;
            char listing[1024] = {0};
            if (!xed_format_context(XED_SYNTAX_INTEL, &d, listing, sizeof(listing), 0, NULL, NULL))
                return 4;
            printf("\tok\t%u\t%s\t%s\t%s\t%s\t%s\t%u\t", xed_decoded_inst_get_length(&d),
                   xed_iclass_enum_t2str(xed_decoded_inst_get_iclass(&d)),
                   xed_iform_enum_t2str(xed_inst_iform_enum(in)),
                   xed_isa_set_enum_t2str(xed_decoded_inst_get_isa_set(&d)),
                   xed_extension_enum_t2str(xed_decoded_inst_get_extension(&d)),
                   xed_category_enum_t2str(xed_decoded_inst_get_category(&d)),
                   xed_decoded_inst_get_memory_operand_length(&d, 0));
            cpuid(xed_decoded_inst_get_isa_set(&d));
            putchar('\t');
            attributes(&d);
            putchar('\t');
            fields(&d);
            putchar('\t');
            operands(&d);
            putchar('\t');
            rflags(&d);
            printf("\t%s\t", listing);
            xed_encoder_request_init_from_decode(&e);
            err = xed_encode(&e, out, sizeof(out), &olen);
            if (err == XED_ERROR_NONE) hex(out, olen);
            else printf("!%s", xed_error_enum_t2str(err));
            putchar('\n');
        }
    }
    return ferror(stdin) || ferror(stdout);
}
