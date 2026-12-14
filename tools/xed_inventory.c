/* Test-only adapter to the independent XED kit. Not part of Varcha.
   Each input is an existing instruction's bytes in hexadecimal. No byte
   stream is linked or run. See backends/x86/XED-INVENTORY.md. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <xed/xed-interface.h>

static int nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

int main(int argc, char **argv) {
    const xed_machine_mode_enum_t modes[] = {
        XED_MACHINE_MODE_LEGACY_16, XED_MACHINE_MODE_LEGACY_32, XED_MACHINE_MODE_LONG_64
    };
    const xed_address_width_enum_t widths[] = {
        XED_ADDRESS_WIDTH_16b, XED_ADDRESS_WIDTH_32b, XED_ADDRESS_WIDTH_64b
    };
    xed_state_t state[3];
    char line[64];
    xed_chip_enum_t chip = XED_CHIP_INVALID;
    xed_tables_init();
    if (argc > 2) return 2;
    if (argc == 2 && !strcmp(argv[1], "--table")) {
        const xed_inst_t* table = xed_inst_table_base();
        /* Index zero is XED's invalid sentinel. */
        for (unsigned i = 1; i < XED_MAX_INST_TABLE_NODES; ++i)
            printf("%u\t%s\t%s\n", i, xed_iform_enum_t2str(xed_inst_iform_enum(table+i)),
                   xed_iclass_enum_t2str(xed_inst_iclass(table+i)));
        return ferror(stdout);
    }
    if (argc == 2) {
        chip = str2xed_chip_enum_t(argv[1]);
        if (chip == XED_CHIP_INVALID) return 2;
    }
    for (unsigned i = 0; i != 3; ++i) xed_state_init2(state+i, modes[i], widths[i]);
    while (fgets(line, sizeof(line), stdin)) {
        uint8_t bytes[XED_MAX_INSTRUCTION_BYTES];
        const size_t n = strcspn(line, "\r\n");
        if (!n || n % 2 || n > sizeof(bytes) * 2) return 3;
        line[n] = 0;
        for (size_t j = 0; j < n; j += 2) {
            const int a = nibble(line[j]), b = nibble(line[j+1]);
            if (a < 0 || b < 0) return 3;
            bytes[j/2] = (uint8_t)(a*16 + b);
        }
        for (unsigned i = 0; i != 3; ++i) {
            xed_decoded_inst_t d;
            xed_decoded_inst_zero_set_mode(&d, state+i);
            if (chip != XED_CHIP_INVALID) xed_decoded_inst_set_input_chip(&d, chip);
            if (xed_decode(&d, bytes, (unsigned)n/2) != XED_ERROR_NONE ||
                xed_decoded_inst_get_length(&d) != n/2) continue;
            const xed_inst_t* in = xed_decoded_inst_inst(&d);
            char text[1024] = {0};
            if (!xed_format_context(XED_SYNTAX_INTEL, &d, text, sizeof(text), 0x1000, NULL, NULL))
                return 4;
            printf("%u\t%s\t%s\t%td\t%s\n", 16u << i, line,
                   xed_iform_enum_t2str(xed_inst_iform_enum(in)), in - xed_inst_table_base(), text);
        }
    }
    return ferror(stdin) || ferror(stdout);
}
