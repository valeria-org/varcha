// Dormant portions of consumers/examples/parity.h. Preserve source order for future integration.

// Former lines 20..45
/* An immediate example for every public Wasm role. The independent WAT
   comparison uses its own operator and operand inventory. */
static void parity_wasm_args(const va_wasm_operator *op, va_operand *args) {
    static const uint8_t vector[16] = {1,2};
    static const uint8_t type[] = {127}, depths[] = {2,1}, catches[] = {2,1};
    for (size_t j=0; j<op->count; ++j) {
        va_operand *a = &args[j];
        switch (op->arguments[j]) {
        case VA_WASM_ARG_DEPTH: a->kind=VA_DEPTH; a->value=1; break;
        case VA_WASM_ARG_BLOCK: a->kind=VA_SIGNED; a->value=(uint64_t)-64; break;
        case VA_WASM_ARG_DEPTHS: a->kind=VA_BYTES; a->data=depths; a->len=2; break;
        case VA_WASM_ARG_CATCHES: a->kind=VA_BYTES; a->data=catches; a->len=2; break;
        case VA_WASM_ARG_VALUE_TYPE: a->kind=VA_BYTES; a->data=type; a->len=1; break;
        case VA_WASM_ARG_INTEGER: a->kind=VA_SIGNED; a->value=12; break;
        case VA_WASM_ARG_VECTOR: case VA_WASM_ARG_SHUFFLE:
            a->kind=VA_BYTES; a->data=vector; a->len=16; break;
        case VA_WASM_ARG_ALIGNMENT: a->kind=VA_IMM; a->value=(uint8_t)op->max_align; break;
        case VA_WASM_ARG_HEAP: a->kind=VA_IMM; a->value=VA_WASM_FUNCREF; break;
        case VA_WASM_ARG_OFFSET: case VA_WASM_ARG_COUNT: case VA_WASM_ARG_LANE:
        case VA_WASM_ARG_FLOAT_BITS: case VA_WASM_ARG_CAST_FLAGS:
            a->kind=VA_IMM; a->value=1; break;
        default: a->kind=VA_INDEX; a->value=2; break;
        }
    }
}


// Former lines 59..84
/* Representative exact CIL operand shapes, including absolute switch arms. */
static const uint32_t cil_modes[]={335,612,900,1000,200207,200403,200405,201806,201809};
static const size_t cil_private[]={0,31,34,35,7,12,15,31,30};
static size_t parity_cil_args(const va_cil_operator *op, va_operand *args) {
    static const uint32_t tags[]={0,2,6,4,0x70,0x11,2};
    switch (op->argument) {
    case VA_CIL_ARG_NONE: return 0;
    case VA_CIL_ARG_SIGNED: args[0].kind=VA_SIGNED; args[0].value=(uint64_t)-42; break;
    case VA_CIL_ARG_SWITCH:
        args[0].kind=args[1].kind=VA_TARGET;
        args[0].value=17;
        args[1].value=61;
        return 2;
    case VA_CIL_ARG_TARGET: args[0].kind=VA_TARGET; args[0].value=17; break;
    case VA_CIL_ARG_TOKEN:
        if (op->token==0 || op->token>6) return 0;
        args[0].kind=VA_INDEX;
        args[0].value=(tags[op->token]<<24)|7;
        break;
    case VA_CIL_ARG_VARIABLE: case VA_CIL_ARG_RUNTIME_INDEX:
        args[0].kind=VA_INDEX; args[0].value=2; break;
    default: args[0].kind=VA_IMM; args[0].value=4; break;
    }
    return 1;
}
