/* Non-shipping Zydis 4.1.1 comparison, built with clang and no LTO.
 * The timed loop never receives a boundary oracle or calls Rust. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <Zydis/Zydis.h>

typedef struct {
    uint64_t target;
    int64_t displacement;
    uint32_t mnemonic;
    uint8_t length, visible, hidden, masks;
    uint8_t modrm, sib, disp, disp_len, imm, imm_len, imm2, imm2_len;
    uint8_t relative, memory, address_bits, base, index, scale, lock, flow;
    uint8_t name[32];
    uint8_t mask_id, zeroing, movsq;
    uint8_t kind[5], id[5];
    uint16_t width[5];
    uint64_t value[5];
} Observation;

enum Stage { MINIMAL, CONTEXT, VISIBLE, FULL };

#define CHECK(call) do { if (!ZYAN_SUCCESS(call)) return __LINE__; } while (0)
#define REQUIRE(cond) do { if (!(cond)) return __LINE__; } while (0)
#define EXPOSE(object) __asm__ volatile ("" : : "m" (object) : "memory")

int comparison_sizes(size_t out[7]) {
    REQUIRE(ZydisGetVersion() == ZYDIS_VERSION);
    out[0] = sizeof(Observation);
    out[1] = sizeof(ZydisDecoder);
    out[2] = sizeof(ZydisDecodedInstruction);
    out[3] = sizeof(ZydisDecoderContext);
    out[4] = sizeof(ZydisDecodedOperand);
    out[5] = ZYDIS_MAX_OPERAND_COUNT_VISIBLE;
    out[6] = ZYDIS_MAX_OPERAND_COUNT;
    return 0;
}

static int init(ZydisDecoder *decoder, unsigned bits, int minimal) {
    ZydisMachineMode mode;
    ZydisStackWidth width;
    switch (bits) {
    case 16: mode = ZYDIS_MACHINE_MODE_LEGACY_16; width = ZYDIS_STACK_WIDTH_16; break;
    case 32: mode = ZYDIS_MACHINE_MODE_LEGACY_32; width = ZYDIS_STACK_WIDTH_32; break;
    case 64: mode = ZYDIS_MACHINE_MODE_LONG_64; width = ZYDIS_STACK_WIDTH_64; break;
    default: return __LINE__;
    }
    CHECK(ZydisDecoderInit(decoder, mode, width));
    if (minimal) CHECK(ZydisDecoderEnableMode(decoder, ZYDIS_DECODER_MODE_MINIMAL, ZYAN_TRUE));
    return 0;
}

/* Return a nonzero source line for every rejected input or discrepancy.
 * This check is outside all timed passes. */
int comparison_read(unsigned bits, const uint8_t *bytes, size_t len, uint64_t ip,
                    Observation *out) {
    ZydisDecoder decoder;
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction i, other;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT], visible[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
    REQUIRE(!init(&decoder, bits, 0));
    CHECK(ZydisDecoderDecodeFull(&decoder, bytes, len, &i, ops));
    REQUIRE(i.length && i.length <= len && i.operand_count_visible <= ZYDIS_MAX_OPERAND_COUNT_VISIBLE);
    CHECK(ZydisDecoderDecodeInstruction(&decoder, &ctx, bytes, len, &other));
    REQUIRE(other.mnemonic == i.mnemonic && other.length == i.length &&
            other.operand_count_visible == i.operand_count_visible);
    CHECK(ZydisDecoderDecodeOperands(&decoder, &ctx, &other, visible, other.operand_count_visible));
    REQUIRE(!memcmp(visible, ops, i.operand_count_visible * sizeof(ops[0])));
    CHECK(ZydisDecoderEnableMode(&decoder, ZYDIS_DECODER_MODE_MINIMAL, ZYAN_TRUE));
    CHECK(ZydisDecoderDecodeInstruction(&decoder, NULL, bytes, len, &other));
    REQUIRE(other.mnemonic == i.mnemonic && other.length == i.length &&
            other.raw.modrm.offset == i.raw.modrm.offset &&
            other.raw.sib.offset == i.raw.sib.offset &&
            other.raw.disp.offset == i.raw.disp.offset &&
            other.raw.disp.size == i.raw.disp.size);
    for (unsigned j = 0; j < 2; ++j) {
        REQUIRE(other.raw.imm[j].offset == i.raw.imm[j].offset &&
                other.raw.imm[j].size == i.raw.imm[j].size);
    }

    memset(out, 0, sizeof(*out));
    out->mnemonic = i.mnemonic;
    const char *name = ZydisMnemonicGetString(i.mnemonic);
    REQUIRE(name && strlen(name) < sizeof(out->name));
    memcpy(out->name, name, strlen(name));
    out->length = i.length;
    out->visible = i.operand_count_visible;
    out->hidden = i.operand_count - i.operand_count_visible;
    out->modrm = i.raw.modrm.offset;
    out->sib = i.raw.sib.offset;
    out->disp = i.raw.disp.offset;
    out->disp_len = i.raw.disp.size / 8;
    out->imm = i.raw.imm[0].offset;
    out->imm_len = i.raw.imm[0].size / 8;
    out->imm2 = i.raw.imm[1].offset;
    out->imm2_len = i.raw.imm[1].size / 8;
    out->lock = !!(i.attributes & ZYDIS_ATTRIB_HAS_LOCK);
    switch (i.meta.category) {
    case ZYDIS_CATEGORY_COND_BR: out->flow = 1; break;
    case ZYDIS_CATEGORY_UNCOND_BR: out->flow = 2; break;
    case ZYDIS_CATEGORY_CALL: out->flow = 3; break;
    case ZYDIS_CATEGORY_RET: out->flow = 4; break;
    default: break;
    }
    REQUIRE(i.operand_count_visible <= 5);
    if (i.mnemonic == ZYDIS_MNEMONIC_MOVSQ) {
        REQUIRE(!out->visible && out->hidden >= 2 && i.address_width == 64);
        for (unsigned j = 0; j < 2; ++j) {
            REQUIRE(ops[j].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    ops[j].visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN &&
                    ops[j].size == 64 &&
                    ops[j].mem.base == (j ? ZYDIS_REGISTER_RSI : ZYDIS_REGISTER_RDI) &&
                    ops[j].mem.index == ZYDIS_REGISTER_NONE && !ops[j].mem.disp.value);
        }
        out->movsq = 1;
    }
    for (unsigned j = 0; j < out->visible; ++j) {
        const ZydisDecodedOperand *op = &ops[j];
        if (op->encoding == ZYDIS_OPERAND_ENCODING_MASK) {
            REQUIRE(!out->masks && op->type == ZYDIS_OPERAND_TYPE_REGISTER);
            out->masks++;
            out->mask_id = ZydisRegisterGetId(op->reg.value);
            out->zeroing = i.avx.mask.mode == ZYDIS_MASK_MODE_ZEROING;
            continue;
        }
        const unsigned k = j - out->masks;
        out->width[k] = op->size;
        switch (op->type) {
        case ZYDIS_OPERAND_TYPE_IMMEDIATE:
            out->kind[k] = op->imm.is_relative ? 2 : 1;
            out->value[k] = op->imm.value.u;
            break;
        case ZYDIS_OPERAND_TYPE_MEMORY:
            out->kind[k] = 3;
            break;
        case ZYDIS_OPERAND_TYPE_REGISTER:
            REQUIRE(ZydisRegisterGetId(op->reg.value) >= 0);
            out->kind[k] = 10 + ZydisRegisterGetClass(op->reg.value);
            out->id[k] = ZydisRegisterGetId(op->reg.value);
            break;
        default: return __LINE__;
        }
        if (op->type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op->imm.is_relative) {
            REQUIRE(!out->relative);
            out->relative = 1;
            CHECK(ZydisCalcAbsoluteAddress(&i, op, ip, &out->target));
        }
        if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
            REQUIRE(!out->memory);
            out->memory = 1;
            out->address_bits = i.address_width;
            out->displacement = op->mem.disp.value;
            if (op->mem.base == ZYDIS_REGISTER_EIP || op->mem.base == ZYDIS_REGISTER_RIP) {
                REQUIRE(!out->relative);
                out->relative = 2;
                CHECK(ZydisCalcAbsoluteAddress(&i, op, ip, &out->target));
            } else if (op->mem.base != ZYDIS_REGISTER_NONE) {
                REQUIRE(ZydisRegisterGetId(op->mem.base) >= 0);
                out->base = 1 + ZydisRegisterGetId(op->mem.base);
            }
            if (op->mem.index != ZYDIS_REGISTER_NONE) {
                REQUIRE(ZydisRegisterGetId(op->mem.index) >= 0);
                out->index = 1 + ZydisRegisterGetId(op->mem.index);
                out->scale = op->mem.scale;
            }
        }
    }
    return 0;
}

__attribute__((always_inline)) static inline int walk(unsigned bits, const uint8_t *bytes, size_t len, unsigned stage,
                    uint64_t out[2]) {
    ZydisDecoder decoder;
    REQUIRE(!init(&decoder, bits, stage == MINIMAL));
    ZydisDecodedInstruction instr;
    ZydisDecoderContext ctx;
    ZydisDecodedOperand visible[ZYDIS_MAX_OPERAND_COUNT_VISIBLE] = {0};
    ZydisDecodedOperand full[ZYDIS_MAX_OPERAND_COUNT];
    size_t pos = 0;
    uint64_t count = 0, sum = 0;
    /* Each variant reuses its native output storage. A zero-length
     * successful decode would otherwise leave the cursor stuck. */
    while (pos < len) {
        if (stage == FULL) {
            CHECK(ZydisDecoderDecodeFull(&decoder, bytes + pos, len - pos, &instr, full));
            EXPOSE(full);
        } else {
            CHECK(ZydisDecoderDecodeInstruction(&decoder, stage == MINIMAL ? NULL : &ctx,
                                                bytes + pos, len - pos, &instr));
            if (stage == VISIBLE) {
                CHECK(ZydisDecoderDecodeOperands(&decoder, &ctx, &instr, visible,
                                                 instr.operand_count_visible));
                EXPOSE(visible);
            } else if (stage == CONTEXT) {
                EXPOSE(ctx);
            }
        }
        EXPOSE(instr);
        REQUIRE(instr.length);
        pos += instr.length;
        count++;
        sum += pos ^ (uint64_t)instr.mnemonic;
    }
    REQUIRE(pos == len);
    out[0] = count;
    out[1] = sum;
    return 0;
}

/* Specialize the consumer once per stream, like the Rust const parameters. */
int comparison_walk(unsigned bits, const uint8_t *bytes, size_t len, unsigned stage,
                    uint64_t out[2]) {
#define RUN(S) return walk(bits, bytes, len, S, out)
    switch (stage) {
    case MINIMAL: RUN(MINIMAL);
    case CONTEXT: RUN(CONTEXT);
    case VISIBLE: RUN(VISIBLE);
    case FULL: RUN(FULL);
    default: return __LINE__;
    }
#undef RUN
}
