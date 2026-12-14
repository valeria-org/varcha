// Compiler input only. These functions are neither linked nor executed.
// SME and SME2 kernels written with the Arm C Language Extensions: outer
// products accumulating in ZA, tile and array slice transfers, multi-vector
// arithmetic and streaming-mode entry and exit around SVE loops.
#include <arm_sme.h>
#include <stdint.h>

// C[n x n] += A^T B with FP32 outer products, one ZA tile per block.
void outer_f32(float *c, const float *a, const float *b, uint64_t n)
    __arm_streaming __arm_inout("za") {
    uint64_t vl = svcntw();
    for (uint64_t i = 0; i < n; i += vl) {
        for (uint64_t j = 0; j < n; j += vl) {
            svbool_t pi = svwhilelt_b32_u64(i, n), pj = svwhilelt_b32_u64(j, n);
            svzero_za();
            for (uint64_t k = 0; k < n; ++k) {
                svfloat32_t x = svld1_f32(pi, a + k * n + i);
                svfloat32_t y = svld1_f32(pj, b + k * n + j);
                svmopa_za32_f32_m(0, pi, pj, x, y);
            }
            for (uint64_t r = 0; r < vl && i + r < n; ++r)
                svst1_hor_za32(0, r, pj, c + (i + r) * n + j);
        }
    }
}

// Widening int8 outer products accumulating into 32-bit ZA tiles.
void outer_i8(int32_t *c, const int8_t *a, const int8_t *b, uint64_t n)
    __arm_streaming __arm_inout("za") {
    svbool_t all = svptrue_b8();
    svzero_mask_za(0xff);
    for (uint64_t k = 0; k < n; k += svcntb()) {
        svint8_t x = svld1_s8(all, a + k), y = svld1_s8(all, b + k);
        svmopa_za32_s8_m(1, all, all, x, y);
        svsumopa_za32_s8_m(2, all, all, x, svreinterpret_u8_s8(y));
    }
    for (uint32_t r = 0; r < svcntw(); ++r) {
        svst1_hor_za32(1, r, svptrue_b32(), c + r * svcntw());
        svst1_ver_za32(2, r, svptrue_b32(), c + (r + svcntw()) * svcntw());
    }
}

// FP16 and BF16 widening outer products.
void outer_wide(float *c, const float16_t *a, const bfloat16_t *b, uint64_t n)
    __arm_streaming __arm_inout("za") {
    svbool_t all = svptrue_b16();
    for (uint64_t k = 0; k < n; k += svcnth()) {
        svfloat16_t x = svld1_f16(all, a + k);
        svbfloat16_t y = svld1_bf16(all, b + k);
        svmopa_za32_f16_m(0, all, all, x, x);
        svmopa_za32_bf16_m(1, all, all, y, y);
        svmops_za32_f16_m(2, all, all, x, x);
    }
    for (uint32_t r = 0; r < svcntw(); ++r)
        svst1_hor_za32(0, r, svptrue_b32(), c + r * svcntw());
}

// SME2 multi-vector accumulation into ZA array vectors.
void array_mla(float *out, const float *a, const float *b, uint64_t n)
    __arm_streaming __arm_inout("za") {
    svcount_t pn = svptrue_c32();
    for (uint64_t k = 0; k < n; k += 4 * svcntw()) {
        svfloat32x4_t x = svld1_f32_x4(pn, a + k);
        svfloat32x4_t y = svld1_f32_x4(pn, b + k);
        svmla_za32_f32_vg1x4(0, x, y);
        svmla_lane_za32_f32_vg1x4(4, x, svget4(y, 0), 1);
    }
    svfloat32x4_t r = svread_za32_f32_vg1x4(0);
    svst1_f32_x4(pn, out, r);
}

// SME2 integer dot products and multi-vector adds over ZA.
void array_dot(int32_t *out, const int8_t *a, const int8_t *b, uint64_t n)
    __arm_streaming __arm_inout("za") {
    svcount_t pn = svptrue_c8();
    for (uint64_t k = 0; k < n; k += 2 * svcntb()) {
        svint8x2_t x = svld1_s8_x2(pn, a + k);
        svint8x2_t y = svld1_s8_x2(pn, b + k);
        svdot_za32_s8_vg1x2(0, x, y);
        svdot_single_za32_s8_vg1x2(2, x, svget2(y, 1));
    }
    svint32x2_t r = svread_za32_s32_vg1x2(0);
    svadd_za32_s32_vg1x2(1, r);
    svst1_s32_x2(svptrue_c32(), out, r);
}

// Multi-vector clamps, conversions and min/max in streaming mode.
void multi(float *out, const float *in, int32_t *bits, uint64_t n) __arm_streaming {
    svcount_t pn = svptrue_c32();
    for (uint64_t k = 0; k < n; k += 4 * svcntw()) {
        svfloat32x4_t x = svld1_f32_x4(pn, in + k);
        x = svclamp_single_f32_x4(x, svdup_f32(-1.0f), svdup_f32(1.0f));
        svfloat32x4_t y = svmaxnm_single_f32_x4(x, svdup_f32(0.25f));
        svst1_f32_x4(pn, out + k, y);
        svint32x4_t z = svcvt_s32_f32_x4(x);
        svst1_s32_x4(pn, bits + k, z);
    }
}

// Row and column moves between Z registers and ZA tiles.
void transpose(uint32_t *out, const uint32_t *in, uint64_t n)
    __arm_streaming __arm_inout("za") {
    svbool_t all = svptrue_b32();
    for (uint32_t r = 0; r < svcntw() && r < n; ++r)
        svld1_hor_za32(3, r, all, in + r * svcntw());
    for (uint32_t r = 0; r < svcntw() && r < n; ++r) {
        svuint32_t col = svread_ver_za32_u32_m(svdup_u32(0), all, 3, r);
        svst1_u32(all, out + r * svcntw(), col);
        svwrite_hor_za32_u32_m(2, r, all, col);
    }
}

// Locally streaming functions start and stop streaming mode around
// predicated SVE loops.
__arm_locally_streaming void scale(float *x, float s, uint64_t n) {
    for (uint64_t i = 0; i < n; i += svcntw()) {
        svbool_t pg = svwhilelt_b32_u64(i, n);
        svst1_f32(pg, x + i, svmul_n_f32_x(pg, svld1_f32(pg, x + i), s));
    }
}

__arm_locally_streaming __arm_new("za") uint32_t reduce(const uint32_t *x, uint64_t n) {
    svuint32_t sum = svdup_u32(0);
    for (uint64_t i = 0; i < n; i += svcntw()) {
        svbool_t pg = svwhilelt_b32_u64(i, n);
        sum = svadd_u32_m(pg, sum, svld1_u32(pg, x + i));
    }
    svwrite_hor_za32_u32_m(0, 0, svptrue_b32(), sum);
    return svaddv_u32(svptrue_b32(), svread_hor_za32_u32_m(sum, svptrue_b32(), 0, 0));
}
