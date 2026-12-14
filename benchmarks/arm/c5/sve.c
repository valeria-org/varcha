// Compiler input only. These functions are neither linked nor executed.
// Loops that Clang vectorizes with scalable, predicated SVE2 code:
// contiguous and gathered accesses, reductions, conditional stores,
// conversions, saturation, widening and narrowing, and dot products.
#include <stdint.h>
#include <stddef.h>

void blend(float *restrict out, const float *restrict left,
           const float *restrict right, const float *restrict alpha, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = left[i] + (right[i] - left[i]) * alpha[i];
}

void integrate(double *restrict pos, double *restrict velocity,
               const double *restrict accel, double h, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        velocity[i] += accel[i] * h;
        pos[i] += velocity[i] * h;
    }
}

void matrix(float *restrict r, float *restrict g, float *restrict b,
            const float *restrict m, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        float x = r[i], y = g[i], z = b[i];
        r[i] = m[0] * x + m[1] * y + m[2] * z;
        g[i] = m[3] * x + m[4] * y + m[5] * z;
        b[i] = m[6] * x + m[7] * y + m[8] * z;
    }
}

void compose(uint32_t *restrict out, const uint32_t *restrict a,
             const uint32_t *restrict b, uint32_t mask, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = (a[i] & mask) | (b[i] & ~mask);
}

float dot(const float *restrict a, const float *restrict b, size_t n) {
    float sum = 0;
    for (size_t i = 0; i < n; ++i)
        sum += a[i] * b[i];
    return sum;
}

int64_t total(const int32_t *restrict a, size_t n) {
    int64_t sum = 0;
    for (size_t i = 0; i < n; ++i)
        sum += a[i];
    return sum;
}

uint32_t largest(const uint32_t *restrict a, size_t n) {
    uint32_t best = 0;
    for (size_t i = 0; i < n; ++i)
        best = a[i] > best ? a[i] : best;
    return best;
}

void gather(float *restrict out, const float *restrict table,
            const int32_t *restrict index, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = table[index[i]];
}

void scatter(double *restrict table, const double *restrict value,
             const int64_t *restrict index, size_t n) {
    for (size_t i = 0; i < n; ++i)
        table[index[i]] = value[i];
}

void clip(float *restrict out, const float *restrict in, float limit, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (in[i] > limit)
            out[i] = limit;
}

void saturate(uint8_t *restrict out, const int16_t *restrict in, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        int16_t v = in[i];
        out[i] = v < 0 ? 0 : v > 255 ? 255 : (uint8_t)v;
    }
}

void widen(int32_t *restrict out, const int8_t *restrict a,
           const int8_t *restrict b, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = (int32_t)a[i] * (int32_t)b[i];
}

int32_t dot8(const int8_t *restrict a, const int8_t *restrict b, size_t n) {
    int32_t sum = 0;
    for (size_t i = 0; i < n; ++i)
        sum += (int32_t)a[i] * (int32_t)b[i];
    return sum;
}

void convert(int32_t *restrict out, const float *restrict in, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = (int32_t)(in[i] * 256.0f);
}

void halve(uint16_t *restrict out, const uint32_t *restrict in, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = (uint16_t)(in[i] >> 7);
}

void interleave(float *restrict out, const float *restrict re,
                const float *restrict im, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        out[2 * i] = re[i] * re[i] - im[i] * im[i];
        out[2 * i + 1] = 2.0f * re[i] * im[i];
    }
}

void rgb(uint8_t *restrict gray, const uint8_t *restrict pixels, size_t n) {
    for (size_t i = 0; i < n; ++i)
        gray[i] = (uint8_t)((pixels[3 * i] * 77 + pixels[3 * i + 1] * 150 +
                             pixels[3 * i + 2] * 29) >> 8);
}

size_t find(const int32_t *restrict a, int32_t key, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (a[i] == key)
            return i;
    return n;
}

void absdiff(uint8_t *restrict out, const uint8_t *restrict a,
             const uint8_t *restrict b, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = a[i] > b[i] ? a[i] - b[i] : b[i] - a[i];
}

void select_max(double *restrict out, const double *restrict a,
                const double *restrict b, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = a[i] < b[i] ? b[i] : a[i];
}
