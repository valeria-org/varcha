// Compiler input only. These functions are neither linked nor executed.
// Exercise floating point transforms, channel mixing and integer samples.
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

void filter(float *restrict out, const float *restrict data,
            const float *restrict gain, size_t n) {
    for (size_t i = 2; i < n; ++i) {
        float value = data[i - 2] + 2.0f * data[i - 1] + data[i];
        out[i] = value * gain[i];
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

void bias(uint16_t *restrict out, const uint16_t *restrict a,
          const uint16_t *restrict b, uint16_t offset, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = (uint16_t)(a[i] + b[i] + offset);
}

void compose(uint32_t *restrict out, const uint32_t *restrict a,
             const uint32_t *restrict b, uint32_t mask, size_t n) {
    for (size_t i = 0; i < n; ++i)
        out[i] = (a[i] & mask) | (b[i] & ~mask);
}
