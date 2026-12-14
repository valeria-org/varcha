/* Compiler workload only. No headers, inline assembly, imports or data tables. */
typedef unsigned int u32;
typedef unsigned char u8;

u32 sum_strided(const u32 *values, u32 count, u32 stride) {
    u32 a = 0, b = 0, c = 0;
    while (count--) {
        a += values[0];
        b ^= values[1] + a;
        c += values[2] ^ b;
        values += stride;
    }
    return a + b + c;
}

void smooth(const u8 *src, u8 *dst, int pitch, int width, int height) {
    for (int y = 1; y < height - 1; ++y) {
        const u8 *row = src + y * pitch;
        for (int x = 1; x < width - 1; ++x) {
            unsigned sum = row[x - 1] + row[x + 1] + row[x - pitch] + row[x + pitch];
            dst[x] = (u8)((sum + 4 * row[x] + 4) >> 3);
        }
        dst += pitch;
    }
}

unsigned lower_bound(const int *data, unsigned count, int key) {
    unsigned first = 0;
    while (count) {
        unsigned half = count >> 1;
        unsigned index = first + half;
        if (data[index] < key) {
            first = index + 1;
            count -= half + 1;
        } else {
            count = half;
        }
    }
    return first;
}

unsigned weighted(const u8 *src, unsigned len, const u32 *weight) {
    unsigned total = 0;
    for (unsigned i = 0; i < len; ++i) {
        unsigned v = src[i];
        if (v >= '0' && v <= '9')
            total += weight[v - '0'] * 10;
        else if (v >= 'a' && v <= 'z')
            total += weight[v - 'a' + 10] * 3;
        else if (v >= 'A' && v <= 'Z')
            total += weight[v - 'A' + 10] * 7;
        else
            total += 1;
    }
    return total;
}
