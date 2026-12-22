/* Integer-only bridge to vendored Berkeley SoftFloat 3e.
 * Caller serializes all calls and passes a valid RISC-V rounding mode 0..4. */
#include <stdint.h>
#include "softfloat.h"

void runtime_softfloat(uint32_t width, uint32_t operation, uint32_t rounding,
                       uint64_t aa, uint64_t bb, uint64_t cc,
                       uint64_t *result, uint32_t *flags)
{
    softfloat_roundingMode = rounding;
    softfloat_detectTininess = softfloat_tininess_afterRounding;
    softfloat_exceptionFlags = 0;
    if (width == 32) {
        float32_t a = { (uint32_t) aa }, b = { (uint32_t) bb }, c = { (uint32_t) cc }, z;
        switch (operation) {
        case 0: z = f32_add(a,b); break;
        case 1: z = f32_sub(a,b); break;
        case 2: z = f32_mul(a,b); break;
        case 3: z = f32_div(a,b); break;
        case 4: z = f32_sqrt(a); break;
        default:
            if (operation == 7 || operation == 8) a.v ^= UINT32_C(0x80000000);
            if (operation == 6 || operation == 8) c.v ^= UINT32_C(0x80000000);
            z = f32_mulAdd(a,b,c);
            break;
        }
        *result = ((z.v & UINT32_C(0x7f800000)) == UINT32_C(0x7f800000) && (z.v & UINT32_C(0x007fffff)))
            ? UINT32_C(0x7fc00000) : z.v;
    } else {
        float64_t a = { aa }, b = { bb }, c = { cc }, z;
        switch (operation) {
        case 0: z = f64_add(a,b); break;
        case 1: z = f64_sub(a,b); break;
        case 2: z = f64_mul(a,b); break;
        case 3: z = f64_div(a,b); break;
        case 4: z = f64_sqrt(a); break;
        default:
            if (operation == 7 || operation == 8) a.v ^= UINT64_C(0x8000000000000000);
            if (operation == 6 || operation == 8) c.v ^= UINT64_C(0x8000000000000000);
            z = f64_mulAdd(a,b,c);
            break;
        }
        *result = ((z.v & UINT64_C(0x7ff0000000000000)) == UINT64_C(0x7ff0000000000000) && (z.v & UINT64_C(0x000fffffffffffff)))
            ? UINT64_C(0x7ff8000000000000) : z.v;
    }
    *flags = (uint32_t) softfloat_exceptionFlags;
}
