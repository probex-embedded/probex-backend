// SPDX-License-Identifier: BSD-3-Clause
#ifndef PROBEX_SOFTFLOAT_MSVC_PLATFORM_H
#define PROBEX_SOFTFLOAT_MSVC_PLATFORM_H

#include <intrin.h>
#include <stdint.h>

#define LITTLEENDIAN 1
#define INLINE static inline
#include "primitiveTypes.h"

// SoftFloat uses these macros to select the platform's inline primitives.
INLINE uint_fast8_t softfloat_countLeadingZeros32(uint32_t value)
{
    unsigned long index;
    return _BitScanReverse(&index, value) ? (uint_fast8_t)(31 - index) : 32;
}
#define softfloat_countLeadingZeros32 softfloat_countLeadingZeros32

INLINE uint_fast8_t softfloat_countLeadingZeros64(uint64_t value)
{
    unsigned long index;
    return _BitScanReverse64(&index, value) ? (uint_fast8_t)(63 - index) : 64;
}
#define softfloat_countLeadingZeros64 softfloat_countLeadingZeros64

INLINE struct uint128 softfloat_mul64To128(uint64_t a, uint64_t b)
{
    struct uint128 result;
    result.v0 = _umul128(a, b, &result.v64);
    return result;
}
#define softfloat_mul64To128 softfloat_mul64To128

#endif
