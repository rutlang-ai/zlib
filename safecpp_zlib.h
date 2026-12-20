/* safecpp_zlib.h -- freestanding safecpp C++23 safety primitives for zlib
 *
 * Bridges rutlang-ai/safecpp (range_int, modular_int, checked_arithmetic,
 * checked_index_range, byte_span, trap) into zlib's internal C++23 codec.
 * Zero C++ stdlib runtime dependencies, no exceptions, no RTTI.
 */

#ifndef SAFECPP_ZLIB_H
#define SAFECPP_ZLIB_H

#if defined(__cplusplus) && defined(ZLIB_USE_SAFECPP)

#include "safecpp/byte_span.h"
#include "safecpp/checked_arithmetic.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/integer_conversion.h"
#include "safecpp/integer_types.h"
#include "safecpp/linear_type.h"
#include "safecpp/modular_int.h"
#include "safecpp/range_int.h"
#include "safecpp/trap.h"

#include <stddef.h>
#include <stdint.h>

namespace zlib_safe {

using safecpp::i32;
using safecpp::i64;
using safecpp::u16;
using safecpp::u32;
using safecpp::u64;
using safecpp::u8;

using safecpp::add_overflow;
using safecpp::checked_index_range;
using safecpp::ModularBits;
using safecpp::mul_overflow;
using safecpp::range_constant;
using safecpp::range_int;
using safecpp::sub_overflow;
using safecpp::try_add_to;
using safecpp::try_subtract_from;

// Overflow-checked multiplication for allocator byte counts.
[[nodiscard, gnu::always_inline]] inline bool checked_mul_size(size_t a,
                                                               size_t b,
                                                               size_t* out) noexcept {
    return !mul_overflow(a, b, out);
}

// Overflow-checked addition for sizes/offsets.
[[nodiscard, gnu::always_inline]] inline bool checked_add_size(size_t a,
                                                               size_t b,
                                                               size_t* out) noexcept {
    return !add_overflow(a, b, out);
}

// Overflow-checked subtraction for unsigned 32-bit counters.
[[nodiscard, gnu::always_inline]] inline bool checked_sub_u32(u32 a,
                                                              u32 b,
                                                              u32* out) noexcept {
    return !sub_overflow(a, b, out);
}

// Overflow-checked addition for unsigned 32-bit counters.
[[nodiscard, gnu::always_inline]] inline bool checked_add_u32(u32 a,
                                                              u32 b,
                                                              u32* out) noexcept {
    return !add_overflow(a, b, out);
}

// Overflow-checked addition for unsigned 64-bit counters.
[[nodiscard, gnu::always_inline]] inline bool checked_add_u64(u64 a,
                                                              u64 b,
                                                              u64* out) noexcept {
    return !add_overflow(a, b, out);
}

// Bounded non-owning slice with fail-closed bounds checks on indexing and slicing.
template <typename T>
class SafeSpan {
public:
    constexpr SafeSpan() noexcept = default;
    constexpr SafeSpan(T* data, size_t size) noexcept : data_(data), size_(size) {}

    [[nodiscard, gnu::always_inline]] constexpr T* data() const noexcept { return data_; }
    [[nodiscard, gnu::always_inline]] constexpr size_t size() const noexcept { return size_; }
    [[nodiscard, gnu::always_inline]] constexpr bool empty() const noexcept { return size_ == 0; }

    [[nodiscard, gnu::always_inline]] constexpr T& operator[](size_t index) const noexcept {
        if (index >= size_ || data_ == nullptr) {
            SAFECPP_TRAP("zlib SafeSpan index out of bounds");
        }
        return data_[index];
    }

    template <i64 Begin, __int128_t End>
        requires(Begin >= 0)
    [[nodiscard, gnu::always_inline]] constexpr T& operator[](
        range_int<Begin, End> index) const noexcept {
        const size_t idx = static_cast<size_t>(index.value());
        if (idx >= size_ || data_ == nullptr) {
            SAFECPP_TRAP("zlib SafeSpan range_int index out of bounds");
        }
        return data_[idx];
    }

    [[nodiscard, gnu::always_inline]] constexpr bool in_bounds(size_t offset,
                                                               size_t count) const noexcept {
        size_t end = 0;
        return !add_overflow(offset, count, &end) && end <= size_;
    }

    [[nodiscard, gnu::always_inline]] constexpr SafeSpan subspan(size_t offset,
                                                                 size_t count) const noexcept {
        if (!in_bounds(offset, count) || (count != 0 && data_ == nullptr)) {
            SAFECPP_TRAP("zlib SafeSpan subspan out of bounds");
        }
        return SafeSpan(data_ == nullptr ? nullptr : data_ + offset, count);
    }

    [[nodiscard, gnu::always_inline]] constexpr SafeSpan drop_front(size_t count) const noexcept {
        if (count > size_) {
            SAFECPP_TRAP("zlib SafeSpan drop_front out of bounds");
        }
        return SafeSpan(data_ == nullptr ? nullptr : data_ + count, size_ - count);
    }

private:
    T* data_ = nullptr;
    size_t size_ = 0;
};

// Bounds-checked element access helper for raw pointers with known capacity.
template <typename T>
[[nodiscard, gnu::always_inline]] constexpr T& checked_at(T* base,
                                                          size_t capacity,
                                                          size_t index) noexcept {
    if (base == nullptr || index >= capacity) {
        SAFECPP_TRAP("zlib checked_at index out of bounds");
    }
    return base[index];
}

// Bounds-checked element access using a compile-time bounded range_int.
template <typename T, i64 Begin, __int128_t End>
    requires(Begin >= 0)
[[nodiscard, gnu::always_inline]] constexpr T& checked_at(T* base,
                                                          size_t capacity,
                                                          range_int<Begin, End> index) noexcept {
    const size_t idx = static_cast<size_t>(index.value());
    if (base == nullptr || idx >= capacity) {
        SAFECPP_TRAP("zlib checked_at range_int index out of bounds");
    }
    return base[idx];
}

// Verify that [offset, offset + count) lies inside [0, capacity) without overflow.
[[nodiscard, gnu::always_inline]] constexpr bool range_within(size_t offset,
                                                              size_t count,
                                                              size_t capacity) noexcept {
    size_t end = 0;
    return !add_overflow(offset, count, &end) && end <= capacity;
}

// Safe copy between non-overlapping bounded spans.
[[gnu::always_inline]] inline void copy_bytes(SafeSpan<u8> dst,
                                              SafeSpan<const u8> src) noexcept {
    if (src.size() > dst.size()) {
        SAFECPP_TRAP("zlib copy_bytes destination too small");
    }
    if (src.size() == 0) return;
    __builtin_memcpy(dst.data(), src.data(), src.size());
}

// Safe zero-fill of a bounded byte span.
[[gnu::always_inline]] inline void zero_bytes(SafeSpan<u8> dst) noexcept {
    if (dst.size() == 0) return;
    __builtin_memset(dst.data(), 0, dst.size());
}

// Bounded Huffman bit-length (RFC 1951 max code length is 15 bits).
using HuffBits = range_int<0, 16>;

// Bounded window bits (RFC 1951/7692 valid window bits are 8..15).
using WindowBits = range_int<8, 16>;

// Bounded byte-span containment check using safecpp::byte_span_within.
[[nodiscard, gnu::always_inline]] inline bool ptr_within(const void* base,
                                                         size_t capacity,
                                                         const void* ptr,
                                                         size_t len) noexcept {
    return safecpp::byte_span_within(
        static_cast<const char*>(base), capacity, static_cast<const char*>(ptr), len);
}

}  // namespace zlib_safe

#endif /* __cplusplus && ZLIB_USE_SAFECPP */

#endif /* SAFECPP_ZLIB_H */
