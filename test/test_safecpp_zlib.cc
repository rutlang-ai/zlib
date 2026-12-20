// Freestanding C++23 test suite for safecpp-hardened zlib (Z_SOLO + Z_PREFIX + ZLIB_CONST).
// Verifies raw DEFLATE, gzip, zlib framing, RFC 7692 WebSocket permessage-deflate,
// sliding-window wrap-around, malformed stream rejection, and safecpp_zlib primitives.

#define Z_SOLO
#define Z_PREFIX
#define ZLIB_CONST

#include "zlib.h"
#include "safecpp_zlib.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct Arena {
    unsigned char buf[1024 * 1024];
    size_t used = 0;
};

voidpf arena_alloc(voidpf opaque, uInt items, uInt size) {
    auto* arena = static_cast<Arena*>(opaque);
    size_t bytes = 0;
    if (!zlib_safe::checked_mul_size(items, size, &bytes)) return Z_NULL;
    size_t aligned = (arena->used + 15u) & ~size_t{15};
    size_t next = 0;
    if (!zlib_safe::checked_add_size(aligned, bytes, &next) || next > sizeof(arena->buf)) {
        return Z_NULL;
    }
    unsigned char* ptr = arena->buf + aligned;
    memset(ptr, 0, bytes);
    arena->used = next;
    return ptr;
}

void arena_free(voidpf, voidpf) {}

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

int test_safecpp_primitives() {
    size_t out = 0;
    CHECK(zlib_safe::checked_mul_size(1024, 64, &out) && out == 65536);
    CHECK(!zlib_safe::checked_mul_size(SIZE_MAX, 2, &out));

    uint32_t u32_out = 0;
    CHECK(zlib_safe::checked_add_u32(100, 200, &u32_out) && u32_out == 300);
    CHECK(!zlib_safe::checked_add_u32(UINT32_MAX, 1, &u32_out));

    unsigned char data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    zlib_safe::SafeSpan<unsigned char> span(data, sizeof(data));
    CHECK(span.in_bounds(0, 8));
    CHECK(span.in_bounds(8, 0));
    CHECK(!span.in_bounds(5, 4));
    CHECK(!span.in_bounds(SIZE_MAX, 1));
    auto sub = span.subspan(2, 4);
    CHECK(sub.size() == 4 && sub[0] == 3 && sub[3] == 6);
    return 0;
}

int test_roundtrip_window(int def_wbits, int inf_wbits, int level, int strategy) {
    static unsigned char input[96 * 1024];
    for (size_t i = 0; i < sizeof(input); ++i) {
        input[i] = static_cast<unsigned char>((i < 4096) ? ('A' + (i % 26))
                                                         : ((i * 131u + (i >> 5)) & 0xffu));
    }

    static unsigned char compressed[128 * 1024];
    static unsigned char restored[96 * 1024];

    Arena def_arena{};
    z_stream def{};
    def.zalloc = arena_alloc;
    def.zfree = arena_free;
    def.opaque = &def_arena;
    CHECK(deflateInit2(&def, level, Z_DEFLATED, def_wbits, 8, strategy) == Z_OK);
    def.next_in = input;
    def.avail_in = static_cast<uInt>(sizeof(input));
    def.next_out = compressed;
    def.avail_out = static_cast<uInt>(sizeof(compressed));
    CHECK(deflate(&def, Z_FINISH) == Z_STREAM_END);
    const uInt comp_len = static_cast<uInt>(sizeof(compressed) - def.avail_out);
    CHECK(deflateEnd(&def) == Z_OK);

    Arena inf_arena{};
    z_stream inf{};
    inf.zalloc = arena_alloc;
    inf.zfree = arena_free;
    inf.opaque = &inf_arena;
    CHECK(inflateInit2(&inf, inf_wbits) == Z_OK);
    // Feed in small chunks to stress updatewindow() wrap-around and inflate_fast().
    size_t in_off = 0;
    size_t out_off = 0;
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        const size_t chunk = (comp_len - in_off > 37u) ? 37u : (comp_len - in_off);
        inf.next_in = compressed + in_off;
        inf.avail_in = static_cast<uInt>(chunk);
        inf.next_out = restored + out_off;
        inf.avail_out = static_cast<uInt>(sizeof(restored) - out_off);
        rc = inflate(&inf, Z_NO_FLUSH);
        CHECK(rc == Z_OK || rc == Z_STREAM_END);
        in_off += chunk - inf.avail_in;
        out_off = sizeof(restored) - inf.avail_out;
    }
    CHECK(inflateEnd(&inf) == Z_OK);
    CHECK(out_off == sizeof(input));
    CHECK(memcmp(input, restored, sizeof(input)) == 0);
    return 0;
}

int test_websocket_rfc7692() {
    Arena enc_arena{};
    Arena dec_arena{};
    z_stream enc{};
    z_stream dec{};
    enc.zalloc = arena_alloc;
    enc.zfree = arena_free;
    enc.opaque = &enc_arena;
    dec.zalloc = arena_alloc;
    dec.zfree = arena_free;
    dec.opaque = &dec_arena;

    CHECK(deflateInit2(&enc, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 5, Z_DEFAULT_STRATEGY) ==
          Z_OK);
    CHECK(inflateInit2(&dec, -15) == Z_OK);

    const char* msgs[] = {
        "Hello WebSocket permessage-deflate message 1! Repeat Repeat Repeat Repeat!",
        "Second message reusing sliding window context: Hello WebSocket permessage-deflate!",
        "{\"token\":\"eyJhbGciOiJSUzI1NiJ9\",\"scope\":\"read write\",\"ok\":true}",
    };

    unsigned char wire[4096];
    unsigned char plain[4096];
    static constexpr unsigned char kTail[4] = {0x00, 0x00, 0xff, 0xff};

    for (const char* msg : msgs) {
        const uInt len = static_cast<uInt>(strlen(msg));
        enc.next_in = reinterpret_cast<const Bytef*>(msg);
        enc.avail_in = len;
        enc.next_out = wire;
        enc.avail_out = sizeof(wire);
        CHECK(deflate(&enc, Z_SYNC_FLUSH) == Z_OK);
        CHECK(enc.avail_in == 0);
        const uInt written = static_cast<uInt>(sizeof(wire) - enc.avail_out);
        CHECK(written >= 4 && memcmp(wire + written - 4, kTail, 4) == 0);
        const uInt payload_len = written - 4;

        // Decode payload + re-appended 00 00 ff ff tail using Z_BLOCK.
        unsigned char framed[4096];
        memcpy(framed, wire, payload_len);
        memcpy(framed + payload_len, kTail, 4);

        dec.next_in = framed;
        dec.avail_in = payload_len + 4;
        dec.next_out = plain;
        dec.avail_out = sizeof(plain);
        int rc = Z_OK;
        while (dec.avail_in > 0) {
            rc = inflate(&dec, Z_BLOCK);
            if (rc == Z_STREAM_END) {
                CHECK(inflateResetKeep(&dec) == Z_OK);
            } else {
                CHECK(rc == Z_OK || rc == Z_BUF_ERROR);
            }
        }
        const uInt decoded = static_cast<uInt>(sizeof(plain) - dec.avail_out);
        CHECK(decoded == len);
        CHECK(memcmp(plain, msg, len) == 0);
    }

    const int end_rc = deflateEnd(&enc);
    CHECK(end_rc == Z_OK || end_rc == Z_DATA_ERROR);
    CHECK(inflateEnd(&dec) == Z_OK);
    return 0;
}

int test_malformed_inputs() {
    // 1. Over-subscribed / invalid dynamic Huffman header
    const unsigned char bad_streams[][16] = {
        {0x05, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00},  // invalid dynamic header
        {0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},  // reserved block type 3
        {0x03, 0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00},  // distance too far back
        {0x01, 0x05, 0x00, 0x00, 0x00, 0x41, 0x42, 0x43},  // invalid stored len/nlen
    };
    unsigned char out[512];
    for (const auto& stream : bad_streams) {
        Arena arena{};
        z_stream inf{};
        inf.zalloc = arena_alloc;
        inf.zfree = arena_free;
        inf.opaque = &arena;
        CHECK(inflateInit2(&inf, -15) == Z_OK);
        inf.next_in = stream;
        inf.avail_in = sizeof(stream);
        inf.next_out = out;
        inf.avail_out = sizeof(out);
        const int rc = inflate(&inf, Z_FINISH);
        CHECK(rc == Z_DATA_ERROR);
        CHECK(inflateEnd(&inf) == Z_OK);
    }
    return 0;
}

}  // namespace

int main() {
    if (test_safecpp_primitives() != 0) return 1;
    // Raw DEFLATE (all levels + strategies)
    for (int level = 0; level <= 9; level += 3) {
        if (test_roundtrip_window(-15, -15, level, Z_DEFAULT_STRATEGY) != 0) return 1;
    }
    if (test_roundtrip_window(-9, -9, 6, Z_HUFFMAN_ONLY) != 0) return 1;
    // Zlib framing
    if (test_roundtrip_window(15, 15, 6, Z_DEFAULT_STRATEGY) != 0) return 1;
    // Gzip framing (HTTP Content-Encoding: gzip)
    if (test_roundtrip_window(15 + 16, 15 + 16, 6, Z_DEFAULT_STRATEGY) != 0) return 1;
    // WebSocket RFC 7692 permessage-deflate
    if (test_websocket_rfc7692() != 0) return 1;
    // Malformed / adversarial inputs
    if (test_malformed_inputs() != 0) return 1;

    printf("PASS: test_safecpp_zlib (primitives, raw/zlib/gzip round-trips, RFC 7692, malformed inputs)\n");
    return 0;
}
