// Benchmark comparing safecpp-hardened zlib vs original upstream zlib 1.3.2
// on deflate (levels 1 & 6), inflate (raw DEFLATE & gzip), and WebSocket RFC 7692.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern "C" {
#include "zlib.h"
}

#ifndef BENCH_LABEL
#define BENCH_LABEL "zlib"
#endif

namespace {

double now_sec() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

void fill_http_json(unsigned char* buf, size_t len) {
    static const char kPattern[] =
        "{\"id\":12345678,\"user\":\"alice@example.com\",\"roles\":[\"admin\",\"gateway\"],"
        "\"headers\":{\"host\":\"api.example.com\",\"user-agent\":\"Mozilla/5.0\","
        "\"accept-encoding\":\"gzip, deflate, zstd\",\"x-request-id\":\"req-9f8e7d6c5b4a\"},"
        "\"payload\":\"The quick brown fox jumps over the lazy dog 0123456789\"}\n";
    const size_t pat_len = sizeof(kPattern) - 1;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(kPattern[i % pat_len]);
        // Perturb every 64th byte slightly so matches aren't trivially identical.
        if ((i & 63u) == 17u) c = static_cast<unsigned char>('a' + ((i >> 6) % 26u));
        buf[i] = c;
    }
}

void fill_mixed(unsigned char* buf, size_t len) {
    uint32_t state = 0x12345678u;
    for (size_t i = 0; i < len; ++i) {
        if ((i & 15u) < 10u) {
            buf[i] = static_cast<unsigned char>('A' + (i % 32u));
        } else {
            state = state * 1664525u + 1013904223u;
            buf[i] = static_cast<unsigned char>(state >> 24);
        }
    }
}

void run_bench_case(const char* name,
                    const unsigned char* input,
                    size_t input_len,
                    int level,
                    int wbits,
                    int def_iters,
                    int inf_iters) {
    const size_t comp_cap = input_len + (input_len >> 3) + 1024;
    auto* compressed = static_cast<unsigned char*>(malloc(comp_cap));
    auto* restored = static_cast<unsigned char*>(malloc(input_len));
    if (!compressed || !restored) {
        fprintf(stderr, "OOM\n");
        exit(1);
    }

    size_t comp_len = 0;
    // Warmup deflate
    {
        z_stream s{};
        if (deflateInit2(&s, level, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY) != Z_OK) exit(2);
        s.next_in = const_cast<Bytef*>(input);
        s.avail_in = static_cast<uInt>(input_len);
        s.next_out = compressed;
        s.avail_out = static_cast<uInt>(comp_cap);
        if (deflate(&s, Z_FINISH) != Z_STREAM_END) exit(3);
        comp_len = comp_cap - s.avail_out;
        deflateEnd(&s);
    }

    const double t0 = now_sec();
    for (int it = 0; it < def_iters; ++it) {
        z_stream s{};
        if (deflateInit2(&s, level, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY) != Z_OK) exit(2);
        s.next_in = const_cast<Bytef*>(input);
        s.avail_in = static_cast<uInt>(input_len);
        s.next_out = compressed;
        s.avail_out = static_cast<uInt>(comp_cap);
        if (deflate(&s, Z_FINISH) != Z_STREAM_END) exit(3);
        deflateEnd(&s);
    }
    const double def_sec = now_sec() - t0;
    const double def_mbps =
        (static_cast<double>(input_len) * static_cast<double>(def_iters)) / (def_sec * 1e6);

    // Warmup inflate
    {
        z_stream s{};
        if (inflateInit2(&s, wbits) != Z_OK) exit(4);
        s.next_in = compressed;
        s.avail_in = static_cast<uInt>(comp_len);
        s.next_out = restored;
        s.avail_out = static_cast<uInt>(input_len);
        if (inflate(&s, Z_FINISH) != Z_STREAM_END) exit(5);
        inflateEnd(&s);
        if (memcmp(input, restored, input_len) != 0) exit(6);
    }

    const double t1 = now_sec();
    for (int it = 0; it < inf_iters; ++it) {
        z_stream s{};
        if (inflateInit2(&s, wbits) != Z_OK) exit(4);
        s.next_in = compressed;
        s.avail_in = static_cast<uInt>(comp_len);
        s.next_out = restored;
        s.avail_out = static_cast<uInt>(input_len);
        if (inflate(&s, Z_FINISH) != Z_STREAM_END) exit(5);
        inflateEnd(&s);
    }
    const double inf_sec = now_sec() - t1;
    const double inf_mbps =
        (static_cast<double>(input_len) * static_cast<double>(inf_iters)) / (inf_sec * 1e6);

    printf("%-10s | %-22s | ratio=%5.2f%% | deflate=%8.1f MB/s | inflate=%8.1f MB/s\n",
           BENCH_LABEL,
           name,
           100.0 * static_cast<double>(comp_len) / static_cast<double>(input_len),
           def_mbps,
           inf_mbps);

    free(compressed);
    free(restored);
}

void run_ws_bench(const unsigned char* input, size_t msg_len, int iters) {
    const size_t wire_cap = msg_len + 1024;
    auto* wire = static_cast<unsigned char*>(malloc(wire_cap));
    auto* plain = static_cast<unsigned char*>(malloc(msg_len));
    static constexpr unsigned char kTail[4] = {0x00, 0x00, 0xff, 0xff};

    z_stream enc{};
    z_stream dec{};
    if (deflateInit2(&enc, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 5, Z_DEFAULT_STRATEGY) != Z_OK)
        exit(7);
    if (inflateInit2(&dec, -15) != Z_OK) exit(8);

    const double t0 = now_sec();
    for (int it = 0; it < iters; ++it) {
        deflateReset(&enc);
        enc.next_in = const_cast<Bytef*>(input);
        enc.avail_in = static_cast<uInt>(msg_len);
        enc.next_out = wire;
        enc.avail_out = static_cast<uInt>(wire_cap);
        if (deflate(&enc, Z_SYNC_FLUSH) != Z_OK) exit(9);
        const uInt written = static_cast<uInt>(wire_cap - enc.avail_out);

        dec.next_in = wire;
        dec.avail_in = written;
        dec.next_out = plain;
        dec.avail_out = static_cast<uInt>(msg_len);
        while (dec.avail_in > 0) {
            const int rc = inflate(&dec, Z_BLOCK);
            if (rc == Z_STREAM_END) {
                inflateResetKeep(&dec);
            } else if (rc != Z_OK && rc != Z_BUF_ERROR) {
                exit(10);
            }
        }
    }
    const double sec = now_sec() - t0;
    const double mbps = (static_cast<double>(msg_len) * static_cast<double>(iters)) / (sec * 1e6);
    printf("%-10s | %-22s |              | ws_roundtrip=%8.1f MB/s\n",
           BENCH_LABEL,
           "ws-rfc7692-4KB",
           mbps);
    (void)kTail;
    deflateEnd(&enc);
    inflateEnd(&dec);
    free(wire);
    free(plain);
}

}  // namespace

int main() {
    constexpr size_t kSize = 256 * 1024;
    auto* json_buf = static_cast<unsigned char*>(malloc(kSize));
    auto* mixed_buf = static_cast<unsigned char*>(malloc(kSize));
    fill_http_json(json_buf, kSize);
    fill_mixed(mixed_buf, kSize);

    run_bench_case("http-json-raw-L1", json_buf, kSize, 1, -15, 200, 1200);
    run_bench_case("http-json-raw-L6", json_buf, kSize, 6, -15, 100, 1200);
    run_bench_case("http-json-gzip-L6", json_buf, kSize, 6, 15 + 16, 100, 1200);
    run_bench_case("mixed-bin-raw-L6", mixed_buf, kSize, 6, -15, 60, 800);
    run_ws_bench(json_buf, 4096, 8000);

    free(json_buf);
    free(mixed_buf);
    return 0;
}
