/*
 * SRT - Secure, Reliable, Transport
 * Copyright (c) 2024 Haivision Systems Inc.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 */

/*****************************************************************************
 * HaiCrypt crypto microbenchmark.
 *
 * Drives the same HaiCrypt TX path that SRT uses (HaiCrypt_Tx_Data) over a
 * fixed payload in a tight loop and reports the achieved throughput. Intended
 * to compare crypto providers (USE_ENCLIB=openssl|wolfssl|...) and, for a given
 * provider, software vs assembly-optimized builds of the underlying library.
 *
 * Built only when -DENABLE_HAICRYPT_BENCH=ON. Not part of the SRT library.
 *****************************************************************************/

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <haicrypt.h>

#ifndef HCRYPT_BENCH_PROVIDER
#define HCRYPT_BENCH_PROVIDER "unknown"
#endif

namespace
{

struct Options
{
    bool   gcm        = false;       // AES-CTR by default
    size_t key_len    = 16;          // 16/24/32 -> AES-128/192/256
    size_t payload    = 1316;        // typical SRT live payload (7*188)
    long   packets    = 2000000L;    // packets per measured run
};

void usage(const char* prog)
{
    std::fprintf(stderr,
        "Usage: %s [--mode ctr|gcm] [--keylen 16|24|32] [--payload BYTES] [--packets N]\n"
        "  --mode     cipher mode (default: ctr)\n"
        "  --keylen   AES key length in bytes (default: 16)\n"
        "  --payload  payload size per packet in bytes (default: 1316)\n"
        "  --packets  number of packets per measured run (default: 2000000)\n",
        prog);
}

bool parse(int argc, char** argv, Options& o)
{
    for (int i = 1; i < argc; ++i)
    {
        const std::string a = argv[i];
        const bool        needs_value = (a != "--help" && a != "-h");
        const char*       v = NULL;
        if (needs_value)
        {
            if (i + 1 >= argc)
            {
                std::fprintf(stderr, "Missing value for %s\n", a.c_str());
                return false;
            }
            v = argv[++i];
        }

        if (a == "--mode")
        {
            if (!std::strcmp(v, "gcm"))      o.gcm = true;
            else if (!std::strcmp(v, "ctr")) o.gcm = false;
            else { std::fprintf(stderr, "Unknown mode: %s\n", v); return false; }
        }
        else if (a == "--keylen")  { o.key_len = (size_t)std::atoi(v); }
        else if (a == "--payload") { o.payload = (size_t)std::atoi(v); }
        else if (a == "--packets") { o.packets = std::atol(v); }
        else if (a == "--help" || a == "-h") { usage(argv[0]); std::exit(0); }
        else { std::fprintf(stderr, "Unknown option: %s\n", a.c_str()); usage(argv[0]); return false; }
    }
    if (!(o.key_len == 16 || o.key_len == 24 || o.key_len == 32))
    {
        std::fprintf(stderr, "Invalid keylen %zu (must be 16, 24 or 32)\n", o.key_len);
        return false;
    }
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    Options opt;
    if (!parse(argc, argv, opt))
        return 2;

    if (opt.gcm && !HaiCrypt_IsAESGCM_Supported())
    {
        std::fprintf(stderr, "AES-GCM is not supported by the selected crypto provider.\n");
        return 1;
    }

    HaiCrypt_Cfg crypto_cfg;
    std::memset(&crypto_cfg, 0, sizeof(crypto_cfg));
    crypto_cfg.flags  = HAICRYPT_CFG_F_CRYPTO | HAICRYPT_CFG_F_TX | (opt.gcm ? HAICRYPT_CFG_F_GCM : 0);
    crypto_cfg.xport  = HAICRYPT_XPT_SRT;
    crypto_cfg.cryspr = HaiCryptCryspr_Get_Instance();
    crypto_cfg.key_len      = opt.key_len;
    crypto_cfg.data_max_len = HAICRYPT_DEF_DATA_MAX_LENGTH;
    crypto_cfg.km_tx_period_ms     = 0;
    crypto_cfg.km_refresh_rate_pkt = HAICRYPT_DEF_KM_REFRESH_RATE;
    crypto_cfg.km_pre_announce_pkt = HAICRYPT_DEF_KM_PRE_ANNOUNCE;

    crypto_cfg.secret.typ = HAICRYPT_SECTYP_PASSPHRASE;
    const char* passphrase = "0123456789abcdef";
    crypto_cfg.secret.len = std::strlen(passphrase);
    std::memcpy(crypto_cfg.secret.str, passphrase, crypto_cfg.secret.len);

    HaiCrypt_Handle hcrypto = nullptr;
    if (HaiCrypt_Create(&crypto_cfg, &hcrypto) != HAICRYPT_OK)
    {
        std::fprintf(stderr, "HaiCrypt_Create failed\n");
        return 1;
    }

    // Packet buffer: 16-byte SRT-like header prefix + payload + room for the GCM tag.
    const size_t prefix_sz = 16;
    const size_t buf_sz    = prefix_sz + opt.payload + HAICRYPT_AUTHTAG_MAX;
    unsigned char* pkt = new unsigned char[buf_sz];
    for (size_t i = 0; i < buf_sz; ++i)
        pkt[i] = (unsigned char)(i & 0xff);

    // Warm up (key schedule, first KM, caches).
    for (int i = 0; i < 1000; ++i)
        HaiCrypt_Tx_Data(hcrypto, &pkt[0], &pkt[prefix_sz], opt.payload);

    long errors = 0;
    const auto t0 = std::chrono::steady_clock::now();
    for (long i = 0; i < opt.packets; ++i)
    {
        if (HaiCrypt_Tx_Data(hcrypto, &pkt[0], &pkt[prefix_sz], opt.payload) < 0)
            ++errors;
    }
    const auto t1 = std::chrono::steady_clock::now();

    const double secs   = std::chrono::duration<double>(t1 - t0).count();
    const double bytes  = (double)opt.packets * (double)opt.payload;
    const double mbps   = (bytes / (1024.0 * 1024.0)) / secs;          // MiB/s
    const double mbits  = (bytes * 8.0 / 1e6) / secs;                  // Mbit/s
    const double ns_pkt = (secs * 1e9) / (double)opt.packets;

    std::printf("HaiCrypt benchmark: provider=%s mode=%s key=AES-%zu payload=%zu\n",
                HCRYPT_BENCH_PROVIDER, opt.gcm ? "GCM" : "CTR", opt.key_len * 8, opt.payload);
    std::printf("  packets=%ld  time=%.3f s  errors=%ld\n", opt.packets, secs, errors);
    std::printf("  throughput=%.1f MiB/s (%.1f Mbit/s)  %.1f ns/packet\n", mbps, mbits, ns_pkt);

    delete[] pkt;
    HaiCrypt_Close(hcrypto);
    return errors ? 1 : 0;
}
