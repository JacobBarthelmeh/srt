# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

SRT (Secure Reliable Transport) is a C++ library implementing a UDP-based transport protocol for low-latency live video/audio streaming and bulk data transfer. It descends from UDT — most core classes are still named `CUDT*`. The public C API lives in `srtcore/srt.h`; the internal C++ engine is `srt::CUDT` (`srtcore/core.cpp`/`core.h`).

## Building

Out-of-tree CMake build. From the repo root:

```shell
mkdir _build && cd _build
cmake .. -DENABLE_UNITTESTS=ON      # add options as needed
cmake --build ./
```

A `./configure` wrapper (TCL-based) accepts `--long-options` and translates them to `-D` CMake flags (e.g. `--enable-encryption=off` → `-DENABLE_ENCRYPTION=0`). It is **not** an Autotools build.

Key CMake options (see `docs/build/build-options.md` for the full table):
- `ENABLE_ENCRYPTION` (default ON) — requires an external crypto lib; pick it with `USE_ENCLIB=openssl|openssl-evp|gnutls|mbedtls|botan|wolfssl`.
- `ENABLE_BONDING` (default OFF) — Connection Bonding / socket groups.
- `ENABLE_UNITTESTS` (default OFF) — builds the `test-srt` gtest binary.
- `ENABLE_TESTING` (default OFF) — builds developer tools in `testing/` (`srt-test-live`, etc.).
- `ENABLE_HEAVY_LOGGING` (default OFF) — verbose internal trace logging.
- `ENABLE_STDCXX_SYNC` — use C++11 `std` threading instead of pthreads.

macOS needs OpenSSL paths exported first:
```shell
export OPENSSL_ROOT_DIR=$(brew --prefix openssl)
export OPENSSL_INCLUDE_DIR=$(brew --prefix openssl)/include
export OPENSSL_LIB_DIR=$(brew --prefix openssl)/lib
```

## Language standard

- The **library** (`srtcore/`, `haicrypt/`) must compile as **C++03** — do not use C++11+ features there.
- Apps, `testing/`, and unit tests require **C++11**.

## Testing

Unit tests use GoogleTest and build into a single `test-srt` binary (from `test/test_*.cpp`). From `_build`:

```shell
./test-srt                                   # run all
./test-srt --gtest_filter='TestName.*'       # run one suite/case
ctest                                         # via CMake (if ENABLE_UNITTESTS=ON)
```

Test conventions (`test/TESTS_HOWTO.md`): the library must be initialized for a test — declare `srt::TestInit srtinit;` in a `TEST`, or derive a fixture from `srt::Test` (using `setup`/`teardown`, not `SetUp`/`TearDown`). Prefer `EXPECT_*` over `ASSERT_*` when resources need cleanup, since `ASSERT_*` throws and skips the rest of the procedure.

## Architecture

The data path is layered. From the public API down to the wire:

- **C API layer** (`srt_c_api.cpp`, `api.cpp`/`api.h`): `srt_*` functions map socket IDs to objects. `CUDTUnited` is the global singleton managing all sockets (`CUDTSocket`), groups, the socket-ID hash, epoll, and the multiplexers. Each `CUDTSocket` owns a `CUDT` instance.
- **Connection engine** (`core.cpp`/`core.h`): `CUDT` implements the protocol per connection — handshake, congestion control hooks, ACK/NAK, retransmission, encryption wiring, TSBPD. This is the largest and most central file.
- **I/O queues** (`queue.cpp`/`queue.h`): `CSndQueue`/`CRcvQueue` run the per-multiplexer sender/receiver worker threads. `CChannel` (`channel.cpp`) is the raw UDP socket. A multiplexer (one UDP port) is shared by multiple SRT sockets; `CRendezvousQueue` and `CHash` route incoming packets to the right `CUDT`.
- **Buffers** (`buffer_snd.cpp`, `buffer_rcv.cpp`, `buffer_tools.cpp`): send/receive ring buffers. The receive buffer implements TSBPD (Time-Stamp Based Packet Delivery, `tsbpd_time.cpp`) for latency-controlled, in-order delivery, plus drop logic for too-late packets.
- **Loss lists & sequencing** (`list.cpp`, `window.cpp`): sender/receiver loss lists drive ARQ retransmission; `window.cpp` handles RTT and bandwidth estimation. Sequence-number arithmetic is modular (32-bit wraparound) — use the `CSeqNo` helpers, never raw comparison.
- **Congestion control** (`congctl.cpp`): pluggable controllers selected by transmission type — `live` (constant-rate, latency-bounded) vs `file` (UDT-style throughput).
- **Packet filtering / FEC** (`packetfilter.cpp`, `fec.cpp`): the Packet Filter API; the built-in FEC filter adds Forward Error Correction alongside ARQ.
- **Groups / bonding** (`group*.cpp`): `CUDTGroup` aggregates multiple connections for broadcast/backup/balancing failover (only when `ENABLE_BONDING`).
- **Config** (`socketconfig.cpp`): the `SRTO_*` socket options and their validation.

**Encryption** is split: `haicrypt/` holds the protocol-level crypto (key material exchange, AES wrapping per the SRT spec) behind the CRYSPR abstraction (`cryspr.c` + `cryspr-<lib>.c` backends), and `srtcore/crypto.cpp` (`CCryptoControl`) integrates it into the connection. `haicrypt/` is C, not C++.

`*.maf` files list source files per module and are consumed by the CMake/TCL scripts to assemble build targets — update the relevant `.maf` when adding or removing source files.

## Apps and tools

- `apps/` — shipped sample apps: `srt-live-transmit`, `srt-file-transmit`, `srt-tunnel`. Medium/URI handling is shared via `apputil`, `uriparser`, `socketoptions`.
- `testing/` — developer-only tools built with `ENABLE_TESTING` (`srt-test-live`, `srt-test-file`, `srt-test-relay`, `srt-test-multiplex`, `srt-test-mpbond`).

## Conventions

- **Commit messages** are tagged: `[core]`, `[tests]`, `[build]`, `[apps]`, `[docs]` (e.g. `[core] Fix ...`). Recent security commits also use `[BUG]`. PRs are rebase- or squash-merged.
- Code style is enforced via `.clang-format` — follow surrounding style.
- The library version in `version.h.in` doubles as the SRT protocol version announced in the handshake; bump deliberately.
