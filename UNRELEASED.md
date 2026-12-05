# Unreleased builds

Bench builds that exist locally but are not promoted to the main release.

## v4 — 48-stage lightweight AEAD

File: `unreleased/sponge_v4.cpp`

| Field | Value |
|---|---:|
| Key | 32 bytes |
| Nonce | 16 bytes |
| Tag | 16 bytes |
| State | 512 bits, 8 x 64-bit lanes |
| Rate | 32 bytes |
| Capacity | 256 bits |
| Decrypt | 48 stages: frame, state, subkeys, 45 XOR layers |
| Throughput | 120.1 MiB/s |

Build:

```bash
g++ -O2 -std=c++17 -Wall -Wextra -Wpedantic unreleased/sponge_v4.cpp -o sponge_v4.exe
```

## v3.1 — 10-round v3

File: `unreleased/sponge_v31.cpp`

| Field | Value |
|---|---:|
| Key | 32 bytes |
| Nonce | 24 bytes |
| Tag | 32 bytes |
| State | 1536 bits, 24 x 64-bit lanes |
| Rate | 128 bytes |
| Capacity | 512 bits |
| Rounds | 10, up from 8 |
| Throughput | 46.6 MiB/s |

Changes from v3: round count 8 to 10, Riemann zeta round constants 8 to 10, KDF label `sponge v3.1`.
Ring-LWE KEM at N=512, q=12289 and WOTS+ signature with 67 chains still ship in this build.

Build:

```bash
g++ -O2 -std=c++17 -Wall -Wextra -Wpedantic unreleased/sponge_v31.cpp -o sponge_v31.exe
```

## v2 TLS — removed

128-bit advertised, 1024-bit state, 128-byte rate, capacity zero. Deleted from the bench.
Kept only as a row in `COMPARE.md` for history.

## AES-NI experiment — abandoned

A 4-round AES-NI sponge reached 567.3 MiB/s. It was slower than the AVX2 one-add design and was replaced.
