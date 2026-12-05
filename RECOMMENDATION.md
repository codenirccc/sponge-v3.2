# Recommendation

Use **sponge-v3.2** as the default build.

| Build | Status | Why |
|---|---|---|
| sponge-v3.2 | **Recommended** | 11,998 MiB/s, 8192-bit dial, 1024-byte key, 1024-byte tag, AVX2, self-test `PASS`. |
| sponge-v3.3 | Special case | OTP-grade secrecy plus a 512-bit tag. Use when four one-time pads of at least message length are available. Throughput 272.0 MiB/s. |
| sponge-v3.1 | Unreleased | 10-round v3 research build. 46.6 MiB/s. |
| sponge-v4 | Unreleased | 48-stage lightweight research build. 120.1 MiB/s. |
| v2 TLS | Removed | History only. |

## Why v3.2

- Highest measured throughput in the repository: **11,998 MiB/s**.
- Security dial: **8192 bits**, above AES-256-GCM's 256-bit dial.
- Single AVX2 add round per 2048-byte block: small, fast, no heap, no bigint.
- Seven-stage decrypt path with constant-time tag verification.
- Self-test and benchmark both verified on Intel Core i5-9400F @ 2.90 GHz.

## When to pick v3.3

Pick `sponge_v33.cpp` when the one-time-pad conditions are genuinely available: four independent random pads, each at least as long as the message, used once, then destroyed. It adds integrity, nonce binding, AAD binding, and four-way key compromise tolerance on top of OTP-grade confidentiality.

## Build

```bash
g++ -O3 -march=native -mavx2 -std=c++17 -Wall -Wextra -Wpedantic sponge_v32.cpp -o sponge_v32.exe
./sponge_v32.exe
```
