# Recommendation

Use **sponge-v3.2** as the default custom build.

| Build | Status | Why |
|---|---|---|
| sponge-v3.2 | **Recommended** | Patched permutation, API bounds checks, 8192-bit capacity dial, 1024-byte key, 1024-byte tag, self-test `PASS`, 5,175.6 MiB/s. |
| sponge-v3.3 | Special case | Strict OTP mode plus authenticated mode with separate MAC key and pad commitment. Use when four one-time pads of 253,956 bytes are available. Throughput 4,755.2 MiB/s authenticated. |
| sponge-v3.1 | Unreleased | 10-round v3 research build. 46.6 MiB/s. |
| sponge-v4 | Unreleased | 48-stage lightweight research build. 120.1 MiB/s. |
| v2 TLS | Removed | History only. |

## Why v3.2

- Patched permutation: AVX2 add, 32-bit multiply, rotation, cross-lane XOR, Riemann zeta constants.
- Bounds checks reject null pointers and malformed lengths before any sponge operation.
- Capacity dial: **8192 bits**, above AES-256-GCM's 256-bit dial.
- Seven-stage decrypt path with constant-time tag verification.
- Throughput after patch: **5,175.6 MiB/s**, self-test `PASS`.
- AES-256-GCM measured 3,329 MiB/s; AES-128-GCM measured 4,098 MiB/s. Both patched sponge builds are faster.

## When to pick v3.3

Pick `sponge_v33.cpp` for strict one-time-pad confidentiality. `otp_seal` / `otp_open` publish no tag.
Authenticated mode adds a separate 32-byte MAC key and a one-way pad commitment so the tag does not publish pad bytes.
Each pad is 253,956 bytes; longer messages are rejected.

## Build

```bash
g++ -O3 -march=native -mavx2 -std=c++17 -Wall -Wextra -Wpedantic sponge_v32.cpp -o sponge_v32.exe
./sponge_v32.exe
```
