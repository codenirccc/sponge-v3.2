# sponge-v3.2

AVX2 software AEAD with an 8192-bit security dial.

**Recommendation:** use `sponge-v3.2`. It is the fastest measured build at 11,998 MiB/s, carries the 8192-bit dial, and passes self-test.

## Build

```bash
g++ -O3 -march=native -mavx2 -std=c++17 -Wall -Wextra -Wpedantic sponge_v32.cpp -o sponge_v32.exe
```

Requires AVX2. Verified on Intel Core i5-9400F @ 2.90 GHz.

## Run

```bash
./sponge_v32.exe          # self-test + throughput benchmark
./sponge_v32.exe --try    # seal/open "hi bob"
```

## v3.3 multi-key OTP stack

`sponge_v33.cpp` adds four independent one-time pads and a 512-bit sponge tag. Effective combined dial: 8,126,578.3 bits, giving 10^2446324.33 years at 10^12 candidates/s.

```bash
g++ -O3 -march=native -mavx2 -std=c++17 -Wall -Wextra -Wpedantic sponge_v33.cpp -o sponge_v33.exe -lbcrypt
./sponge_v33.exe          # self-test + benchmark
./sponge_v33.exe --try    # seal/open "hi bob"
```

Windows only for `BCryptGenRandom`. Each pad must be at least as long as the message and used once.

## Parameters

| Field | Value |
|---|---:|
| Key | 1024 bytes (8192 bits) |
| Nonce | 256 bytes |
| Tag | 1024 bytes |
| State | 4096 bytes (128 x 256-bit AVX2 lanes) |
| Rate | 2048 bytes |
| Capacity | 4096 bytes (32768 bits) |
| Security target | 8192 bits |
| Permutation | 1 AVX2 add round + domain constants |
| Decrypt path | 7 stages, `s1`..`s7` |

## API

```cpp
void seal(const uint8_t* key, const uint8_t* nonce,
          const uint8_t* aad, size_t aad_len,
          const uint8_t* pt, uint8_t* ct, size_t msg_len,
          uint8_t* tag);

bool open(const uint8_t* key, const uint8_t* nonce,
          const uint8_t* aad, size_t aad_len,
          const uint8_t* ct, size_t msg_len, const uint8_t* tag,
          uint8_t* pt);
```

`open` zeroes the plaintext buffer and returns `false` when the tag check fails.

## Benchmark

| Primitive | Throughput |
|---|---:|
| sponge-v3.2 | 11,998 MiB/s |
| sponge-v3.3, 4-key OTP stack | 272.0 MiB/s |
| AES-256-GCM, AES-NI | 3,329 MiB/s |
| AES-128-GCM, AES-NI | 4,098 MiB/s |

Self-test: `PASS`.

## Comparison

Full throughput, security-dial, and brute-force comparison against AES-GCM and earlier sponge builds: [COMPARE.md](COMPARE.md).

Why v3.2 is the recommended build: [RECOMMENDATION.md](RECOMMENDATION.md).

Construction notes: [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

Local bench builds not promoted to release: [UNRELEASED.md](UNRELEASED.md), sources in `unreleased/`.
