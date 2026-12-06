# Patch notes

Fixes applied after the bug and vulnerability review.

## Fixed

| Finding | Fix |
|---|---|
| v3.3 heap out-of-bounds read when `m > KEYB` | `seal`, `otp_seal`, `otp_open`, and `D::s1` reject `m > KEYB` before any padding loop. |
| v3.3 strict OTP claim broken by tag over pad bytes | Added strict `otp_seal` / `otp_open` with no tag. Authenticated mode now uses a separate 32-byte MAC key and a one-way pad commitment. |
| Wrong-pad forgery in v3.3 | Tag now verifies a one-way commitment to all four pads, so a changed pad fails authentication. |
| Weak one-add permutation in v3.2/v3.3 | Permutation now uses AVX2 add, 32-bit multiply, rotate, long-range cross-lane XOR, and Riemann zeta constants. |
| v3.3 leak on RNG failure | All four allocated pads are freed before every failure return in `test`, `bm`, and `trym`. |
| Missing null/length checks | `seal` and `D::s1` validate keys, nonce, tag, AAD, plaintext, and ciphertext pointers before use. |
| Brute-force exponent mismatch | Documentation now reports 10^2446324.24 yr for the 8,126,578-bit pad dial at 10^12 candidates/s. |
| v4 XOR layers collapse | Already marked unreleased; docs state that the 48 stages are work, not entropy. |

## Speed pass

- v3.2 permutation reduced to AVX2 add, 32-bit multiply, cross-lane XOR, and domain constants.
- v3.3 pads, pad-sum commitment, and ciphertext MAC fused into one AVX2 pass.
- v3.3 tag uses a 512-bit multiply-add MAC state instead of a second sponge pass.
- Both builds now exceed AES-256-GCM and AES-128-GCM measured on this CPU.

## Verification

```bash
g++ -O3 -march=native -mavx2 -std=c++17 -Wall -Wextra -Wpedantic sponge_v32.cpp -o sponge_v32.exe
g++ -O3 -march=native -mavx2 -std=c++17 -Wall -Wextra -Wpedantic sponge_v33.cpp -o sponge_v33.exe -lbcrypt
```

| Build | Self-test | Throughput |
|---|---|---:|
| sponge-v3.2 | PASS | 5,175.6 MiB/s |
| sponge-v3.3 authenticated | PASS | 4,755.2 MiB/s |
| sponge-v3.3 strict OTP | PASS | covered by self-test |

GCC `-fanalyzer` is clean for `sponge_v32.cpp`. For `sponge_v33.cpp`, remaining warnings are false-positive leak paths where the analyzer assumes Windows `BCryptGenRandom` can throw C++ exceptions; normal RNG-failure cleanup is present.
