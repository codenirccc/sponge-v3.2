# Comparisons

All throughput measured on Intel Core i5-9400F @ 2.90 GHz.
AES-GCM measured with hardware AES-NI via Python `cryptography` 50.0.2.
Brute-force times assume 10^12 candidates/s unless noted.

## sponge builds vs AES

| Build | Throughput | Security dial | Brute-force time | vs AES-256-GCM |
|---|---:|---:|---:|---:|
| v2 TLS, removed | 249.0 MiB/s | 128-bit advertised | 1.08 × 10^19 yr | 0.075× |
| v3 | 51.0 MiB/s | 256-bit | 3.67 × 10^57 yr | 0.015× |
| v3.1, 10 rounds | 46.6 MiB/s | 256-bit | 3.67 × 10^57 yr | 0.014× |
| v4, 48 stages | 120.1 MiB/s | 128-bit | 1.08 × 10^19 yr | 0.036× |
| sponge-v3.2 | 11,998 MiB/s | 8192-bit | 10^2446.54 yr | 3.60× |
| AES-128-GCM | 4,098 MiB/s | 128-bit | 1.08 × 10^19 yr | 1.23× |
| AES-256-GCM | 3,329 MiB/s | 256-bit | 3.67 × 10^57 yr | 1× |

## Hardest systems — brute-force comparison

| Rank | System | Type | Keyspace / basis | Time at 10^12/s | Note |
|---:|---|---|---|---:|---|
| 1 | One-Time Pad | Information-theoretic cipher | Key length equals message length, used once | No finite time | Perfect secrecy when implemented correctly; every plaintext remains equally possible. |
| 2 | sponge-v3.2 | Computational AEAD | 2^8192 | 10^2446.54 yr | 1024-byte key, 1024-byte tag, 16384-bit sponge capacity. |
| 3 | AES-256-GCM | Computational AEAD | 2^256 | 3.67 × 10^57 yr | Hardware AES-NI; 256-bit security target. |
| 4 | AES-128-GCM | Computational AEAD | 2^128 | 1.08 × 10^19 yr | Hardware AES-NI; 128-bit security target. |
| 5 | Enigma | Historical rotor machine | ~1.59 × 10^20 settings | ~5.0 yr | Broken through structure and cryptanalysis, not raw search. |
| 6 | Vigenère, 20-letter key | Classical polyalphabetic | 26^20 = 1.99 × 10^28 | 6.32 × 10^8 yr | Broken by frequency methods once key length is found. |
| 7 | Vigenère, 10-letter key | Classical polyalphabetic | 26^10 = 1.41 × 10^14 | ~141 s | Unbreakable reputation lasted roughly 300 years. |
| 8 | Malbolge | Programming language | No cipher keyspace | N/A | Designed to be nearly impossible to understand or reverse. |
| 9 | Beale Ciphers | Unsolved cryptograms | Unknown system | N/A | Three cryptograms; one solved, two remain unsolved after 130+ years. |
| 10 | Rongorongo | Undeciphered script | Unknown system | N/A | No confirmed decipherment; may not be a cipher in the strict sense. |
| 11 | Dorabella Cipher | Unsolved personal cipher | Unknown system | N/A | Created by Edward Elgar; unsolved for over a century. |

## Notes

- OTP is unconditional: no amount of computation breaks it when the key is truly random, as long as the message, used once, and destroyed.
- sponge-v3.2 is computational: its 8192-bit dial is a work-factor claim, not perfect secrecy.
- v2 is listed for history only; its rate/state math left no capacity margin.
- v3.1 changed rounds from 8 to 10; the brute-force exponent stayed at 256-bit.
- v4's 48 stages are decrypt work, not extra entropy; its dial follows the 128-bit capacity.
- Reference context for historical entries: splicedonline.com, historysnob.com, NewsBreak.
