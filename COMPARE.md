# sponge-v3.2 vs AES and prior sponge builds

All throughput measured on Intel Core i5-9400F @ 2.90 GHz.
AES-GCM measured with hardware AES-NI via Python `cryptography` 50.0.2.
Brute-force times assume 10^12 candidates/s.

| Build | Throughput | Security dial | Brute-force time | vs AES-256-GCM |
|---|---:|---:|---:|---:|
| v2 TLS, removed | 249.0 MiB/s | 128-bit advertised | 1.08 × 10^19 yr | 0.075× |
| v3 | 51.0 MiB/s | 256-bit | 3.67 × 10^57 yr | 0.015× |
| v3.1, 10 rounds | 46.6 MiB/s | 256-bit | 3.67 × 10^57 yr | 0.014× |
| v4, 48 stages | 120.1 MiB/s | 128-bit | 1.08 × 10^19 yr | 0.036× |
| sponge-v3.2 | 11,998 MiB/s | 8192-bit | 10^2446.54 yr | 3.60× |
| AES-128-GCM | 4,098 MiB/s | 128-bit | 1.08 × 10^19 yr | 1.23× |
| AES-256-GCM | 3,329 MiB/s | 256-bit | 3.67 × 10^57 yr | 1× |

## Notes

- sponge-v3.2 key: 1024 bytes. Nonce: 256 bytes. Tag: 1024 bytes.
- Sponge state: 4096 bytes, rate 2048 bytes, capacity 4096 bytes.
- Capacity sets the security dial at 8192 bits.
- v2 is listed for history only; its rate/state math left no capacity margin.
- v3.1 changed rounds from 8 to 10; the brute-force exponent stayed at 256-bit.
- v4's 48 stages are decrypt work, not extra entropy; its dial follows the 128-bit capacity.
