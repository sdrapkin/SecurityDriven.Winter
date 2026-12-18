# WINTER v1

**Wearout-resistant, Indistinguishable, NIST-compliant, Tamper-evident Encryption with Rekeying**

> **Authenticated encryption for cloud-scale data, designed to make per-key wearout a protocol concern instead of an operator-managed task.**

Standard AES-GCM was not built for modern cloud workloads. It caps out at 64 GiB per message, requires holding data in memory or inventing custom chunking, and forces operations teams to track encryption counts and rotate keys before hitting cryptographic wearout cliffs.

**WINTER** eliminates that operational anxiety. You pick a chunk size, pass in a 256-bit key, and encrypt anything from a 0-byte record to multi-petabyte objects across millions of tenants, without ever worrying about nonce collisions, key exhaustion, or FIPS 140-3 module restrictions.

Under the hood, it is a random-access authenticated-encryption construction built for large objects, distributed storage, databases, copy-on-write virtual disks, analytics pipelines, and other workloads where data must be encrypted and decrypted in bounded memory, often in parallel and without processing an entire object sequentially.

📖 [**Read the full WINTER Specification**](./Winter%20v1%20spec.md)

## Why WINTER?

* **Zero-Worry Scale (Up to Yottabytes):** Automatic key rotation is built right into the protocol around a 1 MiB epoch. Under the default 64 KiB profile (`W1-B16`), WINTER sustains **136 ZiB** of global data volume; under the 1 MiB bulk profile (`W1-B20`), it reaches **32 YiB** of global volume and single messages up to **16 YiB** with single-use keys.

* **Ciphertext Indistinguishability (Looks Like Random Noise):** Every byte WINTER writes to disk or sends over the wire is computationally indistinguishable from uniform random data. There are no magic headers, version numbers, sentinel bytes, or cleartext chunk lengths, preventing protocol fingerprinting and metadata leakage.

* **True Random Access & Streaming:** Decrypt any chunk in `O(1)` time without reading the rest of the file, or stream gigabytes in bounded memory with **zero lookahead**.

* **Built for FIPS 140-3 Modules:** Runs on standard, black-box FIPS cryptographic APIs (OpenSSL 3, Go `GOFIPS140`, Rust `aws-lc-rs`, Java 25+, Windows CNG/.NET, and PKCS#11 v3.0+ HSMs) using module-generated random IVs, with no custom nonce injection hacks required.

* **Full Context Commitment:** A 32-byte commitment tag (`MCV`) locks every ciphertext to its exact key, profile, and associated data, preventing multi-key or cross-context decryption tricks.

## 5 Design Goals Working Together

WINTER is engineered around five explicit goals that reinforce one another:

1. **FIPS 140-3-Oriented Profile:** Uses only standard NIST-approved services (`SHA-512`, `HKDF`, `AES-256-GCM`, and an Approved DRBG) so deployments can target validated software modules and HSMs cleanly.

2. **Minimal Primitive Footprint:** Uses `SHA-512` everywhere hashing or key derivation is needed, with no mixing SHA-256, SHA-384, and SHA-512 in the same stack.

3. **Hyperscale Longevity:** Removes operational cliffs across all 5 scaling axes: users, keys, messages per key (`2^96+`), single-message size (up to `16 YiB` under `W1-B20`), and global fleet data volume.

4. **Hardware-Rate Efficiency:** Every key-derivation step fits inside a single SHA-512 block, session state fits in a single 64-byte CPU cache line, and AES-GCM rekeying is amortized across 1 MiB epochs.

5. **Minimal Implementation Surface:** Uniform random wire framing, 100% little-endian integers, zero-lookahead streaming, and simple named profiles with no wire negotiation.

## Pick a Profile and Forget It

Most deployments only ever need one of 3 recommended profiles:

| Profile | Chunk Size | Best For | Global Volume Budget |
| :--- | :--- | :--- | :--- |
| **`W1-B12`** | 4 KiB | Low-latency streams, gateways, copy-on-write/versioned page storage | **514 EiB** |
| **`W1-B16`** *(Default)* | 64 KiB | General-purpose cloud services and APIs | **136 ZiB** |
| **`W1-B20`** | 1 MiB | Object storage, Parquet/analytics, archival backups | **32 YiB** *(single-use keys)* |

*(Small messages under 4 KiB have the exact same wire size (`92 + |message|` bytes) under every profile.)*

## Comparison with Other Encryption Designs

The schemes below solve related but not identical problems, ranging from single-shot AEADs to streaming file formats and full random-access schemes. Claims reflect documented designs as of **December 2026**.

| Scheme | Primary Scope | Random Access | Indistinguishable from Random | Key / Context Commitment | Scale & Wearout Limit | FIPS 140-3 Posture |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| **WINTER** | Streaming & random-access AEAD | ✅ **Yes** (`O(1)`) | ✅ **Yes** | ✅ **Yes** (32 B `MCV`) | `2^64` chunks (up to **16 YiB**/msg at `W1-B20`); **514 EiB to 32 YiB** global budget | **FIPS-oriented** (module-generated random IVs, IG C.H Scen. 2) |
| [**Snowflake FLOE-GCM**](https://c2sp.org/FLOE) | Streaming & random-access AEAD | ✅ **Yes** | ❌ **No** (4 B cleartext length/sentinel) | ✅ **Yes** (32 B tag) | `2^40` segments; ~**32 EiB** typical volume budget | Implementable on validated modules (verify KDF/IV policy) |
| [**C2SP Cobblestone-256**](https://c2sp.org/chunked-encryption) | Streaming & random-access AEAD | ✅ **Yes** | ✅ **Yes** | ✅ **Yes** (32 B tag) | **4 PiB** max message (`2^38` chunks); 8 PiB to 1,024 ZiB/key | Documents IG C.H Scenarios 3, 1.a, and 5 (module support required) |
| [**AWS Encryption SDK**](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html) | Envelope & framed messaging | ❌ No | ❌ **No** (visible header & frame format) | ✅ **Yes** (v2 suites) | `2^32 - 1` frames; ~**16 TiB** conservative default per key | Approved algorithms available; depends on suite & module |
| [**Google Tink Streaming**](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming) | Streaming AEAD | ✅ **Yes** | ❌ **No** (cleartext header length prefix) | Bound via AD (no separate tag) | `2^32` segments (~**2 PiB** at 1 MiB segments) | Depends on underlying crypto provider/module |
| [**XAES-256-GCM**](https://c2sp.org/XAES-256-GCM) | Single-shot extended-nonce AEAD | ❌ No | ✅ **Yes** | ❌ No | ~**64 GiB** max message; `2^80` messages/key | FIPS-compatible composition (module validation required) |
| [**KC-XAES**](https://assets.amazon.science/a3/e7/0cbac3ce491e82935413b6e7a3c7/kc-xaes-eprint-uploaded-2025-08-20.pdf) | Single-shot committing AEAD | ❌ No | ✅ **Yes** | ✅ **Yes** (32 B tag) | ~**64 GiB** max message | FIPS-compatible composition (module validation required) |
| [**DNDK-GCM**](https://datatracker.ietf.org/doc/draft-gueron-cfrg-dndkgcm/) | Single-shot nonce-derived AEAD | ❌ No | ✅ **Yes** | ⚠️ Optional (32 B) | ~**64 GiB** max message; `2^64` messages/key | IETF draft; no general FIPS path |
| [**libsodium `secretstream`**](https://doc.libsodium.org/secret-key_cryptography/secretstream) | Ordered stream encryption | ❌ No | ✅ **Yes** (frame lengths out-of-band) | ❌ No | No practical stream-length limit | **Non-FIPS** (XChaCha20-Poly1305) |
| [**age / STREAM**](https://github.com/C2SP/C2SP/blob/main/age.md) | Encrypted file format | ❌ No | ❌ **No** (plaintext ASCII header) | Authenticated header | 64 KiB file chunks; no AES-GCM volume budget | **Non-FIPS** (ChaCha20-Poly1305) |
| [**NIST wGCM / Accordions**](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd) | Standards work in progress | N/A | N/A | N/A | Not yet finalized | Not yet finalized |

*Note: No protocol specification is "FIPS compliant" on its own; actual FIPS 140-3 compliance always depends on running a validated cryptographic module in approved mode under its Security Policy.*

## References

* [WINTER v1.0 Specification](./Winter%20v1%20spec.md)
* [C2SP Chunked Encryption / Cobblestone](https://c2sp.org/chunked-encryption)
* [Snowflake FLOE Specification](https://c2sp.org/FLOE)
* [AWS Encryption SDK Message Format](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html)
* [Google Tink Streaming AEAD](https://developers.google.com/tink/streaming-aead) & [AES-GCM-HKDF Details](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming)
* [XAES-256-GCM](https://c2sp.org/XAES-256-GCM)
* [KC-XAES Paper](https://assets.amazon.science/a3/e7/0cbac3ce491e82935413b6e7a3c7/kc-xaes-eprint-uploaded-2025-08-20.pdf)
* [DNDK-GCM Internet-Draft](https://datatracker.ietf.org/doc/draft-gueron-cfrg-dndkgcm/)
* [libsodium `secretstream`](https://doc.libsodium.org/secret-key_cryptography/secretstream)
* [age File Format Specification](https://github.com/C2SP/C2SP/blob/main/age.md)
* [NIST SP 800-38D Rev. 1 Second Pre-Draft Call for Comments](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd)
* [NIST IR 8552: Requirements for Cryptographic Accordions](https://csrc.nist.gov/pubs/ir/8552/final)