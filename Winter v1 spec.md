# WINTER v1:<br/>Wearout-resistant Indistinguishable NIST-compliant Tamper-evident Encryption with Rekeying

```text
Protocol Name:    WINTER (Wearout-resistant Indistinguishable NIST-compliant
                  Tamper-evident Encryption with Rekeying)
Version:          1 (W1)
Author:           Stan Drapkin, sdrapkin@sdprime.com
Status:           Version 1.0 (Informational), draft
Date:             December 2026
Target Standards: FIPS 140-3 (and IG Section C.H), FIPS 197, FIPS 180-4,
                  FIPS 198-1, NIST SP 800-38D, NIST SP 800-90A Rev. 1,
                  NIST SP 800-56C Rev. 2, NIST SP 800-133 Rev. 2,
                  NIST SP 800-140D Rev. 2 (and Supplemental Information),
                  NIST SP 800-108 Rev. 1 Update 1 (Feedback Mode),
                  RFC 2119, RFC 8174, RFC 5869 (HKDF),
                  NSA CNSA 2.0 (CNSSP 15, symmetric/hash subset)
Ecosystem / APIs: FIPS 203, FIPS 204, NIST SP 800-208, NIST SP 800-132,
                  PKCS#11 v3.0, JEP 510 (Java 25+ javax.crypto.KDF)
```

---

![WINTER v1 Architecture Diagram](./Winter%20v1%20design.webp)

## 1. Abstract

**WINTER v1** is a random-access authenticated encryption with associated data (`raAE`) scheme designed for cloud-scale workloads with a NIST FIPS 140-3-oriented implementation profile. It encrypts arbitrarily large messages in bounded memory with lock-free parallel random access, zero-lookahead streaming decryption, 128-bit classical positionless context commitment (`ra-CMT`), and ciphertexts indistinguishable from uniform random bytes.

WINTER v1 uses exactly 3 NIST-approved primitives for its hash/KDF/AEAD core (alongside a NIST SP 800-90A Rev. 1 Approved DRBG for salt and IV generation):
1. `SHA-512` (associated data hashing and HMAC)
2. `HKDF` (`HKDF-Extract` + `HKDF-Expand`, RFC 5869) with HMAC-SHA-512
3. `AES-256-GCM` with internally generated 96-bit Approved DRBG IVs (FIPS 140-3 IG Section C.H Scenario 2)

Key rotation is auto-coupled to chunk size around a 1 MiB epoch target, eliminating rotation misconfiguration while sustaining **multi-exabyte** to **multi-yottabyte** global multi-user encryption-volume budgets.

---

## 2. Design Goals

Conventional single-shot AES-256-GCM cannot exceed 64 GiB or stream in bounded memory, while earlier streaming AEADs hit operational barriers: deterministic IVs that violate FIPS 140-3 IG Section C.H (STREAM, Tink `SE1`), single-key wearout cliffs, lack of context commitment, fingerprintable cleartext framing, or retaining raw AD in session state and per-key KDF inputs (FLOE). WINTER v1 addresses these with 5 design goals:

1. **FIPS 140-3-Oriented Profile:** Implementable exclusively on black-box FIPS 140-3 module APIs (software modules, Java 25+ `javax.crypto.KDF`, PKCS#11 v3.0+ HSMs) without custom modes or external IV injection. Compliance requires the target module's Security Policy and CMVP certificates to cover the invoked KDF and AES-GCM paths.
2. **Minimal Primitive Footprint:** `SHA-512` everywhere hashing or PRF evaluation is needed.
3. **Hyperscale Longevity:** High margins across users, keys, messages, single-message size, and global volume.
4. **Hardware-Rate Efficiency:** Every KDF key avoids HMAC long-key pre-hashing (`<= 128` B), every inner and outer HMAC payload fits in 1 SHA-512 compression block (`<= 111` B inner; 4 compressions per uncached black-box FIPS call, or 2 compressions when caching 128 B of HMAC `ipad`/`opad` midstates), session state is 1 cache line (`64` B `DKM`), and re-keying amortizes over 1 MiB epochs.
5. **Minimal Surface:** Uniform random wire framing, zero-lookahead streaming, O(1) random access, 100% little-endian integers, and atomic profile labels with no wire negotiation.

---

## 3. Terminology, Notation, and Conventions

Normative keywords (`MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, `OPTIONAL`) follow BCP 14 (RFC 2119, RFC 8174).

| Symbol | Size | Description |
| :--- | :--- | :--- |
| `UK` | 32 B | User root key (uniform 256-bit symmetric key). |
| `AD` | `< 2^125` B | Global associated data (MAY be empty; bounded by SHA-512's `2^128 - 1` bit input limit). |
| `ADH` | 64 B | `SHA-512(AD)`, pre-hashed once per message. |
| `RMS` | 32 B | Random message salt from a FIPS Approved DRBG. |
| `DKM` | 64 B | Derived key material (immutable per-message session state; `HashLen` PRK). |
| `MCV` | 32 B | Message commitment verifier (context-committing header tag). |
| `k` | int | Chunk-size exponent (`k = log2(CL)`), valid for `12 <= k <= 24`. |
| `CL` | `2^k` B | Maximum plaintext chunk length (`4,096` to `16,777,216` B). |
| `r` | int | Auto-coupled epoch shift: `r = max(0, 20 - k)` (`0 <= r <= 8`). |
| `CHN` | `uint64` | Zero-based chunk number (`0 <= CHN <= 2^64 - 1`). |
| `EpochID` | `uint64` | Key epoch identifier: `CHN >> r`. |
| `LCF` | 1 B | Last chunk flag (`0x00` non-last, `0x01` final). |
| `CEK` | 32 B | Per-epoch AES-256-GCM content encryption key. |
| `IV` | 12 B | Per-chunk 96-bit random IV generated internally by the FIPS module. |
| `PTX`/`CTX` | `0..CL` B | Chunk plaintext / ciphertext (identical length). |
| `TAG` | 16 B | AES-256-GCM 128-bit authentication tag. |
| `S` | `CL + 28` B | Non-last wire chunk stride (`12 + CL + 16` B). |

**Operators & Endianness:** `X || Y` is concatenation; `|X|` is byte length; `Left256(X)` is the first 32 bytes; `>>` is logical right shift; `encode_le64(x)` is 8-byte unsigned little-endian encoding. All multi-byte integers (`EpochID`, `CHN`) MUST use `encode_le64`.

---

## 4. Cryptographic Primitives and FIPS 140-3 Profile

| Role | Primitive | Standards | WINTER v1 Configuration |
| :--- | :--- | :--- | :--- |
| Hash / PRF | SHA-512, HMAC-SHA-512 | FIPS 180-4, FIPS 198-1 | 512-bit digest, 128 B block |
| KDF | `HKDF` (`Extract` + `Expand`, HMAC-SHA-512) | RFC 5869, SP 800-140D Rev. 2, SP 800-56C Rev. 2, SP 800-108r1-upd1 | `Extract`: 102 B salt, 32 B IKM -> 64 B `DKM`<br/>`Expand`: 64 B `DKM`, `n = 1`, `L = 32` B |
| AEAD | AES-256-GCM | FIPS 197, SP 800-38D | 256-bit key, 128-bit tag, 96-bit DRBG IV (SP 800-90A Rev. 1) |

### 4.1 FIPS 140-3 IG Section C.H Scenario 2 IV Generation

In FIPS 140-3 environments, `EncChunk` MUST generate the 96-bit `IV` internally inside the cryptographic module via a NIST SP 800-90A Rev. 1 Approved DRBG (IG Section C.H Scenario 2). Implementations MUST NOT derive `IV` deterministically from `DKM`, `CEK`, or `CHN`. The 12-byte `IV` is prepended verbatim to each wire chunk for `DecChunk`. Under the write-once-per-`CHN` invariant (Section 7.4), each `CEK` encrypts at most `2^8 = 256` chunks (`> 16,000,000x` below SP 800-38D's `2^32` limit).

### 4.2 Native FIPS 140-3 API Configuration Notes

Producing a full 64-byte (`HashLen`) `DKM` via `HKDF-Extract` satisfies RFC 5869 §2.3 universally; every `HKDF-Expand` requests `L = 32` bytes (`n = 1`), equaling `Left256(HMAC-SHA-512(DKM, info || 0x01))`.

**CMVP Caveat:** Placing symmetric `UK` in the `HKDF-Extract` message slot uses the two-step extraction pattern of SP 800-56C Rev. 2 and SP 800-140D Rev. 2 (which lists RFC 5869 under Section 6.2.7 *Key Agreement Key Derivation* for SP 800-56A/B secrets, with ACVP scoping full HKDF to SP 800-56C `KDA` suites), or structurally matches SP 800-133 Rev. 2 Section 6.3 Method 3 HMAC extraction (`n = 1, m = 0`, Vendor-Affirmed under IG `D.H` with DRBG `UK`). Because SP 800-108 remains the sole standard for general key-based derivation (SP 800-140D Section 6.2.3), reusing a pre-provisioned `UK` across messages via `HKDF-Extract` requires explicit Security Policy approval. Single-block `HKDF-Expand` is bit-identical to SP 800-108r1-upd1 Feedback Mode (empty IV, 8-bit counter after `FixedInputData = info`, `L` omitted) without automatic CAVP coverage (`MCV` can fall back bit-identically to FIPS 198-1 `Left256(HMAC-SHA-512(DKM, "WM" || 0x01))` if public KDF output is disallowed); deployments MUST verify their target module's Security Policy and CAVP certificates explicitly cover the invoked `HKDF-Extract`, `HKDF-Expand`, and AES-GCM APIs in approved mode.

* **OpenSSL 3 (FIPS Provider):** Fetch `HKDF` and `AES-256-GCM` with `"fips=yes"`. Use `EVP_KDF-HKDF` (`digest="SHA512"`) with `EXTRACT_ONLY` (102 B salt, 32 B key -> 64 B `DKM`) then `EXPAND_ONLY` (64 B key, `info` -> 32 B `MCV`/`CEK`). On encrypt, verify `OSSL_CIPHER_PARAM_IVLEN == 12`, pass `iv = NULL` (never `OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED`), check `EVP_EncryptInit_ex2` / `EVP_EncryptFinal_ex == 1`, read 12 B generated IV via `EVP_CIPHER_CTX_get_original_iv()` (or `OSSL_CIPHER_PARAM_IV`), 16 B `OSSL_CIPHER_PARAM_AEAD_TAG`, and `unsigned int` `OSSL_CIPHER_PARAM_AEAD_IV_GENERATED == 1`. On decrypt, pass wire `IV`, set 16 B `OSSL_CIPHER_PARAM_AEAD_TAG`, and check `EVP_DecryptFinal_ex == 1`. On 3.4+, poll `OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR == 1` after `EVP_KDF_derive` (both KDF modes) and `OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR == 1` after `EVP_EncryptFinal_ex` via `get_params` (callbacks do not fire on conditional GCM IV checks). Because `iv_state` does not reset on reused contexts, call `EVP_CIPHER_CTX_reset` per chunk (cache raw `CEK` in `EpochCache`) and test zero-length plaintext (`TV-01`, `TV-05`) with `iv = NULL` on the target build.
* **Go 1.24+ (`GOFIPS140`):** Use `hkdf.Extract(sha512.New, uk, salt)` (note: `uk` first), `hkdf.Expand(sha512.New, dkm, string(info), 32)`, and `cipher.NewGCMWithRandomNonce(block)` (checking all `error` returns), passing `nonce = nil` to `Seal`/`Open` (`Overhead() == 28`, `NonceSize() == 0`). **Overlap traps:** In single-buffer `Open`, `dst = buf[:0]` panics when `len > 12` (use `dst = buf[12:12]` or a separate buffer); in `Seal`, `dst = buf[:0]` with plaintext at `buf[12:12+n]` panics with `InexactOverlap` (use a separate destination buffer).
* **Rust (`aws-lc-rs`, `fips`):** `Salt::new(HKDF_SHA512, &salt).extract(uk)` defers extraction (retaining `UK`), so delegated `DKM` requires external extraction and an expand-only `Prk::new_less_safe(HKDF_SHA512, &dkm_bytes)` in workers (zeroize `dkm_bytes` after import and on `MCV` mismatch). Expand via `dkm.expand(&[b"WM"], KeyType32)?.fill(&mut mcv)?` and `dkm.expand(&[b"WE", &epoch_id.to_le_bytes()], &AES_256_GCM)?.fill(&mut cek)?`. Encrypt with `RandomizedNonceKey::new(&AES_256_GCM, &cek)` (zeroize `cek`) + `seal_in_place_separate_tag`, copying `nonce.as_ref()` and `tag.as_ref()`. Decrypt with `Nonce::try_assume_unique_for_key(&buf[..12])?` + `open_in_place`.
* **Windows CNG / .NET:** In .NET, use `HKDF.Extract(HashAlgorithmName.SHA512, uk, salt, dkm)`, `HKDF.Expand`, and `new AesGcm(cek, 16)` (.NET 8+). In CNG (`BCRYPT_HKDF_ALGORITHM`, Win 10 1709+), set `BCRYPT_HKDF_HASH_ALGORITHM = BCRYPT_SHA512_ALGORITHM` **before** `BCRYPT_HKDF_SALT_AND_FINALIZE`, then call `BCryptKeyDerivation` with `KDF_HKDF_INFO` (`"WM"` / `"WE" || EpochID`). Because `BCRYPT_HKDF_SALT_AND_FINALIZE` keeps `DKM` opaque, remote workers must re-run `StartDec` or import external `DKM` via `BCRYPT_HKDF_PRK_AND_FINALIZE`. Because `BCryptEncrypt` and `AesGcm` accept a caller-supplied nonce, they fall **outside** IG Section C.H Scenario 2; FIPS compliance requires a module-approved IV arrangement under the target Windows/.NET Security Policy.
* **Java 25+ (`javax.crypto.KDF`, JEP 510):** `KDF.getInstance("HKDF-SHA512")` with `HKDFParameterSpec.ofExtract().addIKM(uk).addSalt(salt).extractOnly()` and `deriveKey("HmacSHA512", ...)` (or `"Generic"`) -> 64 B `dkmKey`, then `HKDFParameterSpec.expandOnly(dkmKey, info, 32)` (`deriveData` for `MCV`, `deriveKey("AES", ...)` for `CEK`). When omitting `GCMParameterSpec` on encrypt, verify 12 B IV / 128-bit tag via `cipher.getParameters()` and re-call `cipher.init` per chunk. On `SunPKCS11`, omitting `GCMParameterSpec` does NOT guarantee token-internal IV generation unless the provider maps to PKCS#11 v3.0 `CKG_GENERATE_RANDOM`. `KDF` and `Cipher` are not thread-safe.
* **PKCS#11 v3.0+ HSMs:** Requires the PKCS#11 v3.0 message-based encryption API (`C_MessageEncryptInit`, not `C_EncryptInit`) and an Approved DRBG inside the HSM boundary. Set `prfHashMechanism = CKM_SHA512` (not `CKM_SHA512_HMAC`), `hSaltKey = CK_INVALID_HANDLE`, and verify `hUK` key-type / `CKA_ALLOWED_MECHANISMS`. Existing `CKK_AES` HSM keys generally cannot be reused directly as `hUK` for `CKM_HKDF_DERIVE`; provision `hUK` as `CKK_HKDF` or `CKK_GENERIC_SECRET`.
  * *Extract `hDKM`:* `C_DeriveKey(CKM_HKDF_DERIVE)` (`bExtract=TRUE, bExpand=FALSE, ulSaltType=CKF_HKDF_SALT_DATA, pSalt=salt, ulSaltLen=102, pInfo=NULL, ulInfoLen=0`; `CKA_KEY_TYPE=CKK_HKDF` or `CKK_GENERIC_SECRET`, `CKA_VALUE_LEN=64, CKA_TOKEN=FALSE, CKA_DERIVE=TRUE, CKA_SENSITIVE=TRUE, CKA_EXTRACTABLE=FALSE`). Session-scoped `hDKM` cannot be exported to remote workers.
  * *Expand `MCV` / `hCEK`:* Both use `bExtract=FALSE, bExpand=TRUE, ulSaltType=CKF_HKDF_SALT_NULL, pSalt=NULL, ulSaltLen=0`. For `MCV`: `CKM_HKDF_DATA` (`CKA_CLASS=CKO_DATA, CKA_VALUE_LEN=32, CKA_TOKEN=FALSE`, `pInfo="WM"`, `ulInfoLen=2`) -> read `CKA_VALUE` and `C_DestroyObject` (if using the FIPS 198-1 HMAC fallback, `hDKM` needs `CKA_SIGN=TRUE` and typically `CKK_GENERIC_SECRET`). For `hCEK`: `CKM_HKDF_DERIVE` (`CKK_AES`, 32 B, `pInfo="WE"||encode_le64(EpochID)`, `ulInfoLen=10`; `CKA_TOKEN=FALSE, CKA_ENCRYPT=TRUE` or `CKA_DECRYPT=TRUE, CKA_SENSITIVE=TRUE, CKA_EXTRACTABLE=FALSE`).
  * *AEAD & Cleanup:* `C_MessageEncryptInit` (`pParameter=NULL`) + `C_EncryptMessage` with `pParameter` pointing to `CK_GCM_MESSAGE_PARAMS` (`ivGenerator=CKG_GENERATE_RANDOM`, `ulIvLen=12` [bytes], `ulIvFixedBits=0, ulTagBits=128` [bits], non-NULL caller-allocated 12 B `pIv` and 16 B `pTag`; `ulParameterLen=sizeof(...)`) and `pAssociatedData=chunk_ad` (`ulAssociatedDataLen=9`); writes `CTX` only and returns `IV`/`TAG` in `pIv`/`pTag`. Decrypt with `C_MessageDecryptInit` + `CKG_NO_GENERATE`, wiping output on `CKR_AEAD_DECRYPT_FAILED`. Call `C_Message*Final` on rotation, close, **and error paths**; `C_DestroyObject` on `hCEK` eviction/close and `hDKM` mismatch/close. Test `ulPlaintextLen = 0` (`TV-01`, `TV-05`) and buffer aliasing on target firmware.

> All implementations MUST validate against the Section 10 test vectors before deployment.

### 4.3 Post-Quantum Security and NSA CNSA 2.0 Alignment

AES-256 (FIPS 197) and SHA-512 (FIPS 180-4) are approved in NSA CNSA 2.0 (CNSSP 15) for all classification levels. Full CNSA 2.0 system compliance additionally requires:
1. Establishing/wrapping `UK` via ML-KEM-1024 (FIPS 203, paired with an approved KDF such as SP 800-56C Rev. 2 / HMAC-SHA-512 or symmetric key-wrap) or pre-shared 256-bit keys.
2. Instantiating the SP 800-90A Rev. 1 DRBG with CNSA 2.0 primitives (`CTR_DRBG` AES-256 or `Hash_DRBG`/`HMAC_DRBG` SHA-384/512).
3. Using CNSA 2.0 signatures where applicable (ML-DSA-87 per FIPS 204; LMS/XMSS per NIST SP 800-208).

**Q1 Post-Quantum Margins:** Under the standard Q1 post-quantum model (classical online oracle access paired with offline quantum computation; note that full Q2 quantum-superposition oracle queries break AES-GCM itself via period-finding attacks), online forgery resistance (absent key recovery) remains `2^256` on `MCV` and `2^128 / (CL / 16 + 2)` per query on GHASH. Offline quantum adversaries face:
* Near-128-bit ideal-model Grover key-search security: 256-bit `RMS` salting defeats multi-target speedup on `UK` (`q_se << 2^128`), 96-bit random IVs cap multi-target `CEK` loss via `B_max` at `<= 1.5` bits (`q_e <= 2^75`), and recovering `UK` from a leaked `DKM` costs `2^128` queries.
* Up to 256-bit Grover preimage resistance on high-entropy `AD`.
* `~171`-bit (`512/3`) BHT collision resistance on `ADH`.
* `~85`-bit memory-unbounded BHT collision resistance on `MCV` for adversarially chosen `ra-CMT` collisions (substantially harder under realistic memory-constrained models; finding a second opening for a fixed honest header still requires `2^128` Grover queries).

---

## 5. Profiles and Key Rotation Schedule

WINTER v1 defines 13 profiles for integer `k in [12, 24]`: `CL = 2^k` B, `r = max(0, 20 - k)`, `2^r` chunks/epoch, and 6-byte ASCII label matching the exact ASCII grammar `^W1-B(1[2-9]|2[0-4])$` (`W1-B12`..`W1-B24`). Implementations MUST reject all other labels.

### 5.1 Complete Profile Table

Encryption-volume budgets `Q` are global deployment-level assumptions solving `Adv_block + Adv_IV <= 2^-32` and `<= 2^-48` (Section 8.2, full chunks, write-once-per-`CHN`). Steady-state overhead is `28 / CL` (excluding the 64 B header and any empty final chunk):

| `k` | Profile Label | Chunk Length (`CL`) | Shift `r` | Chunks / Key (`2^r`) | Epoch Size | Overhead (`28/CL`) | Volume Budget `Q` (`<= 2^-32`) | Volume Budget `Q` (`<= 2^-48`) |
| :-: | :--- | :--- | :-: | :-: | :--- | :-: | :--- | :--- |
| `12` | **`W1-B12`** (Rec.) | 4 KiB (`4,096` B) | `8` | 256 | 1 MiB | 0.68% | **514 EiB** | **8.03 PiB** |
| `13` | `W1-B13` | 8 KiB (`8,192` B) | `7` | 128 | 1 MiB | 0.34% | 2.02 ZiB | 32.2 PiB |
| `14` | `W1-B14` | 16 KiB (`16,384` B) | `6` | 64 | 1 MiB | 0.17% | 8.12 ZiB | 130 PiB |
| `15` | `W1-B15` | 32 KiB (`32,768` B) | `5` | 32 | 1 MiB | 0.085% | 33.0 ZiB | 528 PiB |
| `16` | **`W1-B16`** (Rec.) | 64 KiB (`65,536` B) | `4` | 16 | 1 MiB | 0.043% | **136 ZiB** | **2.12 EiB** |
| `17` | `W1-B17` | 128 KiB (`131,072` B) | `3` | 8 | 1 MiB | 0.021% | 575 ZiB | 8.98 EiB |
| `18` | `W1-B18` | 256 KiB (`262,144` B) | `2` | 4 | 1 MiB | 0.011% | 2.46 YiB | 39.4 EiB |
| `19` | `W1-B19` | 512 KiB (`524,288` B) | `1` | 2 | 1 MiB | 0.0053% | 10.7 YiB | 171 EiB |
| `20` | **`W1-B20`** (Rec.) | 1 MiB (`1,048,576` B) | `0` | 1 | 1 MiB | 0.0027% | **32.0 YiB** | **512 EiB** |
| `21` | `W1-B21` | 2 MiB (`2,097,152` B) | `0` | 1 | 2 MiB | 0.0013% | 16.0 YiB | 256 EiB |
| `22` | `W1-B22` | 4 MiB (`4,194,304` B) | `0` | 1 | 4 MiB | 0.00067% | 8.00 YiB | 128 EiB |
| `23` | `W1-B23` | 8 MiB (`8,388,608` B) | `0` | 1 | 8 MiB | 0.00033% | 4.00 YiB | 64.0 EiB |
| `24` | `W1-B24` | 16 MiB (`16,777,216` B) | `0` | 1 | 16 MiB | 0.00017% | 2.00 YiB | 32.0 EiB |

### 5.2 Profile Selection Guidance

Deployments SHOULD standardize on one of three recommended profiles:
* **`W1-B12` (4 KiB, `r = 8`):** Page-aligned disks, B-trees, low-latency streams, or RAM-constrained gateways (fleets targeting stricter than `<= 2^-32` global margins - e.g., `<= 2^-48`, where `W1-B12` caps at 8.03 PiB - SHOULD choose `W1-B16` or `W1-B20`). Mutable stores MUST NOT overwrite a `CHN` in place under the same `DKM` (Section 7.4); use copy-on-write or a fresh `StartEnc`.
* **`W1-B16` (64 KiB, `r = 4`):** Default general-purpose cloud profile (0.043% overhead, 136 ZiB budget).
* **`W1-B20` (1 MiB, `r = 0`):** Bulk object storage, Parquet, and archival backups; single-use keys (`Adv_IV = 0`) and peak 32.0 YiB capacity.

Payloads `< 4 KiB` have identical wire length (`92 + |M|` B) under every profile because the final chunk is unpadded.

---

## 6. Wire Format and Canonical Framing

Ciphertexts have no cleartext magic bytes, version fields, or length prefixes; every wire byte is indistinguishable from uniform random given message length (WINTER v1 is not length-hiding; apply padding at the application layer if needed). The profile label is an out-of-band constant committed in `MCV`.

```text
|<- Header 64 B ->|<- Non-Last Chunks, 0+ ->|<- Mandatory Last Chunk ->|
+--------+--------+-------+--------+--------+-------+---------+--------+
| MCV:32 | RMS:32 | IV:12 | CTX:CL | TAG:16 | IV:12 | CTX:<CL | TAG:16 |
+--------+--------+-------+--------+--------+-------+---------+--------+
^        ^        ^                         ^
Byte 0   Byte 32  Byte 64                   Byte 64 + (N-1)*(CL+28)
```

Placing the PRF output `MCV` ahead of `RMS` makes the leading 32 bytes uniform whenever `(profile, UK, AD, RMS)` is unique (e.g., via unique object IDs in `AD` or duplicate-`MCV` rejection), raising `b`-bit target-prefix grinding by a holder of `UK` (or a biased DRBG) in range-partitioned stores from `O(1)` (under `RMS || MCV`) to `Theta(2^b)` `SHA-512` evaluations per object (`MCV` is a uniform prefix, not a content-addressing hash of the chunks).

### 6.1 Canonical Framing Rules

1. **Header (`0..63`):** 64 bytes (`MCV [32 B] || RMS [32 B]`).
2. **Non-Last Chunks (`LCF = 0x00`):** Exact plaintext length `CL`, wire length `S = CL + 28`. MUST NOT have `CHN == 2^64 - 1`.
3. **Mandatory Last Chunk (`LCF = 0x01`):** Exactly one terminal chunk with `0 <= |PTX| < CL` and `28 <= wire_len < S`.
4. **Exact-Multiple Rule:** If `|M| mod CL == 0` (including `|M| == 0`), the encryptor MUST emit a trailing 28-byte empty final chunk (`|PTX| = 0`, `LCF = 0x01`).
5. **Strict Rejection:** Decryptors MUST reject `LCF = 0x01` with `wire_len >= S` or `< 28`, and `LCF = 0x00` with `wire_len != S`.

### 6.2 Zero-Lookahead Streaming Decryption

1. Read 64 bytes via `ReadUpTo(in_stream, 64)`; abort on I/O error or short read. Run `StartDec` to verify `MCV` and get `DKM`.
2. Initialize `CHN = 0` and loop:
   * Accumulate up to `S` bytes via `ReadUpTo(in_stream, S)` until `S` bytes or true EOF. Do NOT treat a short `read()` on a socket/pipe as `LCF = 0x01`, and distinguish I/O errors (`EINTR`, `EIO`, non-blocking `None`) from EOF.
   * `bytes_read == S`: verify `CHN < 2^64 - 1`, decrypt `(CHN, 0x00)`, emit `CL` bytes, increment `CHN`.
   * `28 <= bytes_read < S`: decrypt `(CHN, 0x01)`, verify no trailing bytes on the stream, emit `bytes_read - 28` bytes, and finish.
   * `bytes_read < 28`: abort with truncation error.

### 6.3 O(1) Random-Access Validation and Indexing

For total ciphertext length `L` and stride `S = CL + 28`:
* **Valid iff:** `L >= 92 AND ((L - 64) mod S) >= 28 AND floor((L - 64) / S) <= 2^64 - 1`
* **Chunk count:** `N = floor((L - 64) / S) + 1` (`1 <= N <= 2^64`)
* **Chunk `i` (`0 <= i < N`):** `offset(i) = 64 + i * S`; `wire_len(i) = S` if `i < N - 1` else `(L - 64) mod S`; `LCF = 0x00` if `i < N - 1` else `0x01`.
* **Plaintext length:** `|M| = (L - 64) - 28 * N`

Fixed-width languages MUST reject negative `L`, verify `0 <= i < N` before `64 + i * S`, and use checked 128-bit arithmetic for all formulas (`|M|` reaches `2^88 - 1` at `W1-B24`). Random-access reads authenticate only fetched chunks; `Valid(L)`, `N`, and `|M|` are unauthenticated unless chunk `N - 1` (`LCF = 0x01`) is verified or `L` is bound in `AD` (random-access readers on untrusted storage SHOULD do one of the two).

---

## 7. Algorithms and Reference Pseudocode

### 7.1 `HKDF` Single-Block Byte Layouts

Every HMAC key is `<= 128` B (no long-key pre-hashing), every inner message is `<= 111` B (1 SHA-512 compression block after `ipad`), and the 64-byte inner digest similarly fits in 1 compression block after `opad`. Each uncached HMAC-SHA-512 call therefore executes 4 SHA-512 compressions (typical of black-box FIPS/HSM one-shot `HKDF-Expand` APIs with 64-byte `DKM` state), dropping to 2 compressions per `DeriveEpochKey` call in software implementations that cache `DKM`'s 128-byte `ipad`/`opad` midstates:

| Field | `DKM` (`StartEnc`/`StartDec`) | `MCV` (`StartEnc`/`StartDec`) | `CEK` (`DeriveEpochKey`) |
| :--- | :--- | :--- | :--- |
| Operation | `HKDF-Extract` (HMAC-SHA-512) | `HKDF-Expand` (HMAC-SHA-512) | `HKDF-Expand` (HMAC-SHA-512) |
| HMAC Key | `W1-B<NN>` (6 B) \|\| `RMS` (32 B) \|\| `ADH` (64 B) (**102 B**) | `DKM` (**64 B**) | `DKM` (**64 B**) |
| Inner Msg | `UK` (**32 B**) | `"WM"` \|\| `0x01` (**3 B**) | `"WE"` \|\| `encode_le64(CHN >> r)` \|\| `0x01` (**11 B**) |
| Output | `DKM` (64 B, secret PRK) | `MCV` (32 B, public) | `CEK` (32 B, secret) |

### 7.2 Associated Data Pre-Hash (`ADH`)

```text
EMPTY_SHA512 = 0xcf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e

function ComputeADH(AD):
    if |AD| == 0: return EMPTY_SHA512
    return SHA512(AD)
```

Applications packing multiple fields into `AD` SHOULD use canonical encoding (e.g., length-prefixing, CBOR, Protobuf) to prevent concatenation collisions.

### 7.3 `StartEnc`, `StartDec`, and `DeriveEpochKey`

Below, `Profiles` denotes the 13 profiles of Section 5.1 binding `(label, CL, r)` atomically. Production APIs SHOULD encapsulate `(profile, DKM)` in an opaque, typed session handle so callers cannot mismatch `profile` or `r` across calls, and SHOULD expose raw `DKM` bytes only via explicit delegation helpers (`ExportDKM` / `ImportDKM(profile, dkm)`) rather than default `StartEnc`/`StartDec` return values.

```text
function StartEnc(profile_label, UK, AD):
    if profile_label not in {"W1-B12" .. "W1-B24"}: return ERROR
    if |UK| != 32 or |AD| >= 2^125: return ERROR

    RMS  = FIPS_DRBG(32)
    if RMS == ERROR: return ERROR
    ADH  = ComputeADH(AD)
    salt = ASCII(profile_label) || RMS || ADH                        // 102 B
    DKM  = HKDF_Extract_SHA512(salt = salt, ikm = UK)                // 64 B
    if DKM == ERROR: return ERROR
    MCV  = HKDF_Expand_SHA512(prk = DKM, info = ASCII("WM"), L = 32) // 32 B
    if MCV == ERROR:
        Zeroize(DKM); return ERROR
    return (MCV || RMS, DKM)


function StartDec(profile_label, UK, AD, Header):
    if profile_label not in {"W1-B12" .. "W1-B24"}: return ERROR
    if |UK| != 32 or |AD| >= 2^125 or |Header| != 64: return ERROR

    hdr_MCV = Header[0..31]; RMS = Header[32..63]
    salt    = ASCII(profile_label) || RMS || ComputeADH(AD)          // 102 B
    DKM     = HKDF_Extract_SHA512(salt = salt, ikm = UK)             // 64 B
    if DKM == ERROR: return ERROR
    exp_MCV = HKDF_Expand_SHA512(prk = DKM, info = ASCII("WM"), L = 32)
    if exp_MCV == ERROR or not ConstantTimeEqual(hdr_MCV, exp_MCV):
        Zeroize(DKM); return ERROR
    return DKM


function DeriveEpochKey(profile, DKM, CHN):
    if profile not in Profiles or |DKM| != 64 or CHN < 0 or CHN > 2^64 - 1: return ERROR
    info = ASCII("WE") || encode_le64(CHN >> profile.r)              // 10 B
    return HKDF_Expand_SHA512(prk = DKM, info = info, L = 32)        // 32 B
```

### 7.4 Stateless Random-Access `EncChunk` and `DecChunk`

**API Safety Tier & Write-Once-Per-`CHN` Invariant:** Whereas `DecChunk` (read-only random access) is safe to expose as a standard concurrent API alongside atomic whole-message `Encrypt`/`Decrypt` and Section 7.5 streaming wrappers, stateless `EncChunk` is a low-level hazardous primitive: production SDKs SHOULD gate `EncChunk` under an explicitly marked low-level/parallel-writer surface rather than exposing it as a default peer of streaming or one-shot APIs. Callers MUST enforce externally that each `(DKM, CHN)` is encrypted at most once (regardless of `LCF`) and MUST NOT retry `EncChunk` with the same `(DKM, CHN)` after any failure; recovery requires a fresh `StartEnc` (retrying downstream transport or storage delivery of an already-encrypted wire chunk is safe).

```text
function EncChunk(profile, DKM, CHN, LCF, PTX):
    if profile not in Profiles or LCF not in {0x00, 0x01} or CHN < 0 or CHN > 2^64 - 1: return ERROR
    if LCF == 0x00:
        if CHN == 2^64 - 1 or |PTX| != profile.CL: return ERROR    
    else:
        if |PTX| >= profile.CL: return ERROR

    CEK = DeriveEpochKey(profile, DKM, CHN)
    if CEK == ERROR: return ERROR
    res = AES256_GCM_Encrypt_RandomIV(key = CEK, ad = encode_le64(CHN) || LCF, ptx = PTX)
    Zeroize(CEK)
    if res == ERROR: return ERROR
    (IV, CTX, TAG) = res
    return IV || CTX || TAG


function DecChunk(profile, DKM, CHN, LCF, WireChunk):
    if profile not in Profiles or LCF not in {0x00, 0x01} or CHN < 0 or CHN > 2^64 - 1: return ERROR
    S = profile.CL + 28
    if LCF == 0x00:
        if CHN == 2^64 - 1 or |WireChunk| != S: return ERROR
    else:
        if |WireChunk| < 28 or |WireChunk| >= S: return ERROR

    CEK = DeriveEpochKey(profile, DKM, CHN)
    if CEK == ERROR: return ERROR
    PTX = AES256_GCM_Decrypt(
              key = CEK, iv = WireChunk[0..11], ad = encode_le64(CHN) || LCF,
              ctx = WireChunk[12 .. |WireChunk| - 17], tag = WireChunk[|WireChunk| - 16 .. |WireChunk| - 1]
          )
    Zeroize(CEK)
    if PTX == ERROR: return ERROR
    return PTX
```

### 7.5 Stateful Sequential Stream Wrappers (1-Slot Epoch Cache)

For sequential I/O when `r > 0`, maintain a 1-slot cache of `(last_epoch_id, gcm_ctx)` (or raw `CEK` / HSM handle `hCEK` per Section 4.2). When `r == 0`, bypass caching and destroy each single-use `gcm_ctx` immediately after the chunk completes. Any error in `Update` or `Finalize` MUST permanently close and zeroize `StreamEncryptor`. Bounded `O(CL)` memory in `Update` assumes bounded input slices (or a streaming `out_stream` sink). In `StreamDecryptAll`, the trailing-byte probe runs before `WriteAll(out_stream, ptx)` on `lcf == 0x01` and can block on unclosed streams or read byte 0 of a concatenated member; multi-member adapters SHOULD frame members externally.

```text
struct EpochCache:
    has_key : bool = false; last_epoch_id : uint64 = 0; gcm_ctx : AES256_GCM_Context = null

function DestroyCache(cache):
    if cache.gcm_ctx != null:
        DestroyAndZeroize(cache.gcm_ctx); cache.gcm_ctx = null
    cache.has_key = false

function GetGCMContext(cache, profile, DKM, CHN):
    if profile not in Profiles: return ERROR
    epoch_id = CHN >> profile.r
    if profile.r == 0 or not cache.has_key or cache.last_epoch_id != epoch_id:
        CEK = DeriveEpochKey(profile, DKM, CHN)
        if CEK == ERROR: return ERROR
        DestroyCache(cache)
        ctx = AES256_GCM_Init(CEK)
        Zeroize(CEK)
        if ctx == ERROR: return ERROR
        cache.gcm_ctx = ctx; cache.last_epoch_id = epoch_id; cache.has_key = true
    return cache.gcm_ctx


struct StreamEncryptor:
    profile : Profile; DKM : byte[64]; cache : EpochCache
    chn : uint64 = 0; buf : byte buffer (cap profile.CL); closed : bool = false

function StreamEncryptor.Abort(self):
    self.closed = true; Zeroize(self.buf); Zeroize(self.DKM); DestroyCache(self.cache)

function StreamEncryptor.Init(profile, UK, AD):
    if profile not in Profiles: return ERROR
    (Header, DKM) = StartEnc(profile.label, UK, AD)
    if Header == ERROR: return ERROR
    return (Header, new StreamEncryptor(profile, DKM))

function StreamEncryptor.Update(self, data):
    if self.closed: return ERROR
    out = empty byte buffer
    for each slice of data filling self.buf up to self.profile.CL:
        if |self.buf| < self.profile.CL: break
        if self.chn == 2^64 - 1: self.Abort(); return ERROR
        gcm = GetGCMContext(self.cache, self.profile, self.DKM, self.chn)
        if gcm == ERROR: self.Abort(); return ERROR
        res = gcm.EncryptRandomIV(ad = encode_le64(self.chn) || 0x00, ptx = self.buf)
        if self.profile.r == 0: DestroyCache(self.cache)
        if res == ERROR: self.Abort(); return ERROR
        (IV, CTX, TAG) = res
        Zeroize(self.buf); clear self.buf
        append (IV || CTX || TAG) to out
        self.chn = self.chn + 1
    return out

function StreamEncryptor.Finalize(self):
    if self.closed: return ERROR
    self.closed = true
    gcm = GetGCMContext(self.cache, self.profile, self.DKM, self.chn)
    if gcm == ERROR: self.Abort(); return ERROR
    res = gcm.EncryptRandomIV(ad = encode_le64(self.chn) || 0x01, ptx = self.buf)
    self.Abort()
    if res == ERROR: return ERROR
    (IV, CTX, TAG) = res
    return IV || CTX || TAG


function StreamDecryptAll(profile, UK, AD, in_stream, out_stream):
    if profile not in Profiles: return ERROR
    Header = ReadUpTo(in_stream, 64)
    if Header == IO_ERROR or |Header| != 64: return ERROR
    DKM = StartDec(profile.label, UK, AD, Header)
    if DKM == ERROR: return ERROR

    cache = new EpochCache(); chn = 0; S = profile.CL + 28
    loop:
        chunk = ReadUpTo(in_stream, S)
        if chunk == IO_ERROR:
            Zeroize(DKM); DestroyCache(cache); return ERROR
        if |chunk| == S:
            if chn == 2^64 - 1: Zeroize(DKM); DestroyCache(cache); return ERROR
            lcf = 0x00
        else if 28 <= |chunk| < S:
            lcf = 0x01
        else:
            Zeroize(DKM); DestroyCache(cache); return ERROR

        gcm = GetGCMContext(cache, profile, DKM, chn)
        if gcm == ERROR: Zeroize(DKM); DestroyCache(cache); return ERROR
        ptx = gcm.Decrypt(
                  iv = chunk[0..11], ad = encode_le64(chn) || lcf,
                  ctx = chunk[12 .. |chunk| - 17], tag = chunk[|chunk| - 16 .. |chunk| - 1]
              )
        if profile.r == 0: DestroyCache(cache)
        if ptx == ERROR: Zeroize(DKM); DestroyCache(cache); return ERROR

        if lcf == 0x01:
            trailing = ReadUpTo(in_stream, 1)
            if trailing == IO_ERROR or trailing != empty:
                Zeroize(ptx); Zeroize(DKM); DestroyCache(cache); return ERROR

        write_res = WriteAll(out_stream, ptx)
        Zeroize(ptx)
        if write_res == ERROR: Zeroize(DKM); DestroyCache(cache); return ERROR
        if lcf == 0x01: break
        chn = chn + 1

    Zeroize(DKM); DestroyCache(cache)
    return OK
```

---

## 8. Security Analysis and Quantitative Bounds

### 8.1 Formal Security Targets

1. **Multi-User Random-Access Real-or-Random (`ra-ROR`):** An adaptive adversary queries `StartEnc`, `StartDec`, `EncChunk`, and `DecChunk` across users `i` (uniform `UK_i`) and messages `j`. Both worlds enforce canonical profile/`LCF`/`CHN`/length rules; `StartEnc` and `StartDec` return opaque handles (never raw `DKM`). Duplicate `(i, j, CHN)` encryption queries and verbatim forwarding of genuine `EncChunk` outputs to `DecChunk` under matching `(user, profile, AD, Header, CHN, LCF)` are forbidden; calling `StartDec` on genuine `(user, profile, AD, Header)` is permitted so the adversary can submit tampered chunks to `DecChunk`. Ideal-world `StartEnc` returns a random 64 B `Header` + handle, `EncChunk` returns `|PTX| + 28` random bytes, `StartDec` accepts only genuine headers, and `DecChunk` rejects all non-trivial queries. Whole-message completeness (truncation/extension resistance) follows from combining `ra-ROR` with Section 6's framing rules.
2. **Positionless Context Commitment (`ra-CMT`):** No bounded adversary can find `MCV || RMS` and `(profile_1, UK_1, AD_1) != (profile_2, UK_2, AD_2)` both passing `StartDec`. Since `|salt| = 102 < 128` B, `|UK| = 32` B, and `|DKM| = 64 < 128` B (injective HMAC key padding with no long-key pre-hashing), breaking `ra-CMT` reduces in the standard model to a 256-bit prefix collision in `SHA-512` (`Left256(SHA-512)`), yielding `Adv_WINTER^(ra-cmt) <= q_H^2 / 2^257` (`2^128` classical work) in the compression-function random-oracle model via Merkle-Damgård length strengthening.

### 8.2 Concrete Multi-User Security Bound

Consider a global adversary making `p` ideal-cipher AES-256 queries, `q_se` `StartEnc` calls, `q_sd` `StartDec` calls on non-genuine headers, `q_e` write-once chunk encryptions totaling `Q` bytes across `E` encrypted epochs (where the per-epoch sums below maximize over feasible partitions satisfying `1 <= m_e <= 2^r`, `sigma_e <= m_e * (CL / 16 + 1) + 1 <= sigma`, `sum m_e <= q_e`, and `sum sigma_e <= Q / 16 + 2 * q_e + E`; even empty messages instantiate a `CEK` with `sigma_e = 2`), and `q_d` non-trivial `DecChunk` attempts (with **no per-key decryption-query cap**), with `u_cek <= E + q_d <= q_e + q_d` distinct `CEK`s. Modeling `RMS` and `IV` as uniform DRBG outputs, a full epoch uses `sigma = (2^r * CL + 16 * 2^r + 16) / 16` AES blocks (`<= 2^20 + 2`):

```text
Adv_WINTER^(ra-ror) <= Adv_HMAC512^(mu-dual-prf)
                     + Adv_HMAC512^(mu-prf)
                     + Adv_SHA512^(coll)
                     + (q_se^2) / 2^257                           [RMS salt collision]
                     + (u_cek * p) / 2^256                        [AES-256 multi-user key search]
                     + u_cek * (u_cek - 1) / 2^257                [CEK collision]
                     + q_sd / 2^256                               [MCV header forgery]
                     + sum_{e=1..E} sigma_e * (sigma_e - 1) / 2^129 [AES-GCM blocks]
                     + sum_{e=1..E} m_e * (m_e - 1) / 2^97        [96-bit random IV collision]
                     + q_d / (2^128 - sigma)                      [PRP-direct fresh-IV forgery]
                     + q_d * (CL / 16 + 2) / 2^128                [GHASH forgery]
```

*(Here `Adv_IV <= q_e * (2^r - 1) / 2^97` (`0` at `r = 0`), reducing under full chunks `Q = q_e * CL` to `Q * (2^r - 1) / (CL * 2^97)`; `Adv_block` reduces to `<= Q * (2^r * CL + 16 * 2^r + 16)^2 / (CL * 2^(r + 137)) approx Q * 2^r * CL / 2^137`. `Adv_HMAC512^(mu-dual-prf)` follows Bellare 2006, Krawczyk 2010, Backendal et al. 2023, and Bellare-Lysyanskaya 2024; Backendal et al. 2023 directly covers fixed-length secret-message / injective-salt dual-PRF conditions satisfied by WINTER's 32 B `UK` and 102 B `salt`. Separating fresh-IV decryption forgeries directly on the random permutation `pi_e` from encryption-only PRP/PRF switching and reused-IV GHASH forgeries—following Iwata-Ohashi-Minematsu 2012 and Bellare-Tackmann 2016—eliminates any per-key decryption-query cap and avoids quadratic `q_d` penalties. `DKM` collisions (`q_se^2 / 2^513`) are absorbed inside the `HKDF-Expand` multi-user PRF hop.)*

**Non-Volume Operating Ceilings:** Section 5.1 solves `Adv_block + Adv_IV <= 2^-32` and `<= 2^-48` as global deployment-level budgets across all users (no single stateless library can enforce `Q`). Under global ceilings `q_se, q_sd, u_cek <= 2^75`, `q_d <= 2^58`, and `p <= 2^128` (with `q_se <= u_cek` for completed messages and `U_active <= q_se + q_sd <= 2^76` holding the generic `mu-dual-prf` floor `~U_active * p_H / 2^256` to `~2^-52` at `p_H = 2^128`, tightening to `~p_H / 2^256` under salted-`RMS` ROM for `q_se << 2^128`), even at worst-case `W1-B24` (`CL = 16 MiB`, `sigma = 2^20 + 2`): `DecChunk` forgery `q_d / (2^128 - sigma) + q_d * (CL / 16 + 2) / 2^128 approx 2^-50.00`, multi-user AES-256 key search `u_cek * p / 2^256 + u_cek * (u_cek - 1) / 2^257 approx 2^-53`, and `RMS` (`2^-107`) / `MCV` (`2^-181`) are negligible. All strictly non-volume ideal-cipher/information-theoretic terms sum to `2^-49.83 < 2^-48` regardless of message length or decryption-query distribution across keys, so operating at the `<= 2^-48` volume budget in Section 8.4 keeps total ideal-cipher/information-theoretic `ra-ROR` advantage `< 2^-47.6` (modulo standard-model `SHA-512` / `HMAC-SHA-512` and DRBG assumption terms).

**Partial-Epoch, Exact-Multiple, and Unrestricted `EncChunk` Workloads:** Under well-formed messages (at most one `LCF = 0x01` terminal chunk per session, full `CL`-byte non-last chunks), a worst-case workload consisting solely of exact-multiple messages of size `(m - 1) * CL` for `k < 20` (appending a 0-byte terminal chunk so an `m`-chunk epoch carries `(m - 1) * CL` plaintext bytes) increases per-byte wearout relative to Section 5.1 by at most `1.004x` (`W1-B12`), `1.066x` (`W1-B16`), and `1.50x` (`W1-B19`, reducing its `<= 2^-32` budget from `10.7 YiB` to `7.11 YiB`), with negligible amplification (`< 1 + 5e-10`) for all single-use-key profiles (`k >= 20`). Short single-chunk and 0-byte messages (`Adv_IV = 0`) are governed by `u_cek <= 2^75`: even `2^75` empty (`sigma = 2`) or 1-byte (`sigma = 3`) messages add at most `3 / 2^53` to `Adv_block`, keeping the total non-volume plus short-message sum below `2^-48`. For unrestricted `EncChunk` workloads emitting arbitrary numbers of short `LCF = 0x01` chunks per session, each profile's Section 5.1 byte budget `Q` applies unconditionally as a total chunk-count budget `q_e <= Q / CL`.

### 8.3 The 1 MiB Crossover

For any multi-chunk epoch (`m = 2^r >= 2`, i.e., `r >= 1`), `Adv_block / Adv_IV = (m / (m - 1)) * (CL / 1 MiB)^2 * (1 + O(16 / CL))` (with `< 1%` relative error for all `CL >= 4 KiB` and exact asymptotic crossover `2^20 - 16` B as `m -> infinity`; at `k = 19, r = 1, m = 2`, `m / (m - 1) = 2` makes `Adv_IV approx 2 * Adv_block` rather than `4 * Adv_block`). Among power-of-two chunks with `m >= 2`, every `CL <= 512 KiB` is strictly IV-dominated (dropping `4x` per doubling of `CL` at flat 1 MiB re-keying cost) and every `CL >= 1 MiB` is strictly block-dominated.
At 1 MiB (`W1-B20`, `r = 0`), `Adv_IV = 0` and `Adv_block approx Q / 2^117`, achieving the highest volume budget among WINTER v1 profiles (`approx 32.0 YiB` at `<= 2^-32`, `approx 512 EiB` at `<= 2^-48`). Above 1 MiB (`k > 20`), `Adv_block` grows linearly with `CL` (`2.00 YiB` at `W1-B24`).

### 8.4 Hyperscale Capacity Summary (All 5 Axes)

| Scaling Axis | Governing Term | WINTER v1 Capacity |
| :--- | :--- | :--- |
| **Users and Keys (`U`)** | `256`-bit `UK`/`CEK`, `512`-bit `DKM` | Conservative bounds (`p, p_H = 2^128`): `<= 2^-53` on `CEK` (`u_cek <= 2^75`) and `~2^-52` generic `mu-dual-prf` floor on `UK` (`U_active <= 2^76`). Idealized refinements (`RMS` salting; random IVs) yield `~p_H / 2^256` on `UK` (`q_se << 2^128`) and `O(B_max * p / 2^256)` on `CEK` (`B_max <= 8` w.h.p. for `q_e <= 2^75`). |
| **Global Messages (`q_se`)** | `256`-bit `RMS`, `u_cek` ceiling & `Adv_block` | **`2^96` global messages** at `< 2^-64` (`2^112` at `< 2^-32`) for `RMS` collision in isolation; **`<= 2^94`** (`< 2^-32` key/salt ceiling for empty messages; non-empty messages are jointly bounded by `Adv_block` and `Q`) and **`<= 2^75`** (`< 2^-48` non-volume budget) at `p = 2^128`. |
| **Structural Single-Message Limit** | `64`-bit `CHN` (`2^64` chunks) | **64 ZiB** (`W1-B12`), **1.00 YiB** (`W1-B16`), **16.0 YiB** (`W1-B20`). *(Framing limit; usable size is bounded by the deployment-level global volume budget `Q`, which is smaller than `2^64 * CL - 1` for every profile at `<= 2^-48`, and for all profiles except `W1-B19` and `W1-B20` at `<= 2^-32`.)* |
| **Encryption-Volume Budget `Q` (`<= 2^-32`)** | `Adv_IV + Adv_block` (volume terms) | **514 EiB** (`W1-B12`), **136 ZiB** (`W1-B16`), **32.0 YiB** (`W1-B20`). |
| **Encryption-Volume Budget `Q` (`<= 2^-48`)** | `Adv_IV + Adv_block` (volume terms; `< 2^-47.6` total with max non-volume ceilings) | **8.03 PiB** (`W1-B12`), **2.12 EiB** (`W1-B16`), **512 EiB** (`W1-B20`). |
| **Context Commitment (`ra-CMT`)** | `256`-bit `MCV` + `512`-bit `ADH` | **`2^128` classical work** (full 128-bit classical collision resistance; `~2^85` memory-unbounded BHT quantum). |

---

## 9. Security and Implementation Considerations

* **Constant-Time & Zeroization:** Compare `hdr_MCV` and `exp_MCV` in constant time. Zeroize `DKM` on `MCV` mismatch, and zeroize `DKM`, `CEK`, staging buffers, and GCM contexts on eviction, error, or close. GC runtimes (Go, Java, .NET, Python) cannot guarantee physical zeroization; use native FIPS modules or HSMs where strict memory hygiene is required.
* **No Unauthenticated Plaintext Release:** Buffer each chunk and verify its 16-byte GCM tag before emitting plaintext; wipe speculative buffers on failure. Streaming callers needing whole-message atomicity MUST stage output until `LCF = 0x01` succeeds at EOF.
* **Root Key Pre-Processing & Key Rotation:** `UK` MUST be a 32-byte uniform key. Extract DH/ECDH secrets via SP 800-56C Rev. 2 (HMAC-SHA-512); ML-KEM-1024 outputs a 32-byte uniform secret (SP 800-56C extraction RECOMMENDED for transcript binding); stretch passwords via SP 800-132 (PBKDF2-HMAC-SHA-512) or Argon2id (non-FIPS). Because `MCV` serves as an offline verifier for `(UK, AD)` guesses, strong stretching parameters are essential for password-derived keys. For `UK` rotation, store Key IDs out-of-band (optionally binding `key_id` into `AD`); where multi-key trial decryption via `MCV` is unavoidable, bound candidate keys and avoid exposing distinct verification timing or error oracles.
* **Delegated `DKM` Security Boundaries:** HSM-resident `DKM`/`CEK` derivation (keeping `CEK` non-extractable inside the HSM) and delegated `DKM` export (keeping `UK` isolated while exposing `DKM` and derived `CEK`s inside the worker's module boundary) are distinct deployment architectures. Exporting `DKM` (a key CSP under FIPS 140-3 IG `9.5.A`) across remote FIPS module boundaries MUST use an approved SSP-establishment or key-transport channel (IG `D.F`/`D.G`, never plaintext). Moreover, `DKM` is a full read/write capability for its message: a compromised reader worker holding `DKM` can forge valid chunks for any `CHN`, and parallel encryption workers sharing a delegated `DKM` MUST enforce both disjoint `CHN` partitioning and **at most one `LCF = 0x01` terminal chunk** externally to preserve the write-once-per-`CHN` and well-formed-message invariants (Section 7.4).
* **Whole-Message `CMT-4`, No Position Commitment (`ra-CMT-p`), & Rollback Protection:** Because `StartDec` and `DecChunk` are deterministic for any fixed `(profile, UK, AD, Header)` and canonical framing fixes chunk boundaries and `LCF`, header context commitment (`ra-CMT`) strictly implies whole-message `CMT-4` context commitment over `(profile, UK, AD, M)`. Because AES-GCM itself is not key-committing, a malicious encryptor knowing `UK` can craft a single chunk valid at two distinct `CHN`s **across distinct epochs** (different `CEK`s, including every distinct pair of chunks when `r = 0`); within a single epoch (`r > 0`), identical-length 9-byte `chunk_ad` values under one `CEK` and fixed `IV`/`CTX`/`TAG` make within-epoch equivocation impossible unless `H = E_CEK(0^128) = 0^128` (`2^128` classical work). Authenticate chunk hashes externally if cross-epoch position equivocation is in scope. Whole-object rollback under the same `(profile, UK, AD)` is outside stateless AEAD; include an object ID and version/generation in `AD` for mutable objects.
* **HKDF Separation Rationale:** Separating `DKM` (`HKDF-Extract`), `MCV` (`HKDF-Expand("WM")`), and `CEK` (`HKDF-Expand("WE" || EpochID)`) preserves HSM/Java CSP boundaries (non-extractable keys vs. public data), satisfies RFC 5869 §2.3 (`|PRK| == HashLen`), and matches the 2-HMAC cost of single-call `key || commitment` slicing.
* **DRBG State-Duplication & Restart Safety:** Duplicated DRBG state across VM snapshots, live clones, `fork()`, or cold restarts without fresh instantiation entropy repeats `RMS` (yielding identical `DKM`, `CEK`, and chunk `IV` under the same `(profile, UK, AD)` - even for single-use `r = 0` profiles) as well as direct `(CEK, IV)` reuse, leaking plaintext XORs and GHASH key `H`. Deployments MUST supply fresh instantiation entropy on restart, ensure OS/module DRBG reseeding on fork/snapshot (`VMGENID`, `MADV_WIPEONFORK`), and SHOULD request prediction resistance for `RMS` where supported. Never resume an in-flight `StreamEncryptor` across clones.
* **Thread Safety, DRBG Contention, Caching, Errors & Zero-Copy:** Stateless `EncChunk`/`DecChunk` are lock-free; high-throughput `W1-B12` encryption SHOULD use thread-local DRBG instances to avoid lock contention. Random-access readers SHOULD use per-thread or lock-sharded LRU caches mapping `EpochID -> AES256_GCM_Context` (or `CEK`/`hCEK` per Section 4.2). Return a single opaque decryption error to untrusted callers as defense-in-depth and SHOULD rate-limit repeated decryption failures per object/key where feasible (note that publicly computable structural/framing failures—`profile` validity, `|Header| != 64`, `Valid(L)`, canonical chunk lengths, and EOF truncation—are simulatable from public inputs without affecting `ra-ROR` and may safely be surfaced for diagnostics). For zero-copy I/O, allocate one `CL + 28` B buffer (`buf[0..12]` IV, `buf[12..12+len]` PTX/CTX, `buf[12+len..28+len]` TAG; note Go overlap and PKCS#11 aliasing caveats in Section 4.2) and keep 9 B `chunk_ad` on the stack.

---

## 10. Test Vector Specification Framework

### 10.1 Deterministic DRBG Test Harness

The deterministic test harness injects fixed `RMS` and `IV` values for cross-language interoperability testing; it MUST ONLY be enabled in test builds and MUST NEVER be exposed in production APIs.

* **`UK` (32 B):** `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
* **`RMS` (32 B):** `a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`
* **Chunk `IV` (12 B):** `SHA-512("WINTER-V1-TEST-IV:" || ASCII(tv_id) || ":" || encode_le64(CHN))[0..11]`, where `tv_id` equals the row ID unless a sub-ID is named (`TV-08-B24`, `TV-20c`, `TV-20d`, `TV-22-AD<len>`, `TV-22-1B`).
* **Deterministic Pattern `det(len)` (`len` B):** Byte `j` equals `(j * 131 + 17) mod 256` (used for test plaintexts and `TV-22-AD*` `AD` inputs).
* **`AD_1` (30 B):** ASCII `"winter-v1-test-associated-data"`.

### 10.2 Mandatory Interoperability Test Suite Matrix

Conforming implementations MUST pass all 22 test groups (`TV-01` through `TV-22`):

| ID | Category | Profile | Plaintext / Mutation | `AD` | Assertion |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TV-01` | Empty | `W1-B12` | `0` B | `""` | `92` B (`64` hdr + `28` `LCF=1`); matches §10.3 hex. |
| `TV-02` | Short | `W1-B16` | `37` B | `""` | `129` B (`1` chunk, `LCF=1`); exercises `EMPTY_SHA512`. |
| `TV-03` | Non-empty `AD` | `W1-B16` | `37` B | `AD_1` | Distinct `MCV`/`DKM`/ciphertext from `TV-02`. |
| `TV-04` | `CL - 1` | `W1-B12` | `4,095` B | `AD_1` | 1 chunk (`4,123` B); total `4,187` B. |
| `TV-05` | Exact `CL` | `W1-B12` | `4,096` B | `AD_1` | 2 chunks (`4,124` + empty `28` B); total `4,216` B. |
| `TV-06` | `CL + 1` | `W1-B12` | `4,097` B | `AD_1` | 2 chunks (`4,124` + `29` B); total `4,217` B. |
| `TV-07` | Epoch (`r=4`) | `W1-B16` | `17 * 65,536 + 5` B | `AD_1` | Crosses `EpochID 0 -> 1` at `CHN = 16`. |
| `TV-08` | Bulk (`r=0`) | `W1-B20`, `W1-B24` | `2 * 1,048,576 + 13` B (`W1-B20`); `37` B (`TV-08-B24`) | `AD_1` | Distinct keys per chunk (`EpochID 0, 1, 2`) and `k > 20`; `TV-08` and `TV-08-B24` match §10.3. |
| `TV-09` | Random access | `W1-B16` | `17 * 65,536 + 5` B | `AD_1` | Out-of-order `DecChunk` (`17, 0, 16, 15, 7`). |
| `TV-10` | Flipped `MCV` | `W1-B16` | Flip `Header[0]` | `AD_1` | `StartDec` fails and zeroizes `DKM`. |
| `TV-11` | Flipped `RMS` | `W1-B16` | Flip `Header[32]` | `AD_1` | `StartDec` fails and zeroizes `DKM`. |
| `TV-12` | Wrong `AD`/label | `W1-B16` | `TV-03` with `AD=""` or `W1-B12` | N/A | `StartDec` fails (`ra-CMT`). |
| `TV-13` | Intra-epoch swap | `W1-B12` | Swap `CHN=0, 1` of `3*CL` msg | `AD_1` | `DecChunk` fails GCM auth. |
| `TV-14` | Truncated final | `W1-B12` | Drop empty `CHN=1` of `TV-05` | `AD_1` | Stream and `validate_and_index` reject. |
| `TV-15` | Trailing byte | `W1-B16` | `TV-02 + 0x00`; mock non-monotonic reader | `""` | Fails GCM auth on EOF stream and framing guard on mock reader (without emitting final chunk). |
| `TV-16` | Non-canonical last | `W1-B12` | `S`-byte chunk with `LCF=1` | `AD_1` | `DecChunk` rejects. |
| `TV-17` | Short ciphertext | `W1-B12` | `63`, `64`, `91` B | `""` | Stream and `validate_and_index` reject `< 92` B. |
| `TV-18` | Payload flip | `W1-B16` | Flip bit in `IV`, `CTX`, `TAG` of `TV-03` | `AD_1` | `DecChunk` and stream fail GCM auth. |
| `TV-19` | Cross-epoch swap | `W1-B16` | Swap `CHN=0` and `CHN=16` in `TV-07` | `AD_1` | `DecChunk` fails GCM auth. |
| `TV-20` | `CHN == 2^64-1` | `W1-B12`, `W1-B20` | `LCF=0` vs `LCF=1` (`TV-20c`: `W1-B12`, `19` B; `TV-20d`: `W1-B20`) | `AD_1` | Rejects `LCF=0`, accepts `LCF=1`; `TV-20c` and `TV-20d` match §10.3 hex. |
| `TV-21` | Validation & abort | Various | Bad `UK`/`Header`/profile/labels/non-int `k`/`LCF`/lengths/bounds; IV fail in `update`/`finalize`; `None` read | `AD_1` | Rejects all invalid inputs; `StreamEncryptor` aborts permanently on error. |
| `TV-22` | `AD` & 1-B stream | `W1-B12` | `100` B (`TV-22-AD111..129`); `4,113` B (`CL + 17`, 1-B streaming, `TV-22-1B`) | `det(111..129)`; `AD_1` | SHA-512 block boundaries & short-read accumulation round-trip; digests match §10.3. |

### 10.3 Frozen Reference Test Vector Outputs

All values below are verified ground-truth outputs generated and cross-asserted by Appendix A (`TV-20c` and `TV-20d` use the `DKM` from `StartEnc(profile, UK, AD_1)` with Section 10.1's `RMS`):

```text
Intermediate values (W1-B16, AD_1):
  ADH(AD_1):     cd2377027dcda33c11013568faff50dba143db1ed9ad476b6e90908b75c9667b
                 a09d83e12802ffda67d0d598576807f17eb61522ee75f23375002e46666011f6
  DKM (64 B):    3a99f1f4effb3dc6117f63bb747e874e3e7c7f05746850299f35caa2abcea1cf
                 c366f1ec1d127faa229dad4142451db83086d8f8f853c84f5802da5b5fa83ff8
  MCV (32 B):    8fadd7317cf21382f8a7f8e84bdd7c9a30fc3c304c0690f695c7c843cd6ea970
  CEK(Epoch=0):  f1947ed9c98b252494e076d55449b72913d22bc5c33d54138218dbc69765d69e
  CEK(Epoch=1):  56271ff9da9968a7a69f0b848358f8faf91524a6590fdb6067c866cd171f918c

TV-01 (W1-B12, 92 B):
  a247e0d7be2136f6b81c67a213e73f9283110192eb7753ab2ded0134b2e7b6c4
  a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
  e03f232c5e1e26b827f96d41c3e9738307f931a58ace725956538d13

TV-02 (W1-B16, 129 B):
  4c0ac3f8d43164e4be69e5e18090774c742e86bbd049493b28ad3c3345adfb9e
  a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
  0d108b2c87c03e354f440daad8e2fa7b42692571be16facf7e768ba418560918
  d2656818c6bb890c6d3e502db036a9739c4a4a635a897559294c6e8a10bbb0d97f

TV-03 (W1-B16, 129 B):
  8fadd7317cf21382f8a7f8e84bdd7c9a30fc3c304c0690f695c7c843cd6ea970
  a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
  434eb4d4162352e08b0e076dbdf701be50e4127843154d3aa1821dea81c66f22
  380c89a2995a97ddf1c206dfe6c6f604634c67a8927a2de89bc49c0467331566db

TV-04 (W1-B12, 4,187 B)     SHA-512:
  c0a19ff371f1726ad2f64eb24a96356ae2cb5066f09d2227d99391cf33ce0f36
  4780d04f15b62f5cbc8cfd89e8d64dfc594784849385fde18dbfd74916ac4599

TV-05 (W1-B12, 4,216 B)     SHA-512:
  b46d4d3400e7be1e35455c315bc39c0edf71a62ce792401d8fa1a61cf9d6e0f0
  203558195757e9e8700b226180a062960f2faabe64461a972e97943275225a72

TV-06 (W1-B12, 4,217 B)     SHA-512:
  819dd08e11a534841cb68f00ed6a1e4c107f335ebfb9c30fabef66e1d9a657c1
  457882b7d9454caec57d5037b9affdf347aca8c22d82795b667c22f3604fc323

TV-07 (W1-B16, 1,114,685 B) SHA-512:
  4239233bde76f8b2e8b59e8625ab3f7dbe1452d5154299c913f829ab40098ad6
  03741a837631a3dcdefc0da30668d9c1121c989337075b1d67d0e1d4ac3b35c2

TV-08 (W1-B20, 2,097,313 B) SHA-512:
  2e1b25890915c9b5173298d336c312a57294ca850d6a2b5ce90bd0e6b3b40d71
  567b1b88c44d64526de2ca725a5ed8f3abec34035e862cd7c73d20fbda80452c

TV-08-B24 (W1-B24, AD_1, 37 B -> 129 B):
  25d05e510bca2cb6076c2a6e379c38af69c3625a6a7452d7ba5daaf66059b309
  a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
  b6600df35d20ed4c3a50bbfca06a9ec65e4b59315a9ac2ea4ac91333d3eb2fa0
  803a5a8ad61fa60743e663664f6f4a41b7582f710fe150d178b765d2798535e33f

TV-20c (W1-B12, AD_1, CHN=2^64-1, LCF=1, 19 B, tv_id="TV-20c", 47 B):
  b0a557d76c98d9db19b7c4a7cff316e3ba369ef7a4c2e7a317095e07385032cb
  7c07c52231bf934850000cb0c7ca3c

TV-20d (W1-B20, AD_1, CHN=2^64-1, LCF=1, 19 B, tv_id="TV-20d", 47 B):
  a00a1a64e77b25095744436e3302b8df3d4ae9fdf8609c5d282d5d297909cc88
  cf782f8d3a8123c12419762b60b29b

TV-22-AD111 (W1-B12, AD=det(111), PTX=100 B -> 192 B) SHA-512:
  195c23c2ceea22064a65b59a08220bf8e2ae6e9cb76d397b1e9119abae10c431
  84723e36b41b22d182f8a1bc531b8442c2948390161892b581d7fc2453a1ae6e

TV-22-AD112 (W1-B12, AD=det(112), PTX=100 B -> 192 B) SHA-512:
  9a4cbc71695e39975ef0f8358eb3abae0fdb1e3355f3d2011c46bfa417b83739
  9ceae80a78ca4afdb0a095533aecf49f8763b55342cbece13f9bcf2167d3aec3

TV-22-AD128 (W1-B12, AD=det(128), PTX=100 B -> 192 B) SHA-512:
  2fede2ce53ba00589dd8e8017357d51e38f5dc1845e638f77b5cba6ad7f4fdaa
  33dbcadde80530ef08ec8884a64bebd35a33b4e5f84f20145b98c5b54081d267

TV-22-AD129 (W1-B12, AD=det(129), PTX=100 B -> 192 B) SHA-512:
  79db13c7f5465b0398e7591dec56c55fd509387de52381ea60d6fd23aea1dd03
  36060864865e26bb17c34bbcb3255a626e660d8025fa36904f0720fbf324ba97

TV-22-1B (W1-B12, AD=AD_1, PTX=4,113 B -> 4,233 B) SHA-512:
  f2b57ae47c7c2a5363c6ab0c096abda65b8b1a14719da499e28e16f2be9c6d54
  618d97cd826d87c7e21725e31413ab150ef41683299e23ce5fb45c2ae1c15c83
```

---

## 11. Appendix A: Executable Python Reference and Test Vector Generator

> **NON-FIPS DISCLAIMER:** Functional reference and test vector generator only (uses `secrets.token_bytes(12)` externally and Python GC memory). Production FIPS deployments MUST use native module APIs per Section 4.2. Dependencies: Python 3.10+, `cryptography`.

<details>
<summary>[click to expand]</summary>

```python
#!/usr/bin/env python3
"""
WINTER v1 Reference Implementation and Test Vector Generator (NON-FIPS).
Primitives: SHA-512, RFC 5869 HKDF (Extract + Expand, HMAC-SHA-512), AES-256-GCM.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import io
import secrets
import struct
from typing import Callable, Optional, Protocol, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand


HEADER_LEN = 64
MCV_LEN = 32
RMS_LEN = 32
UK_LEN = 32
DKM_LEN = 64
CEK_LEN = 32
IV_LEN = 12
TAG_LEN = 16
CHUNK_OVERHEAD = IV_LEN + TAG_LEN  # 28 bytes
MAX_UINT64 = (1 << 64) - 1

EMPTY_SHA512 = bytes.fromhex(
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
)


class WinterError(Exception):
    """Opaque WINTER v1 cryptographic or framing error."""


class _Reader(Protocol):
    def read(self, size: int = -1, /) -> Optional[bytes]: ...


class _Writer(Protocol):
    def write(self, data: bytes, /) -> Optional[int]: ...


@dataclass(frozen=True)
class Profile:
    k: int
    label: bytes
    cl: int
    r: int

    @property
    def stride(self) -> int:
        return self.cl + CHUNK_OVERHEAD

    @staticmethod
    def from_k(k: int) -> "Profile":
        if not isinstance(k, int) or isinstance(k, bool) or not (12 <= k <= 24):
            raise WinterError(f"Unsupported profile exponent k={k!r}; must be int in [12, 24]")
        label = f"W1-B{k:02d}".encode("ascii")
        return Profile(k=k, label=label, cl=1 << k, r=max(0, 20 - k))

    @staticmethod
    def from_label(label: str) -> "Profile":
        if (
            not isinstance(label, str)
            or len(label) != 6
            or not label.isascii()
            or not label.startswith("W1-B")
            or not label[4:].isdigit()
        ):
            raise WinterError(f"Invalid profile label: {label!r}")
        return Profile.from_k(int(label[4:]))


def _compute_adh(ad: bytes) -> bytes:
    if len(ad) == 0:
        return EMPTY_SHA512
    return hashlib.sha512(ad).digest()


def _hkdf_extract_sha512(salt: bytes, ikm: bytes) -> bytes:
    if len(salt) > 128:
        raise WinterError("Salt exceeds single SHA-512 HMAC key block")
    if len(ikm) != UK_LEN:
        raise WinterError("IKM (UK) must be exactly 32 bytes")
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def _hkdf_expand_sha512_32(prk: bytes, info: bytes) -> bytes:
    if len(prk) != DKM_LEN:
        raise WinterError("PRK (DKM) must be exactly 64 bytes (HashLen)")
    prf_input = info + b"\x01"
    if len(prf_input) > 111:
        raise WinterError("PRF input exceeds single SHA-512 inner block")
    return hmac.new(prk, prf_input, hashlib.sha512).digest()[:CEK_LEN]


def derive_epoch_key(profile: Profile, dkm: bytes, chn: int) -> bytes:
    if not isinstance(profile, Profile):
        raise WinterError("Invalid profile")
    if len(dkm) != DKM_LEN:
        raise WinterError("DKM must be exactly 64 bytes")
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn <= MAX_UINT64):
        raise WinterError("CHN out of uint64 range")
    return _hkdf_expand_sha512_32(dkm, b"WE" + struct.pack("<Q", chn >> profile.r))


def start_enc(
    profile: Profile, uk: bytes, ad: bytes = b"", *, _test_rms: Optional[bytes] = None
) -> Tuple[bytes, bytes]:
    if not isinstance(profile, Profile): raise WinterError("Invalid profile")
    if len(uk) != UK_LEN:
        raise WinterError("UK must be exactly 32 bytes")
    rms = secrets.token_bytes(RMS_LEN) if _test_rms is None else _test_rms
    if len(rms) != RMS_LEN:
        raise WinterError("RMS must be exactly 32 bytes")
    salt = profile.label + rms + _compute_adh(ad)
    dkm = _hkdf_extract_sha512(salt, uk)
    mcv = _hkdf_expand_sha512_32(dkm, b"WM")
    return mcv + rms, dkm


def start_dec(profile: Profile, uk: bytes, ad: bytes, header: bytes) -> bytes:
    if not isinstance(profile, Profile): raise WinterError("Invalid profile")
    if len(uk) != UK_LEN:
        raise WinterError("UK must be exactly 32 bytes")
    if len(header) != HEADER_LEN:
        raise WinterError("Invalid header length")
    hdr_mcv, rms = header[:MCV_LEN], header[MCV_LEN:]
    salt = profile.label + rms + _compute_adh(ad)
    dkm = _hkdf_extract_sha512(salt, uk)
    exp_mcv = _hkdf_expand_sha512_32(dkm, b"WM")
    if not hmac.compare_digest(hdr_mcv, exp_mcv):
        raise WinterError("Header MCV verification failed")
    return dkm


def enc_chunk(
    profile: Profile, dkm: bytes, chn: int, lcf: int, ptx: bytes, *, _test_iv: Optional[bytes] = None
) -> bytes:
    if not isinstance(profile, Profile): raise WinterError("Invalid profile")
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn <= MAX_UINT64):
        raise WinterError("CHN out of uint64 range")
    if not isinstance(lcf, int) or isinstance(lcf, bool):
        raise WinterError("LCF must be integer 0 or 1")
    if lcf == 0:
        if chn == MAX_UINT64 or len(ptx) != profile.cl:
            raise WinterError("Invalid non-last chunk parameters")
    elif lcf == 1:
        if len(ptx) >= profile.cl:
            raise WinterError("Last chunk plaintext must be strictly less than CL bytes")
    else:
        raise WinterError("LCF must be 0 or 1")

    cek = derive_epoch_key(profile, dkm, chn)
    iv = secrets.token_bytes(IV_LEN) if _test_iv is None else _test_iv
    if len(iv) != IV_LEN:
        raise WinterError("IV must be exactly 12 bytes")
    return iv + AESGCM(cek).encrypt(iv, ptx, struct.pack("<QB", chn, lcf))


def dec_chunk(profile: Profile, dkm: bytes, chn: int, lcf: int, wire_chunk: bytes) -> bytes:
    if not isinstance(profile, Profile): raise WinterError("Invalid profile")
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn <= MAX_UINT64):
        raise WinterError("CHN out of uint64 range")
    if not isinstance(lcf, int) or isinstance(lcf, bool):
        raise WinterError("LCF must be integer 0 or 1")
    stride = profile.stride
    if lcf == 0:
        if chn == MAX_UINT64 or len(wire_chunk) != stride:
            raise WinterError("Invalid non-last wire chunk")
    elif lcf == 1:
        if not (CHUNK_OVERHEAD <= len(wire_chunk) < stride):
            raise WinterError("Last wire chunk length out of canonical bounds")
    else:
        raise WinterError("LCF must be 0 or 1")

    cek = derive_epoch_key(profile, dkm, chn)
    try:
        return AESGCM(cek).decrypt(wire_chunk[:IV_LEN], wire_chunk[IV_LEN:], struct.pack("<QB", chn, lcf))
    except InvalidTag as exc:
        raise WinterError("Chunk AES-GCM authentication failed") from exc


def validate_and_index(profile: Profile, total_ciphertext_len: int) -> Tuple[int, int]:
    if not isinstance(profile, Profile): raise WinterError("Invalid profile")
    if not isinstance(total_ciphertext_len, int) or isinstance(total_ciphertext_len, bool):
        raise WinterError("Ciphertext length must be an integer")
    stride = profile.stride
    if total_ciphertext_len < HEADER_LEN + CHUNK_OVERHEAD:
        raise WinterError("Ciphertext shorter than minimum 92 bytes")
    body_len = total_ciphertext_len - HEADER_LEN
    if (body_len % stride) < CHUNK_OVERHEAD:
        raise WinterError("Invalid ciphertext framing")
    full_chunks = body_len // stride
    if full_chunks > MAX_UINT64:
        raise WinterError("Chunk count exceeds 2^64 limit")
    chunk_count = full_chunks + 1
    return chunk_count, body_len - (CHUNK_OVERHEAD * chunk_count)


def chunk_slice_bounds(profile: Profile, total_ciphertext_len: int, chn: int) -> Tuple[int, int, int]:
    chunk_count, _ = validate_and_index(profile, total_ciphertext_len)
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn < chunk_count):
        raise WinterError("Chunk index out of range")
    stride = profile.stride
    offset = HEADER_LEN + chn * stride
    if chn < chunk_count - 1:
        return offset, stride, 0
    return offset, (total_ciphertext_len - HEADER_LEN) % stride, 1


class _EpochCache:
    def __init__(self, profile: Profile, dkm: bytes) -> None:
        self._profile, self._dkm = profile, dkm
        self._last_epoch: Optional[int] = None
        self._gcm: Optional[AESGCM] = None

    def get(self, chn: int) -> AESGCM:
        if self._profile.r == 0:
            return AESGCM(derive_epoch_key(self._profile, self._dkm, chn))
        epoch_id = chn >> self._profile.r
        if self._last_epoch != epoch_id or self._gcm is None:
            self._gcm = AESGCM(derive_epoch_key(self._profile, self._dkm, chn))
            self._last_epoch = epoch_id
        return self._gcm

    def clear(self) -> None:
        self._dkm = b""
        self._last_epoch = None
        self._gcm = None


class StreamEncryptor:
    def __init__(
        self,
        profile: Profile,
        uk: bytes,
        ad: bytes = b"",
        *,
        _test_rms: Optional[bytes] = None,
        _test_iv_fn: Optional[Callable[[int], bytes]] = None,
    ) -> None:
        self.profile = profile
        self.header, dkm = start_enc(profile, uk, ad, _test_rms=_test_rms)
        self._cache = _EpochCache(profile, dkm)
        self._iv_fn = _test_iv_fn
        self._buf = bytearray()
        self._chn = 0
        self._closed = False

    def _wipe_buf(self) -> None:
        self._buf[:] = b"\x00" * len(self._buf)
        self._buf.clear()

    def _abort(self) -> None:
        self._closed = True
        self._wipe_buf()
        self._cache.clear()

    def _next_iv(self, chn: int) -> bytes:
        iv = secrets.token_bytes(IV_LEN) if self._iv_fn is None else self._iv_fn(chn)
        if len(iv) != IV_LEN:
            raise WinterError("IV must be exactly 12 bytes")
        return iv

    def update(self, data: bytes) -> bytes:
        if self._closed:
            raise WinterError("Encryptor already finalized or aborted")
        mv, pos, total, out, cl = memoryview(data), 0, len(data), bytearray(), self.profile.cl
        try:
            while pos < total:
                take = min(cl - len(self._buf), total - pos)
                self._buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._buf) == cl:
                    if self._chn == MAX_UINT64:
                        raise WinterError("Chunk counter overflow")
                    gcm, iv = self._cache.get(self._chn), self._next_iv(self._chn)
                    out.extend(iv)
                    out.extend(gcm.encrypt(iv, bytes(self._buf), struct.pack("<QB", self._chn, 0)))
                    self._wipe_buf()
                    self._chn += 1
        except Exception:
            self._abort()
            raise
        return bytes(out)

    def finalize(self) -> bytes:
        if self._closed:
            raise WinterError("Encryptor already finalized or aborted")
        self._closed = True
        try:
            ptx = bytes(self._buf)
            self._wipe_buf()
            gcm, iv = self._cache.get(self._chn), self._next_iv(self._chn)
            return iv + gcm.encrypt(iv, ptx, struct.pack("<QB", self._chn, 1))
        finally:
            self._abort()


def _read_up_to(stream: _Reader, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        piece = stream.read(n - len(buf))
        if piece is None:
            raise WinterError("Non-blocking stream returned None")
        if piece == b"":
            break
        buf.extend(piece)
    return bytes(buf)


def _write_all(stream: _Writer, data: bytes) -> None:
    mv, pos, total = memoryview(data), 0, len(data)
    while pos < total:
        written = stream.write(bytes(mv[pos:]))
        if written is None or written <= 0:
            raise WinterError("Short or non-blocking write failure")
        pos += written


def stream_decrypt(profile: Profile, uk: bytes, ad: bytes, in_stream: _Reader, out_stream: _Writer) -> None:
    if not isinstance(profile, Profile): raise WinterError("Invalid profile")
    header = _read_up_to(in_stream, HEADER_LEN)
    if len(header) != HEADER_LEN:
        raise WinterError("Truncated header")
    dkm = start_dec(profile, uk, ad, header)
    cache, stride, chn = _EpochCache(profile, dkm), profile.stride, 0
    try:
        while True:
            chunk = _read_up_to(in_stream, stride)
            if len(chunk) == stride:
                if chn == MAX_UINT64:
                    raise WinterError("Chunk counter overflow")
                lcf = 0
            elif CHUNK_OVERHEAD <= len(chunk) < stride:
                lcf = 1
            else:
                raise WinterError("Truncated ciphertext stream")
            try:
                ptx = cache.get(chn).decrypt(chunk[:IV_LEN], chunk[IV_LEN:], struct.pack("<QB", chn, lcf))
            except InvalidTag as exc:
                raise WinterError("Chunk authentication failed") from exc
            if lcf == 1 and _read_up_to(in_stream, 1):
                raise WinterError("Unexpected trailing bytes after final chunk")
            _write_all(out_stream, ptx)
            if lcf == 1:
                break
            chn += 1
    finally:
        cache.clear()


# --- Deterministic Test Vector Suite (Section 10) ---

def _det_iv(tv_id: str, chn: int) -> bytes:
    return hashlib.sha512(f"WINTER-V1-TEST-IV:{tv_id}:".encode("ascii") + struct.pack("<Q", chn)).digest()[:IV_LEN]


def _det_ptx(length: int) -> bytes:
    return bytes((j * 131 + 17) & 0xFF for j in range(length))


def _encrypt_bytes_det(tv_id: str, profile: Profile, uk: bytes, ad: bytes, rms: bytes, ptx: bytes) -> bytes:
    enc = StreamEncryptor(profile, uk, ad, _test_rms=rms, _test_iv_fn=lambda c: _det_iv(tv_id, c))
    return enc.header + enc.update(ptx) + enc.finalize()


def _decrypt_bytes(profile: Profile, uk: bytes, ad: bytes, ct: bytes) -> bytes:
    out = io.BytesIO()
    stream_decrypt(profile, uk, ad, io.BytesIO(ct), out)
    return out.getvalue()


def _expect_fail(fn: Callable[[], object], desc: str) -> None:
    try:
        fn()
    except WinterError:
        return
    raise AssertionError(f"Expected WinterError for negative test: {desc}")


class _OneByteStream(io.RawIOBase):
    def __init__(self, data: bytes) -> None:
        self._data, self._pos = data, 0
    def readable(self) -> bool:
        return True
    def read(self, size: int = -1) -> bytes:
        if self._pos >= len(self._data) or size == 0:
            return b""
        b = self._data[self._pos : self._pos + 1]
        self._pos += 1
        return b


class _NonMonotonicTrailingReader:
    def __init__(self, valid_ct: bytes, trailing: bytes) -> None:
        self._parts, self._idx = [valid_ct[:HEADER_LEN], valid_ct[HEADER_LEN:], b"", trailing, b""], 0
    def read(self, size: int = -1) -> bytes:
        if self._idx >= len(self._parts):
            return b""
        p = self._parts[self._idx]
        self._idx += 1
        return p


class _NonBlockingNoneReader:
    def read(self, size: int = -1) -> Optional[bytes]:
        return None


def run_test_suite() -> None:
    uk, rms, ad1 = bytes(range(32)), bytes(range(0xA0, 0xC0)), b"winter-v1-test-associated-data"
    p4k, p64k, p1m, p16m = (Profile.from_label(lbl) for lbl in ("W1-B12", "W1-B16", "W1-B20", "W1-B24"))

    for k in range(12, 25):
        pr = Profile.from_label(f"W1-B{k:02d}")
        assert pr.cl == (1 << k) and pr.r == max(0, 20 - k)

    adh1 = _compute_adh(ad1)
    hdr_ref, dkm_ref = start_enc(p64k, uk, ad1, _test_rms=rms)
    cek_ep0, cek_ep1 = derive_epoch_key(p64k, dkm_ref, 0), derive_epoch_key(p64k, dkm_ref, 16)

    assert adh1.hex() == (
        "cd2377027dcda33c11013568faff50dba143db1ed9ad476b6e90908b75c9667b"
        "a09d83e12802ffda67d0d598576807f17eb61522ee75f23375002e46666011f6"
    )
    assert dkm_ref.hex() == (
        "3a99f1f4effb3dc6117f63bb747e874e3e7c7f05746850299f35caa2abcea1cf"
        "c366f1ec1d127faa229dad4142451db83086d8f8f853c84f5802da5b5fa83ff8"
    )
    assert hdr_ref[:32].hex() == "8fadd7317cf21382f8a7f8e84bdd7c9a30fc3c304c0690f695c7c843cd6ea970"
    assert cek_ep0.hex() == "f1947ed9c98b252494e076d55449b72913d22bc5c33d54138218dbc69765d69e"
    assert cek_ep1.hex() == "56271ff9da9968a7a69f0b848358f8faf91524a6590fdb6067c866cd171f918c"
    assert hdr_ref[:32] == HKDF(algorithm=hashes.SHA512(), length=32, salt=p64k.label + rms + adh1, info=b"WM").derive(uk)
    assert cek_ep0 == HKDFExpand(algorithm=hashes.SHA512(), length=32, info=b"WE" + struct.pack("<Q", 0)).derive(dkm_ref)
    assert cek_ep1 == HKDFExpand(algorithm=hashes.SHA512(), length=32, info=b"WE" + struct.pack("<Q", 1)).derive(dkm_ref)

    ct01 = _encrypt_bytes_det("TV-01", p4k, uk, b"", rms, b"")
    assert len(ct01) == 92 and ct01.hex() == (
        "a247e0d7be2136f6b81c67a213e73f9283110192eb7753ab2ded0134b2e7b6c4"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "e03f232c5e1e26b827f96d41c3e9738307f931a58ace725956538d13"
    )
    assert _decrypt_bytes(p4k, uk, b"", ct01) == b"" and validate_and_index(p4k, len(ct01)) == (1, 0)

    ptx37 = _det_ptx(37)
    ct02 = _encrypt_bytes_det("TV-02", p64k, uk, b"", rms, ptx37)
    ct03 = _encrypt_bytes_det("TV-03", p64k, uk, ad1, rms, ptx37)
    assert ct02.hex() == (
        "4c0ac3f8d43164e4be69e5e18090774c742e86bbd049493b28ad3c3345adfb9e"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "0d108b2c87c03e354f440daad8e2fa7b42692571be16facf7e768ba418560918"
        "d2656818c6bb890c6d3e502db036a9739c4a4a635a897559294c6e8a10bbb0d97f"
    )
    assert ct03.hex() == (
        "8fadd7317cf21382f8a7f8e84bdd7c9a30fc3c304c0690f695c7c843cd6ea970"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "434eb4d4162352e08b0e076dbdf701be50e4127843154d3aa1821dea81c66f22"
        "380c89a2995a97ddf1c206dfe6c6f604634c67a8927a2de89bc49c0467331566db"
    )
    assert _decrypt_bytes(p64k, uk, b"", ct02) == ptx37 and _decrypt_bytes(p64k, uk, ad1, ct03) == ptx37

    exp_sha512 = {
        "TV-04": "c0a19ff371f1726ad2f64eb24a96356ae2cb5066f09d2227d99391cf33ce0f364780d04f15b62f5cbc8cfd89e8d64dfc594784849385fde18dbfd74916ac4599",
        "TV-05": "b46d4d3400e7be1e35455c315bc39c0edf71a62ce792401d8fa1a61cf9d6e0f0203558195757e9e8700b226180a062960f2faabe64461a972e97943275225a72",
        "TV-06": "819dd08e11a534841cb68f00ed6a1e4c107f335ebfb9c30fabef66e1d9a657c1457882b7d9454caec57d5037b9affdf347aca8c22d82795b667c22f3604fc323",
        "TV-07": "4239233bde76f8b2e8b59e8625ab3f7dbe1452d5154299c913f829ab40098ad603741a837631a3dcdefc0da30668d9c1121c989337075b1d67d0e1d4ac3b35c2",
        "TV-08": "2e1b25890915c9b5173298d336c312a57294ca850d6a2b5ce90bd0e6b3b40d71567b1b88c44d64526de2ca725a5ed8f3abec34035e862cd7c73d20fbda80452c",
    }
    ct_by_id = {}
    for tv_id, length, exp_chunks in [("TV-04", 4095, 1), ("TV-05", 4096, 2), ("TV-06", 4097, 2)]:
        ptx = _det_ptx(length)
        ct = _encrypt_bytes_det(tv_id, p4k, uk, ad1, rms, ptx)
        ct_by_id[tv_id] = ct
        assert validate_and_index(p4k, len(ct)) == (exp_chunks, length)
        assert hashlib.sha512(ct).hexdigest() == exp_sha512[tv_id]
        assert _decrypt_bytes(p4k, uk, ad1, ct) == ptx

    ptx07 = _det_ptx(17 * p64k.cl + 5)
    ct07 = _encrypt_bytes_det("TV-07", p64k, uk, ad1, rms, ptx07)
    assert validate_and_index(p64k, len(ct07)) == (18, len(ptx07)) and hashlib.sha512(ct07).hexdigest() == exp_sha512["TV-07"]
    assert _decrypt_bytes(p64k, uk, ad1, ct07) == ptx07
    dkm07 = start_dec(p64k, uk, ad1, ct07[:HEADER_LEN])
    for idx in [17, 0, 16, 15, 7]:
        off, ln, lcf = chunk_slice_bounds(p64k, len(ct07), idx)
        assert dec_chunk(p64k, dkm07, idx, lcf, ct07[off : off + ln]) == ptx07[idx * p64k.cl : (idx + 1) * p64k.cl]

    ptx08 = _det_ptx(2 * p1m.cl + 13)
    ct08 = _encrypt_bytes_det("TV-08", p1m, uk, ad1, rms, ptx08)
    assert validate_and_index(p1m, len(ct08)) == (3, len(ptx08)) and hashlib.sha512(ct08).hexdigest() == exp_sha512["TV-08"]
    assert _decrypt_bytes(p1m, uk, ad1, ct08) == ptx08
    assert p16m.r == 0 and p16m.cl == (1 << 24)
    ct08_b24 = _encrypt_bytes_det("TV-08-B24", p16m, uk, ad1, rms, ptx37)
    assert ct08_b24.hex() == (
        "25d05e510bca2cb6076c2a6e379c38af69c3625a6a7452d7ba5daaf66059b309"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "b6600df35d20ed4c3a50bbfca06a9ec65e4b59315a9ac2ea4ac91333d3eb2fa0"
        "803a5a8ad61fa60743e663664f6f4a41b7582f710fe150d178b765d2798535e33f"
    )
    assert _decrypt_bytes(p16m, uk, ad1, ct08_b24) == ptx37

    for pos, desc in [(0, "TV-10 flipped MCV"), (32, "TV-11 flipped RMS")]:
        b = bytearray(ct03); b[pos] ^= 0x01
        _expect_fail(lambda d=bytes(b): _decrypt_bytes(p64k, uk, ad1, d), desc)
    _expect_fail(lambda: _decrypt_bytes(p64k, uk, b"", ct03), "TV-12a wrong AD")
    _expect_fail(lambda: _decrypt_bytes(p4k, uk, ad1, ct03), "TV-12b wrong label")

    ct_3c, s4k = _encrypt_bytes_det("TV-13", p4k, uk, ad1, rms, _det_ptx(3 * p4k.cl)), p4k.stride
    _expect_fail(lambda: _decrypt_bytes(p4k, uk, ad1, ct_3c[:64] + ct_3c[64+s4k:64+2*s4k] + ct_3c[64:64+s4k] + ct_3c[64+2*s4k:]), "TV-13 swap")

    ct05 = ct_by_id["TV-05"]
    _expect_fail(lambda: validate_and_index(p4k, len(ct05) - 28), "TV-14a trunc")
    _expect_fail(lambda: _decrypt_bytes(p4k, uk, ad1, ct05[:-28]), "TV-14b trunc")
    _expect_fail(lambda: _decrypt_bytes(p64k, uk, b"", ct02 + b"\x00"), "TV-15a trailing")
    out_trail = io.BytesIO()
    _expect_fail(lambda: stream_decrypt(p64k, uk, b"", _NonMonotonicTrailingReader(ct02, b"\x00"), out_trail), "TV-15b trailing")
    assert out_trail.getvalue() == b""

    dkm05 = start_dec(p4k, uk, ad1, ct05[:64])
    assert dec_chunk(p4k, dkm05, 1, 1, ct05[64 + s4k :]) == b""    
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 1, ct05[64 : 64 + s4k]), "TV-16 full last")
    for n in (63, 64, 91):
        _expect_fail(lambda x=n: validate_and_index(p4k, x), f"TV-17a short {n}")
        _expect_fail(lambda x=n: _decrypt_bytes(p4k, uk, b"", ct01[:x]), f"TV-17b short {n}")
    for label, pos in [("IV", 64), ("CTX", 76), ("TAG", len(ct03) - 1)]:
        m = bytearray(ct03); m[pos] ^= 0x80
        _expect_fail(lambda d=bytes(m): _decrypt_bytes(p64k, uk, ad1, d), f"TV-18 {label}")

    s64k = p64k.stride
    c0, c16 = 64, 64 + 16 * s64k
    _expect_fail(lambda: _decrypt_bytes(p64k, uk, ad1, ct07[:c0] + ct07[c16:c16+s64k] + ct07[c0+s64k:c16] + ct07[c0:c0+s64k] + ct07[c16+s64k:]), "TV-19 cross-epoch")

    _expect_fail(lambda: enc_chunk(p4k, dkm05, MAX_UINT64, 0, _det_ptx(p4k.cl), _test_iv=_det_iv("TV-20a", MAX_UINT64)), "TV-20a")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, MAX_UINT64, 0, ct05[64 : 64 + s4k]), "TV-20b")
    last_ptx = _det_ptx(19)
    last_wire = enc_chunk(p4k, dkm05, MAX_UINT64, 1, last_ptx, _test_iv=_det_iv("TV-20c", MAX_UINT64))
    assert last_wire.hex() == "b0a557d76c98d9db19b7c4a7cff316e3ba369ef7a4c2e7a317095e07385032cb7c07c52231bf934850000cb0c7ca3c"
    assert dec_chunk(p4k, dkm05, MAX_UINT64, 1, last_wire) == last_ptx
    _, dkm_b20 = start_enc(p1m, uk, ad1, _test_rms=rms)
    last_wire_b20 = enc_chunk(p1m, dkm_b20, MAX_UINT64, 1, last_ptx, _test_iv=_det_iv("TV-20d", MAX_UINT64))
    assert last_wire_b20.hex() == (
        "a00a1a64e77b25095744436e3302b8df3d4ae9fdf8609c5d282d5d297909cc88"
        "cf782f8d3a8123c12419762b60b29b"
    )
    assert dec_chunk(p1m, dkm_b20, MAX_UINT64, 1, last_wire_b20) == last_ptx

    _expect_fail(lambda: _decrypt_bytes(p64k, bytes([uk[0] ^ 0xFF]) + uk[1:], ad1, ct03), "TV-21a wrong UK")
    for k in (uk[:31], uk + b"\x00"):
        _expect_fail(lambda x=k: start_enc(p64k, x, ad1), "TV-21a2")
        _expect_fail(lambda x=k: start_dec(p64k, x, ad1, ct03[:64]), "TV-21a3")
    for h in (ct03[:63], ct03[:65]):
        _expect_fail(lambda x=h: start_dec(p64k, uk, ad1, x), "TV-21a4")
    for lbl in ("W1-B11", "W1-B25", "w1-b16", "W1-B١٢", "W1-B１２", "W1-B1", 123):
        _expect_fail(lambda x=lbl: Profile.from_label(x), f"TV-21b {lbl!r}")  # type: ignore[arg-type]
    _expect_fail(lambda: Profile.from_k(12.5), "TV-21b2")  # type: ignore[arg-type]
    for bad_p in ("W1-B12", None, 12):
        _expect_fail(lambda x=bad_p: derive_epoch_key(x, dkm05, 0), f"TV-21b3 profile={bad_p!r}")  # type: ignore[arg-type]        
        _expect_fail(lambda x=bad_p: start_enc(x, uk, ad1), f"TV-21b4 profile={bad_p!r}")  # type: ignore[arg-type]
        _expect_fail(lambda x=bad_p: start_dec(x, uk, ad1, ct03[:64]), f"TV-21b5 profile={bad_p!r}")  # type: ignore[arg-type]
        _expect_fail(lambda x=bad_p: enc_chunk(x, dkm05, 0, 1, b""), f"TV-21b6 profile={bad_p!r}")  # type: ignore[arg-type]
        _expect_fail(lambda x=bad_p: dec_chunk(x, dkm05, 0, 1, ct05[64 : 64 + s4k]), f"TV-21b7 profile={bad_p!r}")  # type: ignore[arg-type]
        _expect_fail(lambda x=bad_p: validate_and_index(x, 92), f"TV-21b8 profile={bad_p!r}")  # type: ignore[arg-type]
        _expect_fail(lambda x=bad_p: _decrypt_bytes(x, uk, ad1, ct03), f"TV-21b9 profile={bad_p!r}")  # type: ignore[arg-type]
    for lcf in (0x02, 0xFF, True, False):
        _expect_fail(lambda x=lcf: enc_chunk(p4k, dkm05, 0, x, b"x"), "TV-21c")
        _expect_fail(lambda x=lcf: dec_chunk(p4k, dkm05, 0, x, ct05[64 : 64 + s4k]), "TV-21d")
    _expect_fail(lambda: enc_chunk(p4k, dkm05, 0, 0, _det_ptx(p4k.cl - 1)), "TV-21e1")
    _expect_fail(lambda: enc_chunk(p4k, dkm05, 0, 0, _det_ptx(p4k.cl + 1)), "TV-21e2")
    _expect_fail(lambda: enc_chunk(p4k, dkm05, 0, 1, _det_ptx(p4k.cl)), "TV-21e3")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 0, ct05[64 : 64 + s4k - 1]), "TV-21e4")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 0, ct05[64 : 64 + s4k] + b"\x00"), "TV-21f1")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 1, b"\x00" * 27), "TV-21f2")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 1, b"\x00" * (s4k + 1)), "TV-21f3")
    _expect_fail(lambda: validate_and_index(p4k, 92.5), "TV-21f3b")  # type: ignore[arg-type]
    _expect_fail(lambda: validate_and_index(p4k, 64 + s4k + 27), "TV-21f4")
    assert validate_and_index(p4k, 64 + MAX_UINT64 * s4k + (s4k - 1)) == (1 << 64, (1 << 64) * p4k.cl - 1)
    _expect_fail(lambda: validate_and_index(p4k, 64 + (1 << 64) * s4k + 28), "TV-21f5")
    for idx in (-1, 2, True):
        _expect_fail(lambda x=idx: chunk_slice_bounds(p4k, len(ct05), x), "TV-21f6-8")
    _expect_fail(lambda: _read_up_to(_NonBlockingNoneReader(), 16), "TV-21f9")

    def _failing_iv(_chn: int) -> bytes:
        raise RuntimeError("Simulated DRBG failure")
    for mode in ("update", "finalize"):
        ef = StreamEncryptor(p4k, uk, ad1, _test_rms=rms, _test_iv_fn=_failing_iv)
        try:
            ef.update(_det_ptx(p4k.cl)) if mode == "update" else ef.finalize()
            raise AssertionError(f"Expected RuntimeError in {mode}")
        except RuntimeError:
            pass
        _expect_fail(lambda e=ef: e.update(b"retry"), f"TV-21g {mode}")
        _expect_fail(lambda e=ef: e.finalize(), f"TV-21h {mode}")

    exp_tv22_sha512 = {
        111: "195c23c2ceea22064a65b59a08220bf8e2ae6e9cb76d397b1e9119abae10c43184723e36b41b22d182f8a1bc531b8442c2948390161892b581d7fc2453a1ae6e",
        112: "9a4cbc71695e39975ef0f8358eb3abae0fdb1e3355f3d2011c46bfa417b837399ceae80a78ca4afdb0a095533aecf49f8763b55342cbece13f9bcf2167d3aec3",
        128: "2fede2ce53ba00589dd8e8017357d51e38f5dc1845e638f77b5cba6ad7f4fdaa33dbcadde80530ef08ec8884a64bebd35a33b4e5f84f20145b98c5b54081d267",
        129: "79db13c7f5465b0398e7591dec56c55fd509387de52381ea60d6fd23aea1dd0336060864865e26bb17c34bbcb3255a626e660d8025fa36904f0720fbf324ba97",
    }
    for ad_len, exp_digest in exp_tv22_sha512.items():
        ad_e, ptx_e = _det_ptx(ad_len), _det_ptx(100)
        ct_e = _encrypt_bytes_det(f"TV-22-AD{ad_len}", p4k, uk, ad_e, rms, ptx_e)
        assert hashlib.sha512(ct_e).hexdigest() == exp_digest
        assert _decrypt_bytes(p4k, uk, ad_e, ct_e) == ptx_e

    ptx_1b = _det_ptx(p4k.cl + 17)
    enc_1b = StreamEncryptor(p4k, uk, ad1, _test_rms=rms, _test_iv_fn=lambda c: _det_iv("TV-22-1B", c))
    ct_1b = bytearray(enc_1b.header)
    for b in ptx_1b:
        ct_1b.extend(enc_1b.update(bytes([b])))
    ct_1b.extend(enc_1b.finalize())
    assert hashlib.sha512(ct_1b).hexdigest() == (
        "f2b57ae47c7c2a5363c6ab0c096abda65b8b1a14719da499e28e16f2be9c6d54"
        "618d97cd826d87c7e21725e31413ab150ef41683299e23ce5fb45c2ae1c15c83"
    )
    out_1b = io.BytesIO()
    stream_decrypt(p4k, uk, ad1, _OneByteStream(bytes(ct_1b)), out_1b)
    assert out_1b.getvalue() == ptx_1b

    print("All 22 WINTER v1 interoperability, frozen-vector, and tamper tests PASSED.")


if __name__ == "__main__":
    run_test_suite()
```
</details>