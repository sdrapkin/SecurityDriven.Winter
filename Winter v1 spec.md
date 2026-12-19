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

This document specifies **WINTER v1**, a random-access authenticated encryption with associated data (`raAE`) scheme engineered for cloud-scale workloads with a NIST FIPS 140-3-oriented implementation profile. WINTER v1 encrypts arbitrarily large messages in bounded memory while supporting fully parallel, lock-free random-access encryption and decryption, zero-lookahead streaming decryption, 128-bit positionless context commitment (`ra-CMT`), and ciphertexts indistinguishable from uniform random bytes.

**W**earout-resistant **I**ndistinguishable **N**IST-compliant **T**amper-evident **E**ncryption with **R**ekeying (**WINTER**).

WINTER v1 minimizes cryptographic complexity by using exactly 3 NIST-approved primitives for its hash/KDF/AEAD construction (alongside a NIST SP 800-90A Rev. 1 Approved DRBG for salt and IV generation):
1. `SHA-512` (used consistently for associated data hashing and HMAC)
2. `HKDF` (`HKDF-Extract` and `HKDF-Expand`, RFC 5869) with HMAC-SHA-512
3. `AES-256-GCM` using internally generated 96-bit Approved DRBG IVs (FIPS 140-3 Implementation Guidance Section C.H Scenario 2)

Key rotation is automatically coupled to chunk size around a 1 MiB epoch target, removing rotation misconfiguration while sustaining **multi-exabyte** to **multi-yottabyte** global multi-user encryption-volume budgets.

---

## 2. Introduction and Design Goals

Modern cloud storage systems, distributed databases, and data pipelines routinely encrypt payloads ranging from zero bytes to multi-petabyte objects across millions of tenants and keys. Conventional AEAD constructions (such as single-shot AES-256-GCM) cannot process payloads exceeding 64 GiB or operate in bounded memory, while earlier streaming constructions face critical operational barriers:

* **FIPS 140-3 IV restrictions:** STREAM and Google Tink (`SE1`) rely on structured deterministic IVs that violate FIPS 140-3 Implementation Guidance (IG) Section C.H and cannot execute on black-box FIPS-validated cryptographic modules.
* **Key wearout cliffs:** Single-key-per-file schemes hit AES-GCM random-IV or block-count wearout limits within large objects or high-volume fleets.
* **Lack of context commitment:** Non-committing AEADs such as AES-GCM allow multi-key and multi-context decryption collisions unless explicitly mitigated.
* **Framing leakage and state bloat:** Schemes that prepend cleartext sentinel bytes or length fields to every segment make ciphertexts trivially fingerprintable, and schemes that retain raw global associated data in per-segment KDF inputs (e.g., FLOE) incur memory bloat and repeated hashing overhead.

WINTER v1 resolves these constraints simultaneously with 5 explicit design goals:

1. **FIPS 140-3-Oriented Implementation Profile:** Use NIST-approved algorithms and operations that can be implemented exclusively on standard, black-box FIPS 140-3 cryptographic module APIs (including software FIPS modules, in-module boundaries, Java 25+ `javax.crypto.KDF`, and PKCS#11 v3.0+ HSMs) without requiring non-standard modes or custom IV injection. A deployment is FIPS 140-3 compliant only when its specific validated cryptographic module, approved-mode configuration, key-derivation path, and IV-generation path satisfy the module's Security Policy and applicable CMVP requirements.
2. **Minimal, Consistent Primitive Footprint:** Use SHA-512 everywhere hashing or PRF evaluation is required, eliminating dual-hash dependencies (such as mixing SHA-256 or SHA-384 with SHA-512).
3. **Hyperscale Longevity:** Eliminate operational anxiety across all 5 scaling dimensions: number of users, number of keys, messages per key, maximum single-message size, and aggregate global data volume.
4. **Hardware-Rate Efficiency:** Fit every KDF message strictly inside a single 128-byte SHA-512 inner compression block (`<= 111` bytes), keep immutable session state to a single 64-byte cache line (`DKM`), and amortize AES-GCM re-keying across 1 MiB epochs.
5. **Minimal Implementation Surface:** Provide uniform random wire framing with zero-lookahead streaming decryption, O(1) random-access indexing, 100% little-endian integer encoding, and atomic profile labels with no wire negotiation or parameter parsing.

---

## 3. Terminology, Notation, and Byte Encoding Conventions

### 3.1 Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals, as shown here.

### 3.2 Symbol Table

| Symbol | Size | Description |
| :--- | :--- | :--- |
| `UK` | 32 bytes | User root key (uniform 256-bit symmetric key). |
| `AD` | Arbitrary | Global associated data (MAY be empty). |
| `ADH` | 64 bytes | `SHA-512(AD)`, pre-hashed once per message. |
| `RMS` | 32 bytes | Random message salt from a FIPS Approved DRBG. |
| `DKM` | 64 bytes | Derived key material (immutable per-message session state; `HashLen` PRK). |
| `MCV` | 32 bytes | Message commitment verifier (context-committing header tag). |
| `k` | Integer | Chunk-size exponent (`k = log2(CL)`), valid for `12 <= k <= 24`. |
| `CL` | `2^k` bytes | Maximum plaintext chunk length (`4,096` to `16,777,216` bytes). |
| `r` | Integer | Auto-coupled epoch rotation shift: `r = max(0, 20 - k)`. |
| `CHN` | `uint64` | Zero-based chunk number (`0 <= CHN <= 2^64 - 1`). |
| `EpochID` | `uint64` | Key epoch identifier: `CHN >> r`. |
| `LCF` | 1 byte | Last chunk flag (`0x00` for non-last chunks, `0x01` for final chunk). |
| `CEK` | 32 bytes | Per-epoch AES-256-GCM content encryption key. |
| `IV` | 12 bytes | Per-chunk 96-bit random IV generated internally by the FIPS module. |
| `PTX` | `0..CL` bytes | Chunk plaintext. |
| `CTX` | `0..CL` bytes | Chunk ciphertext (identical byte length to `PTX`). |
| `TAG` | 16 bytes | AES-256-GCM 128-bit authentication tag. |
| `S` | `CL + 28` bytes | Non-last wire chunk stride (`12 + CL + 16` bytes). |

### 3.3 Operators and Byte Conventions

* `X || Y`: Concatenation of byte string `X` followed by byte string `Y`.
* `|X|`: Length of byte string `X` in bytes.
* `Left256(X)`: The leftmost (first) 32 bytes of byte string `X`.
* `encode_le64(x)`: Unsigned 64-bit integer `x` encoded in little-endian byte order (8 bytes).
* `>>`: Logical (unsigned) right bit-shift.

### 3.4 Endianness Convention

WINTER v1 uses **100% little-endian** integer encoding. Every multi-byte integer in the protocol (`EpochID` and `CHN`) MUST be encoded as a 64-bit unsigned little-endian integer (`encode_le64`). Because `HKDF-Expand` uses a single-byte counter (`0x01`) for all outputs of 64 bytes or less, there are no big-endian framing fields anywhere in WINTER v1.

---

## 4. Cryptographic Primitives and FIPS 140-3 Compliance Profile

WINTER v1 restricts its hash/KDF/AEAD dependency surface to exactly 3 NIST-approved primitives (alongside a NIST SP 800-90A Rev. 1 Approved DRBG for `RMS` and per-chunk `IV` generation):

| Role | Primitive | Governing Standard | WINTER v1 Configuration |
| :--- | :--- | :--- | :--- |
| Hash / PRF Core | SHA-512<br/>HMAC-SHA-512 | FIPS 180-4, FIPS 198-1 | 512-bit digest, 128-byte compression block |
| Key Derivation | `HKDF` (`Extract` + `Expand`, HMAC-SHA-512) | RFC 5869, NIST SP 800-140D Rev. 2 (and Supplemental Information), SP 800-56C Rev. 2, SP 800-108r1-upd1 | `Extract`: 102 B salt, 32 B IKM -> 64 B PRK (`DKM`)<br/>`Expand`: 64 B PRK (`HashLen`), `n = 1`, `L = 32` B |
| Authenticated Encryption | AES-256-GCM | FIPS 197, NIST SP 800-38D | 256-bit key, 128-bit tag, 96-bit DRBG IV (SP 800-90A Rev. 1) |

### 4.1 FIPS 140-3 IG Section C.H Scenario 2 IV Generation

During encryption (`EncChunk`), implementations operating in a FIPS 140-3 validated environment MUST generate the 96-bit AES-GCM `IV` internally within the cryptographic module using a NIST SP 800-90A Rev. 1 Approved DRBG (FIPS 140-3 Implementation Guidance Section C.H, Scenario 2), as described in the module's Security Policy and Validation Test Report. Implementations MUST NOT derive `IV` deterministically from `DKM`, `CEK`, or `CHN`. The module-generated 12-byte `IV` is prepended verbatim to each wire chunk so decryption (`DecChunk`) supplies it back to `AES-256-GCM.Decrypt`.

Under the write-once-per-`CHN` invariant (Section 7.5), every WINTER profile restricts a derived `CEK` to at most `2^8 = 256` encryptions, keeping every key more than `16,000,000x` below the SP 800-38D `2^32` per-key random-IV invocation limit.

### 4.2 Native FIPS 140-3 API Configuration Notes

WINTER v1 uses RFC 5869 `HKDF-Extract` and `HKDF-Expand` with HMAC-SHA-512, strictly satisfying RFC 5869 Section 2.3 across all platforms by producing a full `HashLen`-byte (64-byte) `PRK` (`DKM`) before invoking `HKDF-Expand`. Because every `HKDF-Expand` call requests `L = 32` bytes (256 bits) from HMAC-SHA-512 (64-byte output), the iteration count `n` is ALWAYS `1`, and `HKDF-Expand(DKM, info, 32)` equals `Left256(HMAC-SHA-512(DKM, info || 0x01))`.

**NIST KDF Classification Caveat:** RFC 5869 is listed in NIST SP 800-140D Rev. 2 Supplemental Information (Section 6.2.7, *Key Agreement Key Derivation*). Note two distinct CMVP scope nuances:
1. Placing a general-purpose symmetric `UK` in the HMAC message slot (`HKDF-Extract(salt, UK)`) follows NIST SP 800-56C Rev. 2 extraction rather than standard NIST SP 800-133 Rev. 2 keyed-PRF usage.
2. While single-block `HKDF-Expand` is bit-for-bit identical to NIST SP 800-108 Rev. 1 Update 1 Feedback Mode parameterized with an **empty IV**, an **8-bit counter (`r = 8`) placed after `FixedInputData = info`** (`fixedDataOrder = "after fixed data"`, as supported by NIST ACVP KBKDFVS), and `L = 256` bits omitted from `FixedInputData`, bit-for-bit equivalence does NOT permit invoking a module's HKDF API under an SP 800-108 CAVP certificate. Deployments MUST verify that their target validated module's current Security Policy and CAVP certificates explicitly cover the invoked HKDF/KBKDF and AES-GCM services in approved mode.

Implementations SHOULD invoke their validated module's native `HKDF` and AES-GCM APIs as follows:

* **OpenSSL 3 (FIPS Provider):** Cache `EVP_KDF_fetch(nullptr, "HKDF", "fips=yes")` and `EVP_CIPHER_fetch(nullptr, "AES-256-GCM", "fips=yes")` once at startup. Run `EVP_KDF-HKDF` with `digest = "SHA512"` in `mode = "EXTRACT_ONLY"` (`OSSL_KDF_PARAM_SALT` = 102 B `salt`, `OSSL_KDF_PARAM_KEY` = 32 B `UK`) to produce 64-byte `DKM`, then `mode = "EXPAND_ONLY"` (`OSSL_KDF_PARAM_KEY` = 64 B `DKM`, `OSSL_KDF_PARAM_INFO` = `info`) to produce 32-byte `MCV` and `CEK`. For AES-256-GCM encryption, verify `OSSL_CIPHER_PARAM_IVLEN == 12`, leave `iv = NULL` so the module generates a fresh random 12-byte IV internally (do NOT use deterministic TLS1 counter IVs such as `OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED`, which violate Section 4.1), and check that `EVP_EncryptInit_ex2()` and `EVP_EncryptFinal_ex()` both return `1`. After `EVP_EncryptFinal_ex()`, retrieve the exact 12-byte IV octet string via `EVP_CIPHER_CTX_get_params` using `OSSL_CIPHER_PARAM_IV` (buffer size 12 B) alongside `OSSL_CIPHER_PARAM_AEAD_TAG` (buffer size 16 B), and verify `OSSL_CIPHER_PARAM_AEAD_IV_GENERATED == 1` (read as an `unsigned int`). On decryption, supply the wire 12-byte `IV` in `EVP_DecryptInit_ex2`, set `OSSL_CIPHER_PARAM_AEAD_TAG` (exact 16 B) before `EVP_DecryptFinal_ex()`, and verify `EVP_DecryptFinal_ex() == 1`. On OpenSSL 3.4+, verify `OSSL_KDF_PARAM_FIPS_APPROVED_INDICATOR == 1` (checking both `EXTRACT_ONLY` and `EXPAND_ONLY` on the exact target OpenSSL 3.4+ build) and `OSSL_CIPHER_PARAM_FIPS_APPROVED_INDICATOR == 1`. Because `EVP_EncryptInit_ex2(ctx, NULL, NULL, NULL, NULL)` on a reused context does not reset `iv_state` from `IV_STATE_FINISHED`, callers encrypting multiple chunks in an epoch (`r > 0`) MUST call `EVP_CIPHER_CTX_reset(ctx)` and re-initialize with `(cipher, cek, NULL, NULL)` per chunk (meaning an OpenSSL 3 `EpochCache` under `iv = NULL` caches the derived `CEK` rather than a persistent initialized `EVP_CIPHER_CTX`). Implementations MUST test both non-empty and zero-length plaintext (`TV-01`, `TV-05`) with `iv = NULL` against their target OpenSSL 3.x FIPS provider build, because some builds only trigger internal IV generation during `EVP_EncryptUpdate` rather than a bare `EVP_EncryptFinal_ex`.
* **Go 1.24+ (Standard Library / `GOFIPS140`):** Use `hkdf.Extract(sha512.New, uk, salt)` (note parameter order: secret `uk` first, `salt` second) and `hkdf.Expand(sha512.New, dkm, string(info), 32)` from `crypto/hkdf` (Go's `string` type safely carries arbitrary binary bytes), checking the returned `error` on each call. For chunk encryption and decryption, use `cipher.NewGCMWithRandomNonce(block)` (checking the returned `error`), passing `nonce = nil` (empty slice) to both `Seal` and `Open` (passing a non-empty nonce panics); this matches WINTER's exact `IV[12] || CTX || TAG[16]` wire layout (`Overhead() == 28`, `NonceSize() == 0`). **Zero-copy overlap trap:** When using a single chunk buffer (Section 9.9), passing `dst = buf[:0]` and `ciphertext = buf[:28 + len]` to `Open` triggers Go's inexact-overlap panic whenever `len > 12` because the leading 12-byte `IV` is stripped; callers MUST either use a separate output buffer or slice `dst = buf[12:12]` so plaintext writes in place over `CTX`. Likewise, verify single-buffer `Seal` overlap behavior (`dst = buf[:0]`, `plaintext = buf[12:12 + len]`) against the target Go build or use a separate output buffer. FIPS 140-3 compliance depends on building with the validated Go Cryptographic Module (`GOFIPS140`) in approved mode per its Security Policy.
* **Rust (`aws-lc-rs` with `fips` feature):** Use `aws_lc_rs::hkdf::Salt::new(HKDF_SHA512, &salt).extract(uk)` to obtain a 64-byte `Prk` (`DKM`), or `Prk::new_less_safe(HKDF_SHA512, &dkm_bytes)` when reconstructing `Prk` in stateless workers that receive serialized 64-byte `DKM` (explicitly zeroizing `dkm_bytes` after `Prk::new_less_safe` and on `MCV` mismatch). Expand `MCV` using `dkm.expand(&[b"WM"], KeyType32)?.fill(&mut mcv)?` (with a custom `KeyType` whose `len()` returns `32`, not `HKDF_SHA512` which is 64 bytes), and expand `CEK` using `dkm.expand(&[b"WE", &epoch_id.to_le_bytes()], &AES_256_GCM)?.fill(&mut cek)?` (`&AES_256_GCM` implements `hkdf::KeyType` with `len() == 32` and passing two slices avoids extra copying). For chunk encryption, use `aws_lc_rs::aead::RandomizedNonceKey::new(&AES_256_GCM, &cek)` (explicitly zeroizing the temporary 32-byte `cek` slice immediately afterward) with `seal_in_place_separate_tag(Aad::from(&chunk_ad), &mut buf[12..12 + len])`, writing the returned 12-byte `Nonce` (`nonce.as_ref()`) to `buf[..12]` and 16-byte `Tag` (`tag.as_ref()`) to `buf[12 + len..28 + len]`. For zero-copy decryption, unwrap the `Result` from `Nonce::try_assume_unique_for_key(&buf[..12])?` and call `open_in_place(nonce, Aad::from(&chunk_ad), &mut buf[12..28 + len])`.
* **Windows CNG / .NET:** In .NET, use `HKDF.Extract(HashAlgorithmName.SHA512, uk, salt, dkm)` (note parameter order: `ikm` first, `salt` second) and `HKDF.Expand(HashAlgorithmName.SHA512, dkm, output, info)`; for AES-256-GCM in .NET 8+, instantiate `new AesGcm(cek, 16)` rather than the obsoleted single-argument constructor. In native Windows CNG (`BCRYPT_HKDF_ALGORITHM`, available on Windows 10 1709+), set `BCRYPT_HKDF_HASH_ALGORITHM = BCRYPT_SHA512_ALGORITHM` **before** setting either finalization property. `BCRYPT_HKDF_SALT_AND_FINALIZE` and `BCRYPT_HKDF_PRK_AND_FINALIZE` are mutually exclusive: set `BCRYPT_HKDF_SALT_AND_FINALIZE` with the 102-byte `salt` on the `UK` key handle to extract `DKM` internally and finalize the handle, then call `BCryptKeyDerivation` repeatedly on that same handle with `KDF_HKDF_INFO` (`"WM"` for `MCV`, `"WE" || EpochID` for `CEK`). Because `BCRYPT_HKDF_SALT_AND_FINALIZE` keeps `DKM` opaque inside the CNG handle, callers cannot export the 64-byte `DKM` from that handle to pass to remote stateless workers; workers must either re-run `StartDec` with `(hUK, salt)` or import an externally computed 64-byte `DKM` via `BCRYPT_HKDF_PRK_AND_FINALIZE`. For AES-256-GCM encryption, Windows CNG (`BCryptEncrypt`) and .NET (`AesGcm`) require callers to pass a 12-byte nonce buffer generated via `BCryptGenRandom` / `RandomNumberGenerator.Fill`; because this passes an externally supplied IV across the AEAD API boundary, FIPS 140-3 compliance depends strictly on the specific Windows OS / .NET module build and its Security Policy permitting that software-module IV path and HKDF scope.
* **Java 25+ (`javax.crypto.KDF`, JEP 510):** Use `KDF.getInstance("HKDF-SHA512")`. Derive the 64-byte `DKM` `SecretKey` (`dkmKey`) using `HKDFParameterSpec.ofExtract().addIKM(ukKey).addSalt(salt).extractOnly()` with `deriveKey("HmacSHA512", ...)` (or `"Generic"`, depending on the FIPS provider). Because `dkmKey` is 64 bytes (`== HashLen`), `HKDFParameterSpec.expandOnly(dkmKey, info, 32)` succeeds natively on `SunJCE` and strict RFC 5869 providers: call `deriveData(...)` for `MCV` and `deriveKey("AES", ...)` for `CEK`. When omitting `GCMParameterSpec` on encrypt, verify the provider's default IV length (12 bytes) and tag length (128 bits) via `cipher.getParameters()`, and re-call `cipher.init(...)` per chunk (since `SunJCE` forbids reusing an IV on a live GCM context). For FIPS 140-3 AES-256-GCM IV generation, software FIPS JCE providers require using the provider's validated SP 800-90A DRBG per its Security Policy. For HSM-backed `SunPKCS11`, do NOT assume that omitting `GCMParameterSpec` guarantees token-internal IV generation: many JDK/`SunPKCS11` configurations use PKCS#11 v2.40 `C_EncryptInit` and generate the IV on the host via `SecureRandom` (which crosses the hardware boundary and violates Section 9.5) unless the provider explicitly maps the call to PKCS#11 v3.0 `CKG_GENERATE_RANDOM`. Note that `javax.crypto.KDF` and `javax.crypto.Cipher` instances are NOT thread-safe; parallel callers MUST use per-thread or local instances.
* **PKCS#11 v3.0+ HSMs:** Configure `CK_HKDF_PARAMS` with `prfHashMechanism = CKM_SHA512` (the base digest mechanism, NOT `CKM_SHA512_HMAC`) and `hSaltKey = CK_INVALID_HANDLE`. Verify `hUK` key-type and `CKA_ALLOWED_MECHANISMS` compatibility on the target HSM (some HSMs restrict `CKM_HKDF_DATA` and `CKM_HKDF_DERIVE` on `CKK_HKDF` vs. `CKK_GENERIC_SECRET`).
  * **Extract `hDKM`:** Call `C_DeriveKey` with `CKM_HKDF_DERIVE` (`bExtract = CK_TRUE`, `bExpand = CK_FALSE`, `ulSaltType = CKF_HKDF_SALT_DATA`, `pSalt = salt`, `ulSaltLen = 102`, `pInfo = NULL`, `ulInfoLen = 0`) and template attributes `CKA_CLASS = CKO_SECRET_KEY`, `CKA_KEY_TYPE = CKK_HKDF` (or `CKK_GENERIC_SECRET`), `CKA_VALUE_LEN = 64`, `CKA_TOKEN = CK_FALSE`, `CKA_DERIVE = CK_TRUE`, `CKA_SENSITIVE = CK_TRUE`, and `CKA_EXTRACTABLE = CK_FALSE` (plus `CKA_ALLOWED_MECHANISMS` where enforced). Note that session-scoped `hDKM` (`CKA_TOKEN = CK_FALSE`) cannot be exported to remote stateless workers; remote workers must re-run `StartDec` using `hUK` and `Header`.
  * **Expand `MCV`:** Call `C_DeriveKey` with `CKM_HKDF_DATA` on `hDKM` (`bExtract = CK_FALSE`, `bExpand = CK_TRUE`, `ulSaltType = CKF_HKDF_SALT_NULL`, `pSalt = NULL`, `ulSaltLen = 0`, `pInfo = "WM"`, `ulInfoLen = 2`) and template attributes `CKA_CLASS = CKO_DATA`, `CKA_VALUE_LEN = 32`, `CKA_TOKEN = CK_FALSE`; read the 32-byte `MCV` via `C_GetAttributeValue(CKA_VALUE)` and immediately destroy the temporary `CKO_DATA` object via `C_DestroyObject`. On `MCV` mismatch in `StartDec`, immediately destroy `hDKM` via `C_DestroyObject`.
  * **Expand `hCEK`:** Call `C_DeriveKey` with `CKM_HKDF_DERIVE` on `hDKM` (`bExtract = CK_FALSE`, `bExpand = CK_TRUE`, `ulSaltType = CKF_HKDF_SALT_NULL`, `pSalt = NULL`, `ulSaltLen = 0`, `pInfo = "WE" || encode_le64(EpochID)`, `ulInfoLen = 10`) and template attributes `CKA_CLASS = CKO_SECRET_KEY`, `CKA_KEY_TYPE = CKK_AES`, `CKA_VALUE_LEN = 32`, `CKA_TOKEN = CK_FALSE`, `CKA_ENCRYPT = CK_TRUE` (or `CKA_DECRYPT = CK_TRUE`), `CKA_SENSITIVE = CK_TRUE`, `CKA_EXTRACTABLE = CK_FALSE` (plus `CKA_ALLOWED_MECHANISMS` where enforced).
  * **Encrypt / Decrypt & Cleanup:** For token-internal random IV generation under IG C.H Scenario 2, initialize with `C_MessageEncryptInit(hSession, &mech_aes_gcm, hCEK)` (where `mech_aes_gcm` is `CKM_AES_GCM` with `NULL` parameter), pass `CK_GCM_MESSAGE_PARAMS` as `pParameter` (`ulParameterLen = sizeof(CK_GCM_MESSAGE_PARAMS)`) and `pAssociatedData = chunk_ad` (`ulAssociatedDataLen = 9`) to `C_EncryptMessage` (or `C_EncryptMessageBegin`) with `ivGenerator = CKG_GENERATE_RANDOM`, `ulIvFixedBits = 0`, `ulIvLen = 12`, `ulTagBits = 128`, `pIv`, and `pTag`, and call `C_MessageEncryptFinal(hSession)` when rotating `CEK`, closing the session, or handling an error. Note that `C_EncryptMessage` writes `CTX` only (`|PTX|` bytes) into the output buffer while returning the token-generated 12-byte `IV` in `pIv` and the 16-byte `TAG` in `pTag`. For decryption, initialize with `C_MessageDecryptInit(hSession, &mech_aes_gcm, hCEK)` and pass `CK_GCM_MESSAGE_PARAMS` (`ulParameterLen = sizeof(CK_GCM_MESSAGE_PARAMS)`, `ivGenerator = CKG_NO_GENERATE`, wire `IV` in `pIv` with `ulIvLen = 12`, detached 16-byte `TAG` in `pTag` with `ulTagBits = 128`) and `pAssociatedData = chunk_ad` (`ulAssociatedDataLen = 9`) to `C_DecryptMessage`, calling `C_MessageDecryptFinal(hSession)` on rotation, close, or error, and wiping any plaintext output buffer on `CKR_AEAD_DECRYPT_FAILED` (per Section 9.2). Always destroy ephemeral `hCEK` handles on epoch eviction/close and `hDKM` on session close via `C_DestroyObject` to prevent HSM session-object leaks. Implementations MUST also test zero-length chunk encryption (`TV-01`, `TV-05`) and buffer aliasing on their target HSM because some firmware rejects `ulPlaintextLen = 0`, `NULL` pointers for empty payloads, or aliased `pPlaintext == pCiphertext`.

> All implementations MUST validate their KDF and AEAD wiring against the Section 10 test vectors before deployment.

### 4.3 Post-Quantum Security and NSA CNSA 2.0 Alignment

All symmetric encryption and hashing algorithms in WINTER v1 (AES-256 per FIPS 197 and SHA-512 per FIPS 180-4) are approved in the National Security Agency (NSA) Commercial National Security Algorithm Suite 2.0 (CNSA 2.0, CNSSP 15) for all classification levels.

Because CNSA 2.0 is a system-level cryptographic suite rather than a standalone symmetric mode, end-to-end CNSA 2.0 compliance for a deployment using WINTER v1 additionally requires:
1. Establishing or wrapping the 256-bit root key `UK` using CNSA 2.0 approved mechanisms (specifically ML-KEM-1024 per FIPS 203, with optional transcript binding via NIST SP 800-56C Rev. 2 and HMAC-SHA-512 as noted in Section 9.3, or pre-shared 256-bit symmetric keys).
2. Instantiating the NIST SP 800-90A Rev. 1 Approved DRBG using CNSA 2.0 approved primitives (e.g., `CTR_DRBG` with AES-256 or `Hash_DRBG`/`HMAC_DRBG` with SHA-384/SHA-512, rather than SHA-256).
3. Using CNSA 2.0 approved digital signature and code-signing algorithms where applicable (specifically ML-DSA-87 per FIPS 204, or LMS / XMSS per NIST SP 800-208).

Under a cryptanalytically relevant quantum computer, WINTER v1 retains a 128-bit post-quantum security margin against Grover key-search attacks on `UK` and `CEK` (256-bit keys), 128-bit post-quantum forgery resistance on `MCV` (256-bit tag, reflecting offline Grover search on the 256-bit `UK` or Q2 superposition oracle queries on `MCV`, whereas online classical forgery remains `2^256`), 256-bit Grover preimage/second-preimage resistance on `DKM` (512-bit PRK) and `ADH` (`SHA-512`), and ~171-bit (`512 / 3`) collision resistance on `ADH` under theoretical memory-unbounded quantum collision algorithms (such as BHT). Under the same memory-unbounded BHT model, `MCV` (256 bits, providing 128-bit classical collision resistance for `ra-CMT`) reduces toward ~85 bits (though realistic memory-constrained quantum models remain substantially harder).

---

## 5. Profiles and Key Rotation Schedule

WINTER v1 defines 13 valid profiles parameterized solely by the integer exponent `k` in `[12, 24]`:

* **Chunk plaintext length:** `CL = 2^k` bytes (`4 KiB` through `16 MiB`).
* **Epoch rotation shift:** `r = max(0, 20 - k)`.
* **Chunks per key epoch:** `2^r`.
* **Canonical 6-byte ASCII Profile Label:** `W1-B<NN>`, where `<NN>` is the 2-digit zero-padded decimal representation of `k` (`W1-B12` through `W1-B24`).

Profiles outside `k in [12, 24]` are INVALID. Implementations MUST reject unrecognized profile labels.

### 5.1 Complete Profile Table

The encryption-volume budget `Q` below is computed from the two AES-256-GCM encryption-volume terms (`Adv_block + Adv_IV <= 2^-32`) in Section 8.2 across all users, keys, and messages combined, assuming full chunks, the write-once-per-`CHN` invariant (Section 7.5), and the non-volume query ceilings in Section 8.2. The wire-overhead column reflects the steady-state per-chunk ratio (`28 / CL`), excluding the fixed 64-byte header and any exact-multiple 28-byte final chunk:

| `k` | Profile Label | Chunk Length (`CL`) | Shift `r` | Chunks / Key (`2^r`) | Epoch Size (`2^r * CL`) | Steady-State Overhead (`28 / CL`) | Encryption-Volume Budget `Q` (`Adv_block + Adv_IV <= 2^-32`) |
| :-: | :--- | :--- | :-: | :-: | :--- | :-: | :--- |
| `12` | **`W1-B12`** (Rec.) | 4 KiB (`4,096` B) | `8` | 256 | 1 MiB | 0.68% | **514 EiB** |
| `13` | `W1-B13` | 8 KiB (`8,192` B) | `7` | 128 | 1 MiB | 0.34% | 2.02 ZiB |
| `14` | `W1-B14` | 16 KiB (`16,384` B) | `6` | 64 | 1 MiB | 0.17% | 8.12 ZiB |
| `15` | `W1-B15` | 32 KiB (`32,768` B) | `5` | 32 | 1 MiB | 0.085% | 33.0 ZiB |
| `16` | **`W1-B16`** (Rec.) | 64 KiB (`65,536` B) | `4` | 16 | 1 MiB | 0.043% | **136 ZiB** |
| `17` | `W1-B17` | 128 KiB (`131,072` B) | `3` | 8 | 1 MiB | 0.021% | 575 ZiB |
| `18` | `W1-B18` | 256 KiB (`262,144` B) | `2` | 4 | 1 MiB | 0.011% | 2.46 YiB |
| `19` | `W1-B19` | 512 KiB (`524,288` B) | `1` | 2 | 1 MiB | 0.0053% | 10.7 YiB |
| `20` | **`W1-B20`** (Rec.) | 1 MiB (`1,048,576` B) | `0` | 1 | 1 MiB | 0.0027% | **32.0 YiB** |
| `21` | `W1-B21` | 2 MiB (`2,097,152` B) | `0` | 1 | 2 MiB | 0.0013% | 16.0 YiB |
| `22` | `W1-B22` | 4 MiB (`4,194,304` B) | `0` | 1 | 4 MiB | 0.00067% | 8.00 YiB |
| `23` | `W1-B23` | 8 MiB (`8,388,608` B) | `0` | 1 | 8 MiB | 0.00033% | 4.00 YiB |
| `24` | `W1-B24` | 16 MiB (`16,777,216` B) | `0` | 1 | 16 MiB | 0.00017% | 2.00 YiB |

### 5.2 Profile Selection Guidance

Deployments SHOULD standardize on one of the **three recommended interoperable profiles** unless specialized hardware or storage geometry demands another power of two:

* **`W1-B12` (4 KiB, `r = 8`):** Use for page-aligned virtual disks, B-tree/database storage engines, low-latency interactive streams, or high-concurrency network gateways where per-stream buffer RAM must be minimized (16x smaller read amplification and buffer footprint than `W1-B16`). **Mutable Storage Warning:** Per the write-once-per-`CHN` invariant (Section 7.5), mutable page stores and B-trees MUST NOT re-encrypt modified pages in place at the same `CHN` under the same `DKM`; they must either generate a fresh `DKM` via `StartEnc` per write or use copy-on-write / log-structured allocation.
* **`W1-B16` (64 KiB, `r = 4`):** Default general-purpose cloud profile. Balances near-peak hardware AES-GCM throughput, minimal wire overhead (0.043%), modest 64 KiB memory buffers, and 136 ZiB encryption-volume budget.
* **`W1-B20` (1 MiB, `r = 0`):** Use for bulk object storage, analytics/Parquet blobs, and archival backups. Eliminates 96-bit random-IV collision exposure completely (single-use keys under the write-once-per-`CHN` invariant) and achieves peak global cryptographic capacity (32 YiB) at 0.0027% wire overhead.

Note that small messages (`|M| < 4 KiB`) produce the exact same ciphertext byte length (`92 + |M|` bytes) under every profile, because the final chunk is never padded.

---

## 6. Wire Format and Canonical Framing

WINTER v1 ciphertexts contain no plaintext version numbers, chunk lengths, magic headers, or sentinel markers. Every byte emitted on the wire is computationally indistinguishable from uniform random output given the message length. WINTER v1 is not length-hiding (for example, small payloads have exact wire length `92 + |M|` bytes); applications requiring traffic-analysis or length-leakage resistance MUST apply padding at the application layer before encryption. The profile (`W1-B<NN>`) is an out-of-band deployment constant cryptographically committed inside `MCV`.

### 6.1 Ciphertext Layout Diagram

```text
|<- Header 64 B ->|<- Non-Last Chunks, 0+ ->|<- Mandatory Last Chunk ->|
+--------+--------+-------+--------+--------+-------+---------+--------+
| MCV:32 | RMS:32 | IV:12 | CTX:CL | TAG:16 | IV:12 | CTX:<CL | TAG:16 |
+--------+--------+-------+--------+--------+-------+---------+--------+
^        ^        ^                         ^
Byte 0   Byte 32  Byte 64                   Byte 64 + (N-1)*(CL+28)
```

### 6.2 Canonical Framing Rules

1. **Header (Bytes `0..63`):** Fixed 64 bytes (`MCV [32 B] || RMS [32 B]`), aligned to standard 64-byte CPU cache lines.
2. **Non-Last Chunks (`LCF = 0x00`):** Zero or more chunks, each having exact plaintext length `CL` bytes and exact wire length `S = CL + 28` bytes (`IV [12 B] || CTX [CL B] || TAG [16 B]`). Because a mandatory final chunk must follow, a non-last chunk MUST NOT have `CHN == 2^64 - 1`.
3. **Mandatory Last Chunk (`LCF = 0x01`):** Exactly one terminal chunk with plaintext length `0 <= |PTX| < CL` bytes and wire length `28 <= len < S` bytes (`IV [12 B] || CTX [|PTX| B] || TAG [16 B]`).
4. **Exact-Multiple Rule:** If the total message plaintext length is `0` bytes or an exact positive multiple of `CL` bytes (i.e., `|M| mod CL == 0`), the encryptor MUST emit a trailing 28-byte final chunk encrypting an empty plaintext (`|PTX| = 0`, `LCF = 0x01`, wire bytes `IV [12 B] || TAG [16 B]`).
5. **Rejection of Non-Canonical Final Chunks:** A decryptor MUST reject any chunk marked `LCF = 0x01` whose wire length equals `S` (i.e., `|CTX| == CL`) or exceeds `S - 1`, and MUST reject any chunk marked `LCF = 0x00` whose wire length does not equal `S`.

### 6.3 Zero-Lookahead Streaming Decryption

Because non-last chunks are always strictly `S` bytes and the mandatory last chunk is always strictly shorter than `S` bytes, a streaming decryptor never needs to peek ahead across chunk boundaries:

1. Read up to 64 bytes for the header using `ReadUpTo(in_stream, 64)`; if an I/O error occurs or fewer than 64 bytes are available, abort. Run `StartDec` to verify `MCV` and obtain `DKM`.
2. Initialize `CHN = 0`.
3. Loop:
   * Read from the underlying stream using a looping helper `ReadUpTo(in_stream, S)` that accumulates bytes until either `S = CL + 28` bytes have been read or true EOF is reached (`bytes_read` bytes). Implementations MUST NOT treat a single short `read()` syscall on a TCP socket or pipe as `LCF = 0x01`, and MUST distinguish genuine I/O errors (such as `EINTR` retries, `EIO`/disconnect aborts, or non-blocking `None` in Python) from true EOF so an I/O fault is never misclassified as `LCF = 0x01` or `AUTH_FAIL`.
   * If `bytes_read == S`: verify `CHN < 2^64 - 1` (aborting on `uint64` overflow before decrypting), decrypt with `(CHN, LCF = 0x00)`, emit `CL` plaintext bytes immediately, increment `CHN`, and continue.
   * If `28 <= bytes_read < S`: decrypt with `(CHN, LCF = 0x01)`, emit `bytes_read - 28` plaintext bytes, and terminate successfully (if operating over a framed or multi-member stream adapter, verify no trailing bytes remain in the current member).
   * If `bytes_read < 28` (including `bytes_read == 0` immediately following a full `S`-byte chunk): abort with truncation error.

### 6.4 O(1) Random-Access Validation and Indexing

Given a stored ciphertext of total byte length `L` and chunk stride `S = CL + 28`:

* **Structural validity check:** A ciphertext is structurally valid if and only if:
  ```text
  L >= 92  AND  ((L - 64) mod S) >= 28  AND  floor((L - 64) / S) <= 2^64 - 1
  ```
* **Total chunk count (`N`):**
  ```text
  N = floor((L - 64) / S) + 1       (1 <= N <= 2^64)
  ```
* **Byte offset of chunk `i` (`0 <= i < N`):**
  ```text
  offset(i) = 64 + i * S
  ```
* **Wire length of chunk `i`:**
  ```text
  wire_len(i) = S                  if i < N - 1
  wire_len(i) = (L - 64) mod S     if i == N - 1
  ```
* **Last chunk flag (`LCF`) of chunk `i`:** `0x00` if `i < N - 1`, else `0x01`.
* **Total plaintext byte length (`|M|`):**
  ```text
  |M| = (L - 64) - 28 * N
  ```

Implementations in fixed-width languages (C, C++, Rust, Go, C#) MUST reject negative `L` in signed-integer APIs (covered when `L >= 92` is checked first), MUST verify `0 <= i < N` before computing `64 + i * S`, and MUST use checked 128-bit arithmetic for **all** Section 6.4 formulas on untrusted length inputs, since `N = full_chunks + 1` (`2^64`), `64 + i * S`, `28 * N`, and `|M|` (up to `2^88 - 1` bytes at `W1-B24`) can all overflow `uint64`.

---

## 7. Algorithms and Reference Pseudocode

### 7.1 `HKDF` Byte Layouts (Single-Block Verification)

SHA-512 processes 128-byte blocks and appends a minimum 17-byte Merkle-Damgard padding trailer (`0x80` followed by a 16-byte bit-length field). Therefore, any HMAC key of at most `128` bytes avoids key pre-hashing, and any HMAC inner message of at most `128 - 17 = 111` bytes fits inside **exactly one inner SHA-512 message compression block** (after the 128-byte `ipad` block).

In WINTER v1, `StartEnc` and `StartDec` use **RFC 5869 `HKDF-Extract`** to derive the 64-byte (`HashLen`) per-message PRK `DKM` from `(salt, UK)`, followed by **RFC 5869 `HKDF-Expand`** with `ASCII("WM")` to derive the public 32-byte header tag `MCV`. `DeriveEpochKey` uses `HKDF-Expand` on `DKM` with `ASCII("WE") || encode_le64(CHN >> r)` to derive each 32-byte `CEK`. Every HMAC key is `<= 128` bytes and every inner message fits strictly inside one SHA-512 block:

| Field | `StartEnc`/`StartDec` (`DKM`) | `StartEnc`/`StartDec` (`MCV`) | `DeriveEpochKey` (`CEK`) |
| :--- | :--- | :--- | :--- |
| Operation | `HKDF-Extract` (HMAC-SHA-512) | `HKDF-Expand` (HMAC-SHA-512) | `HKDF-Expand` (HMAC-SHA-512) |
| HMAC Key (`salt` / `PRK`) | `W1-B<NN>` (6 B) \|\| `RMS` (32 B) \|\| `ADH` (64 B) (**102 B <= 128 B**) | `DKM` (**64 B == `HashLen`**) | `DKM` (**64 B == `HashLen`**) |
| Inner Message (`IKM` / `info \|\| 0x01`) | `UK` (32 B) | `"WM"` (2 B) \|\| `0x01` (1 B) | `"WE"` (2 B) \|\| `encode_le64(CHN >> r)` (8 B) \|\| `0x01` (1 B) |
| **Total Inner Message** | **32 bytes (1 block)** | **3 bytes (1 block)** | **11 bytes (1 block, fixed stack)** |
| **Output** | `DKM` (64 B, secret PRK) | `MCV` (32 B, public) | `CEK` (32 B, secret) |

### 7.2 Associated Data Pre-Hash (`ADH`)

```text
EMPTY_SHA512 = 0xcf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e

function ComputeADH(AD):
    if |AD| == 0:
        return EMPTY_SHA512
    return SHA512(AD)
```

Because `ComputeADH` hashes raw `AD` bytes, applications that pack multiple metadata fields into `AD` SHOULD use a canonical, unambiguous encoding (such as length-prefixed fields, CBOR, or Protobuf) to prevent concatenation ambiguities (for example, `"ab" || "c"` colliding with `"a" || "bc"`).

### 7.3 `StartEnc` and `StartDec`

```text
function StartEnc(profile_label, UK, AD):
    if profile_label not in {"W1-B12" .. "W1-B24"}: return ERROR
    if |UK| != 32: return ERROR

    RMS  = FIPS_DRBG(32)
    ADH  = ComputeADH(AD)
    salt = ASCII(profile_label) || RMS || ADH                        // 102 bytes

    DKM  = HKDF_Extract_SHA512(salt = salt, ikm = UK)                // 64 bytes
    MCV  = HKDF_Expand_SHA512(prk = DKM, info = ASCII("WM"), L = 32) // 32 bytes

    Header = MCV || RMS                                              // 64 bytes
    return (Header, DKM)


function StartDec(profile_label, UK, AD, Header):
    if profile_label not in {"W1-B12" .. "W1-B24"}: return ERROR
    if |UK| != 32: return ERROR
    if |Header| != 64: return ERROR

    hdr_MCV = Header[0..31]
    RMS     = Header[32..63]
    ADH     = ComputeADH(AD)
    salt    = ASCII(profile_label) || RMS || ADH                     // 102 bytes

    DKM     = HKDF_Extract_SHA512(salt = salt, ikm = UK)             // 64 bytes
    exp_MCV = HKDF_Expand_SHA512(prk = DKM, info = ASCII("WM"), L = 32)

    if not ConstantTimeEqual(hdr_MCV, exp_MCV):
        Zeroize(DKM)
        return ERROR

    return DKM
```

### 7.4 `DeriveEpochKey`

```text
function DeriveEpochKey(DKM, CHN, r):
    if |DKM| != 64: return ERROR
    if CHN < 0 or CHN > 2^64 - 1: return ERROR

    epoch_id = CHN >> r
    info = ASCII("WE") || encode_le64(epoch_id)                      // 10 bytes

    CEK = HKDF_Expand_SHA512(prk = DKM, info = info, L = 32)         // 32 bytes
    return CEK
```

### 7.5 Stateless Random-Access `EncChunk` and `DecChunk`

These functions take only the immutable 64-byte `DKM` and are completely thread-safe and lock-free for parallel random-access encryption and decryption.

**Normative Write-Once-Per-`CHN` Invariant:** `EncChunk` is a **write-once-position** API, not a general-purpose repeatable encryption operation. Unlike `StreamEncryptor` (which aborts internally on error), the stateless `EncChunk` API cannot enforce write-once-per-`CHN` itself; callers MUST enforce it externally. For a given message key context (`DKM`), every `CHN` MUST be encrypted at most once, regardless of `LCF`. Implementations and callers MUST NOT retry `EncChunk` using the same `DKM` and `CHN` (even with a different `LCF` or after a transient I/O failure). A failed or ambiguous encryption operation MUST be treated as consuming that chunk position; recovery requires generating a fresh message context via `StartEnc`.

```text
function EncChunk(profile, DKM, CHN, LCF, PTX):
    if LCF not in {0x00, 0x01}: return ERROR
    if CHN < 0 or CHN > 2^64 - 1: return ERROR
    if LCF == 0x00:
        if CHN == 2^64 - 1: return ERROR
        if |PTX| != profile.CL: return ERROR
    else:
        if |PTX| >= profile.CL: return ERROR

    CEK = DeriveEpochKey(DKM, CHN, profile.r)
    if CEK == ERROR: return ERROR
    chunk_ad = encode_le64(CHN) || LCF             // 9 bytes

    // FIPS 140-3 IG C.H Scenario 2: IV is generated internally by the module
    res = AES256_GCM_Encrypt_RandomIV(
              key = CEK,
              ad  = chunk_ad,
              ptx = PTX
          )
    Zeroize(CEK)
    if res == ERROR:
        return ERROR
    (IV, CTX, TAG) = res
    return IV || CTX || TAG


function DecChunk(profile, DKM, CHN, LCF, WireChunk):
    if LCF not in {0x00, 0x01}: return ERROR
    if CHN < 0 or CHN > 2^64 - 1: return ERROR
    S = profile.CL + 28
    if LCF == 0x00:
        if CHN == 2^64 - 1: return ERROR
        if |WireChunk| != S: return ERROR
    else:
        if |WireChunk| < 28 or |WireChunk| >= S: return ERROR

    IV  = WireChunk[0..11]
    CTX = WireChunk[12 .. |WireChunk| - 17]
    TAG = WireChunk[|WireChunk| - 16 .. |WireChunk| - 1]

    CEK = DeriveEpochKey(DKM, CHN, profile.r)
    if CEK == ERROR: return ERROR
    chunk_ad = encode_le64(CHN) || LCF             // 9 bytes

    PTX = AES256_GCM_Decrypt(
              key = CEK,
              iv  = IV,
              ad  = chunk_ad,
              ctx = CTX,
              tag = TAG
          )
    Zeroize(CEK)
    if PTX == AUTH_FAIL:
        return ERROR
    return PTX
```

### 7.6 Stateful Sequential Stream Wrappers (1-Slot Epoch Cache)

To avoid redundant HMAC-SHA-512 calls, AES-256 key expansions, and GHASH table rebuilds during sequential I/O when `r > 0`, stream wrappers maintain a private 1-slot cache storing `(last_epoch_id, cached_gcm_ctx)` (or raw `CEK` / HSM handle `hCEK` on APIs such as OpenSSL 3 where the cipher context must be reset per chunk; see Section 4.2). Note that when `r == 0` (`W1-B20` through `W1-B24`), every chunk is a new epoch and implementations MAY bypass `EpochCache` directly. Any failure during `Update` or `Finalize` (including a transient DRBG or HSM failure in `EncryptRandomIV`) MUST permanently close and zeroize the `StreamEncryptor` so the caller cannot retry the same `CHN` under the same `DKM`.

Note on streaming I/O ergonomics:
* Bounded `O(CL)` memory in `StreamEncryptor.Update` assumes callers supply bounded input slices (since `out` grows linearly with `|data|`); production libraries MAY also provide an `out_stream` sink variant that writes each encrypted chunk directly to an output stream.
* In `StreamDecryptAll`, the defensive `ReadUpTo(in_stream, 1)` trailing-byte check runs after `Write(out_stream, ptx)` (meaning callers receive the final chunk's plaintext before a trailing-byte error is raised) and can block on unclosed streams or consume byte 0 of a subsequent concatenated member; multi-member stream adapters SHOULD frame each WINTER ciphertext externally and disable or scope the trailing-byte probe to the current frame. If `ReadUpTo` or `Write(out_stream, ptx)` fails, `StreamDecryptAll` MUST still zeroize `ptx`, `DKM`, and `cache` before returning an error.

```text
struct EpochCache:
    has_key       : bool = false
    last_epoch_id : uint64 = 0
    gcm_ctx       : AES256_GCM_Context = null

function DestroyCache(cache):
    if cache.gcm_ctx != null:
        DestroyAndZeroize(cache.gcm_ctx)
        cache.gcm_ctx = null
    cache.has_key = false

function GetGCMContext(cache, DKM, CHN, r):
    epoch_id = CHN >> r
    if not cache.has_key or cache.last_epoch_id != epoch_id:
        CEK = DeriveEpochKey(DKM, CHN, r)
        if CEK == ERROR:
            return ERROR
        DestroyCache(cache)
        ctx = AES256_GCM_Init(CEK)
        Zeroize(CEK)
        if ctx == ERROR:
            return ERROR
        cache.gcm_ctx = ctx
        cache.last_epoch_id = epoch_id
        cache.has_key = true
    return cache.gcm_ctx


struct StreamEncryptor:
    profile : Profile
    DKM     : byte[64]
    cache   : EpochCache
    chn     : uint64 = 0
    buf     : byte buffer (capacity profile.CL)
    closed  : bool = false

function StreamEncryptor.Abort(self):
    self.closed = true
    Zeroize(self.buf)
    Zeroize(self.DKM)
    DestroyCache(self.cache)

function StreamEncryptor.Init(profile, UK, AD):
    (Header, DKM) = StartEnc(profile.label, UK, AD)
    if Header == ERROR: return ERROR
    return (Header, new StreamEncryptor(profile, DKM))

function StreamEncryptor.Update(self, data):
    if self.closed: return ERROR
    out = empty byte buffer
    // Process in CL-sized slices; pass bounded data slices for O(CL) memory
    for each slice of data filling self.buf up to self.profile.CL:
        if |self.buf| < self.profile.CL: break
        // CHN == 2^64 - 1 is reserved for the mandatory final chunk (LCF = 0x01)
        if self.chn == 2^64 - 1:
            self.Abort(); return ERROR
        gcm = GetGCMContext(self.cache, self.DKM, self.chn, self.profile.r)
        if gcm == ERROR:
            self.Abort(); return ERROR
        chunk_ad = encode_le64(self.chn) || 0x00
        res = gcm.EncryptRandomIV(ad = chunk_ad, ptx = self.buf)
        if res == ERROR:
            self.Abort(); return ERROR
        (IV, CTX, TAG) = res
        Zeroize(self.buf); clear self.buf
        append (IV || CTX || TAG) to out
        self.chn = self.chn + 1
    return out

function StreamEncryptor.Finalize(self):
    if self.closed: return ERROR
    self.closed = true
    // Invariant: 0 <= |self.buf| < self.profile.CL
    gcm = GetGCMContext(self.cache, self.DKM, self.chn, self.profile.r)
    if gcm == ERROR:
        self.Abort(); return ERROR
    chunk_ad = encode_le64(self.chn) || 0x01
    res = gcm.EncryptRandomIV(ad = chunk_ad, ptx = self.buf)
    self.Abort()
    if res == ERROR:
        return ERROR
    (IV, CTX, TAG) = res
    return IV || CTX || TAG


function StreamDecryptAll(profile, UK, AD, in_stream, out_stream):
    Header = ReadUpTo(in_stream, 64)
    if Header == IO_ERROR or |Header| != 64: return ERROR
    DKM = StartDec(profile.label, UK, AD, Header)
    if DKM == ERROR: return ERROR

    cache = new EpochCache()
    chn   = 0
    S     = profile.CL + 28

    loop:
        chunk = ReadUpTo(in_stream, S)
        if chunk == IO_ERROR:
            Zeroize(DKM); DestroyCache(cache)
            return ERROR
        if |chunk| == S:
            if chn == 2^64 - 1:
                Zeroize(DKM); DestroyCache(cache)
                return ERROR
            lcf = 0x00
        else if 28 <= |chunk| < S:
            lcf = 0x01
        else:
            // Truncation (includes |chunk| == 0 after a full chunk)
            Zeroize(DKM); DestroyCache(cache)
            return ERROR

        gcm = GetGCMContext(cache, DKM, chn, profile.r)
        if gcm == ERROR:
            Zeroize(DKM); DestroyCache(cache)
            return ERROR
        chunk_ad = encode_le64(chn) || lcf
        ptx = gcm.Decrypt(
                  iv  = chunk[0..11],
                  ad  = chunk_ad,
                  ctx = chunk[12 .. |chunk| - 17],
                  tag = chunk[|chunk| - 16 .. |chunk| - 1]
              )
        if ptx == AUTH_FAIL:
            Zeroize(DKM); DestroyCache(cache)
            return ERROR

        write_res = Write(out_stream, ptx)
        Zeroize(ptx)
        if write_res == ERROR:
            Zeroize(DKM); DestroyCache(cache)
            return ERROR
        if lcf == 0x01:
            // Defensive guard for framed/multi-member stream adapters
            trailing = ReadUpTo(in_stream, 1)
            if trailing == IO_ERROR or trailing != empty:
                Zeroize(DKM); DestroyCache(cache)
                return ERROR
            break

        chn = chn + 1

    Zeroize(DKM)
    DestroyCache(cache)
    return OK
```

---

## 8. Security Analysis and Quantitative Bounds

### 8.1 Formal Security Targets

WINTER v1 targets 2 formal random-access AEAD security definitions:

1. **Multi-User Random-Access Real-or-Random (`ra-ROR`):** A key-unaware adversary interacts adaptively with `StartEnc`, `StartDec`, `EncChunk`, and `DecChunk` oracles across arbitrarily many users `i` (with independent uniform root keys `UK_i`) and messages `j`. Both real-world and ideal-world oracles enforce all canonical profile, `LCF`, `CHN`, and chunk-length rules. `StartEnc` returns `(Header, opaque_enc_handle)` and `StartDec` returns an opaque decryption handle (or `ERROR`), never raw `DKM`; `EncChunk` and `DecChunk` take those opaque handles. The adversary is forbidden from issuing duplicate `(i, j, CHN)` encryption queries (regardless of `LCF`, enforcing the Section 7.5 write-once-per-`CHN` invariant) and from forwarding a genuine `EncChunk` output verbatim to `DecChunk` under matching `(user, profile, AD, Header, CHN, LCF)`. The adversary IS permitted to call `StartDec` on genuine `(user, profile, AD, Header)` tuples so it can obtain a decryption handle and submit modified, swapped, or replayed chunks to `DecChunk`. In the real world, oracles execute WINTER v1. In the ideal world, `StartEnc` returns a uniform random 64-byte `Header` and an opaque handle, `EncChunk` returns uniform random bytes of length `|PTX| + 28`, `StartDec` returns an opaque handle for genuine `(user, profile, AD, Header)` tuples and `ERROR` for all non-matching/forged headers, and `DecChunk` rejects all non-trivial queries (forgeries). `ra-ROR` guarantees both ciphertext indistinguishability from random (given message length) and chunk-level integrity against any forged header or chunk (including reordered, duplicated, substituted, or cross-message replayed chunks). Whole-message completeness (truncation and extension resistance) follows from combining `ra-ROR` with Section 6's `LCF` and exact-multiple canonical framing rules.
2. **Positionless Context Commitment (`ra-CMT`):** No computationally bounded adversary can produce a single header `MCV || RMS` and 2 distinct contexts `(profile_1, UK_1, AD_1) != (profile_2, UK_2, AD_2)` that both pass `StartDec`. Because a committing adversary chooses both `UK_1, UK_2` and `salt_1, salt_2`, `ra-CMT` relies on collision resistance of truncated HMAC-SHA-512 / SHA-512 under adversary-chosen keys (not merely PRF security). Because `salt = ProfileLabel || RMS || ADH` is fixed at 102 bytes (strictly shorter than SHA-512's 128-byte HMAC block size, eliminating HMAC long-key pre-hashing collisions), `UK` is fixed at 32 bytes, and `DKM` is fixed at 64 bytes (`< 128` bytes), breaking `ra-CMT` reduces directly to finding a 256-bit collision on `MCV` (`2^128` work) or a 512-bit collision on `DKM` / `SHA-512(AD)` (`2^256` work), independent of AES-GCM's lack of commitment.

### 8.2 Concrete Multi-User Security Bound

Consider a global adversary operating across all users, all keys, and all messages combined, making `p` ideal-cipher AES-256 queries, `q_se` calls to `StartEnc`, `q_sd` calls to `StartDec`, `q_e` chunk encryptions totaling `Q` plaintext bytes across `E` instantiated encryption epochs (with epoch `e` encrypting `m_e <= 2^r` chunks and invoking AES-256 `sigma_e` times under the write-once-per-`CHN` invariant), and `q_d` forged chunk decryption attempts (with at most `q_{d,key}` failed decryption attempts targeting any single `CEK`, and `u_cek <= E + q_d <= q_e + q_d` total distinct `CEK` keys instantiated across encryption and decryption).

In the ideal cipher model for AES-256 (block size `n = 128` bits = 16 bytes, key size `256` bits, tag size `128` bits, random IV size `96` bits; modeling `RMS` and per-chunk `IV` as uniform random outputs of the Approved DRBG), a full key epoch of `2^r` full chunks invokes AES-256 `sigma = 1 + 2^r * (CL / 16 + 1) = (2^r * CL + 16 * 2^r + 16) / 16` times (1 block for the GHASH subkey `H = E_CEK(0^128)`, `2^r` blocks for per-chunk tag masks `E_CEK(IV || 0^31 || 1)`, and `2^r * (CL / 16)` blocks for CTR-mode keystream). Note that even an empty message (`|M| = 0`) emits one terminal chunk and instantiates a distinct `CEK` with `sigma_e = 2` AES blocks (`H` and `J_0`). Because every `CEK` processes at most `16 MiB` (`sigma_e <= 2^20 + 2` AES blocks) and at most `q_{d,key} <= 2^20` failed `DecChunk` tag-mask calls (`sigma_e + q_{d,key} <= 2^21 + 2`), the PRP-switching multiplicative factor `(1 - (sigma_e + q_{d,key}) / 2^128)^-1 <= 1 + 2^-106` is negligible:

```text
Adv_WINTER^(ra-ror) <= Adv_HMAC512^(mu-dual-prf)
                     + Adv_HMAC512^(mu-prf)
                     + Adv_SHA512^(coll)
                     + (q_se^2) / 2^257                           [RMS salt collision]
                     + (u_cek * p + u_cek * (u_cek - 1)) / 2^255  [AES-256 multi-user key]
                     + q_sd / 2^256                               [MCV header forgery]
                     + sum_{e=1..E} sigma_e * (sigma_e - 1) / 2^129 [AES-GCM blocks]
                     + (2 * sigma * q_d + q_d * q_{d,key}) / 2^129  [DecChunk blocks]
                     + sum_{e=1..E} m_e * (m_e - 1) / 2^97        [96-bit random IV collision]
                     + q_d * (CL / 16 + 2) / 2^127                [GHASH forgery]
```

*(Note: All byte quantities `Q` and `CL` above are expressed in bytes. Because `m_e <= 2^r` and `sum_{e=1..E} m_e = q_e`, the general epoch-level random-IV collision sum `Adv_IV = sum_{e=1..E} m_e * (m_e - 1) / 2^97` is always `<= q_e * (2^r - 1) / 2^97` (and `0` when `r = 0`). Under the full-chunk assumption `Q = q_e * CL` where each epoch fills `2^r` full chunks, `Adv_IV` reduces to `Q * (2^r - 1) / (CL * 2^97)` and `Adv_block = sum_{e=1..E} sigma_e * (sigma_e - 1) / 2^129` reduces to `<= Q * (2^r * CL + 16 * 2^r + 16)^2 / (CL * 2^(r + 137))`, which simplifies to `approx Q * 2^r * CL / 2^137` for `CL >= 4096` bytes. `Adv_HMAC512^(mu-dual-prf)` is the multi-user dual-PRF advantage of `HMAC-SHA-512` where secret `UK` is in the message slot and public `salt` is in the key slot, including chosen-salt `StartDec` queries where the adversary selects `RMS` and `AD`, established for HMAC under NMAC/compression-function dual-PRF security in Bellare 2006, Krawczyk 2010, and Bellare-Lysyanskaya 2015. `Adv_HMAC512^(mu-prf)` is the standard multi-user PRF advantage of `HMAC-SHA-512` keyed by the 512-bit `DKM` PRK. `Adv_SHA512^(coll)` bounds an adversary finding `AD_1 != AD_2` with `SHA-512(AD_1) == SHA-512(AD_2)` to forge across associated data. Because Section 9.2 forbids releasing unauthenticated plaintext, speculative CTR blocks in a decrypt-before-verify implementation are never revealed to the adversary; only the 1 tag-mask call `E_CEK(J_0)` per failed `DecChunk` enters the distinguishability bound, adding at most `(2 * sigma * q_d + q_d * q_{d,key}) / 2^129` to the AES block-switching term. Because `DKM` is 512 bits, `DKM` collisions are `q_se^2 / 2^513` and negligible relative to `q_se^2 / 2^257`.)*

**Operating Ceilings for Non-Volume Terms:** The profile table in Section 5.1 solves for `Q` using the encryption-volume budget `Adv_block + Adv_IV <= 2^-32` (where `Adv_block = sum_{e=1..E} sigma_e * (sigma_e - 1) / 2^129` and `Adv_IV = sum_{e=1..E} m_e * (m_e - 1) / 2^97` account for all encryption block and IV calls, including short and empty messages). Under generous global operating ceilings (`q_sd <= 2^128` header checks, `q_d <= 2^58` global forged chunk attempts with `q_{d,key} <= 2^20` failed attempts per `CEK`, `p <= 2^128` offline AES queries, and `u_cek <= 2^75` total distinct `CEK`s instantiated across all messages and decryptions, which also bounds completed messages `q_se <= 2^75`), all strictly non-volume ideal-cipher and information-theoretic terms (`RMS` collision, AES-256 multi-user key search `u_cek * p / 2^255 <= 2^-52`, `MCV` forgery, and `GHASH + DecChunk_blocks <= 2^-48.19` even at `W1-B24`) sum to `<= 0.937502 * 2^-48 < 2^-48` regardless of message length, negligible relative to the `2^-32` encryption-volume budget. The computational terms `Adv_HMAC512^(mu-dual-prf)`, `Adv_HMAC512^(mu-prf)`, and `Adv_SHA512^(coll)` are likewise negligible under standard SHA-512 / HMAC-SHA-512 assumptions for `U <= 2^64` keys and `<= 2^128` offline evaluations.

### 8.3 The 1 MiB Crossover Analysis

For any profile with `r >= 1`, comparing the two dominant full-chunk encryption-volume terms (AES-GCM 128-bit block birthday bound vs. 96-bit random-IV birthday bound) yields a ratio independent of both `Q` and `r` (approximating `2^r - 1` as `2^r`; at `k = 19`, `r = 1`, the exact `2^r - 1 = 1` factor makes `Adv_IV` `2x` `Adv_block` rather than `4x`):

```text
Adv_block / Adv_IV  approx  (Q * 2^r * CL / 2^137) / (Q * 2^r / (CL * 2^97))
                          =  CL^2 / 2^40
                          =  (CL / 1 MiB)^2
```

* **Below 1 MiB (`k < 20`):** The 96-bit random-IV collision term dominates (by `256x` at 64 KiB and `65,536x` at 4 KiB). Fixing the epoch size `2^r * CL = 1 MiB` causes `Adv_IV` to drop by `4x` for every doubling of `CL` while keeping re-keying CPU cost flat.
* **At 1 MiB (`k = 20`, `r = 0`):** Setting `r = 0` drives `Adv_IV` identically to `0`, leaving only `Adv_block approx Q / 2^117`. Thus `W1-B20` represents the exact global cryptographic optimum (`approx 32.0 YiB` at `Adv_block <= 2^-32`, or `approx 512 EiB` at `<= 2^-48`).
* **Above 1 MiB (`k > 20`, `r = 0`):** `Adv_IV` remains `0`, while `Adv_block` grows linearly with `CL` (`approx Q * CL / 2^137`), halving global capacity for each doubling of `CL` (still `2.00 YiB` even at `W1-B24`).

### 8.4 Hyperscale Capacity Summary (All 5 Axes)

| Scaling Axis | Governing Term | WINTER v1 Capacity |
| :--- | :--- | :--- |
| **Users and Keys (`U`)** | `256`-bit `UK`/`CEK`, `512`-bit `DKM` | No practical limit (key-collision `Adv < 2^-128`; multi-user key-search `Adv approx 2^-64` at `2^64` keys and `p = 2^128`). |
| **Global Messages (`q_se`)** | `256`-bit `RMS` (`q_se^2 / 2^257`) & `u_cek` ceiling | **`2^96` global messages** at `< 2^-64` (`2^112` at `< 2^-32`) for the `RMS` collision term in isolation; **`<= 2^94`** (`< 2^-32`) and **`<= 2^75`** (`< 2^-48` non-volume budget) under the AES-256 multi-user key bound at `p = 2^128`. |
| **Maximum Single Message Size** | `64`-bit `CHN` (`2^64` chunks) | **64 ZiB** (`W1-B12`), **1.00 YiB** (`W1-B16`), **16.0 YiB** (`W1-B20`). |
| **Encryption-Volume Budget `Q` (`<= 2^-32`)** | `Adv_IV + Adv_block` | **514 EiB** (`W1-B12`), **136 ZiB** (`W1-B16`), **32.0 YiB** (`W1-B20`). |
| **Encryption-Volume Budget `Q` (`<= 2^-48`)** | `Adv_IV + Adv_block` | **8.03 PiB** (`W1-B12`), **2.12 EiB** (`W1-B16`), **512 EiB** (`W1-B20`). |
| **Context Commitment (`ra-CMT`)** | `256`-bit `MCV` + `512`-bit `ADH` | **`2^128` work** (full 128-bit collision resistance). |

*(Note: For `W1-B12` and `W1-B16`, the `uint64` single-message counter ceiling (`64 ZiB` and `1.00 YiB`) exceeds the entire global `2^-32` encryption-volume budget (`514 EiB` and `136 ZiB`); only `W1-B20` (`16.0 YiB <= 32.0 YiB`) can reach its `uint64` counter limit within the `2^-32` budget.)*

---

## 9. Security and Implementation Considerations

### 9.1 Constant-Time Verification and Key Zeroization

Implementations MUST compare `hdr_MCV` and `exp_MCV` in constant time (`CRYPTO_memcmp`, `subtle::ConstantTimeEq`, `hmac.Equal`, `CryptographicOperations.FixedTimeEquals`). On `MCV` mismatch, `StartDec` MUST zeroize `DKM` before returning an error. All `DKM`, `CEK`, plaintext staging buffers, and `AES256_GCM_Context` structures MUST be zeroized on epoch eviction, decryption error, or session close.

In garbage-collected runtimes (including Go, Java, .NET, and Python), managed heaps, immutable byte/string representations, and opaque provider key schedules cannot guarantee physical memory zeroization; applications with strict post-compromise memory-hygiene requirements SHOULD use native FIPS modules or HSMs with non-extractable key handles.

### 9.2 No Unauthenticated Plaintext Release

During decryption, implementations MUST buffer the full chunk ciphertext and verify its 16-byte AES-GCM authentication tag BEFORE releasing any plaintext bytes of that chunk to the caller or downstream sink. If `AES-256-GCM.Decrypt` fails on chunk `i`, any plaintext output buffer populated speculatively during decryption MUST be wiped before returning an error. Callers performing streaming decryption MUST understand that previously emitted chunks (`0 .. i-1`) were individually authentic under `(UK, AD, RMS)`, whereas chunk `i` (or truncation) failed authentication; applications requiring all-or-nothing message atomicity MUST buffer or stage decrypted output until `LCF = 0x01` succeeds at EOF.

### 9.3 Non-Uniform Root Key Pre-Processing

`UK` MUST be a 32-byte uniform symmetric key. Implementations MUST NOT pass low-entropy passphrases or raw classical Diffie-Hellman secrets directly as `UK`:

* **Classical Diffie-Hellman / ECDH shared secrets:** MUST first be extracted into a uniform 32-byte `UK` using NIST SP 800-56C Rev. 2 (one-step or two-step extraction with HMAC-SHA-512, such as `HKDF-Extract`).
* **ML-KEM-1024 (FIPS 203) shared secrets:** Already output a 32-byte uniform shared secret; extraction via NIST SP 800-56C Rev. 2 with HMAC-SHA-512 is RECOMMENDED when binding additional protocol transcript context.
* **Passwords / Passphrases:** MUST first be stretched into a 32-byte `UK` using NIST SP 800-132 (PBKDF2-HMAC-SHA-512 with a random salt and appropriate iteration count) or, in non-FIPS environments, Argon2id.

### 9.4 Limitation: No Position Commitment (`ra-CMT-p`) and Rollback Protection

Like FLOE-GCM and C2SP Cobblestone-256, WINTER v1 provides full positionless context commitment (`ra-CMT`) via `MCV`, guaranteeing that a ciphertext cannot decrypt under 2 distinct `(profile, UK, AD)` tuples for a fixed header. However, because AES-256-GCM is not key-committing, WINTER v1 does NOT provide position commitment (`ra-CMT-p`): a malicious encryptor who knows `UK` can craft a single wire chunk `IV || CTX || TAG` that validly decrypts under 2 different chunk numbers `CHN_1 != CHN_2` within the same message (by solving a linear system in `GF(2^128)` for the 2 derived keys `CEK_1`, `CEK_2` or 2 AADs). Applications whose threat model assumes malicious encryptors trying to create polyglot chunks across positions MUST either authenticate chunk hashes externally or use a committing per-chunk AEAD construction.

Similarly, whole-object rollback or substitution (replacing a current ciphertext with an older valid ciphertext encrypted under the same `(profile, UK, AD)`) is outside stateless AEAD protection. For mutable objects, applications SHOULD include an object identifier and monotonically increasing version or generation number in `AD` (using canonical encoding per Section 7.2) and verify that metadata against an authoritative store.

### 9.5 FIPS 140-3 Module Boundaries, HSM Compatibility, and HKDF Design Rationale

Because `StartEnc` and `StartDec` derive the 64-byte (`HashLen`) PRK `DKM` via `HKDF-Extract` (`CKM_HKDF_DERIVE`) and then derive public `MCV` (`CKM_HKDF_DATA`, `info = "WM"`) and secret `CEK` (`CKM_HKDF_DERIVE`, `info = "WE" || EpochID`) via separate domain-separated `HKDF-Expand` calls, WINTER v1 cleanly satisfies software FIPS 140-3 modules, Java 25+ `javax.crypto.KDF`, and strict PKCS#11 v3.0+ HSM boundaries with non-extractable key handles (`CKA_EXTRACTABLE = FALSE`) and zero Critical Security Parameter (CSP) leakage.

**Design Rationale (Why WINTER v1 Rejects Single-Call `key || commitment` Slicing):** Some streaming AEAD designs (such as C2SP `chunked-encryption` / Cobblestone) derive both secret key material and public commitment bytes from a single `HKDF-Expand` call and slice the raw output buffer. WINTER v1 intentionally separates `DKM` (`HKDF-Extract`), `MCV` (`HKDF-Expand` with `"WM"`), and `CEK` (`HKDF-Expand` with `"WE" || EpochID`) for 3 reasons:
1. **Hardware & CSP Boundary Isolation:** PKCS#11 v3.0+ HSMs (`CKM_HKDF_DERIVE` vs. `CKM_HKDF_DATA`) and Java 25+ `javax.crypto.KDF` (`deriveKey` vs. `deriveData`) enforce a strict separation between opaque, non-extractable key handles and exportable public data. Slicing a secret key and a public `MCV` from one output byte array is impossible on an HSM without exporting secret key material to host RAM.
2. **Strict RFC 5869 §2.3 Conformance:** Passing a 32-byte `UK` directly as `prk` into `HKDF-Expand` with `SHA-512` (`HashLen = 64` bytes) violates RFC 5869 §2.3 (`|PRK| >= HashLen`) and is rejected at runtime by strict providers including Java 25 `SunJCE`. Extracting into a 64-byte `DKM` first guarantees universal compliance.
3. **Zero Extra HMAC Cost at 256-Bit Security:** Expanding `DKM[64] || MCV[32]` (`96` bytes `> 64` B `HashLen`) or Cobblestone-256's `key[32] || base_nonce[12] || commitment[32]` (`76` bytes) already requires 2 HMAC-SHA-512 iterations. WINTER v1's `HKDF-Extract` + `HKDF-Expand` uses the exact same 2 HMAC-SHA-512 calls in `StartEnc`, while keeping every inner message strictly inside 1 SHA-512 compression block and binding `MCV` directly to `DKM`.

### 9.6 Cloud VM Snapshot, Clone, and Fork Safety

Under FIPS 140-3 IG C.H Scenario 2, random-IV and random-salt uniqueness assumes the module's SP 800-90A Rev. 1 DRBG never repeats internal state across virtual machine snapshot rollbacks, live-cloned containers, or `fork()` calls. Cloud deployments across ALL profiles MUST ensure their OS and FIPS cryptographic module support fork/snapshot DRBG reseeding (e.g., `VMGENID` and `MADV_WIPEONFORK`). Selecting `W1-B20` (`r = 0`) eliminates intra-message random-IV collisions across distinct chunks (`CHN_1 != CHN_2`) of an already-started message, but does NOT protect against rollbacks taken before `StartEnc` (which would repeat `RMS`, `DKM`, `CEK`, and `IV` across 2 messages) or mid-chunk (re-encrypting the same `CHN`).

### 9.7 Thread Safety and Random-Access Epoch Caching

The stateless `EncChunk` and `DecChunk` routines share only the read-only 64-byte `DKM` and require zero synchronization across parallel worker threads. For non-sequential random-access workloads exhibiting spatial locality (such as database range scans or Parquet row-group reads under `W1-B12` or `W1-B16`), applications SHOULD maintain a small per-thread or lock-sharded LRU cache (e.g., 4 to 16 entries) mapping `EpochID -> AES256_GCM_Context` (or raw `CEK` / HSM handle `hCEK` per Section 4.2) to preserve hardware throughput while avoiding cross-thread lock contention.

### 9.8 Error Reporting and Oracle Prevention

Implementations SHOULD return a single opaque decryption failure code across authentication and structural errors in network-exposed or untrusted-input services to avoid introducing decryption-failure oracle side channels. Detailed diagnostic error reasons (such as header `MCV` mismatch vs. truncation vs. chunk `i` GCM failure) MAY be logged internally for operational debugging, provided they are not exposed to untrusted remote callers.

### 9.9 Zero-Copy Buffer Layout Guidance

WINTER v1's `IV[12] || CTX[len] || TAG[16]` chunk layout is engineered for zero-copy single-buffer I/O across both appended-tag APIs (Go, Java, Python `encrypt_into`) and detached-tag APIs (C#, C++, Rust):

* Allocate a single reusable chunk buffer of `CL + 28` bytes (`buf`).
* Slice `buf[0 .. 12]` for `IV`, `buf[12 .. 12 + len]` for `PTX`/`CTX` (in-place where supported; note Go's `dst = buf[12:12]` requirement and `Seal` overlap note in Section 4.2, and note that some PKCS#11 HSMs forbid aliased `pPlaintext == pCiphertext` buffers in `C_EncryptMessage`), and `buf[12 + len .. 28 + len]` for `TAG`.
* Keep the 9-byte `chunk_ad` (`encode_le64(CHN) || LCF`) on the stack (`stackalloc byte[9]`, `[u8; 9]`, `uint8_t ad[9]`) with zero heap allocation per chunk.

---

## 10. Test Vector Specification Framework

### 10.1 Deterministic DRBG Test Harness

Because WINTER v1 uses a FIPS Approved DRBG for `RMS` (32 bytes) and per-chunk AES-GCM `IV`s (12 bytes), cross-language interoperability testing requires a deterministic test harness that injects fixed byte sequences in place of live DRBG output. The harness MUST ONLY be enabled in test builds and MUST NEVER be exposed in production APIs.

For deterministic vector generation in this specification (ensuring every `(CEK, IV)` pair is unique across all test vectors):

* **Root Key (`UK`, 32 bytes):**
  `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
* **Deterministic Salt (`RMS`, 32 bytes):**
  `a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`
* **Deterministic Chunk IV for `(tv_id, CHN)` (12 bytes):**
  `SHA-512("WINTER-V1-TEST-IV:" || ASCII(tv_id) || ":" || encode_le64(CHN))[0..11]`
  (where `tv_id` is the ASCII test vector ID, e.g., `"TV-01"`, `"TV-04"`, `"TV-20c"`).
* **Deterministic Plaintext Pattern (`len` bytes):**
  Byte at offset `j` equals `(j * 131 + 17) mod 256`.
* **Non-Empty Global Associated Data (`AD_1`):**
  ASCII `"winter-v1-test-associated-data"` (30 bytes).

### 10.2 Mandatory Interoperability Test Suite Matrix

Every conforming implementation MUST pass all 22 positive and negative test cases below. To keep the test suite strictly on the single `SHA-512` primitive, large ciphertext vectors (`TV-04` through `TV-08`) are verified via their full 64-byte `SHA-512` digests.

| ID | Category | Profile | Plaintext Length / Mutation | `AD` | Expected Behavior / Assertion |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TV-01` | Empty message | `W1-B12` | `0` B | `""` | Ciphertext length = `92` B (`64` hdr + `28` empty `LCF=1` chunk); matches Section 10.3 hex. |
| `TV-02` | Short message | `W1-B16` | `37` B | `""` | Ciphertext length = `129` B (`1` chunk, `LCF=1`); exercises compile-time `EMPTY_SHA512`. |
| `TV-03` | Non-empty `AD` | `W1-B16` | `37` B | `AD_1` | Different `MCV`, `DKM`, and ciphertext from `TV-02` under identical `UK` and `RMS`. |
| `TV-04` | `CL - 1` boundary | `W1-B12` | `4,095` B | `AD_1` | Single chunk (`LCF=1`, wire len `4,123` B); total ciphertext `4,187` B. |
| `TV-05` | Exact `CL` boundary | `W1-B12` | `4,096` B | `AD_1` | Two chunks: `CHN=0` (`LCF=0`, `4,124` B) + mandatory empty `CHN=1` (`LCF=1`, `28` B); total `4,216` B. |
| `TV-06` | `CL + 1` boundary | `W1-B12` | `4,097` B | `AD_1` | Two chunks: `CHN=0` (`LCF=0`, `4,124` B) + `CHN=1` (`LCF=1`, `29` B); total `4,217` B. |
| `TV-07` | Epoch boundary (`r=4`) | `W1-B16` | `17 * 65,536 + 5` B | `AD_1` | Crosses `EpochID = 0` (`CHN 0..15`) to `EpochID = 1` (`CHN 16..17`); verifies `CEK` rotation at `CHN = 16`. |
| `TV-08` | Zero-shift bulk (`r=0`) | `W1-B20`, `W1-B24` | `2 * 1,048,576 + 13` B (`W1-B20`); `37` B (`W1-B24`, `TV-08-B24`) | `AD_1` | Three distinct keys (`EpochID = 0, 1, 2`); verifies `r = 0` per-chunk rotation and `k > 20`. |
| `TV-09` | Random-access order | `W1-B16` | `17 * 65,536 + 5` B | `AD_1` | Decrypt chunks in reverse/shuffled order (`17, 0, 16, 15, 7`) via stateless `DecChunk`; byte-identical plaintext. |
| `TV-10` | Tamper: flipped `MCV` | `W1-B16` | Flip 1 bit in `Header[0]` | `AD_1` | `StartDec` MUST fail on `MCV` mismatch and zeroize `DKM`. |
| `TV-11` | Tamper: flipped `RMS` | `W1-B16` | Flip 1 bit in `Header[32]` | `AD_1` | `StartDec` MUST fail on `MCV` mismatch and zeroize `DKM`. |
| `TV-12` | Tamper: wrong `AD` / label | `W1-B16` | Decrypt `TV-03` with `AD=""` or `W1-B12` | N/A | `StartDec` MUST fail on `MCV` mismatch (context and profile commitment). |
| `TV-13` | Tamper: intra-epoch swap | `W1-B12` | Swap `CHN=0` and `CHN=1` of `3*CL` msg | `AD_1` | `DecChunk` MUST fail AES-GCM auth due to `chunk_ad` binding `CHN`. |
| `TV-14` | Tamper: truncated final | `W1-B12` | Drop empty `CHN=1` from `TV-05` (`4,188` B) | `AD_1` | Streaming and random-access validation MUST reject (`(L - 64) mod S == 0 < 28`). |
| `TV-15` | Tamper: trailing byte | `W1-B16` | Append `0x00` to `TV-02`; also mock non-monotonic reader | `""` | Fails AES-GCM auth on normal EOF streams (absorbed into final chunk) and fails trailing-byte framing on non-monotonic adapters. |
| `TV-16` | Tamper: non-canonical last | `W1-B12` | Decrypt full `S`-byte chunk with `LCF=1` | `AD_1` | `DecChunk` MUST reject (`|WireChunk| == S` is forbidden for `LCF=1`). |
| `TV-17` | Tamper: short ciphertext | `W1-B12` | Truncated inputs of `63`, `64`, and `91` B | `""` | Streaming and `validate_and_index` MUST reject all inputs `< 92` B. |
| `TV-18` | Tamper: chunk payload flip | `W1-B16` | Flip 1 bit in chunk `IV`, `CTX`, and `TAG` of `TV-03` | `AD_1` | `DecChunk` and streaming decryptor MUST fail AES-GCM auth on each mutation. |
| `TV-19` | Tamper: cross-epoch swap | `W1-B16` | Swap `CHN=0` (`EpochID=0`) and `CHN=16` (`EpochID=1`) in `TV-07` | `AD_1` | `DecChunk` MUST fail AES-GCM auth (verifies epoch key separation + `chunk_ad`). |
| `TV-20` | Boundary: `CHN == 2^64 - 1` | `W1-B12`, `W1-B20` | `CHN = 2^64 - 1` with `LCF=0` vs. `LCF=1` (`TV-20c`: `W1-B12`, `19` B; `TV-20d`: `W1-B20`, `r=0`, MSB `0xFF`) | `AD_1` | `EncChunk`/`DecChunk` MUST reject `LCF=0` and MUST accept `LCF=1`; `TV-20c` wire chunk (`47` B) matches Section 10.3 hex. |
| `TV-21` | Validation: inputs, labels & abort | Various | Wrong `UK` (`31`/`33` B); wrong `Header` (`63`/`65` B); invalid labels & non-int `k`; `EncChunk`/`DecChunk` length mismatches; `LCF` in `{0x02, 0xFF, bool}`; `validate_and_index` bounds (exact max valid, overflow & non-int); out-of-range `chunk_slice_bounds`; transient IV failure in `update` & `finalize`; non-blocking `None` read | `AD_1` | All invalid inputs MUST be rejected; `StreamEncryptor` MUST permanently close and reject retries after an encryption error. |
| `TV-22` | Edge: `AD` blocks & 1-B stream | `W1-B12` | `AD` lengths `111`, `112`, `128`, `129` B; 1-byte-at-a-time `update` & `stream_decrypt` | Various | Exercises SHA-512 block boundaries and short-read stream accumulation; byte-identical round-trip. |

### 10.3 Frozen Reference Test Vector Outputs

All values below are verified ground-truth outputs generated and cross-asserted by Appendix A (implementations extending the frozen set SHOULD also record deterministic hex/SHA-512 digests for `TV-08-B24`, `TV-20d`, and `TV-22` directly from Appendix A):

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

TV-20c (W1-B12, AD_1, CHN=2^64-1, LCF=1, 19 B, tv_id="TV-20c", 47 B):
  b0a557d76c98d9db19b7c4a7cff316e3ba369ef7a4c2e7a317095e07385032cb
  7c07c52231bf934850000cb0c7ca3c
```

---

## 11. Appendix A: Executable Python Reference and Test Vector Generator

> **NON-FIPS DISCLAIMER:** The Python script below is a **functional reference and test vector generator only**. Because it generates 12-byte IVs via `secrets.token_bytes(12)` outside a validated cryptographic module and passes them externally to `AESGCM.encrypt`, it is **NOT** a FIPS 140-3 IG C.H Scenario 2 compliant production implementation. Furthermore, clearing Python references (`self._dkm = b""`) does not physically zeroize immutable Python `bytes` objects or `AESGCM` key schedules in memory. Production FIPS deployments MUST use native module APIs and explicit memory zeroization as described in Sections 4.2 and 9.1.

Dependencies: Python 3.10+ and `cryptography` (`pip install cryptography`).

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
    def write(self, data: bytes, /) -> int: ...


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
    """RFC 5869 HKDF-Extract with HMAC-SHA-512 (returns 64-byte PRK)."""
    if len(salt) > 128:
        raise WinterError("Salt exceeds single SHA-512 HMAC key block")
    if len(ikm) != UK_LEN:
        raise WinterError("IKM (UK) must be exactly 32 bytes")
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def _hkdf_expand_sha512_32(prk: bytes, info: bytes) -> bytes:
    """Single-iteration RFC 5869 HKDF-Expand with HMAC-SHA-512 (64-byte PRK, L = 32 bytes)."""
    if len(prk) != DKM_LEN:
        raise WinterError("PRK (DKM) must be exactly 64 bytes (HashLen)")
    prf_input = info + b"\x01"
    if len(prf_input) > 111:
        raise WinterError("PRF input exceeds single SHA-512 inner block")
    return hmac.new(prk, prf_input, hashlib.sha512).digest()[:CEK_LEN]


def derive_epoch_key(dkm: bytes, chn: int, r: int) -> bytes:
    if len(dkm) != DKM_LEN:
        raise WinterError("DKM must be exactly 64 bytes")
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn <= MAX_UINT64):
        raise WinterError("CHN out of uint64 range")

    epoch_id = chn >> r
    info = b"WE" + struct.pack("<Q", epoch_id)  # 10 bytes (PRF input = 11 bytes)
    return _hkdf_expand_sha512_32(dkm, info)


def start_enc(
    profile: Profile,
    uk: bytes,
    ad: bytes = b"",
    *,
    _test_rms: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    if len(uk) != UK_LEN:
        raise WinterError("UK must be exactly 32 bytes")
    rms = secrets.token_bytes(RMS_LEN) if _test_rms is None else _test_rms
    if len(rms) != RMS_LEN:
        raise WinterError("RMS must be exactly 32 bytes")
    adh = _compute_adh(ad)

    salt = profile.label + rms + adh  # 102 bytes (<= 128 B HMAC key block)
    dkm = _hkdf_extract_sha512(salt, uk)            # 64 bytes (HashLen)
    mcv = _hkdf_expand_sha512_32(dkm, b"WM")        # 32 bytes
    header = mcv + rms
    return header, dkm


def start_dec(profile: Profile, uk: bytes, ad: bytes, header: bytes) -> bytes:
    if len(uk) != UK_LEN:
        raise WinterError("UK must be exactly 32 bytes")
    if len(header) != HEADER_LEN:
        raise WinterError("Invalid header length")
    hdr_mcv = header[:MCV_LEN]
    rms = header[MCV_LEN:]
    adh = _compute_adh(ad)

    salt = profile.label + rms + adh  # 102 bytes
    dkm = _hkdf_extract_sha512(salt, uk)            # 64 bytes
    exp_mcv = _hkdf_expand_sha512_32(dkm, b"WM")    # 32 bytes
    if not hmac.compare_digest(hdr_mcv, exp_mcv):
        raise WinterError("Header MCV verification failed")
    return dkm


def enc_chunk(
    profile: Profile,
    dkm: bytes,
    chn: int,
    lcf: int,
    ptx: bytes,
    *,
    _test_iv: Optional[bytes] = None,
) -> bytes:
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn <= MAX_UINT64):
        raise WinterError("CHN out of uint64 range")
    if not isinstance(lcf, int) or isinstance(lcf, bool):
        raise WinterError("LCF must be integer 0 or 1")
    if lcf == 0:
        if chn == MAX_UINT64:
            raise WinterError("CHN == 2^64 - 1 is reserved for the final chunk (LCF = 1)")
        if len(ptx) != profile.cl:
            raise WinterError("Non-last chunk plaintext must equal CL bytes")
    elif lcf == 1:
        if len(ptx) >= profile.cl:
            raise WinterError("Last chunk plaintext must be strictly less than CL bytes")
    else:
        raise WinterError("LCF must be 0 or 1")

    cek = derive_epoch_key(dkm, chn, profile.r)
    iv = secrets.token_bytes(IV_LEN) if _test_iv is None else _test_iv
    if len(iv) != IV_LEN:
        raise WinterError("IV must be exactly 12 bytes")
    chunk_ad = struct.pack("<QB", chn, lcf)
    ct_and_tag = AESGCM(cek).encrypt(iv, ptx, chunk_ad)
    return iv + ct_and_tag


def dec_chunk(
    profile: Profile,
    dkm: bytes,
    chn: int,
    lcf: int,
    wire_chunk: bytes,
) -> bytes:
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn <= MAX_UINT64):
        raise WinterError("CHN out of uint64 range")
    if not isinstance(lcf, int) or isinstance(lcf, bool):
        raise WinterError("LCF must be integer 0 or 1")
    stride = profile.stride
    if lcf == 0:
        if chn == MAX_UINT64:
            raise WinterError("CHN == 2^64 - 1 is reserved for the final chunk (LCF = 1)")
        if len(wire_chunk) != stride:
            raise WinterError("Non-last wire chunk must equal CL + 28 bytes")
    elif lcf == 1:
        if not (CHUNK_OVERHEAD <= len(wire_chunk) < stride):
            raise WinterError("Last wire chunk length out of canonical bounds")
    else:
        raise WinterError("LCF must be 0 or 1")

    iv = wire_chunk[:IV_LEN]
    ct_and_tag = wire_chunk[IV_LEN:]
    cek = derive_epoch_key(dkm, chn, profile.r)
    chunk_ad = struct.pack("<QB", chn, lcf)
    try:
        return AESGCM(cek).decrypt(iv, ct_and_tag, chunk_ad)
    except InvalidTag as exc:
        raise WinterError("Chunk AES-GCM authentication failed") from exc


def validate_and_index(profile: Profile, total_ciphertext_len: int) -> Tuple[int, int]:
    """
    Validate total ciphertext byte length and return (chunk_count, plaintext_len).
    """
    if not isinstance(total_ciphertext_len, int) or isinstance(total_ciphertext_len, bool):
        raise WinterError("Ciphertext length must be an integer")
    stride = profile.stride
    if total_ciphertext_len < HEADER_LEN + CHUNK_OVERHEAD:
        raise WinterError("Ciphertext shorter than minimum 92 bytes")
    body_len = total_ciphertext_len - HEADER_LEN
    if (body_len % stride) < CHUNK_OVERHEAD:
        raise WinterError("Invalid ciphertext framing (truncated or non-canonical last chunk)")
    full_chunks = body_len // stride
    if full_chunks > MAX_UINT64:
        raise WinterError("Chunk count exceeds 2^64 limit")
    chunk_count = full_chunks + 1
    plaintext_len = body_len - (CHUNK_OVERHEAD * chunk_count)
    return chunk_count, plaintext_len


def chunk_slice_bounds(profile: Profile, total_ciphertext_len: int, chn: int) -> Tuple[int, int, int]:
    """
    Return (byte_offset, byte_length, lcf) for chunk chn in O(1).
    """
    chunk_count, _ = validate_and_index(profile, total_ciphertext_len)
    if not isinstance(chn, int) or isinstance(chn, bool) or not (0 <= chn < chunk_count):
        raise WinterError("Chunk index out of range")
    stride = profile.stride
    offset = HEADER_LEN + chn * stride
    if chn < chunk_count - 1:
        return offset, stride, 0
    return offset, (total_ciphertext_len - HEADER_LEN) % stride, 1


class _EpochCache:
    def __init__(self, dkm: bytes, r: int) -> None:
        self._dkm = dkm
        self._r = r
        self._last_epoch: Optional[int] = None
        self._gcm: Optional[AESGCM] = None

    def get(self, chn: int) -> AESGCM:
        epoch_id = chn >> self._r
        if self._last_epoch != epoch_id or self._gcm is None:
            cek = derive_epoch_key(self._dkm, chn, self._r)
            self._gcm = AESGCM(cek)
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
        self._cache = _EpochCache(dkm, profile.r)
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
        mv = memoryview(data)
        pos = 0
        total = len(mv)
        out = bytearray()
        cl = self.profile.cl
        try:
            while pos < total:
                need = cl - len(self._buf)
                take = min(need, total - pos)
                self._buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._buf) == cl:
                    if self._chn == MAX_UINT64:
                        raise WinterError("Chunk counter overflow")
                    gcm = self._cache.get(self._chn)
                    iv = self._next_iv(self._chn)
                    chunk_ad = struct.pack("<QB", self._chn, 0)
                    out.extend(iv)
                    out.extend(gcm.encrypt(iv, bytes(self._buf), chunk_ad))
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
            gcm = self._cache.get(self._chn)
            iv = self._next_iv(self._chn)
            chunk_ad = struct.pack("<QB", self._chn, 1)
            return iv + gcm.encrypt(iv, ptx, chunk_ad)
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


def stream_decrypt(
    profile: Profile,
    uk: bytes,
    ad: bytes,
    in_stream: _Reader,
    out_stream: _Writer,
) -> None:
    header = _read_up_to(in_stream, HEADER_LEN)
    if len(header) != HEADER_LEN:
        raise WinterError("Truncated header")
    dkm = start_dec(profile, uk, ad, header)
    cache = _EpochCache(dkm, profile.r)
    stride = profile.stride
    chn = 0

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

            gcm = cache.get(chn)
            chunk_ad = struct.pack("<QB", chn, lcf)
            try:
                ptx = gcm.decrypt(chunk[:IV_LEN], chunk[IV_LEN:], chunk_ad)
            except InvalidTag as exc:
                raise WinterError("Chunk authentication failed") from exc

            out_stream.write(ptx)
            if lcf == 1:
                if _read_up_to(in_stream, 1):
                    raise WinterError("Unexpected trailing bytes after final chunk")
                break
            chn += 1
    finally:
        cache.clear()


# ---------------------------------------------------------------------------
# Deterministic Test Vector Suite (Section 10)
# ---------------------------------------------------------------------------

def _det_iv(tv_id: str, chn: int) -> bytes:
    prefix = f"WINTER-V1-TEST-IV:{tv_id}:".encode("ascii")
    return hashlib.sha512(prefix + struct.pack("<Q", chn)).digest()[:IV_LEN]


def _det_ptx(length: int) -> bytes:
    return bytes((j * 131 + 17) & 0xFF for j in range(length))


def _encrypt_bytes_det(
    tv_id: str, profile: Profile, uk: bytes, ad: bytes, rms: bytes, ptx: bytes
) -> bytes:
    enc = StreamEncryptor(
        profile, uk, ad, _test_rms=rms, _test_iv_fn=lambda chn: _det_iv(tv_id, chn)
    )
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
    """Stream returning at most 1 byte per read() to exercise short-read accumulation."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._pos >= len(self._data) or size == 0:
            return b""
        b = self._data[self._pos : self._pos + 1]
        self._pos += 1
        return b


class _NonMonotonicTrailingReader:
    """Mock reader that returns EOF after a valid ciphertext, then emits a trailing byte."""

    def __init__(self, valid_ct: bytes, trailing: bytes) -> None:
        self._parts = [valid_ct[:HEADER_LEN], valid_ct[HEADER_LEN:], b"", trailing, b""]
        self._idx = 0

    def read(self, size: int = -1) -> bytes:
        if self._idx >= len(self._parts):
            return b""
        part = self._parts[self._idx]
        self._idx += 1
        return part


class _NonBlockingNoneReader:
    """Mock reader returning None to simulate a non-blocking stream without data."""

    def read(self, size: int = -1) -> Optional[bytes]:
        return None


def run_test_suite() -> None:
    uk = bytes(range(32))
    rms = bytes(range(0xA0, 0xC0))
    ad1 = b"winter-v1-test-associated-data"

    p4k = Profile.from_label("W1-B12")
    p64k = Profile.from_label("W1-B16")
    p1m = Profile.from_label("W1-B20")
    p16m = Profile.from_label("W1-B24")

    # Intermediate values & independent RFC 5869 HKDF cross-validation (W1-B16, AD_1)
    adh1 = _compute_adh(ad1)
    hdr_ref, dkm_ref = start_enc(p64k, uk, ad1, _test_rms=rms)
    cek_ep0 = derive_epoch_key(dkm_ref, 0, p64k.r)
    cek_ep1 = derive_epoch_key(dkm_ref, 16, p64k.r)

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

    salt_ref = p64k.label + rms + adh1
    assert hdr_ref[:32] == HKDF(
        algorithm=hashes.SHA512(), length=32, salt=salt_ref, info=b"WM"
    ).derive(uk)
    assert cek_ep0 == HKDFExpand(
        algorithm=hashes.SHA512(), length=32, info=b"WE" + struct.pack("<Q", 0)
    ).derive(dkm_ref)
    assert cek_ep1 == HKDFExpand(
        algorithm=hashes.SHA512(), length=32, info=b"WE" + struct.pack("<Q", 1)
    ).derive(dkm_ref)

    # TV-01: Empty message
    ct01 = _encrypt_bytes_det("TV-01", p4k, uk, b"", rms, b"")
    assert len(ct01) == 92
    assert ct01.hex() == (
        "a247e0d7be2136f6b81c67a213e73f9283110192eb7753ab2ded0134b2e7b6c4"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "e03f232c5e1e26b827f96d41c3e9738307f931a58ace725956538d13"
    )
    assert _decrypt_bytes(p4k, uk, b"", ct01) == b""
    assert validate_and_index(p4k, len(ct01)) == (1, 0)

    # TV-02 & TV-03: Short message (empty AD vs non-empty AD)
    ptx37 = _det_ptx(37)
    ct02 = _encrypt_bytes_det("TV-02", p64k, uk, b"", rms, ptx37)
    ct03 = _encrypt_bytes_det("TV-03", p64k, uk, ad1, rms, ptx37)
    assert len(ct02) == 129 and len(ct03) == 129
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
    assert _decrypt_bytes(p64k, uk, b"", ct02) == ptx37
    assert _decrypt_bytes(p64k, uk, ad1, ct03) == ptx37

    # TV-04, TV-05, TV-06: CL - 1, exact CL, CL + 1 (unique IV per tv_id)
    exp_sha512 = {
        "TV-04": (
            "c0a19ff371f1726ad2f64eb24a96356ae2cb5066f09d2227d99391cf33ce0f36"
            "4780d04f15b62f5cbc8cfd89e8d64dfc594784849385fde18dbfd74916ac4599"
        ),
        "TV-05": (
            "b46d4d3400e7be1e35455c315bc39c0edf71a62ce792401d8fa1a61cf9d6e0f0"
            "203558195757e9e8700b226180a062960f2faabe64461a972e97943275225a72"
        ),
        "TV-06": (
            "819dd08e11a534841cb68f00ed6a1e4c107f335ebfb9c30fabef66e1d9a657c1"
            "457882b7d9454caec57d5037b9affdf347aca8c22d82795b667c22f3604fc323"
        ),
        "TV-07": (
            "4239233bde76f8b2e8b59e8625ab3f7dbe1452d5154299c913f829ab40098ad6"
            "03741a837631a3dcdefc0da30668d9c1121c989337075b1d67d0e1d4ac3b35c2"
        ),
        "TV-08": (
            "2e1b25890915c9b5173298d336c312a57294ca850d6a2b5ce90bd0e6b3b40d71"
            "567b1b88c44d64526de2ca725a5ed8f3abec34035e862cd7c73d20fbda80452c"
        ),
    }
    ct_by_id = {}
    for tv_id, length, exp_chunks in [("TV-04", 4095, 1), ("TV-05", 4096, 2), ("TV-06", 4097, 2)]:
        ptx = _det_ptx(length)
        ct = _encrypt_bytes_det(tv_id, p4k, uk, ad1, rms, ptx)
        ct_by_id[tv_id] = ct
        assert validate_and_index(p4k, len(ct)) == (exp_chunks, length)
        assert hashlib.sha512(ct).hexdigest() == exp_sha512[tv_id]
        assert _decrypt_bytes(p4k, uk, ad1, ct) == ptx

    # TV-07 & TV-09: Multi-epoch boundary (r = 4 -> epoch change at CHN = 16) + random access
    ptx07 = _det_ptx(17 * p64k.cl + 5)
    ct07 = _encrypt_bytes_det("TV-07", p64k, uk, ad1, rms, ptx07)
    assert validate_and_index(p64k, len(ct07)) == (18, len(ptx07))
    assert hashlib.sha512(ct07).hexdigest() == exp_sha512["TV-07"]
    assert _decrypt_bytes(p64k, uk, ad1, ct07) == ptx07
    dkm07 = start_dec(p64k, uk, ad1, ct07[:HEADER_LEN])
    for idx in [17, 0, 16, 15, 7]:
        off, ln, lcf = chunk_slice_bounds(p64k, len(ct07), idx)
        dec = dec_chunk(p64k, dkm07, idx, lcf, ct07[off : off + ln])
        exp = ptx07[idx * p64k.cl : (idx + 1) * p64k.cl]
        assert dec == exp

    # TV-08: Zero-shift bulk (W1-B20, r = 0) and k > 20 (W1-B24, r = 0)
    ptx08 = _det_ptx(2 * p1m.cl + 13)
    ct08 = _encrypt_bytes_det("TV-08", p1m, uk, ad1, rms, ptx08)
    assert validate_and_index(p1m, len(ct08)) == (3, len(ptx08))
    assert hashlib.sha512(ct08).hexdigest() == exp_sha512["TV-08"]
    assert _decrypt_bytes(p1m, uk, ad1, ct08) == ptx08
    assert p16m.r == 0 and p16m.cl == (1 << 24)
    ct08_b24 = _encrypt_bytes_det("TV-08-B24", p16m, uk, ad1, rms, ptx37)
    assert _decrypt_bytes(p16m, uk, ad1, ct08_b24) == ptx37

    # Negative tamper tests (TV-10 through TV-20)
    bad_mcv = bytearray(ct03); bad_mcv[0] ^= 0x01
    _expect_fail(lambda: _decrypt_bytes(p64k, uk, ad1, bytes(bad_mcv)), "TV-10 flipped MCV")

    bad_rms = bytearray(ct03); bad_rms[32] ^= 0x01
    _expect_fail(lambda: _decrypt_bytes(p64k, uk, ad1, bytes(bad_rms)), "TV-11 flipped RMS")

    _expect_fail(lambda: _decrypt_bytes(p64k, uk, b"", ct03), "TV-12a wrong AD")
    _expect_fail(lambda: _decrypt_bytes(p4k, uk, ad1, ct03), "TV-12b wrong profile label")

    ct_3c = _encrypt_bytes_det("TV-13", p4k, uk, ad1, rms, _det_ptx(3 * p4k.cl))
    s4k = p4k.stride
    swapped = ct_3c[:64] + ct_3c[64 + s4k : 64 + 2 * s4k] + ct_3c[64 : 64 + s4k] + ct_3c[64 + 2 * s4k :]
    _expect_fail(lambda: _decrypt_bytes(p4k, uk, ad1, swapped), "TV-13 intra-epoch swap")

    ct05 = ct_by_id["TV-05"]
    truncated = ct05[:-28]
    _expect_fail(lambda: validate_and_index(p4k, len(truncated)), "TV-14a random-access truncation")
    _expect_fail(lambda: _decrypt_bytes(p4k, uk, ad1, truncated), "TV-14b stream truncation")

    _expect_fail(lambda: _decrypt_bytes(p64k, uk, b"", ct02 + b"\x00"), "TV-15a trailing byte (InvalidTag)")
    _expect_fail(
        lambda: stream_decrypt(p64k, uk, b"", _NonMonotonicTrailingReader(ct02, b"\x00"), io.BytesIO()),
        "TV-15b trailing byte after EOF (framing guard)",
    )

    dkm05 = start_dec(p4k, uk, ad1, ct05[:64])
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 1, ct05[64 : 64 + s4k]), "TV-16 non-canonical full last chunk")

    for short_len in (63, 64, 91):
        _expect_fail(lambda n=short_len: validate_and_index(p4k, n), f"TV-17a short len {short_len}")
        _expect_fail(lambda n=short_len: _decrypt_bytes(p4k, uk, b"", ct01[:n]), f"TV-17b short stream {short_len}")

    for label, pos in [("IV", 64), ("CTX", 64 + 12), ("TAG", len(ct03) - 1)]:
        mutated = bytearray(ct03)
        mutated[pos] ^= 0x80
        _expect_fail(lambda b=bytes(mutated): _decrypt_bytes(p64k, uk, ad1, b), f"TV-18 flipped {label}")

    s64k = p64k.stride
    c0_off = 64
    c16_off = 64 + 16 * s64k
    cross_swapped = (
        ct07[:c0_off]
        + ct07[c16_off : c16_off + s64k]
        + ct07[c0_off + s64k : c16_off]
        + ct07[c0_off : c0_off + s64k]
        + ct07[c16_off + s64k :]
    )
    _expect_fail(lambda: _decrypt_bytes(p64k, uk, ad1, cross_swapped), "TV-19 cross-epoch swap")

    # TV-20: CHN == 2^64 - 1 boundary (LCF=0 rejected, LCF=1 accepted; W1-B12 & W1-B20)
    _expect_fail(
        lambda: enc_chunk(p4k, dkm05, MAX_UINT64, 0, _det_ptx(p4k.cl), _test_iv=_det_iv("TV-20a", MAX_UINT64)),
        "TV-20a EncChunk CHN=2^64-1 with LCF=0",
    )
    _expect_fail(
        lambda: dec_chunk(p4k, dkm05, MAX_UINT64, 0, ct05[64 : 64 + s4k]),
        "TV-20b DecChunk CHN=2^64-1 with LCF=0",
    )
    last_ptx = _det_ptx(19)
    last_wire = enc_chunk(p4k, dkm05, MAX_UINT64, 1, last_ptx, _test_iv=_det_iv("TV-20c", MAX_UINT64))
    assert last_wire.hex() == (
        "b0a557d76c98d9db19b7c4a7cff316e3ba369ef7a4c2e7a317095e07385032cb"
        "7c07c52231bf934850000cb0c7ca3c"
    )
    assert dec_chunk(p4k, dkm05, MAX_UINT64, 1, last_wire) == last_ptx
    _, dkm_b20 = start_enc(p1m, uk, ad1, _test_rms=rms)
    last_wire_b20 = enc_chunk(p1m, dkm_b20, MAX_UINT64, 1, last_ptx, _test_iv=_det_iv("TV-20d", MAX_UINT64))
    assert dec_chunk(p1m, dkm_b20, MAX_UINT64, 1, last_wire_b20) == last_ptx

    # TV-21: Wrong UK/Header, invalid labels/k, invalid LCF, length mismatches, bounds, and abort-on-error
    bad_uk = bytes([uk[0] ^ 0xFF]) + uk[1:]
    _expect_fail(lambda: _decrypt_bytes(p64k, bad_uk, ad1, ct03), "TV-21a wrong UK")
    for bad_len_uk in (uk[:31], uk + b"\x00"):
        _expect_fail(lambda k=bad_len_uk: start_enc(p64k, k, ad1), f"TV-21a2 StartEnc UK len {len(bad_len_uk)}")
        _expect_fail(lambda k=bad_len_uk: start_dec(p64k, k, ad1, ct03[:64]), f"TV-21a3 StartDec UK len {len(bad_len_uk)}")
    for bad_hdr in (ct03[:63], ct03[:65]):
        _expect_fail(lambda h=bad_hdr: start_dec(p64k, uk, ad1, h), f"TV-21a4 StartDec Header len {len(bad_hdr)}")
    for bad_label in ("W1-B11", "W1-B25", "w1-b16", "W1-B١٢", "W1-B１２", "W1-B1"):
        _expect_fail(lambda lbl=bad_label: Profile.from_label(lbl), f"TV-21b bad label {bad_label!r}")
    _expect_fail(lambda: Profile.from_label(123), "TV-21b1 non-str label")  # type: ignore[arg-type]
    _expect_fail(lambda: Profile.from_k(12.5), "TV-21b2 non-int k")  # type: ignore[arg-type]
    for bad_lcf in (0x02, 0xFF, True, False):
        _expect_fail(lambda lcf=bad_lcf: enc_chunk(p4k, dkm05, 0, lcf, b"x"), f"TV-21c EncChunk bad LCF {bad_lcf!r}")
        _expect_fail(lambda lcf=bad_lcf: dec_chunk(p4k, dkm05, 0, lcf, ct05[64 : 64 + s4k]), f"TV-21d DecChunk bad LCF {bad_lcf!r}")
    _expect_fail(lambda: enc_chunk(p4k, dkm05, 0, 0, _det_ptx(p4k.cl - 1)), "TV-21e1 EncChunk LCF=0 len CL-1")
    _expect_fail(lambda: enc_chunk(p4k, dkm05, 0, 0, _det_ptx(p4k.cl + 1)), "TV-21e2 EncChunk LCF=0 len CL+1")
    _expect_fail(lambda: enc_chunk(p4k, dkm05, 0, 1, _det_ptx(p4k.cl)), "TV-21e3 EncChunk LCF=1 len CL")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 0, ct05[64 : 64 + s4k - 1]), "TV-21e4 DecChunk LCF=0 len S-1")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 0, ct05[64 : 64 + s4k] + b"\x00"), "TV-21f1 DecChunk LCF=0 len S+1")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 1, b"\x00" * 27), "TV-21f2 DecChunk LCF=1 len 27")
    _expect_fail(lambda: dec_chunk(p4k, dkm05, 0, 1, b"\x00" * (s4k + 1)), "TV-21f3 DecChunk LCF=1 len S+1")
    _expect_fail(lambda: validate_and_index(p4k, 92.5), "TV-21f3b validate_and_index non-int")  # type: ignore[arg-type]
    _expect_fail(lambda: validate_and_index(p4k, 64 + s4k + 27), "TV-21f4 validate_and_index body_len % S == 27")
    max_valid_len = 64 + MAX_UINT64 * s4k + (s4k - 1)
    assert validate_and_index(p4k, max_valid_len) == (1 << 64, (1 << 64) * p4k.cl - 1)
    _expect_fail(lambda: validate_and_index(p4k, 64 + (1 << 64) * s4k + 28), "TV-21f5 validate_and_index full_chunks == 2^64")
    _expect_fail(lambda: chunk_slice_bounds(p4k, len(ct05), -1), "TV-21f6 chunk_slice_bounds chn == -1")
    _expect_fail(lambda: chunk_slice_bounds(p4k, len(ct05), 2), "TV-21f7 chunk_slice_bounds chn == chunk_count")
    _expect_fail(lambda: chunk_slice_bounds(p4k, len(ct05), True), "TV-21f8 chunk_slice_bounds chn == True")
    _expect_fail(lambda: _read_up_to(_NonBlockingNoneReader(), 16), "TV-21f9 non-blocking None read")

    def _failing_iv(_chn: int) -> bytes:
        raise RuntimeError("Simulated DRBG failure")

    enc_fail = StreamEncryptor(p4k, uk, ad1, _test_rms=rms, _test_iv_fn=_failing_iv)
    try:
        enc_fail.update(_det_ptx(p4k.cl))
        raise AssertionError("Expected RuntimeError from simulated DRBG failure")
    except RuntimeError:
        pass
    _expect_fail(lambda: enc_fail.update(b"retry"), "TV-21g retry update after abort")
    _expect_fail(lambda: enc_fail.finalize(), "TV-21h finalize after abort")

    enc_fail_fin = StreamEncryptor(p4k, uk, ad1, _test_rms=rms, _test_iv_fn=_failing_iv)
    try:
        enc_fail_fin.finalize()
        raise AssertionError("Expected RuntimeError from simulated DRBG failure in finalize")
    except RuntimeError:
        pass
    _expect_fail(lambda: enc_fail_fin.finalize(), "TV-21i retry finalize after abort")

    # TV-22: AD SHA-512 block boundaries (111, 112, 128, 129 B) & 1-byte-at-a-time streaming
    for ad_len in (111, 112, 128, 129):
        ad_edge = _det_ptx(ad_len)
        ptx_edge = _det_ptx(100)
        ct_edge = _encrypt_bytes_det(f"TV-22-AD{ad_len}", p4k, uk, ad_edge, rms, ptx_edge)
        assert _decrypt_bytes(p4k, uk, ad_edge, ct_edge) == ptx_edge

    ptx_1b = _det_ptx(p4k.cl + 17)
    enc_1b = StreamEncryptor(p4k, uk, ad1, _test_rms=rms, _test_iv_fn=lambda c: _det_iv("TV-22-1B", c))
    ct_1b = bytearray(enc_1b.header)
    for b in ptx_1b:
        ct_1b.extend(enc_1b.update(bytes([b])))
    ct_1b.extend(enc_1b.finalize())
    out_1b = io.BytesIO()
    stream_decrypt(p4k, uk, ad1, _OneByteStream(bytes(ct_1b)), out_1b)
    assert out_1b.getvalue() == ptx_1b

    print("All 22 WINTER v1 interoperability, frozen-vector, and tamper tests PASSED.")


if __name__ == "__main__":
    run_test_suite()
```
</details>
