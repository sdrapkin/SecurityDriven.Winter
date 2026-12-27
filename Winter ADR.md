# WINTER v1 Architecture Decision Records (ADRs)

This document records the key cryptographic, systems, and API design decisions behind **WINTER v1** (*Wearout-resistant Indistinguishable NIST-compliant Tamper-evident Encryption with Rekeying*). Each record documents the context, the chosen design, the underlying rationale, and the explicit trade-offs accepted.

## Index

### Cryptographic Primitives & KDF Architecture

* [ADR-01: RFC 5869 HKDF (HMAC-SHA-512) over NIST SP 800-108r1 Counter Mode](#adr-01-rfc-5869-hkdf-hmac-sha-512-over-nist-sp-800-108r1-counter-mode)
* [ADR-02: Separate `HKDF-Extract` and `HKDF-Expand` with a Full 64-Byte `DKM` PRK](#adr-02-separate-hkdf-extract-and-hkdf-expand-with-a-full-64-byte-dkm-prk)
* [ADR-03: Separate `HKDF-Expand` Calls for `MCV` and `CEK` (Rather Than Slicing One Output)](#adr-03-separate-hkdf-expand-calls-for-mcv-and-cek-rather-than-slicing-one-output)
* [ADR-04: `SHA-512` Everywhere and Single-Block KDF Geometry](#adr-04-sha-512-everywhere-and-single-block-kdf-geometry)
* [ADR-05: Pre-Hashing Global `AD` Once (`ADH`) into `salt` Instead of Retaining Raw `AD` in State](#adr-05-pre-hashing-global-ad-once-adh-into-salt-instead-of-retaining-raw-ad-in-state)

### Nonce Strategy, Rotation & Wearout Resistance

* [ADR-06: Module-Generated Random 12-Byte IVs on the Wire over Deterministic IVs](#adr-06-module-generated-random-12-byte-ivs-on-the-wire-over-deterministic-ivs)
* [ADR-07: The 1 MiB Chunk-Size Crossover and Epoch Amortization Target](#adr-07-the-1-mib-chunk-size-crossover-and-epoch-amortization-target)
* [ADR-08: Auto-Coupled Key Rotation (`r = max(0, 20 - k)`) over Fixed Segment Masks](#adr-08-auto-coupled-key-rotation-r--max0-20---k-over-fixed-segment-masks)
* [ADR-09: 32-Byte Random Message Salt (`RMS`) over Shorter Nonces](#adr-09-32-byte-random-message-salt-rms-over-shorter-nonces)

### Wire Format, Alignment & Random Access

* [ADR-10: Indistinguishable Uniform-Random Wire Framing (No Magic Bytes, Versions, or Sentinels)](#adr-10-indistinguishable-uniform-random-wire-framing-no-magic-bytes-versions-or-sentinels)
* [ADR-16: Header Field Ordering (`MCV || RMS` over `RMS || MCV`)](#adr-16-header-field-ordering-mcv--rms-over-rms--mcv)
* [ADR-11: Power-of-Two Plaintext Chunks (`CL = 2^k`) and Mandatory Empty Terminal Chunks](#adr-11-power-of-two-plaintext-chunks-cl--2k-and-mandatory-empty-terminal-chunks)
* [ADR-12: 64-Bit `CHN`, 100% Little-Endian Encoding, and 13 Bounded Profiles (3 Defaults)](#adr-12-64-bit-chn-100-little-endian-encoding-and-13-bounded-profiles-3-defaults)

### Security Boundaries & API Ergonomics

* [ADR-13: Positionless Context Commitment (`ra-CMT` via 32-Byte `MCV`) vs. Position Commitment (`ra-CMT-p`)](#adr-13-positionless-context-commitment-ra-cmt-via-32-byte-mcv-vs-position-commitment-ra-cmt-p)
* [ADR-17: 32-Byte `MCV` over 48-Byte or 64-Byte `MCV`](#adr-17-32-byte-mcv-over-48-byte-or-64-byte-mcv)
* [ADR-14: Strict Write-Once-Per-`CHN` and Permanent Abort-on-Error (No In-Place Rewrites or Retries)](#adr-14-strict-write-once-per-chn-and-permanent-abort-on-error-no-in-place-rewrites-or-retries)
* [ADR-15: Opaque Decryption Errors, Out-of-Band Profiles, and External Multi-Member Framing](#adr-15-opaque-decryption-errors-out-of-band-profiles-and-external-multi-member-framing)

---

## Cryptographic Primitives & KDF Architecture

### ADR-01: RFC 5869 HKDF (HMAC-SHA-512) over NIST SP 800-108r1 Counter Mode

* **Context:** Earlier WINTER drafts used NIST SP 800-108 Rev. 1 Counter Mode (KBKDF) with HMAC-SHA-512 to derive message and epoch keys. While SP 800-108r1 CTR is a standard NIST KBKDF, its wire-level encoding (counter width, counter location, label, `0x00` separator, context, and bit-length $L$ encoding) varies across libraries and is frequently missing or awkward in high-level FIPS APIs.
* **Decision:** Standardize on RFC 5869 `HKDF` (`HKDF-Extract` + `HKDF-Expand`) with `HMAC-SHA-512`.
* **Rationale:**
  1. **Universal native FIPS API coverage:** `HKDF` is exposed as a first-class primitive in OpenSSL 3 (`EVP_KDF-HKDF`), Go 1.24+ (`crypto/hkdf` under `GOFIPS140`), Rust (`aws-lc-rs`), Java 25+ (`javax.crypto.KDF`, JEP 510), Windows CNG (`BCRYPT_HKDF_ALGORITHM`), .NET (`HKDF`), and PKCS#11 v3.0+ HSMs (`CKM_HKDF_DERIVE` / `CKM_HKDF_DATA`).
  2. **Zero framing ambiguity:** RFC 5869 fixes the exact counter position and encoding (`info || 0x01` for single-block expansion), eliminating cross-language interoperability bugs caused by differing KBKDF parameter conventions.
  3. **Algorithmic equivalence:** Single-block `HKDF-Expand` ($n = 1$, $L = 32$ B) is bit-identical to SP 800-108r1-upd1 Feedback Mode (empty IV, 8-bit counter after `FixedInputData = info`, $L$ omitted).
* **Trade-offs / Consequences:** Because `UK` is placed in the `HKDF-Extract` message slot, the security reduction relies on the well-established multi-user dual-PRF property of `HMAC-SHA-512` rather than standard PRF security alone. In addition, deployments must verify that their target FIPS 140-3 module's Security Policy and CAVP certificates explicitly cover the invoked HKDF APIs (algorithmic equivalence to SP 800-108 Feedback Mode is not itself a CAVP certification path).

### ADR-02: Separate `HKDF-Extract` and `HKDF-Expand` with a Full 64-Byte `DKM` PRK

* **Context:** Some streaming AEADs skip `HKDF-Extract` and feed a 32-byte root key directly into `HKDF-Expand`. For example, C2SP FLOE feeds a 32-byte root key directly into `HKDF-Expand-SHA-384` where $\text{HashLen} = 48$ bytes.
* **Decision:** Split key derivation into two explicit stages: `HKDF-Extract(salt, UK)` produces a full 64-byte (`HashLen`) pseudorandom key (`DKM`), and all subsequent derivations call `HKDF-Expand(DKM, info, L = 32)`.
* **Rationale:**
  1. **Strict RFC 5869 §2.3 compliance:** RFC 5869 §2.3 mandates $|\text{PRK}| \ge \text{HashLen}$. Strict providers (such as Java 25 `SunJCE` `HKDFParameterSpec.expandOnly` and strict PKCS#11 v3.0 HSMs) reject PRKs shorter than `HashLen`. Extracting into a full 64-byte `DKM` guarantees interoperability across every strict HKDF implementation.
  2. **Root-key isolation (`UK` compartmentalization):** `StartEnc` and `StartDec` can run inside an isolated key-management service or HSM holding `UK`, returning only the per-message `DKM` to distributed chunk workers. Compromise of `DKM` exposes only that single message, never `UK` or other messages.
  3. **Hardware cache-line alignment:** At 64 bytes, the entire immutable per-message session state (`DKM`) fits in exactly one CPU cache line.
* **Trade-offs / Consequences:** Adds one `HMAC-SHA-512` call during `StartEnc`/`StartDec` (negligible per message). HSM-resident non-extractable `DKM`/`CEK` derivation and delegated `DKM` export are distinct architectures: exporting `DKM` across remote module boundaries requires FIPS 140-3 IG `9.5.A` and `D.F/D.G` approved key transport (never plaintext), and `DKM` is a full read/write capability for that message (a compromised decrypt worker can forge any `CHN`, and parallel encryptors sharing `DKM` must enforce disjoint `CHN` ranges and at most one `LCF = 0x01` chunk). In addition, passing `UK` through `HKDF-Extract` does **not** relax the requirement that `UK` be a uniform, full-entropy 32-byte key: unlike one-shot key-agreement extraction over a longer shared secret, WINTER fixes `|UK| = 32` bytes and reuses `UK` across messages under adversary-influenced salts, relying on `HKDF-Extract` as a multi-user dual-PRF (ADR-01) and PRK widener rather than a randomness extractor for biased or low-entropy inputs. Non-uniform secrets (such as raw ECDH/KEM outputs or passphrases; see ADR-13) must be extracted or stretched into a uniform 32-byte `UK` before being passed to WINTER.

### ADR-03: Separate `HKDF-Expand` Calls for `MCV` and `CEK` (Rather Than Slicing One Output)

* **Context:** Because `HMAC-SHA-512` outputs 64 bytes, a design could derive a single 64-byte output and slice the first 32 bytes as the public commitment tag (`MCV`) and the remaining 32 bytes as a secret key (`CEK`).
* **Decision:** Derive `MCV` via `HKDF-Expand(DKM, "WM", 32)` and each epoch `CEK` via `HKDF-Expand(DKM, "WE" || encode_le64(EpochID), 32)` as completely separate `HKDF-Expand` calls.
* **Rationale:**
  1. **HSM and JCE security boundaries:** In PKCS#11 v3.0+ HSMs and Java `javax.crypto.KDF`, public data (`MCV`) must be derived as extractable data (`CKM_HKDF_DATA` / `deriveData`), whereas secret keys (`hCEK`) must be derived as non-extractable, sensitive AES key objects (`CKM_HKDF_DERIVE` with `CKA_SENSITIVE=TRUE, CKA_EXTRACTABLE=FALSE` / `deriveKey("AES", ...)`). Slicing a single output violates this boundary and forces key material into raw byte arrays.
  2. **Clean per-message cost and random-access decoupling:** Deriving `DKM` (`HKDF-Extract`) and `MCV` (`HKDF-Expand`) takes 2 HMAC calls in `StartEnc`, matching both FLOE's 2-HMAC `StartEnc` and a single-call 96-byte `DKM[64] || MCV[32]` slice ($\lceil 96 / 64 \rceil = 2$ HMAC calls). Compared to slicing a 64-byte `MCV || CEK(0)` output, separating `MCV` and `CEK` adds 1 negligible HMAC per message while avoiding coupling `MCV` to `EpochID = 0` (so random-access readers starting at `CHN > 0` never derive an unused epoch-0 key).
* **Trade-offs / Consequences:** Clean domain separation (`"WM"` vs. `"WE"`), native HSM object typing, and decoupled random-access startup at the cost of at most one extra HMAC per message.

### ADR-04: `SHA-512` Everywhere and Single-Block KDF Geometry

* **Context:** Many protocols mix hash functions across layers (e.g., SHA-256 for AD, SHA-384 for KDF, SHA-512 for signatures), increasing binary footprint, FIPS module validation surface, and audit complexity.
* **Decision:** Use `SHA-512` exclusively for every hash and HMAC operation in WINTER v1, and size every KDF input so it fits inside a single 128-byte SHA-512 compression block.
* **Rationale:**
  1. **Minimal primitive footprint:** Only 3 core NIST primitives (`SHA-512`, `HKDF-SHA-512`, `AES-256-GCM`) plus an Approved DRBG.
  2. **64-bit hardware performance:** On modern 64-bit CPUs (x86-64 and ARM64), `SHA-512` processes 128 bytes per compression (double `SHA-256`'s 64-byte block) and is typically ~1.5x faster than `SHA-256` on bulk data while also matching NSA CNSA 2.0 / post-quantum digest requirements.
  3. **Single-block KDF geometry:**
     * `DKM` extraction: HMAC key is `salt = W1-B<NN> (6 B) || RMS (32 B) || ADH (64 B)` = **102 bytes** ($\le 128$ B, so zero HMAC key pre-hashing); inner message is `UK` = **32 bytes** ($\le 111$ B, so 1 inner compression block).
     * `MCV` expansion: HMAC key is `DKM` (**64 B** $\le 128$ B); inner message is `"WM" || 0x01` = **3 bytes** (1 block).
     * `CEK` expansion: HMAC key is `DKM` (**64 B** $\le 128$ B); inner message is `"WE" || encode_le64(EpochID) || 0x01` = **11 bytes** (1 block).
* **Trade-offs / Consequences:** None on 64-bit server, cloud, or mobile platforms. On tiny 8-bit/32-bit embedded microcontrollers without 64-bit registers, `SHA-512` uses slightly more stack than `SHA-256`, which is acceptable because WINTER targets cloud-scale storage and streaming workloads.

### ADR-05: Pre-Hashing Global `AD` Once (`ADH`) into `salt` Instead of Retaining Raw `AD` in State

* **Context:** Global associated data (`AD`) can be empty, a short object ID, or a multi-kilobyte or megabyte JSON/Protobuf metadata blob. In C2SP FLOE, raw `aad` is stored in session state (`State = {MessageKey, iv, aad}`) and re-hashed inside `DERIVE_KEY` on every epoch derivation.
* **Decision:** Compress `AD` once during `StartEnc`/`StartDec` into a fixed 64-byte digest `ADH = SHA-512(AD)` (with a constant `EMPTY_SHA512` fast-path for empty `AD`), place `ADH` into the 102-byte `salt`, and discard raw `AD` from session state.
* **Rationale:**
  1. **Bounded O(1) session memory:** Session state is always exactly 64 bytes (`DKM`), regardless of whether `AD` is 0 bytes or 10 MiB.
  2. **Constant-time epoch derivation:** `DeriveEpochKey` always hashes exactly 11 bytes (`"WE" || EpochID || 0x01`), eliminating variable-length `AD` hashing overhead in uncached random-access workers.
  3. **Full collision margin:** `SHA-512` provides 256-bit classical collision resistance (and ~171-bit BHT quantum collision resistance), far exceeding the 128-bit `ra-CMT` target.
* **Trade-offs / Consequences:** Adds an explicit `Adv_SHA512^(coll)` term to the security bound (negligible at 256-bit classical security) and requires applications packing multiple fields into `AD` to use canonical encoding to avoid concatenation collisions.

---

## Nonce Strategy, Rotation & Wearout Resistance

### ADR-06: Module-Generated Random 12-Byte IVs on the Wire over Deterministic IVs

* **Context:** Earlier streaming AEADs (STREAM, Google Tink `SE1`) construct caller-supplied deterministic 96-bit AES-GCM IVs from `(Prefix || CHN || LCF)` to save 12 bytes per chunk, while C2SP Cobblestone uses internal deterministic XOR-counter nonces (FIPS 140-3 IG Section C.H Scenario 3, or Scenarios 4/5 where approved). However, IG Section C.H restricts AES-GCM IV construction, and generic black-box FIPS modules (OpenSSL 3 FIPS provider, Go `GOFIPS140`, Rust `aws-lc-rs`, PKCS#11 v3.0 HSMs) broadly expose module-internal Approved DRBG IV generation (Scenario 2) rather than arbitrary caller-supplied nonces or internal XOR-counter primitives. (C2SP FLOE adopts the exact same 12-byte random-IV-on-the-wire approach for this reason.)
* **Decision:** Generate a fresh 96-bit random `IV` internally inside the FIPS cryptographic module via an SP 800-90A Rev. 1 Approved DRBG for every chunk, prepend it verbatim to each wire chunk (`IV || CTX || TAG`), and bind chunk position and finality via AES-GCM's 9-byte AAD (`encode_le64(CHN) || LCF`).
* **Rationale:**
  1. **Native FIPS 140-3 IG Section C.H Scenario 2 compliance:** Works out of the box with `EVP_EncryptInit_ex2(..., iv=NULL)`, Go `cipher.NewGCMWithRandomNonce`, Rust `aws-lc-rs` `RandomizedNonceKey`, and PKCS#11 v3.0 `CKG_GENERATE_RANDOM` (caller-supplied IV stacks such as Windows CNG/`.NET` fall outside Scenario 2 and require a module-approved IV arrangement).
  2. **Stateless parallel encryption:** Distributed workers can encrypt arbitrary chunks concurrently without coordinating a shared monotonic IV counter.
  3. **Negligible per-key IV collision risk:** Under WINTER's write-once-per-`CHN` invariant and 1 MiB epoch target, each `CEK` encrypts at most $2^8 = 256$ chunks (over $16{,}000{,}000\times$ below SP 800-38D's $2^{32}$ per-key invocation limit).
* **Trade-offs / Consequences:** Adds 12 bytes of wire overhead per chunk (0.29% at 4 KiB, 0.018% at 64 KiB, 0.0011% at 1 MiB) and requires fresh DRBG instantiation entropy on cold restarts plus reseeding across VM snapshots, clones, and `fork()` (duplicated DRBG state repeats `RMS` and chunk `IV`s - breaking even single-use $r = 0$ profiles - leaking plaintext XORs and GHASH key $H$).

### ADR-07: The 1 MiB Chunk-Size Crossover and Epoch Amortization Target

* **Context:** When using AES-256-GCM with 96-bit random IVs, a key epoch of $B$ bytes split into $m = 2^r \ge 1$ chunks of plaintext length $CL = B / m$ bytes faces two competing wearout bounds: AES-GCM's 128-bit block birthday bound (`Adv_block`) and the 96-bit random IV collision bound (`Adv_IV`).
* **Decision:** Target a **1 MiB** ($2^{20}$ B) epoch for all chunk sizes $CL \le 1\text{ MiB}$, and use single-use keys ($m = 1$, $r = 0$) for all chunk sizes $CL \ge 1\text{ MiB}$.
* **Mathematical Derivation:**
  1. **Splitting a fixed epoch into more chunks strictly hurts security:**
     Across a global encryption volume of $Q$ bytes ($E = Q / B$ epochs), each epoch encrypts $B / 16$ plaintext AES blocks (plus $m + 1$ overhead blocks for $J_0$ and $H$) and draws $m$ random 96-bit IVs. The combined per-byte wearout advantage is:

     $$
     \frac{\text{Adv}_{\text{block}} + \text{Adv}_{\text{IV}}}{Q} \approx \frac{B}{2^{137}} + \frac{m(m - 1)}{B \cdot 2^{97}}
     $$

     *(where $2^{137} = 16^2 \cdot 2^{129}$ converts 128-bit block counts to bytes).*
     At $m = 1$, `Adv_IV = 0` and per-byte wearout hits its theoretical floor $B / 2^{137}$. Splitting that same $B$ bytes into $m \ge 2$ chunks under the same key adds the quadratic IV collision penalty $m(m - 1) / (B \cdot 2^{97})$ (plus extra `J_0` blocks). Thus, chopping a large epoch into smaller chunks under the same key never reduces wearout; it strictly worsens it.

  2. **The 1 MiB chunk-size crossover ($m \ge 2$):**
     Substituting $B = m \cdot CL$ into $\sigma = B/16 + m + 1$ and dividing $\mathrm{Adv}_{\mathrm{block}} / Q$ by $\mathrm{Adv}_{\mathrm{IV}} / Q$ gives:
     $$
     \frac{\text{Adv}_{\text{block}}}{\text{Adv}_{\text{IV}}} = \frac{m}{m - 1} \left(\frac{CL}{1\text{ MiB}}\right)^2 \left(1 + O\left(\frac{16}{CL}\right)\right)
     $$
     For $m \gg 1$, $m/(m-1) \to 1$, so the ratio is asymptotically independent of epoch size $B$ with a leading-order crossover approaching **chunk size** $CL = 1\text{ MiB}$ (exact limit $2^{20} - 16\text{ B}$; among power-of-two chunks with $m \ge 2$, every $CL \le 512\text{ KiB}$ is IV-dominated and every $CL \ge 1\text{ MiB}$ is block-dominated). This directly motivates pinning single-use keys ($r = 0$) at $CL \ge 1\text{ MiB}$.

  3. **Why B > 1 MiB is strictly dominated when CL <= 1 MiB:**
     * **Below 1 MiB per key ($CL < 1\text{ MiB}$):** Because wearout alone always favors $m = 1$, choosing $B = 1\text{ MiB}$ for $k < 20$ is a uniform engineering amortization target. Per-chunk `HKDF-SHA-512` + AES-256 key expansion degrades small-chunk throughput (e.g., FLOE's OpenSSL benchmarks show 4 KiB throughput dropping from ~3,000 MB/s to ~800 MB/s at $r = 0$), whereas $B = 1\text{ MiB}$ amortizes key setup over 65,536 AES blocks ($16\times$–$256\times$ fewer setups). On `W1-B12`, unamortized per-chunk `DRBG(12)` calls may flatten throughput before $B = 1\text{ MiB}$, trading tighter $\le 2^{-48}$ headroom (8.03 PiB at 1 MiB vs. 136.5 PiB at 64 KiB, $m = 16$; see ADR-08) for one uniform rule across all $k \le 20$.
     * **Above 1 MiB per key (CL <= 1 MiB):** CPU throughput has already plateaued, so enlarging $B$ buys virtually zero speed while cutting global volume capacity $Q$ linearly ($1 / B$). Under strict budgets or small chunks, that loss is steep:

     | Profile (`CL`) | Epoch Size `B` | Chunks / Key (`m`) | Volume Budget `Q` (`<= 2^-32`) | Volume Budget `Q` (`<= 2^-48`) |
     | :--- | :--- | :---: | :--- | :--- |
     | `W1-B12` (4 KiB) | **1 MiB (WINTER)** | 256 | **514 EiB** | **8.03 PiB** |
     | `W1-B12` (4 KiB) | 16 MiB | 4,096 | 32.0 EiB | 512 TiB |
     | `W1-B12` (4 KiB) | 1 GiB | 262,144 | 512 PiB | 8.00 TiB |
     | `W1-B20` (1 MiB) | **1 MiB (WINTER)** | 1 | **32.0 YiB** | **512 EiB** |
     | `W1-B20` (1 MiB) | 2 MiB | 2 | 10.7 YiB *(3x drop)* | 171 EiB |

     * **When CL > 1 MiB (`W1-B21`..`W1-B24`):** A single chunk already sits past the CPU amortization knee, so WINTER pins $r = 0$ ($m = 1$, single-use keys). This eliminates `Adv_IV` completely and keeps $B = CL$ as small as possible, sustaining **2.00 to 16.0 YiB** at $\le 2^{-32}$ (and **32 to 256 EiB** at $\le 2^{-48}$).
* **Trade-offs / Consequences:** Choosing $B = 1\text{ MiB}$ for $k < 20$ trades small-chunk $\le 2^{-48}$ headroom for $16\times$–$256\times$ key-setup amortization and a single uniform rule; empirical sweeps across $B$ on target FIPS modules remain follow-on work, and high-latency remote network HSMs still benefit from delegated `DKM` or local PCIe HSMs (ADR-08).

### ADR-08: Auto-Coupled Key Rotation (`r = max(0, 20 - k)`) over Fixed Segment Masks

* **Context:** C2SP FLOE uses a fixed rotation mask `AEAD_ROTATION_MASK = 20` ($2^{20} = 1{,}048{,}576$ segments per key regardless of segment size). This forces operators to reason about two independent knobs (`r` and `CL`) and produces severe wearout cliffs: at 4 KiB segments, FLOE's global $\le 2^{-32}$ budget drops to ~0.125 EiB, while at 4 MiB segments a single AES-GCM key encrypts 4 TiB of data.
* **Decision:** Couple the epoch shift $r$ deterministically to the chunk-size exponent $k$ via $r = \max(0, 20 - k)$, removing `r` as a user-configurable parameter.
* **Rationale:**
  1. **Zero rotation misconfiguration:** Operators pick one profile (`W1-B12`, `W1-B16`, or `W1-B20`) based on I/O and RAM constraints and automatically get uniform 1 MiB epoch amortization.
  2. **Orders-of-magnitude higher wearout headroom:** Compared to FLOE's fixed $r = 20$, WINTER achieves ~**4,112x** more global volume at 4 KiB (`514 EiB` vs. `0.125 EiB`), ~**70,000x** more at 64 KiB (`136 ZiB` vs. `1.99 EiB`), and **> 2,000,000x** more at 1 MiB (`32.0 YiB` vs. `16.0 EiB`).
* **Trade-offs / Consequences:** On a **remote network HSM** where each `C_DeriveKey` + `C_MessageEncryptInit` round-trip costs milliseconds, rotating every 1 MiB can bottleneck throughput compared to FLOE's once-per-64-GiB-to-1-TiB rotation. Deployments using remote network HSMs for bulk data should either run `StartEnc`/`StartDec` on the HSM and pass `DKM` into a local FIPS software module, or use a local PCIe HSM.
* **Alternative considered (`r = min(4, max(0, 20 - k))`, capping $m \le 16$):**
  Capping small-chunk reuse at 16 chunks/key would leave `W1-B16`..`W1-B24`
  unchanged while lifting `W1-B12`..`W1-B15` global capacity by $2.07\times$ to
  $17\times$ (`W1-B12` rises from 514 EiB / 8.03 PiB to 8.53 ZiB / 137 PiB at
  $\le 2^{-32}$ / $\le 2^{-48}$) and still amortizing 93.75% of raw KDF work.
  WINTER v1 retains uniform 1 MiB epochs (`r = max(0, 20 - k)`) to keep
  black-box FIPS key-setup and GHASH table initialization amortized past 64 KiB,
  avoid up to $16\times$ more PKCS#11 HSM `C_DeriveKey`/`C_DestroyObject`
  lifecycles on `W1-B12`, preserve 1 MiB (256-page) extent locality under a
  1-slot epoch cache on 4 KiB page stores, and maintain one constant epoch rule
  (with `W1-B12` already clearing 514 EiB at $\le 2^{-32}$, while fleets
  targeting $\le 2^{-48}$ select `W1-B16` or `W1-B20`). Re-evaluating an
  $m \le 16$ cap after empirical FIPS module sweeps remains a clean candidate
  for a future v2 profile family.

### ADR-09: 32-Byte Random Message Salt (`RMS`) over Shorter Nonces

* **Context:** Conventional AEADs use 12- or 16-byte nonces, which hit birthday collisions at $2^{32}$ or $2^{48}$ messages (too small for multi-tenant cloud fleets).
* **Decision:** Use a 32-byte (256-bit) `RMS` sampled from a FIPS Approved DRBG in every header.
* **Rationale:**
  1. **Eliminates salt collisions as a fleet bottleneck:** The global `RMS` collision term is $q_{se}^2 / 2^{257}$, supporting $2^{96}$ global messages at $< 2^{-64}$ and $2^{112}$ at $< 2^{-32}$ in isolation (far beyond the AES-256 multi-user key ceiling of $2^{94}$ at $< 2^{-32}$).
  2. **Fits inside the 102-byte single-block `salt`:** `6 + 32 + 64 = 102` bytes $\le 128$ bytes, so doubling `RMS` from 16 to 32 bytes costs zero extra SHA-512 compression blocks.
* **Trade-offs / Consequences:** Adds 16 bytes to the one-time 64-byte message header compared to a 16-byte salt (negligible for cloud objects and streams).

---

## Wire Format, Alignment & Random Access

### ADR-10: Indistinguishable Uniform-Random Wire Framing (No Magic Bytes, Versions, or Sentinels)

* **Context:** Many formats embed cleartext headers and per-chunk markers (e.g., FLOE's 10-byte `PARAM_ENCODE` header and repeating 4-byte `0xFFFFFFFF` / `FinalSegmentLength` prefixes; Tink's cleartext header length prefix; `age`'s ASCII header). While convenient for self-description, cleartext markers make ciphertexts trivially fingerprintable and leak framing structure.
* **Decision:** Emit zero cleartext magic bytes, version fields, profile identifiers, or per-chunk length/sentinel words. The wire format is strictly `MCV[32] || RMS[32] || (IV[12] || CTX || TAG[16])+`.
* **Rationale:**
  1. **Ciphertext indistinguishability:** Every wire byte is computationally indistinguishable from uniform random given message length, preventing protocol fingerprinting and in-band framing leakage.
  2. **No wire negotiation:** The profile label is an out-of-band constant committed cryptographically inside `MCV`, eliminating downgrade or profile-confusion attacks.
  3. **Lower overhead:** Saves 10 bytes in the header (`64` B vs. `74` B) and 4 bytes per chunk (`28` B vs. `32` B) compared to FLOE, making WINTER smaller starting at **chunk 1** on every non-exact-multiple message (`92` B vs. `106` B) and starting at **5 chunks** even on exact-multiple messages where WINTER emits a 28-byte empty terminal chunk (`232` B vs. `234` B).
* **Trade-offs / Consequences:** Decryptors must know the profile out-of-band, and WINTER is not length-hiding (applications requiring length hiding must pad plaintext before encryption).

### ADR-16: Header Field Ordering (`MCV || RMS` over `RMS || MCV`)

* **Context:** Most streaming and envelope formats place random inputs before derived authenticators (`salt || tag`), matching both encryption order (sample `RMS`, then derive `DKM` and `MCV`) and decryption order (read `RMS` before deriving `DKM` to verify `MCV`). Under an ideal DRBG, `MCV || RMS` and `RMS || MCV` are equally indistinguishable from uniform random on the wire (ADR-10), making the field order look arbitrary at first glance.
* **Decision:** Place the 32-byte PRF output `MCV` ahead of the 32-byte random message salt `RMS`, fixing the 64-byte header layout as `MCV[32] || RMS[32]`.
* **Rationale:**
  1. **Uniform leading bytes for range-partitioned storage:** Placing the PRF output `MCV` ahead of `RMS` ensures leading header bytes are uniformly distributed whenever `(P, UK, AD, RMS)` is unique (e.g., when unique object identifiers are bound into `AD` or duplicate `MCV` keys are rejected).
  2. **Higher cost to target shard prefixes:** Unlike `RMS || MCV`—where a malicious encryptor holding `UK` can fix leading `RMS` bytes in $O(1)$ work while varying trailing bytes—`MCV || RMS` raises the expected classical work to force a target $b$-bit prefix in a `StartDec`-verified header across distinct `(P, UK, AD, RMS)` tuples to $\Theta(2^b)$ SHA-512 evaluations per object (raising range-partition targeting cost from $O(1)$ to $\Theta(S)$ for $S$ shards).
  3. **Negligible buffering cost:** Although `StartDec` must read bytes `32..63` (`RMS`) before verifying bytes `0..31` (`MCV`), the entire header is only 64 bytes—one CPU cache line and far smaller than any practical I/O read buffer.
* **Trade-offs / Consequences:** Reverses the usual input-before-output wire convention, requiring `StartEnc` to compute `MCV` before flushing byte 0 and `StartDec` to buffer all 64 header bytes before starting `HKDF-Extract` (negligible at 64 bytes). Callers using leading header bytes as storage keys must also remember that `MCV` serves strictly as a uniform context-derived identifier/prefix over `(profile, UK, RMS, AD)`, not a content-addressing hash of the ciphertext chunks.

### ADR-11: Power-of-Two Plaintext Chunks (`CL = 2^k`) and Mandatory Empty Terminal Chunks

* **Context:** FLOE defines fixed *ciphertext* segment lengths (`ENC_SEG_LEN`), which shrinks plaintext segments to non-power-of-two sizes (`ENC_SEG_LEN - 32`, e.g., 4,064 B or 65,504 B). In addition, without an explicit per-chunk length prefix, a streaming decryptor needs a way to distinguish a full non-last chunk from a full final chunk without reading ahead into the next chunk.
* **Decision:** Define `CL = 2^k` bytes as the exact **plaintext** length of every non-last chunk, restrict the terminal chunk (`LCF = 0x01`) to strictly fewer than `CL` plaintext bytes ($0 \le |\text{PTX}| < CL$), and require a trailing 28-byte empty final chunk whenever $|M| \bmod CL = 0$ (including $|M| = 0$).
* **Rationale:**
  1. **Exact page alignment:** Plaintext chunks align 1:1 with 4 KiB OS/disk pages, B-tree nodes, and 64 KiB / 1 MiB storage blocks.
  2. **Zero-lookahead streaming decryption:** Reading up to stride $S = CL + 28$ bytes immediately tells the decryptor whether the chunk is non-last (`bytes_read == S`, `LCF = 0x00`) or terminal (`28 <= bytes_read < S`, `LCF = 0x01`) with zero buffering of a second chunk.
  3. **O(1) random-access arithmetic:** Total ciphertext length $L$ uniquely determines chunk count $N = \lfloor (L - 64) / S \rfloor + 1$, exact plaintext length $|M| = (L - 64) - 28N$, and every chunk's byte offset $64 + i \cdot S$ in constant time.
  4. **Zero-cost belt-and-suspenders `LCF`:** Although canonical framing already determines finality from chunk length ($|C| = S$ vs. $|C| < S$), binding the explicit 1-byte `LCF` into `chunk_ad = encode_le64(CHN) || LCF` adds cryptographic defense-in-depth at zero cost - the 9-byte AAD still fits inside one 16-byte GHASH block ($9 \le 16$ B; zero wire or crypto overhead), keeps stateless `DecChunk` self-contained, and forces AES-GCM to reject truncated streams even if a buggy wrapper treats a full $S$-byte chunk at EOF as final.
* **Trade-offs / Consequences:** Messages whose plaintext length is an exact multiple of `CL` incur one extra 28-byte empty terminal chunk (0.68% on a 4 KiB message, 0.0027% on a 1 MiB message).

### ADR-12: 64-Bit `CHN`, 100% Little-Endian Encoding, and 13 Bounded Profiles (3 Defaults)

* **Context:** 32-bit chunk counters (as in Tink and AWS Encryption SDK) cap small-chunk messages at 16 TiB (4 KiB chunks) or 256 TiB (64 KiB chunks). Big-endian integer encoding adds unnecessary byte-swapping on little-endian CPUs, and unbounded chunk-size parameters invite footguns (tiny chunks with huge overhead or giant chunks that defeat bounded-memory streaming).
* **Decision:** Use unsigned 64-bit `CHN` (`0..2^64 - 1`), 100% little-endian encoding (`encode_le64`), and exactly 13 named profiles (`W1-B12`..`W1-B24`, matching `^W1-B(1[2-9]|2[0-4])$`) with 3 recommended defaults (`W1-B12`, `W1-B16`, `W1-B20`).
* **Rationale:**
  1. **Future-proof structural ceiling:** $2^{64}$ chunks removes chunk-counter exhaustion permanently (structural limits of 64 ZiB at 4 KiB, 1 YiB at 64 KiB, and 16 YiB at 1 MiB).
  2. **Native CPU endianness:** x86-64 and ARM64 are little-endian; using `encode_le64` everywhere keeps integer serialization uniform and zero-cost.
  3. **Safe profile guardrails:** Bounding $k \in [12, 24]$ prevents sub-4 KiB overhead blowups and $> 16\text{ MiB}$ RAM blowups while giving deployments 3 clear defaults.
* **Trade-offs / Consequences:** Implementations in fixed-width languages must use checked 128-bit arithmetic for random-access byte offsets (`64 + i * S`) to avoid 64-bit overflow on extreme theoretical sizes.
* **Why all 13 profiles remain valid (rather than only the 3 defaults or capping at `W1-B20`):**
  Restricting v1 to `{W1-B12, W1-B16, W1-B20}` - or capping at `W1-B20` - would
  bound maximum streaming buffers at 1 MiB and tighten the worst-case
  multi-profile GHASH forgery bound by $16\times$ (4 bits, vs. `W1-B24`).
  WINTER v1 keeps all 13 profiles normative because the parametric rule adds
  virtually zero library complexity (a single $k \in [12, 24]$ range check),
  enables 1:1 page alignment for real storage engines between the defaults
  (e.g., 8 KiB PostgreSQL pages on `W1-B13`, 16 KiB InnoDB pages on `W1-B14`,
  128 KiB ZFS records on `W1-B17`, and coarse 2-16 MiB object stripes), and
  cleanly separates *library conformance* (support all 13 for interop) from
  *application policy* (pin a single expected profile - typically `W1-B12`,
  `W1-B16`, or `W1-B20` - rather than accepting untrusted caller choices).

---

## Security Boundaries & API Ergonomics

### ADR-13: Positionless Context Commitment (`ra-CMT` via 32-Byte `MCV`) vs. Position Commitment (`ra-CMT-p`)

* **Context:** AES-GCM is not key-committing. In `raAE` schemes, positionless context commitment (`ra-CMT`) ensures a fixed header `Hdr = MCV || RMS` cannot open under two distinct `(P, UK, AD)` contexts (implying whole-message `CMT-4` over `(P, UK, AD, M)`), while position commitment (`ra-CMT-p`) additionally prevents a malicious encryptor who knows `UK` from crafting a single chunk that decrypts validly at two distinct chunk positions `CHN_1 != CHN_2`.
* **Decision:** Provide 128-bit positionless context commitment (`ra-CMT`) via the 32-byte header tag `MCV`, and explicitly document `ra-CMT-p` as a non-goal.
* **Rationale:**
  1. **Decouples commitment from AES-GCM:** `MCV = HKDF-Expand(DKM, "WM", 32)` binds `(P, UK, AD)` to `Hdr` with 128-bit classical collision resistance at zero per-chunk wire cost. Within a single epoch ($r > 0$), fixed 9-byte `chunk_ad` already makes position equivocation impossible unless $H = E_{\text{CEK}}(0^{128}) = 0^{128}$ ($2^{128}$ work), so equivocation is strictly cross-epoch (including any distinct pair at $r = 0$).
  2. **Avoids per-chunk commitment bloat and buffer copies:** Preventing cross-epoch `ra-CMT-p` atop black-box AES-GCM requires embedding cleartext `(CHN, LCF)` per chunk, adding a 16-to-32-byte tag or `0^256` plaintext prefix per chunk (which also forces buffer copies under one-shot AEAD APIs), or replacing AES-GCM with a committing non-FIPS AEAD.
* **Trade-offs / Consequences:** Applications whose threat model includes a malicious encryptor attempting cross-epoch chunk-position equivocation must authenticate chunk hashes externally. Also, because `MCV` is a header-only verifier, password-derived `UK`s must use strong stretching (SP 800-132 PBKDF2-HMAC-SHA-512 or Argon2id) to resist offline dictionary attacks against `MCV`.

### ADR-17: 32-Byte `MCV` over 48-Byte or 64-Byte `MCV`

* **Context:** Because `HKDF-Expand(DKM, "WM", L)` with `HMAC-SHA-512` already computes a full 64-byte digest in a single iteration ($n = 1$) before truncating to 32 bytes via `Left_256`, retaining 48 bytes or 64 bytes for `MCV` would cost zero additional SHA-512 compressions. In the abstract, memory-unbounded BHT quantum collision model, 32-byte `MCV` provides ~85-bit collision security (NIST Category 2), whereas 48-byte `MCV` reaches ~128-bit BHT collision security (NIST Category 4 / SHA-384 bar) and 64-byte `MCV` reaches ~171-bit BHT collision security.
* **Decision:** Keep `MCV` at **32 bytes** (256 bits) for WINTER v1. If a future profile or v2 ever requires $> 32$-byte `MCV` for strict defense / CNSA 2.0 procurement, choose **48 bytes** rather than 64 bytes.
* **Rationale:**
  1. **64-byte cache-line header and small-object wire efficiency:** With 32-byte `MCV`, the header `MCV[32] || RMS[32]` is a clean 64-byte power of two (one CPU cache line) with a 92-byte empty/small-object floor - beating FLOE's 106-byte overhead starting at chunk 1. Widening `MCV` to 48 bytes produces a non-power-of-two 80-byte header, raises tiny-object overhead by 17% (92 B to 108 B), and pushes exact-multiple wire break-even against FLOE out from chunk 5 to chunk 9.
  2. **Unanimous ecosystem alignment:** Every contemporary peer - C2SP FLOE, C2SP Cobblestone, DNDK-GCM, AWS Encryption SDK v2, and current IETF CFRG committing-AEAD drafts - uses a 32-byte commitment tag.
  3. **Threat-model coherence:** Finding a second valid `(P, UK, AD)` opening for a *fixed, honest* header is a second-preimage search requiring $2^{128}$ Grover work even at 32 bytes, and online `StartDec` forgery resistance ($q_{\text{sd}} / 2^{256}$) is already negligible. The ~85-bit BHT bound applies only to an offline malicious encryptor with $2^{85}$ units of coherent qRAM - yet WINTER explicitly leaves cross-epoch `ra-CMT-p` out of scope (ADR-13), where a malicious encryptor holding `UK` can already equivocate chunks in $O(1)$ classical time.
  4. **Why 48 bytes is strictly preferable to 64 bytes if $> 32$ bytes is ever needed:** 48 bytes (384 bits) already achieves ~128-bit memory-unbounded BHT collision resistance, matching AES-256's 128-bit Grover key-search margin and NSA CNSA 2.0's minimum 384-bit digest requirement. Extending further to 64 bytes buys ~171-bit BHT collision headroom that cannot be cashed in while AES-256 keys remain at 128-bit Grover security, while bloating every header to 96 bytes for no practical security gain.
* **Trade-offs / Consequences:** Strict defense or national-security auditors who mechanically prohibit any 256-bit collision-resistant digest under CNSA 2.0 checklists may note the 32-byte `MCV` truncation; commercial cloud storage and database adopters gain a 64-byte cache-line header, 1-chunk wire advantage over FLOE, and full alignment with the 32-byte commitment ecosystem.

### ADR-14: Strict Write-Once-Per-`CHN` and Permanent Abort-on-Error (No In-Place Rewrites or Retries)

* **Context:** Because WINTER uses random 96-bit IVs, one might consider allowing in-place chunk rewrites under the same `DKM` or retrying `EncChunk` after a transient error.
* **Decision:** Enforce a strict write-once-per-`CHN` invariant on `EncChunk` (no in-place overwrites and no re-encryption retries under the same `(DKM, CHN)`) and require `StreamEncryptor` to permanently abort and zeroize state on any error.
* **Rationale:**
  1. **Prevents silent per-page rollback:** If a mutable store overwrites slot `CHN = i` in place under the same `DKM`, every historical ciphertext ever written to slot `i` remains cryptographically valid at slot `i`, enabling silent single-page rollback attacks. Copy-on-write or a fresh `StartEnc` avoids this.
  2. **Preserves the quantitative security bounds:** Allowing $w$ rewrites per position causes both `Adv_IV` and `Adv_block` to grow quadratically ($w^2$), breaks `W1-B20`'s `Adv_IV = 0` guarantee as soon as $w \ge 2$, and risks SP 800-38D's $2^{32}$ per-key invocation limit on hot pages.
  3. **Eliminates ambiguous failure retries:** On network HSMs or degraded DRBGs, callers cannot reliably know whether a failed encryption call completed before timing out. Retrying downstream transport/storage delivery of an already-encrypted wire chunk is safe; re-encrypting is not.
* **Trade-offs / Consequences:** Mutable block stores using `W1-B12` must use copy-on-write or fresh `StartEnc` sessions rather than in-place overwrites, and a mid-stream DRBG/HSM error requires restarting the stream with a new `StartEnc`.

### ADR-15: Opaque Decryption Errors, Out-of-Band Profiles, and External Multi-Member Framing

* **Context:** C2SP FLOE embeds a 10-byte `PARAM_ENCODE` header and 4-byte `FinalSegmentLength` to support granular diagnostic errors (`FLOE_err`) and self-delimiting concatenated streams without waiting for EOF.
* **Decision:** Recommend returning a single opaque decryption error to untrusted callers, keep profile selection out-of-band, and rely on EOF (or an outer transport/container frame) to delimit concatenated WINTER members.
* **Rationale:**
  1. **Eliminates error-oracle surface:** Returning a single opaque error prevents accidental side-channel leaks in implementations that might otherwise expose subtle timing or validation distinctions.
  2. **Preserves uniform-random wire framing:** Avoiding in-band length prefixes and parameter headers keeps the wire format indistinguishable from random bytes (ADR-10) and keeps the parser minimal.
* **Trade-offs / Consequences:** Operators debugging malformed ciphertexts rely on internal telemetry/logging rather than wire-level error codes; deployments rotating `UK` should store an out-of-band `key_id` (optionally bound into `AD`) and, where multi-key trial decryption against `MCV` is unavoidable, bound candidate keys without exposing timing or error distinctions; multi-member stream adapters must frame member boundaries externally.