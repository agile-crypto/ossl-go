# Full rule catalogue

Evidence paths are relative to the Citius workspace root; `ossl-go/` means the clone at main `279f497`. Review-only rules are not silently promoted to lint coverage.
The tree is clean at main. There are no design notes or local test edits in it.

## Layering and contracts

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| OSSL-1 | Confine C/unsafe to ossl and keep the adapter independent of core, server, generated protocol and policy. Public values are Go types. | `ossl-go/README.md:6`; `ossl-go/go.mod:1`; `citius-server/internal/provider/openssl/provider.go:25` | review |
| OSSL-5 | Mirror public signatures in !cgo; maintain compatible shared declarations and stub semantics. | `ossl-go/ossl/nocgo.go:10`; `ossl-go/Makefile:46` | CI (nocgo, api-parity); test |
| OSSL-6 | Use OpenSSL 3.5+, Go 1.25.7+, libcrypto pkg-config and matching runtime rpath; CheckVersion belongs at initialization. | `ossl-go/go.mod:3`; `ossl-go/README.md:14`; `ossl-go/Makefile:26`; `ossl-go/ossl/ossl.go:53`; `citius-server/internal/provider/openssl/provider.go:58` | CI (preflight); review |
| OSSL-13 | Algorithm/provider/property names are open named strings, not closed enums. Extend curated resolution tests with new constants. | `ossl-go/ossl/names.go:15`; `ossl-go/ossl/names_test.go:7`; `ossl-go/ossl/names_test.go:143` | test; review |
| OSSL-16 | Keep capability checks combination-specific and context-specific. Use VerifyCapability for deep validation, not a per-request loop. | `ossl-go/ossl/capability.go:17`; `ossl-go/ossl/capability.go:75`; `citius-server/internal/provider/openssl/capability.go:130` | test; review |
| R1.10 | Never stage graphify-out or generated protocol outputs as handwritten changes; ossl-go has no proto-generation step. | `citius-plans/GOLDEN_RULES.md:25`; `ossl-go/Makefile:3` | review |

## Ownership and concurrency

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| OSSL-2 | Pair owned C allocation/reference with explicit Close/Unload/matching C free. Borrowed DigestSignInit contexts must not be freed; do not add finalizers. | `ossl-go/ossl/doc.go:8`; `ossl-go/ossl/sign.go:137`; `ossl-go/ossl/pkey.go:87`; `ossl-go/ossl/pkey_pem.go:60` | review; test (partial) |
| OSSL-3 | C must not retain unpinned Go memory. Params referents live in C; borrowed buffers last through the synchronous call. | `ossl-go/ossl/params.go:35`; `ossl-go/ossl/mac.go:62`; `ossl-go/ossl/digest.go:91` | CI (cgocheck2); review |
| OSSL-7 | Configure Context before sharing; do not mutate provider/property state per request. Close child work before provider/context. Never use a Context after Close. | `ossl-go/ossl/libctx.go:64`; `ossl-go/ossl/libctx.go:95`; `ossl-go/ossl/libctx.go:108` | review; test (partial) |
| OSSL-14 | Share only documented concurrency-safe handles. AEAD/Cipher/KeyWrap use fresh per-call contexts and serialize Close; streaming accumulators and SecureBuffer do not. | `ossl-go/ossl/doc.go:17`; `ossl-go/ossl/cipher.go:35`; `ossl-go/ossl/cipher_sym.go:70`; `ossl-go/ossl/signer.go:33`; `ossl-go/ossl/secure.go:111` | test (partial); review |
| OSSL-17 | Streaming handles own an explicit EVP_PKEY reference; release it on Close independently of the source Key. | `ossl-go/ossl/signer.go:63`; `ossl-go/ossl/signer.go:93`; `ossl-go/ossl/signer.go:272` | test; review |
| OSSL-18 | Argon2's shared thread budget may be raised under the mutex, never reduced after a call. | `ossl-go/ossl/kdf.go:225`; `ossl-go/ossl/kdf.go:279` | test; review |

## Errors and validation

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| OSSL-4 | Clear stale OpenSSL errors, check return values and drain the entire queue on interpreted failures. Review affinity of multi-call queue access. | `ossl-go/ossl/errors.go:19`; `ossl-go/ossl/errors.go:24`; `ossl-go/ossl/errors.go:45`; `ossl-go/ossl/errors_test.go:16` | test (partial); review |
| R2.3 | Inspect sentinels with errors.Is and OpenSSL Error with errors.As/Reason, not message matching for control flow. | `citius-plans/GOLDEN_RULES.md:33`; `ossl-go/ossl/errors_common.go:35`; `ossl-go/ossl/errors_test.go:76` | test; review |
| OSSL-9 | Use SealErr for fallible work; Sum callers check Err; XOF callers specify output length through SumXOF. | `ossl-go/ossl/cipher.go:211`; `ossl-go/ossl/digest.go:104`; `ossl-go/ossl/mac.go:317` | test; review |
| OSSL-12 | Validate lengths/cost/options/algorithm combinations before allocation/C calls; reject meaningful unsupported input. Existing generic option gaps are findings, not examples. | `ossl-go/ossl/cipher.go:152`; `ossl-go/ossl/sign.go:282`; `ossl-go/ossl/kdf.go:145`; `ossl-go/ossl/asym.go:519` | test (partial); review |
| OSSL-19 | Message signing and raw-digest signing are distinct paths; do not feed a precomputed digest to Sign or hash it twice. | `ossl-go/ossl/sign_digest.go:73`; `ossl-go/ossl/sign_digest_test.go:17` | test; review |
| OSSL-20 | Verification rejection is not success or a library fault; keep ErrVerification and never return unauthenticated plaintext. | `ossl-go/ossl/sign.go:483`; `ossl-go/ossl/cipher.go:436`; `citius-server/internal/provider/openssl/sign.go:74` | test; review |
| R2.8 | Do not add normal-control-flow panics. The retained cipher.AEAD Seal interface intentionally panics; provider callers use SealErr. Allocation/invariant panics are reported deviations. | `citius-plans/GOLDEN_RULES.md:38`; `ossl-go/ossl/cipher.go:194`; `ossl-go/ossl/params.go:68` | review |

## Security

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| OSSL-8 | FIPS activation requires correct configuration before loading, then self-test and fips restriction. Never infer certification from a name or active flag. | `ossl-go/ossl/fips.go:88`; `ossl-go/ossl/fips.go:104`; `citius-server/internal/provider/openssl/capability.go:191` | test (optional); review |
| OSSL-10 | Cleanse owned retained key/KEK copies on Close and new secret intermediates before release; Zero cannot scrub other Go copies. | `ossl-go/ossl/ossl.go:67`; `ossl-go/ossl/mac.go:280`; `ossl-go/ossl/cipher.go:480`; `citius-server/docs/CGO_WRAPPER_PLAN.md:100` | test (partial); review |
| OSSL-11 | Compare MACs with EqualMAC; avoid new secret-dependent branches and do not claim blanket constant-time behavior. | `ossl-go/ossl/mac.go:323`; `ossl-go/ossl/cipher_sym.go:401`; `ossl-go/ossl/kdf.go:189` | review |
| OSSL-15 | Authenticate after KEM decapsulation and bind raw shared secrets to a KDF/protocol context before use. | `ossl-go/ossl/asym.go:347`; `ossl-go/ossl/asym.go:392`; `ossl-go/ossl/asym.go:566` | test; review |
| OSSL-21 | Keep nonces unique per key; GMAC needs a unique IV and Poly1305 keys are one-time. | `ossl-go/ossl/cipher.go:207`; `ossl-go/ossl/mac.go:99`; `ossl-go/ossl/mac.go:105` | review |
| OSSL-22 | SecureBuffer requires a successfully initialized secure heap; its Bytes result aliases C memory and must not outlive Close or be appended. | `ossl-go/ossl/secure.go:37`; `ossl-go/ossl/secure.go:124`; `ossl-go/ossl/secure.go:148` | test; review |
| R5.5 | Do not log keys, PINs or credentials; store errors may contain the whole input URI, so prevent/redact secret-bearing URIs. | `citius-plans/GOLDEN_RULES.md:70`; `ossl-go/ossl/store.go:89`; `ossl-go/ossl/store.go:151` | review |

## Tests, style and commits

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R4.6 | Pair crypto changes with independent vectors or interop. | `citius-plans/GOLDEN_RULES.md:59`; `ossl-go/ossl/digest_test.go:12`; `ossl-go/ossl/sign_digest_test.go:17` | test; review |
| R4.5 | Never weaken an existing assertion to hide an environmental or baseline failure. | `citius-plans/GOLDEN_RULES.md:58`; `ossl-go/ossl/capability_test.go:382` | review |
| OSSL-23 | Run normal, race, cgocheck2, nocgo and API-parity paths; report optional skips and failures separately. Race cannot measure uninstrumented native memory. | `ossl-go/Makefile:68`; `ossl-go/Makefile:71`; `ossl-go/scripts/ci.sh:113`; `ossl-go/.github/workflows/ci.yml:61` | CI; review |
| OSSL-24 | Run one api-parity gate per host at a time; it writes fixed /tmp/ossl-api-*.txt files. Do read-only checks in a disposable copy. | `ossl-go/Makefile:55`; `ossl-go/Makefile:58` | review |
| R6.1 | Explain why; no plan/ticket IDs or phase/next-commit narration in new code comments. No binding hook enforces this. | `citius-plans/GOLDEN_RULES.md:76` | review |
| R6.5 | Document exports, use snake_case filenames/lowercase aliases and gofmt; no revive/goimports linter is configured here. | `citius-plans/GOLDEN_RULES.md:80`; `ossl-go/Makefile:80`; `ossl-go/ossl/names.go:24` | CI (fmt-check); review |
| R6.6 | Scope changes, run the gate, stage explicit files; do not bypass verification, amend or push without authorization. Record an existing blocked gate honestly. | `citius-plans/GOLDEN_RULES.md:81`; `ossl-go/Makefile:86` | CI; review |

R2.1's core domain-error type and R6.2's request-context conventions belong to the server/core layers, not this synchronous libcrypto API.
Importing core merely to imitate those service conventions would violate the verified adapter boundary.