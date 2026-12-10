# Full rule catalogue

Evidence paths are relative to the Citius workspace root; `ossl-go/` means a checkout of the default branch. Review-only rules are not silently promoted to lint coverage.

## Layering and contracts

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| OSSL-1 | Confine C/unsafe to ossl and keep the adapter independent of core, server, generated protocol and policy. Public values are Go types. | `ossl-go/README.md` (§ ossl-go); `ossl-go/go.mod`; `citius-server/internal/provider/openssl/provider.go` | review |
| OSSL-5 | Mirror public signatures in !cgo; maintain compatible shared declarations and stub semantics. | `ossl-go/ossl/nocgo.go`; `ossl-go/Makefile` (target `api-parity`) | CI (nocgo, api-parity); test |
| OSSL-6 | Use the OpenSSL floor in README § Requirements and the Go floor in go.mod, libcrypto pkg-config and matching runtime rpath; CheckVersion belongs at initialization. | `ossl-go/go.mod`; `ossl-go/README.md` (§ Requirements); `ossl-go/Makefile`; `ossl-go/ossl/ossl.go` (`CheckVersion`); `citius-server/internal/provider/openssl/provider.go` (`New`) | CI (preflight); review |
| OSSL-13 | Algorithm/provider/property names are open named strings, not closed enums. Extend curated resolution tests with new constants. | `ossl-go/ossl/names.go`; `ossl-go/ossl/names_test.go` (`TestEveryDigestConstantResolves`, `TestEveryKeyAlgorithmConstantResolves`) | test; review |
| OSSL-16 | Keep capability checks combination-specific and context-specific. Use VerifyCapability for deep validation, not a per-request loop. | `ossl-go/ossl/capability.go`; `citius-server/internal/provider/openssl/capability.go` | test; review |
| R1.10 | Never stage graphify-out or generated protocol outputs as handwritten changes; ossl-go has no proto-generation step. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/Makefile` | review |

## Ownership and concurrency

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| OSSL-2 | Pair owned C allocation/reference with explicit Close/Unload/matching C free. Borrowed DigestSignInit contexts must not be freed; do not add finalizers. | `ossl-go/ossl/doc.go`; `ossl-go/ossl/sign.go`; `ossl-go/ossl/pkey.go` (`Context.GenerateKey`); `ossl-go/ossl/pkey_pem.go` (`Key.encode`) | review; test (partial) |
| OSSL-3 | C must not retain unpinned Go memory. Params referents live in C; borrowed buffers last through the synchronous call. | `ossl-go/ossl/params.go`; `ossl-go/ossl/mac.go` (`Context.newMAC`); `ossl-go/ossl/digest.go` (`Hash.Write`) | CI (cgocheck2); review |
| OSSL-7 | Configure Context before sharing; do not mutate provider/property state per request. Close child work before provider/context. Never use a Context after Close. | `ossl-go/ossl/libctx.go` (`Context.Close`) | review; test (partial) |
| OSSL-14 | Share only documented concurrency-safe handles. AEAD/Cipher/KeyWrap use fresh per-call contexts and serialize Close; streaming accumulators and SecureBuffer do not. | `ossl-go/ossl/doc.go`; `ossl-go/ossl/cipher.go`; `ossl-go/ossl/cipher_sym.go`; `ossl-go/ossl/signer.go`; `ossl-go/ossl/secure.go` | test (partial); review |
| OSSL-17 | Streaming handles own an explicit EVP_PKEY reference; release it on Close independently of the source Key. | `ossl-go/ossl/signer.go` (`streamInit`, `Signer.Close`) | test; review |
| OSSL-18 | Argon2's shared thread budget may be raised under the mutex, never reduced after a call. | `ossl-go/ossl/kdf.go` (`Context.Argon2`) | test; review |

## Errors and validation

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| OSSL-4 | Clear stale OpenSSL errors, check return values and drain the entire queue on interpreted failures. Review affinity of multi-call queue access. | `ossl-go/ossl/errors.go` (`newError`, `clearErrors`); `ossl-go/ossl/errors_test.go` (`TestNewErrorDrainsQueue`) | test (partial); review |
| R2.3 | Inspect sentinels with errors.Is and OpenSSL Error with errors.As/Reason, not message matching for control flow. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/ossl/errors_common.go` (`Error.Reason`); `ossl-go/ossl/errors_test.go` (`TestErrVerificationIs`) | test; review |
| OSSL-9 | Use SealErr for fallible work; Sum callers check Err; XOF callers specify output length through SumXOF. | `ossl-go/ossl/cipher.go` (`AEAD.SealErr`); `ossl-go/ossl/digest.go`; `ossl-go/ossl/mac.go` (`HMACSum`) | test; review |
| OSSL-12 | Validate lengths/cost/options/algorithm combinations before allocation/C calls; reject meaningful unsupported input. Existing generic option gaps are findings, not examples. | `ossl-go/ossl/cipher.go` (`validateAEADSizes`); `ossl-go/ossl/sign.go` (`checkSignOptions`); `ossl-go/ossl/kdf.go` (`Context.PBKDF2`); `ossl-go/ossl/asym.go` (`Key.Derive`) | test (partial); review |
| OSSL-19 | Message signing and raw-digest signing are distinct paths; do not feed a precomputed digest to Sign or hash it twice. | `ossl-go/ossl/sign_digest.go`; `ossl-go/ossl/sign_digest_test.go` (`TestSignDigestNoDoubleHashEd25519`) | test; review |
| OSSL-20 | Verification rejection is not success or a library fault; keep ErrVerification and never return unauthenticated plaintext. | `ossl-go/ossl/sign.go`; `ossl-go/ossl/cipher.go` (`AEAD.Open`); `citius-server/internal/provider/openssl/sign.go` (`verifyOutcome`) | test; review |
| R2.8 | Do not add normal-control-flow panics. The retained cipher.AEAD Seal interface intentionally panics; provider callers use SealErr. Allocation/invariant panics are reported deviations. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/ossl/cipher.go`; `ossl-go/ossl/params.go` (`params.alloc`) | review |

## Security

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| OSSL-8 | FIPS activation requires correct configuration before loading, then self-test and fips restriction. Never infer certification from a name or active flag. | `ossl-go/ossl/fips.go` (`Context.EnableFIPS`); `citius-server/internal/provider/openssl/capability.go` | test (optional); review |
| OSSL-10 | Cleanse owned retained key/KEK copies on Close and new secret intermediates before release; Zero cannot scrub other Go copies. | `ossl-go/ossl/ossl.go` (`Zero`); `ossl-go/ossl/mac.go` (`MAC.Close`); `ossl-go/ossl/cipher.go` (`AEAD.Close`) | test (partial); review |
| OSSL-11 | Compare MACs with EqualMAC; avoid new secret-dependent branches and do not claim blanket constant-time behavior. | `ossl-go/ossl/mac.go`; `ossl-go/ossl/cipher_sym.go` (`removePadding`); `ossl-go/ossl/kdf.go` (`Argon2Variant.name`) | review |
| OSSL-15 | Authenticate after KEM decapsulation and bind raw shared secrets to a KDF/protocol context before use. | `ossl-go/ossl/asym.go` | test; review |
| OSSL-21 | Keep nonces unique per key; GMAC needs a unique IV and Poly1305 keys are one-time. | `ossl-go/ossl/cipher.go`; `ossl-go/ossl/mac.go` | review |
| OSSL-22 | SecureBuffer requires a successfully initialized secure heap; its Bytes result aliases C memory and must not outlive Close or be appended. | `ossl-go/ossl/secure.go` (`secureHeapMu`, `NewSecureBuffer`) | test; review |
| R5.5 | Do not log keys, PINs or credentials; store errors may contain the whole input URI, so prevent/redact secret-bearing URIs. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/ossl/store.go` (`Context.loadKey`, `Context.ListStore`) | review |

## Tests, style and commits

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R4.6 | Pair crypto changes with independent vectors or interop. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/ossl/digest_test.go`; `ossl-go/ossl/sign_digest_test.go` (`TestSignDigestNoDoubleHashEd25519`) | test; review |
| R4.5 | Never weaken an existing assertion to hide an environmental or baseline failure. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/ossl/capability_test.go` (`TestCurveSupportExceedsTLSGroups`) | review |
| OSSL-23 | Run normal, race, cgocheck2, nocgo and API-parity paths; report optional skips and failures separately. Race cannot measure uninstrumented native memory. | `ossl-go/Makefile` (targets `test-race`, `cgocheck2`); `ossl-go/scripts/ci.sh`; `ossl-go/.github/workflows/ci.yml` (`test.steps["Run the gate"].run`) | CI; review |
| OSSL-24 | Run one api-parity gate per host at a time; it writes fixed /tmp/ossl-api-*.txt files. Do read-only checks in a disposable copy. | `ossl-go/Makefile` (target `api-parity`) | review |
| R6.1 | Explain why; no plan/ticket IDs or phase/next-commit narration in new code comments. No binding hook enforces this. | `citius-plans/GOLDEN_RULES.md` | review |
| R6.5 | Document exports, use snake_case filenames/lowercase aliases and gofmt; no revive/goimports linter is configured here. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/Makefile` (target `fmt-check`); `ossl-go/ossl/names.go` | CI (fmt-check); review |
| R6.6 | Scope changes, run the gate, stage explicit files; do not bypass verification, amend or push without authorization. Record an existing blocked gate honestly. | `citius-plans/GOLDEN_RULES.md`; `ossl-go/Makefile` (target `ci`) | CI; review |

R2.1's core domain-error type and R6.2's request-context conventions belong to the server/core layers, not this synchronous libcrypto API.
Importing core merely to imitate those service conventions would violate the verified adapter boundary.