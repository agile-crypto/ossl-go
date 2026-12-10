# ossl-go hard rules

Applies to `github.com/agile-crypto/ossl-go/ossl`. Full evidence and known gaps: `.agents/skills/ossl-go-conventions/references/`.
`test` means a relevant check exists, not that every path is covered or the current baseline is green.
`CI` means `.github/workflows/ci.yml` runs it through `scripts/ci.sh` on main. No lint config, hooks or branch rules ship in the repo.

| ID | Rule | Enforced |
|---|---|---|
| OSSL-1 | Keep cgo and unsafe inside package ossl. Expose Go values, not C pointers; do not import Citius core/server. | review |
| OSSL-2 | Own every C allocation explicitly. Defer Close/Unload or its matching C free immediately; do not free borrowed EVP_PKEY_CTX values or add GC finalizers. | review; test (partial) |
| OSSL-3 | Parameter names/values must be C-owned. Borrow Go buffers only across synchronous C calls; C must not retain unpinned Go memory. | CI (cgocheck2); review |
| OSSL-4 | Clear stale OpenSSL errors and drain the full queue on interpreted failures. Review thread affinity; separate cgo calls are not an atomic queue transaction. | test (partial); review |
| OSSL-5 | Every public API change must preserve the handwritten !cgo mirror; unavailable crypto returns ErrUnavailable on error-returning paths. | CI (nocgo, api-parity); test |
| OSSL-6 | Require the OpenSSL floor in README § Requirements (checked by preflight) and the Go floor in go.mod. Match pkg-config headers/libs to the runtime loader using rpath; call CheckVersion at initialization. | CI (preflight); review |
| OSSL-7 | Fix provider/property configuration before sharing a Context. Close children before providers/context; never race Context/Key Close against operations. | review; test (partial) |
| OSSL-8 | Load a valid FIPS activation config before the FIPS provider; use NewFIPSContext/EnableFIPS and verify restriction. A provider name or FIPSEnabled is not certification evidence. | test (optional); review |
| OSSL-9 | Use SealErr for fallible provider work. Check Hash.Err/MAC.Err after Sum; use SumXOF for extendable output. Preserve cipher.AEAD Seal's documented panic contract only. | test; review |
| OSSL-10 | Cleanse owned retained key/KEK copies on Close and new secret intermediates before release. SecureBuffer views expire at Close; Zero is best-effort. | test (partial); review |
| OSSL-11 | Use EqualMAC for authentication tags; avoid new secret-dependent control flow. Do not assert blanket constant-time or memory-safety guarantees. | review |
| OSSL-12 | Validate requested options, sizes, cost parameters and algorithm/key combinations before C calls; do not silently drop meaningful input. | test (partial); review |
| OSSL-13 | Keep named string types open to third-party providers; extend curated-name tests and capability checks with new supported names/combinations. | test; review |
| OSSL-14 | Share only documented concurrency-safe handles; Hash/MAC/Signer/Verifier/SecureBuffer are not concurrent accumulators. | test (partial); review |
| OSSL-15 | KEM success is not ciphertext authentication. Derive protocol-bound keys and authenticate the subsequent protocol step. | test; review |
| OSSL-23 | Run the whole gate: fmt-check, vet, build, test-race, cgocheck2, nocgo, api-parity. Report optional FIPS/PKCS#11 skips and vendor-OpenSSL failures separately. | CI |
| OSSL-24 | Do not run two api-parity gates at once on one host: the target writes fixed /tmp files. Use a disposable copy for read-only checks. | review |
| R4.6 | Crypto changes require official vectors or independent interop, not self-round-trips alone. | review; test |
| R4.5 | Do not weaken existing assertions to hide a baseline failure. | review |
| R5.5 | Never log keys, PINs or credentials, including complete secret-bearing store URIs/errors. | review |
| R6.1 | Explain why; do not add plan/ticket IDs or phase/next-commit narration to code comments. | review |
| R6.5 | Use snake_case Go filenames, lowercase aliases and documented exports; run gofmt. | CI (fmt-check); review |
| R6.6 | Keep changes scoped, run the gate, stage explicit paths, never bypass verification, amend or push without authorization; report blocked gates. | CI; review |