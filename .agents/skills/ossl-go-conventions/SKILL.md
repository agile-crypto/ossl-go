---
name: ossl-go-conventions
description: "Go bindings to OpenSSL libcrypto used by the Citius server's openssl provider. Use before changing, reviewing or planning ossl-go: cgo ownership, EVP lifetimes, FIPS contexts, API compatibility, build checks and security."
---

# ossl-go conventions

## Scope and source of truth

Module: `github.com/agile-crypto/ossl-go`. Public package: `ossl`.
It is a libcrypto adapter, not the Citius provider, orchestrator or policy engine.
The server adapter is `citius-server/internal/provider/openssl/`.
Snapshot: GitHub `main`, HEAD and tag `v0.1.0` are all `279f497` (`279f497c3697e86cbac110b00e19fca67cc71512`).
This skill describes that clean tree. Code wins over `citius-server/docs/CGO_WRAPPER_PLAN.md` and the provider plan.
Rules reuse `citius-plans/GOLDEN_RULES.md` IDs where they mean the same thing.

## Layout

| Path in ossl-go | Owns | May depend on |
|---|---|---|
| `go.mod` | Module and Go floor, `1.25.7` | No external Go modules are required |
| `ossl/names.go`, `doc.go`, `errors_common.go` | Shared named strings, contract, errors | Go standard library; no cgo |
| `ossl/ossl.go`, `libctx.go`, `provider.go`, `fips.go` | Linking, library contexts, provider references, activation | libcrypto, stdlib, package-private helpers |
| `ossl/capability.go`, `enumerate.go` | Combination checks, real trials, usable-algorithm lists | Same package, libcrypto, stdlib |
| `ossl/params.go`, `errors.go` | C-owned parameter referents; OpenSSL error queue | C allocation/OpenSSL APIs, stdlib |
| `ossl/pkey*.go`, `sign*.go`, `signer.go`, `asym.go`, `store.go` | EVP keys, encodings, signatures, KEM, agreement, URI loading | Same package, libcrypto, stdlib |
| `ossl/digest.go`, `mac.go`, `kdf.go` | Hashes, MACs, KDFs | Same package, libcrypto, stdlib |
| `ossl/cipher*.go`, `secure.go` | AEAD, unauthenticated ciphers, key wrap, secure heap | Same package, libcrypto, stdlib |
| `ossl/nocgo.go` | Handwritten non-cgo API mirror | Stdlib and shared declarations |
| `ossl/*_test.go`, `example_test.go` | KATs, interop, negative cases, concurrency, examples | `testing`, stdlib, package API; optional CLI/modules |
| `Makefile`, `scripts/ci.sh`, `.github/workflows/ci.yml` | Gate targets, preflight plus gate, upstream OpenSSL build | Go, gofmt, make, pkg-config, C toolchain |

Only `names.go`, `doc.go` and `errors_common.go` are untagged. Every other file is `cgo`, except `nocgo.go` and `nocgo_test.go` (`!cgo`).

There is one implementation package, not a `cgobridge/ossl/provider` package stack.
There are no domain repositories, storage protos, per-request factories or depguard rules here.
No C type appears in the exported API. Do not introduce a dependency on Citius core or server.

## Before you change code

1. Read [RULES](./RULES.md) and [architecture](./references/architecture.md).
2. Check `git status` and the runtime/header versions. Preserve unrelated local changes.
3. Trace the server caller and the relevant `Context` construction; mode is context state.
4. Identify every allocation as owned, borrowed or ownership-transferred before editing.
5. Use immediate deferred `Close`, `Unload` or matching C free on every new owned resource.
6. Inspect the error-returning path, nil/empty inputs, size conversions and failure cleanup.
7. If changing a public declaration, update `nocgo.go` and its tests in the same change.
8. If adding a combination, extend the appropriate in-package capability and operation tests.
9. Read [security](./references/security.md) for queue affinity, FIPS and cleansing limitations.
10. Check [findings](./references/findings.md); do not turn a known gap into a claimed guarantee.

The ownership API is `Close`/`Unload`, not an exported `Free`.
There are no GC finalizers. `params.free` is private and releases its C arena.
Direct Go buffers are borrowed for synchronous C calls; parameter referents are copied to C.
`runtime.KeepAlive` is used, but neither `runtime.Pinner` nor `LockOSThread` is used.

## Before you commit

Run from the ossl-go root on a prepared OpenSSL installation:

```sh
OPENSSL_PREFIX=/opt/openssl3.5.2 ./scripts/ci.sh    # what GitHub CI runs
./scripts/ci.sh --preflight-only                    # report the environment only
make ci OPENSSL_PREFIX=/opt/openssl3.5.2            # same targets, minus build and preflight
```

The script checks the prefix, `libcrypto.pc` (3.5+), Go and `CGO_ENABLED`.
Then it runs `make fmt-check vet build test-race cgocheck2 nocgo api-parity` and stops at the first failure.
It warns when the FIPS module or PKCS#11 provider/SoftHSM is absent; those tests then skip.
Plain `make` only prints help. `make test` runs the tests without `-race`.
The Makefile always uses `$(OPENSSL_PREFIX)/lib64` for pkg-config and rpath.
Go, a C compiler and pkg-config must be on PATH.

For read-only checks, use a disposable source copy including fixtures.
Do not run `make fmt`, `go mod tidy`, code generation or cleanup as read-only checks.
The exact commands, CI versions and observed failures are in [checks](./references/checks.md).

## Most important rules

- **OSSL-1**: Keep all C/unsafe implementation in `ossl`; expose ordinary Go values.
- **OSSL-2**: Explicitly close owned EVP handles; never free borrowed contexts or add finalizers.
- **OSSL-3**: C may not retain unpinned Go memory; parameter referents must be C-owned.
- **OSSL-4**: Clear and drain the OpenSSL queue; do not assume separate cgo calls stay on one thread.
- **OSSL-5**: Keep cgo and non-cgo exports and signatures in parity.
- **OSSL-6**: Build against OpenSSL 3.5+ and keep headers, runtime library and CLI consistent.
- **OSSL-7**: Configure contexts before sharing; keep contexts/providers alive until dependent work ends.
- **OSSL-8**: Activate FIPS with a valid config through `NewFIPSContext`/`EnableFIPS`, then verify restriction.
- **OSSL-9**: Use `SealErr` on fallible request paths; check `Hash.Err`/`MAC.Err` before trusting `Sum`.
- **OSSL-10**: Cleanse owned key copies; `Zero` is best-effort and does not erase runtime copies.
- **OSSL-11**: Do not promise constant-time behavior beyond what was reviewed; use `EqualMAC` for tags.
- **OSSL-12**: Validate options, lengths and cost parameters; never silently change the requested algorithm.
- **OSSL-23**: Run the full gate (`scripts/ci.sh`); report FIPS/PKCS#11 skips and vendor failures separately.
- **R4.6**: Prove crypto behavior with official vectors or independent interop, not only self-round-trips.
- **R4.5**: Keep existing assertions; report baseline failures instead of weakening tests.
- **R5.5**: Never log keys, PINs or credentials, including secrets embedded in URI-bearing errors.

## References

- [Architecture and Boundary mapping](./references/architecture.md)
- [Full rule catalogue and evidence](./references/rules.md)
- [Public API and compatibility](./references/contracts.md)
- [CI, local checks and verification record](./references/checks.md)
- [Security and FIPS](./references/security.md)
- [Findings and doc/code disagreements](./references/findings.md)

