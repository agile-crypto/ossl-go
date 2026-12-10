# ossl-go

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). -->

- **Purpose:** A Go binding (package `ossl`) for OpenSSL 3.5 libcrypto: digests, MACs, KDFs, AEAD, classical and post-quantum signatures and KEMs, library contexts, providers and FIPS mode. citius-server's OpenSSL provider uses it.
- **Layout:**
  - `ossl/` - the whole package. All cgo and `unsafe` code lives here; `ossl.go` links libcrypto through `#cgo pkg-config: libcrypto` (`ossl/ossl.go:6`).
  - `ossl/nocgo.go` - the `CGO_ENABLED=0` build: the same API, and every operation returns `ErrUnavailable` (`ossl/nocgo.go:1-8`).
  - `ossl/*_test.go` - tests; `ossl/example_test.go` holds runnable examples checked by `go test`.
  - `scripts/ci.sh` - environment preflight (OpenSSL version, FIPS module, PKCS#11), then the gate.
  - `Makefile` - the gate targets; `go.mod` - Go 1.25.7, no module dependencies.
- **Build and test:** `.github/workflows/ci.yml` builds OpenSSL 3.5.2 with `enable-fips` into `/opt/openssl3.5.2`, runs `openssl fipsinstall`, then `./scripts/ci.sh`. That runs `make fmt-check vet build test-race cgocheck2 nocgo api-parity`; `make ci` is the same without `build` and without the preflight. Needs Go 1.25+, cgo with a C compiler, pkg-config and OpenSSL 3.5+. Set `OPENSSL_PREFIX` if OpenSSL is not at `/opt/openssl3.5.2` (`Makefile:24`). FIPS and PKCS#11 tests skip when the module or token is missing; `scripts/ci.sh` reports the skips. No sibling checkout is needed.
- **Uses / used by:** Uses no agile-crypto repo. Used by citius-server (`go.mod`: `github.com/agile-crypto/ossl-go v0.1.0`, a tagged module, not a sibling path) in `internal/provider/openssl/`.
- **Pitfalls:**
  - Without the rpath in `CGO_LDFLAGS`, a build can use 3.5 headers but load an older system libcrypto; algorithms then fetch as unsupported and version-gated tests skip. Call `ossl.CheckVersion()` (`ossl/ossl.go:53`); `Makefile:26-27` and `scripts/ci.sh` set the rpath.
  - A change to an exported declaration must also go into `ossl/nocgo.go`, or `make api-parity` fails (`Makefile:46-63`). That target writes fixed files `/tmp/ossl-api-cgo.txt` and `/tmp/ossl-api-nocgo.txt` (`Makefile:55-58`), so parallel runs on one host collide.
  - Nothing installs a GC finalizer; a missed `Close` leaks C memory (`README.md:113`). A closed `Context` sets its pointer to nil (`ossl/libctx.go:103`), and `ptr()` maps nil to the global default context (`ossl/libctx.go:112-116`), so use after `Close` silently runs in the default context.
  - `Decapsulate` returning no error does not mean the ciphertext was genuine: ML-KEM rejects implicitly (`ossl/asym.go:396-405`).
  - Plain `make` only prints help (`Makefile:18`).
- **Ask the graph:**
  - `graphify explain "ossl/fips.go::NewFIPSContext()"`
  - `graphify explain "clearErrors()"`
  - `graphify query "how is the FIPS provider loaded into a library context"`

<!-- factory-console:skills -->
## Project knowledge

- Design goals of Citius-Agent-Project: [citius-plans/DESIGN_GOALS.md](https://github.com/agile-crypto/citius-plans/blob/HEAD/DESIGN_GOALS.md). Read them before you plan, spec or review a change.
- This repo in Citius-Agent-Project: Go binding for OpenSSL 3.5 libcrypto, classical and post-quantum.. Used by `citius-server`.
- People own the "About this repo" section of this file, outside these markers: purpose, layout, build and test, pitfalls.
- Find your way with the code graph before grepping: `graphify update .`, then `graphify query "..."` (`code-graph` skill). `graphify-out/` is local: never commit it.
- Learned something that will still be true next month? Propose it by a small docs-only pull request: facts about this repo go in "About this repo" (outside these markers, which the console rewrites), goals and decisions in the design goals file. Agent memory holds only short working notes.

## Skills

People and agents working here use these skills, kept in `.agents/skills/`. The factory console
installs and updates them from the project's catalog by pull request; change them there, not in this repo.

- `add-algorithm`: Steps to add a cryptographic algorithm to Citius behind a template, with provider support, properties, tests and docs. Use when a card asks for a new algorithm or parameter set.
- `agilecrypto-contracts`: Use before planning, changing or reviewing a Citius interface that crosses repositories: public, provider or storage protobufs, generated bindings, SDK and C consumers, gRPC error mapping and golden rules R1–R6.
- `citius-boundary-pattern`: Use before planning, changing or reviewing Citius Go architecture: Boundary-inspired repositories, domain wrappers, functional options, errors, factories and thin handlers. Distinguish implemented patterns, documented differences and unexplained deviations.
- `citius-go-conventions`: Use before changing or reviewing handwritten Go across citius-core, citius-server, citius-go-sdk and ossl-go: context, errors, slog, naming, tests, concurrency, generics, formatting and module boundaries. Says where each rule is enforced and which low-level exceptions are deliberate.
- `code-graph`: Use before grepping or reading many files in a repo: build or refresh the repo's graphify knowledge graph and ask it where something is defined, who calls it, what a change affects and how a flow runs; then read only what it points to.
- `factory-knowledge`: Use at the start of every card and whenever you are unsure what a project wants: where the project's design goals, each repo's facts and rules, the card's own history and your notes live, which one wins, and how to change what agents know (by pull request, never by memory).
- `ossl-go-conventions`: Go bindings to OpenSSL libcrypto used by the Citius server's openssl provider. Use before changing, reviewing or planning ossl-go: cgo ownership, EVP lifetimes, FIPS contexts, API compatibility, build checks and security.

## Rules

Hard rules for this repo. Each skill's `references/` folder holds the evidence and the exceptions.

### ossl-go hard rules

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

### Citius Boundary rules

Scope: handwritten Go in core/server; applicable consumer and lifetime rules in SDK/ossl-go. Do not impose server repositories or domain errors on the OpenSSL wrapper.
Evidence and exceptions: `.agents/skills/citius-boundary-pattern/references/patterns.md`; unresolved deviations: `.agents/skills/citius-boundary-pattern/references/findings.md`.

| ID | Rule | Enforced |
|---|---|---|
| R1.1–R1.3 | Core never imports server/Vault/OpenSSL/Zitadel adapters; preserve vocabulary/error leaves and sibling isolation. | lint (core depguard: leaves, siblings); adapters: review |
| R1.4 | Put cross-context use cases in core `service/`; composition in server wiring. | review |
| R1.5 | Handlers use narrow per-request factories, not storage/providers; never cache returned request objects. | review |
| R1.8 | Depend on the narrowest port. Read-only repositories can still expose key material. | review |
| R1.9 | New remotable ports use ctx, errors, explicit semantics and pagination, not functional options; raw key write repositories stay local. | review |
| R6.2 | Resolve functional-option defaults in their owning domain; pass ctx first in request APIs. | review |
| R1.6/R5.1 | Core owns proto/domain mappings; key-management responses contain metadata/public halves, and returned catalogue messages are cloned. | review |
| R2.1–R2.4 | Core/server services use domain errors with op and one gRPC mapper; entity validators may return ordinary errors for wrapping. | lint (forbidigo `fmt.Errorf`, partial); review |
| R2.5–R2.6 | A1 exposes only outer domain message; A2 logs direct unexpected errors and returns Internal `internal error`. Never expose inner causes. | review |
| R3.1–R3.4 | Authorize before protected access; reject unsupported fields; service re-validates; required dependencies and auth callbacks are nonnil. | review |
| BP-1 | Prove aggregate atomicity, shared locks, concurrent safety and compensation; local locking is not crash/remote transaction safety. | test; review |
| BP-2 | Prove actual wrapping before claiming encrypted persistence. Tag comments and ciphertext fields alone provide no encryption. | review |
| BP-3 | Deferred event/scheduler/oplog/Vault-plugin designs are not implemented capabilities; gate them before exposure. | review |
| R2.8/R4.1–R4.6 | Do not ship panic stubs; use scenario table tests, exact errors, negative controls, real wiring and independent crypto vectors. | lint (os.Exit/log.Fatal, deep-exit; bare panic: review); test; review |
| R1.10/R6.6 | Keep generation ownership: commit canonical generated repos/core store, not incidental build output or graphify; explicit staging, no bypass/amend, push only when asked. | hook (core/server); review |

More rules: `.agents/skills/add-algorithm/RULES.md`, `.agents/skills/agilecrypto-contracts/RULES.md`, `.agents/skills/citius-go-conventions/RULES.md`.
<!-- /factory-console:skills -->
