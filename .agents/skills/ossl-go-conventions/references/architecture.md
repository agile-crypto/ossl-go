# Architecture

## Verified module boundary

`ossl-go/go.mod` declares `github.com/agile-crypto/ossl-go` and the Go floor.
There are no required external Go modules. An isolated `go list` reported one package, `ossl`, with `C` and standard-library imports only.
Consumers import `github.com/agile-crypto/ossl-go/ossl` (`citius-server/internal/provider/openssl/provider.go`).
No core vocabulary, provider protocol, gRPC, policy or repository belongs in this adapter.

| Component | Responsibility | Dependency boundary | Evidence |
|---|---|---|---|
| Shared declarations | Named algorithm/provider/property strings and Go errors | Stdlib; available in both builds | `ossl-go/ossl/names.go`; `ossl-go/ossl/errors_common.go` |
| Library context | OSSL_LIB_CTX, provider configuration, probe cache | OpenSSL, stdlib, private helpers | `ossl-go/ossl/libctx.go`; `ossl-go/ossl/capability.go` (`Context.probe`) |
| FFI helpers | C arena for params; queue translation; macro/variadic shims | No exported C values | `ossl-go/ossl/params.go`; `ossl-go/ossl/errors.go`; `ossl-go/ossl/pkey_pem.go` |
| Cryptographic handles | Key/Hash/MAC/AEAD/Cipher/KeyWrap/Signer/Verifier | libcrypto and helpers in the same package | `ossl-go/ossl/pkey.go`; `ossl-go/ossl/digest.go`; `ossl-go/ossl/cipher.go` |
| Secure heap | Process-global protected arena; owned SecureBuffer | OpenSSL secure allocator | `ossl-go/ossl/secure.go` |
| Capability/introspection | Configuration support and real operation probes | Context-local availability and validation | `ossl-go/ossl/capability.go` (`Capability`); `ossl-go/ossl/enumerate.go` (`Context.ListDigests`) |
| Non-cgo mirror | Compile-compatible error-returning stubs | No libcrypto | `ossl-go/ossl/nocgo.go`; `ossl-go/Makefile` (target `api-parity`) |
| Server adapter | Domain errors, typed AlgorithmDetails dispatch, key bytes/output protocol | Core provider ports, generated messages, ossl | `citius-server/internal/provider/openssl/provider.go` (`defaultName`); `citius-server/internal/provider/openssl/encoding.go` (`generatedKey`) |

## Ownership and lifetime

| Resource | Owner/release | Borrowed or transferred details | Evidence |
|---|---|---|---|
| OSSL_LIB_CTX | Context.Close | `Default` has a NULL C pointer; Close is a no-op | `ossl-go/ossl/libctx.go` (`Default`, `Context.Close`) |
| OSSL_PROVIDER reference | Provider.Unload; FIPS reference held by Context | Unload the held FIPS reference before freeing its context | `ossl-go/ossl/provider.go` (`Provider.Unload`); `ossl-go/ossl/libctx.go` (`Context.Close`) |
| EVP_PKEY | Key.Close | URI `get1` increments ownership; returned Key must close it | `ossl-go/ossl/pkey.go` (`Key.Close`); `ossl-go/ossl/store.go` (`Context.loadKey`) |
| Temporary EVP_PKEY_CTX | Current operation, deferred EVP_PKEY_CTX_free | New-from-name/new-from-pkey returns owned context | `ossl-go/ossl/pkey.go` (`Context.GenerateKey`); `ossl-go/ossl/sign_digest.go` (`Key.SignDigest`) |
| DigestSignInit EVP_PKEY_CTX | EVP_MD_CTX owner | Borrowed output; applyRSA must not free it | `ossl-go/ossl/sign.go` |
| Fetched EVP_MD/EVP_MAC | Hash/MAC.Close | Free operation context and fetched algorithm reference | `ossl-go/ossl/digest.go` (`Hash.Close`); `ossl-go/ossl/mac.go` (`MAC.Close`) |
| Fetched EVP_CIPHER | AEAD/Cipher/KeyWrap.Close | Each operation creates/frees a separate EVP_CIPHER_CTX | `ossl-go/ossl/cipher.go` (`AEAD.SealErr`); `ossl-go/ossl/cipher_sym.go` (`KeyWrap.run`) |
| Fetched EVP_KDF/KDF_CTX | Per derive call | Deferred frees, not a provider-shutdown cache | `ossl-go/ossl/kdf.go` (`Context.deriveKDF`) |
| OSSL_PARAM referents | Private params arena, params.free | Go array contains C pointers only; no referent survives free | `ossl-go/ossl/params.go` (`params.free`) |
| OpenSSL encoder output | Encoder call, OPENSSL_free shim | Copy to Go before release; not C.free | `ossl-go/ossl/pkey_pem.go` (`Key.encode`) |
| Streaming key reference | Signer/Verifier.Close | Explicit EVP_PKEY_up_ref allows source Key to close first | `ossl-go/ossl/signer.go` (`streamInit`) |

No resource installs a GC finalizer (`ossl-go/ossl/doc.go`).
Close is generally nil-safe and idempotent, but it is not a universal concurrency guarantee.
Context/Provider mutation and destruction require external lifetime control.
The closed-context fallback bug is recorded in findings; do not use Close as a revocation mechanism.

## cgo pointer and callback pattern

- Params names, octets and numeric referents are copied to C allocations; the OSSL_PARAM slice itself is Go-owned (`ossl-go/ossl/params.go`).
- Direct inputs/outputs are Go byte buffers borrowed during synchronous calls, with KeepAlive after calls (`ossl-go/ossl/digest.go` (`Hash.Write`); `ossl-go/ossl/kdf.go` (`Context.deriveKDF`)).
- KeepAlive extends reachability; it is not manual pinning and does not establish OS-thread affinity.
- No `runtime.Pinner`, `LockOSThread`, `SetFinalizer`, generic `cgobridge`, `outBuf` or leakcheck build exists in the inspected Go source.
- Enumeration callbacks stay in C and return collected data to Go; they are not Go `//export` callbacks (`ossl-go/ossl/provider.go`).
- The macro and variadic shims are small C functions (`ossl-go/ossl/secure.go`; `ossl-go/ossl/errors.go`).
- Deep pointer checking is `GOEXPERIMENT=cgocheck2`, not `GODEBUG=cgocheck=2` (`ossl-go/Makefile` (target `cgocheck2`)).

## Boundary-pattern mapping

The patterns are described in [citius-boundary-pattern](../../citius-boundary-pattern/SKILL.md).
They describe Boundary, not an enforced ossl-go architecture.

| Pattern | Actual use/deviation | Evidence |
|---|---|---|
| Ports/adapters | ossl is a low-level adapter; server Provider implements core Backend/Signer/Cipher | `citius-core/provider/backend.go` (`Backend`); `citius-server/internal/provider/openssl/provider.go` |
| Functional options | WithRSABits/WithGroup act on private params; AEAD options act on private config; no getOpts/default-options framework | `ossl-go/ossl/pkey.go` (`KeyOption`); `ossl-go/ossl/cipher.go` (`AEADOption`) |
| Structured operation errors | OpenSSL Error has Op, raw codes and messages; not core errors.Op or domain error codes | `ossl-go/ossl/errors_common.go` (`Error`); `ossl-go/ossl/errors.go` (`newError`) |
| Domain-error mapping | Done by server adapter; plain ossl errors otherwise default to core CodeInternal on Wrap | `citius-server/internal/provider/openssl/sign.go` (`verifyOutcome`); `citius-core/errors/errors.go` (`Wrap`) |
| Repository/storage proto | Not used: no persistence or proto conversion here | `ossl-go/go.mod`; `citius-server/internal/provider/openssl/encoding.go` (`generatedKey`) |
| Per-request factories | Not used here; server keeps one Context per provider, parses/closes keys per operation | `citius-server/internal/provider/openssl/provider.go` (`defaultName`); `citius-server/internal/provider/openssl/mldsa.go` (`signMLDSA`) |
| KMS wrapping | EVP key wrap is a crypto primitive, not Boundary's storage-field wrapping | `ossl-go/ossl/cipher_sym.go` |
| Audit/event sinks | None in ossl; it returns errors. No key classification/log masking layer is present | `ossl-go/ossl/errors_common.go` (`Error.Error`); `ossl-go/ossl/store.go` (`Context.loadKey`) |

## Design-plan differences

An older server cgo-wrapper plan (not in any repository) proposed three packages, finalizers and public context wrappers, native sanitizers and leak counters, and opt-in openssl build tags.
None is the current implementation contract. The actual external module uses only cgo/!cgo tags, handwritten high-level handles and explicit Close.
A later server provider plan's registry paths and FIPS-selection limitation are also obsolete: ports live in core and `citius-core/provider/registry.go` (`registry.Match`) accepts a provider pin.
There is no depguard/forbidigo configuration in ossl-go. The only local static checks are gofmt and go vet (`ossl-go/Makefile` (targets `vet`, `fmt-check`)).