# Architecture

## Verified module boundary

`ossl-go/go.mod:1` declares `github.com/agile-crypto/ossl-go`; `ossl-go/go.mod:3` sets Go `1.25.7`.
There are no required external Go modules. An isolated `go list` reported one package, `ossl`, with `C` and standard-library imports only.
Consumers import `github.com/agile-crypto/ossl-go/ossl` (`citius-server/internal/provider/openssl/provider.go:25`).
No core vocabulary, provider protocol, gRPC, policy or repository belongs in this adapter.

| Component | Responsibility | Dependency boundary | Evidence |
|---|---|---|---|
| Shared declarations | Named algorithm/provider/property strings and Go errors | Stdlib; available in both builds | `ossl-go/ossl/names.go:1`; `ossl-go/ossl/errors_common.go:1` |
| Library context | OSSL_LIB_CTX, provider configuration, probe cache | OpenSSL, stdlib, private helpers | `ossl-go/ossl/libctx.go:17`; `ossl-go/ossl/capability.go:465` |
| FFI helpers | C arena for params; queue translation; macro/variadic shims | No exported C values | `ossl-go/ossl/params.go:18`; `ossl-go/ossl/errors.go:8`; `ossl-go/ossl/pkey_pem.go:12` |
| Cryptographic handles | Key/Hash/MAC/AEAD/Cipher/KeyWrap/Signer/Verifier | libcrypto and helpers in the same package | `ossl-go/ossl/pkey.go:16`; `ossl-go/ossl/digest.go:17`; `ossl-go/ossl/cipher.go:18` |
| Secure heap | Process-global protected arena; owned SecureBuffer | OpenSSL secure allocator | `ossl-go/ossl/secure.go:22`; `ossl-go/ossl/secure.go:104` |
| Capability/introspection | Configuration support and real operation probes | Context-local availability and validation | `ossl-go/ossl/capability.go:35`; `ossl-go/ossl/enumerate.go:120` |
| Non-cgo mirror | Compile-compatible error-returning stubs | No libcrypto | `ossl-go/ossl/nocgo.go:1`; `ossl-go/Makefile:46` |
| Server adapter | Domain errors, typed AlgorithmDetails dispatch, key bytes/output protocol | Core provider ports, generated messages, ossl | `citius-server/internal/provider/openssl/provider.go:35`; `citius-server/internal/provider/openssl/encoding.go:55` |

## Ownership and lifetime

| Resource | Owner/release | Borrowed or transferred details | Evidence |
|---|---|---|---|
| OSSL_LIB_CTX | Context.Close | `Default` has a NULL C pointer; Close is a no-op | `ossl-go/ossl/libctx.go:45`; `ossl-go/ossl/libctx.go:91` |
| OSSL_PROVIDER reference | Provider.Unload; FIPS reference held by Context | Unload the held FIPS reference before freeing its context | `ossl-go/ossl/provider.go:121`; `ossl-go/ossl/libctx.go:97` |
| EVP_PKEY | Key.Close | URI `get1` increments ownership; returned Key must close it | `ossl-go/ossl/pkey.go:150`; `ossl-go/ossl/store.go:113` |
| Temporary EVP_PKEY_CTX | Current operation, deferred EVP_PKEY_CTX_free | New-from-name/new-from-pkey returns owned context | `ossl-go/ossl/pkey.go:83`; `ossl-go/ossl/sign_digest.go:115` |
| DigestSignInit EVP_PKEY_CTX | EVP_MD_CTX owner | Borrowed output; applyRSA must not free it | `ossl-go/ossl/sign.go:137` |
| Fetched EVP_MD/EVP_MAC | Hash/MAC.Close | Free operation context and fetched algorithm reference | `ossl-go/ossl/digest.go:208`; `ossl-go/ossl/mac.go:281` |
| Fetched EVP_CIPHER | AEAD/Cipher/KeyWrap.Close | Each operation creates/frees a separate EVP_CIPHER_CTX | `ossl-go/ossl/cipher.go:225`; `ossl-go/ossl/cipher_sym.go:500` |
| Fetched EVP_KDF/KDF_CTX | Per derive call | Deferred frees, not a provider-shutdown cache | `ossl-go/ossl/kdf.go:43`; `ossl-go/ossl/kdf.go:47` |
| OSSL_PARAM referents | Private params arena, params.free | Go array contains C pointers only; no referent survives free | `ossl-go/ossl/params.go:35`; `ossl-go/ossl/params.go:181` |
| OpenSSL encoder output | Encoder call, OPENSSL_free shim | Copy to Go before release; not C.free | `ossl-go/ossl/pkey_pem.go:14`; `ossl-go/ossl/pkey_pem.go:60` |
| Streaming key reference | Signer/Verifier.Close | Explicit EVP_PKEY_up_ref allows source Key to close first | `ossl-go/ossl/signer.go:63`; `ossl-go/ossl/signer.go:93` |

No resource installs a GC finalizer (`ossl-go/ossl/doc.go:8`).
Close is generally nil-safe and idempotent, but it is not a universal concurrency guarantee.
Context/Provider mutation and destruction require external lifetime control.
The closed-context fallback bug is recorded in findings; do not use Close as a revocation mechanism.

## cgo pointer and callback pattern

- Params names, octets and numeric referents are copied to C allocations; the OSSL_PARAM slice itself is Go-owned (`ossl-go/ossl/params.go:35`).
- Direct inputs/outputs are Go byte buffers borrowed during synchronous calls, with KeepAlive after calls (`ossl-go/ossl/digest.go:91`; `ossl-go/ossl/kdf.go:56`).
- KeepAlive extends reachability; it is not manual pinning and does not establish OS-thread affinity.
- No `runtime.Pinner`, `LockOSThread`, `SetFinalizer`, generic `cgobridge`, `outBuf` or leakcheck build exists in the inspected Go source.
- Enumeration callbacks stay in C and return collected data to Go; they are not Go `//export` callbacks (`ossl-go/ossl/provider.go:12`).
- The macro and variadic shims are small C functions (`ossl-go/ossl/secure.go:9`; `ossl-go/ossl/errors.go:8`).
- Deep pointer checking is `GOEXPERIMENT=cgocheck2`, not `GODEBUG=cgocheck=2` (`ossl-go/Makefile:72`).

## Boundary-pattern mapping

The comparison sources are `citius-server/Boundary-Patterns/Boundary (HashiCorp)/Overview design patterns.md:3` and its pattern-specific documents.
They describe Boundary, not an enforced ossl-go architecture.

| Pattern | Actual use/deviation | Evidence |
|---|---|---|
| Ports/adapters | ossl is a low-level adapter; server Provider implements core Backend/Signer/Cipher | `citius-core/provider/backend.go:58`; `citius-server/internal/provider/openssl/provider.go:569` |
| Functional options | WithRSABits/WithGroup act on private params; AEAD options act on private config; no getOpts/default-options framework | `ossl-go/ossl/pkey.go:35`; `ossl-go/ossl/cipher.go:54` |
| Structured operation errors | OpenSSL Error has Op, raw codes and messages; not core errors.Op or domain error codes | `ossl-go/ossl/errors_common.go:20`; `ossl-go/ossl/errors.go:24` |
| Domain-error mapping | Done by server adapter; plain ossl errors otherwise default to core CodeInternal on Wrap | `citius-server/internal/provider/openssl/sign.go:74`; `citius-core/errors/errors.go:43` |
| Repository/storage proto | Not used: no persistence or proto conversion here | `ossl-go/go.mod:1`; `citius-server/internal/provider/openssl/encoding.go:55` |
| Per-request factories | Not used here; server keeps one Context per provider, parses/closes keys per operation | `citius-server/internal/provider/openssl/provider.go:37`; `citius-server/internal/provider/openssl/mldsa.go:106` |
| KMS wrapping | EVP key wrap is a crypto primitive, not Boundary's storage-field wrapping | `ossl-go/ossl/cipher_sym.go:433` |
| Audit/event sinks | None in ossl; it returns errors. No key classification/log masking layer is present | `ossl-go/ossl/errors_common.go:26`; `ossl-go/ossl/store.go:89` |

## Design-plan differences

`citius-server/docs/CGO_WRAPPER_PLAN.md:64` proposes three packages; `:159` proposes finalizers and public context wrappers; `:284` proposes native sanitizers and leak counters; `:316` proposes opt-in openssl tags.
None is the current implementation contract. The actual external module uses only cgo/!cgo tags, handwritten high-level handles and explicit Close.
The later provider plan recognizes the external module and non-cgo mirror (`citius-server/docs/OPENSSL_PROVIDER_IMPLEMENTATION_PLAN.md:82`), but its old registry paths and selection limitation are obsolete.
There is no depguard/forbidigo configuration in ossl-go. The only local static checks are gofmt and go vet (`ossl-go/Makefile:74`; `ossl-go/Makefile:80`).