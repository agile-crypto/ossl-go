# AGENTS.md

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). Written from main @ 279f497 and its code graph. -->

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
