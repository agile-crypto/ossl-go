# Checks and verification record

## What GitHub CI runs

Source: `ossl-go/.github/workflows/ci.yml:1`.

| Step | Exact configured action/command | Evidence |
|---|---|---|
| Trigger | Push to main and pull_request; ubuntu-latest | `ossl-go/.github/workflows/ci.yml:3`; `ossl-go/.github/workflows/ci.yml:14` |
| Checkout/toolchain | actions/checkout@v4; actions/setup-go@v5, go-version '1.25' | `ossl-go/.github/workflows/ci.yml:16`; `ossl-go/.github/workflows/ci.yml:18` |
| OpenSSL cache | Prefix /opt/openssl3.5.2; key includes 3.5.2, runner OS and workflow hash | `ossl-go/.github/workflows/ci.yml:9`; `ossl-go/.github/workflows/ci.yml:30` |
| Download | curl -fsSLO the GitHub OpenSSL 3.5.2 tarball, tar xf | `ossl-go/.github/workflows/ci.yml:36` |
| Configure/build | ./Configure --prefix="${OPENSSL_PREFIX}" --openssldir="${OPENSSL_PREFIX}/ssl" enable-fips "-Wl,-rpath,${OPENSSL_PREFIX}/lib64"; make -j"$(nproc)" | `ossl-go/.github/workflows/ci.yml:50` |
| Install | sudo make install_sw install_ssldirs install_fips | `ossl-go/.github/workflows/ci.yml:53` |
| FIPS config | sudo "${OPENSSL_PREFIX}/bin/openssl" fipsinstall -out "${OPENSSL_PREFIX}/ssl/fipsmodule.cnf" -module "${OPENSSL_PREFIX}/lib64/ossl-modules/fips.so" | `ossl-go/.github/workflows/ci.yml:56` |
| Gate | ./scripts/ci.sh | `ossl-go/.github/workflows/ci.yml:61` |

This is the only workflow and the only job. CI enforces exactly what `scripts/ci.sh` runs; nothing else is required on main.

The workflow's comment calls the built module validated. `enable-fips` builds a FIPS provider; this workflow contains no CMVP validation/version/platform evidence.
No tarball digest/signature verification or commit-pinned Actions are configured here.
This differs from the server workflow's explicit SHA256 check (`citius-server/.github/workflows/ci.yml:41`).

## Make and script commands

Run from ossl-go root with Go, gcc and pkg-config configured.

| Check | Exact command | Enforced scope | Evidence |
|---|---|---|---|
| build | go build ./... | cgo compilation | `ossl-go/Makefile:38` |
| fmt-check | gofmt -l .; fail on nonempty output | Go formatting, no rewrite | `ossl-go/Makefile:80` |
| vet | go vet ./... | Default Go vet analyzers | `ossl-go/Makefile:74` |
| test | go test -count=1 ./... | All tests and Output examples without -race; not in any gate | `ossl-go/Makefile:65` |
| test-race | go test -race -count=1 ./... | Go-side race detection over all cgo tests, FIPS tests included | `ossl-go/Makefile:68`; `ossl-go/ossl/fips_test.go:1` |
| cgocheck2 | GOEXPERIMENT=cgocheck2 go test -count=1 ./... | Deep Go-pointer/cgo checks; native memory is not ASAN-instrumented | `ossl-go/Makefile:71` |
| nocgo | CGO_ENABLED=0 go build ./...; CGO_ENABLED=0 go vet ./...; CGO_ENABLED=0 go test -count=1 ./... | Stub compilation/vet/tests | `ossl-go/Makefile:41` |
| api-parity | Two go doc -all ./ossl invocations, second with CGO_ENABLED=0; grep/sed/sort and diff | Textual exported declaration parity, not field/value equality | `ossl-go/Makefile:46` |
| make ci | vet fmt-check test-race cgocheck2 nocgo api-parity | Prerequisite gate; no explicit build target | `ossl-go/Makefile:86` |
| scripts/ci.sh | Preflight, then make fmt-check, vet, build, test-race, cgocheck2, nocgo, api-parity | GitHub gate, stops at first failure | `ossl-go/scripts/ci.sh:113` |
| preflight only | ./scripts/ci.sh --preflight-only | Prefix, libcrypto.pc version, Go, CGO_ENABLED, optional FIPS/PKCS#11; no gate | `ossl-go/scripts/ci.sh:100` |

Plain `make` prints help (`ossl-go/Makefile:18`). `make test` (no `-race`) is not in any gate.
`make fmt` writes Go files; `clean` invokes go clean. Do not run either as a read-only check.
`api-parity` writes fixed files `/tmp/ossl-api-cgo.txt` and `/tmp/ossl-api-nocgo.txt`; parallel invocations can overwrite each other (`ossl-go/Makefile:55`).

## Linters, tags, hooks and absent checks

- No `.golangci.yml`, depguard, forbidigo, gosec, revive, goimports, buf, pre-commit or pre-push check is configured in this repo.
- Default Go vet and gofmt are the only static gates. No validation hook ships in the repo.
- cgo files and tests use `//go:build cgo`; `nocgo.go`/`nocgo_test.go` use `!cgo`. No file uses a `race` tag.
- There is no `openssl`, `cgo_leakcheck`, sanitizer or FIPS build tag.
- No fuzz entry point, ASAN, Valgrind, general native alloc/free counter or coverage threshold is configured.
- Leak balance is tested only where an exact secure-heap counter exists (`ossl-go/ossl/concurrency_test.go:325`).
- The older plan's sanitizer/leakcheck/Pinner/finalizer proposals are not mechanical checks (`citius-server/docs/CGO_WRAPPER_PLAN.md:284`).

## Running the checks locally

Put Go, a C compiler and pkg-config on PATH. Set `OPENSSL_PREFIX` to the OpenSSL installation prefix;
CI uses `/opt/openssl3.5.2`. Keep headers, runtime libraries and CLI from the same installation.
The observed local baseline used Go 1.26.0/OpenSSL 3.5.8.

```sh
export OPENSSL_PREFIX=/opt/openssl3.5.2
./scripts/ci.sh --preflight-only
./scripts/ci.sh
make test OPENSSL_PREFIX="$OPENSSL_PREFIX"        # all tests without -race
make api-parity OPENSSL_PREFIX="$OPENSSL_PREFIX"
# direct go commands need the same two variables the Makefile exports:
export PKG_CONFIG_PATH="$OPENSSL_PREFIX/lib64/pkgconfig"
export CGO_LDFLAGS="-Wl,-rpath,$OPENSSL_PREFIX/lib64"
go test -json -count=1 ./...
```

Run from the repository root. Do not substitute the server/core `make ci`; their checks differ.

## Test layout and optional infrastructure

| Kind | Where | Evidence |
|---|---|---|
| Known answers | digest_test, mac_test, kdf_test, cipher_sym tests | `ossl-go/ossl/digest_test.go:12`; `ossl-go/ossl/mac_test.go:64` |
| Interop | CLI/stdlib checks and message/raw-digest cross-verification | `ossl-go/ossl/sign_digest_test.go:17`; `ossl-go/ossl/asym_test.go:1` |
| Abuse/negative | nil/empty/closed handles, sizes, options, tampering | `ossl-go/ossl/abuse_test.go:13`; `ossl-go/ossl/hardening_test.go:151` |
| Concurrency | Separate accumulators, shared immutable keys/context, cipher Close | `ossl-go/ossl/concurrency_test.go:11`; `ossl-go/ossl/hardening_test.go:165` |
| API examples | example_test.go, 10 examples; the 9 with Output comments execute; TestDualProviderRouting asserts the FIPS one | `ossl-go/README.md:85`; `ossl-go/ossl/fips_test.go:311` |
| FIPS | fips_test and capability tests require the runtime ConfigDir's fipsmodule.cnf and ModulesDir's fips.so | `ossl-go/ossl/fips_test.go:21`; `ossl-go/ossl/capability_test.go:227` |
| PKCS#11 | store tests, optional provider and SoftHSM | `ossl-go/scripts/ci.sh:88`; `ossl-go/ossl/store_test.go:1` |

The binding's FIPS helper does not read OPENSSL_FIPS_CONFIG; server smoke's helper does (`citius-server/test/smoke/crypto/crypto_smoke_test.go:65`).
The preflight searches `<prefix>/ssl/fipsmodule.cnf`, while tests use runtime ConfigDir/ModulesDir. Those are not necessarily the same on vendor builds.

## Observed results

Run on a disposable copy of main `279f497` with Go 1.26.0 and vendor OpenSSL 3.5.8 (user sysroot, lib64). FIPS and PKCS#11 were absent, so their tests skipped.

| Check | Result |
|---|---|
| go list | One package; imports are C plus stdlib only |
| Preflight | Passed; warned FIPS module and PKCS#11 absent |
| fmt-check / vet / build | Passed |
| Script / test-race | Compiles and runs (the old `fipsConfig` compile failure is gone). Fails only on the two vendor assertions below; no data race reported |
| Normal tests / cgocheck2 | Same two failures: 13 usable curves versus hardcoded 28 (`ossl-go/ossl/capability_test.go:384`); SM4-CBC and SM4-GCM unavailable (`ossl-go/ossl/names_test.go:46`). No cgo pointer violation |
| nocgo | Build, vet and test passed |
| api-parity | Passed, 239 exported declaration lines compared |
| Vendor FIPS setup (earlier review) | Server fips_setup.sh activated the self-checking vendor module in a temporary directory; CLI SHA256 passed and MD5 was rejected under fips=yes |

The source those probes exercised is unchanged on main. They are observations, not installed repo tests.
Because the script stops at test-race, a vendor 3.5.8 host never reaches cgocheck2/nocgo/api-parity through `scripts/ci.sh`; run those targets directly.
Go 1.25/Ubuntu/upstream OpenSSL 3.5.2 CI was not executed here. The observed 3.5.8 mix is not a certification statement.
PKCS#11 hardware/token execution, native sanitizer/leak checks, timing measurements and the full server smoke/CI gate remain unconfirmed.