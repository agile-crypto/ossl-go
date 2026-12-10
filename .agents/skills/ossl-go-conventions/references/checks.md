# Checks and verification record

## What GitHub CI runs

Source: `ossl-go/.github/workflows/ci.yml` (`name`). Action tags, the Go selector and the OpenSSL release/prefix are pinned there; read them there.

| Step | Exact configured action/command | Evidence |
|---|---|---|
| Trigger | Push to main and pull_request; ubuntu-latest | `ossl-go/.github/workflows/ci.yml` (`on`, `jobs.test.runs-on`) |
| Checkout/toolchain | actions/checkout and actions/setup-go at major tags; Go by minor-version selector | `ossl-go/.github/workflows/ci.yml` (`jobs.test.steps`) |
| OpenSSL cache | Prefix from `env.OPENSSL_PREFIX`; key includes the OpenSSL version, runner OS and workflow hash | `ossl-go/.github/workflows/ci.yml` (`env.OPENSSL_VERSION`, `steps["Cache OpenSSL"].with.key`) |
| Download | curl -fsSLO the GitHub OpenSSL release tarball for `OPENSSL_VERSION`, tar xf | `ossl-go/.github/workflows/ci.yml` (`test.steps["Build OpenSSL"].run`) |
| Configure/build | ./Configure --prefix="${OPENSSL_PREFIX}" --openssldir="${OPENSSL_PREFIX}/ssl" enable-fips "-Wl,-rpath,${OPENSSL_PREFIX}/lib64"; make -j"$(nproc)" | `ossl-go/.github/workflows/ci.yml` (`test.steps["Build OpenSSL"].run`) |
| Install | sudo make install_sw install_ssldirs install_fips | `ossl-go/.github/workflows/ci.yml` (`test.steps["Build OpenSSL"].run`) |
| FIPS config | sudo "${OPENSSL_PREFIX}/bin/openssl" fipsinstall -out "${OPENSSL_PREFIX}/ssl/fipsmodule.cnf" -module "${OPENSSL_PREFIX}/lib64/ossl-modules/fips.so" | `ossl-go/.github/workflows/ci.yml` (`test.steps["Install the FIPS module config"].run`) |
| Gate | ./scripts/ci.sh | `ossl-go/.github/workflows/ci.yml` (`test.steps["Run the gate"].run`) |

This is the only workflow and the only job. CI enforces exactly what `scripts/ci.sh` runs; nothing else is required on main.

The workflow's comment calls the built module validated. `enable-fips` builds a FIPS provider; this workflow contains no CMVP validation/version/platform evidence.
No tarball digest/signature verification or commit-pinned Actions are configured here.
This differs from the server workflow's explicit SHA256 check (`citius-server/.github/workflows/ci.yml` (the `Build OpenSSL` step)).

## Make and script commands

Run from ossl-go root with Go, gcc and pkg-config configured.

| Check | Exact command | Enforced scope | Evidence |
|---|---|---|---|
| build | go build ./... | cgo compilation | `ossl-go/Makefile` (target `build`) |
| fmt-check | gofmt -l .; fail on nonempty output | Go formatting, no rewrite | `ossl-go/Makefile` (target `fmt-check`) |
| vet | go vet ./... | Default Go vet analyzers | `ossl-go/Makefile` (target `vet`) |
| test | go test -count=1 ./... | All tests and Output examples without -race; not in any gate | `ossl-go/Makefile` (target `test`) |
| test-race | go test -race -count=1 ./... | Go-side race detection over all cgo tests, FIPS tests included | `ossl-go/Makefile` (target `test-race`); `ossl-go/ossl/fips_test.go` |
| cgocheck2 | GOEXPERIMENT=cgocheck2 go test -count=1 ./... | Deep Go-pointer/cgo checks; native memory is not ASAN-instrumented | `ossl-go/Makefile` (target `cgocheck2`) |
| nocgo | CGO_ENABLED=0 go build ./...; CGO_ENABLED=0 go vet ./...; CGO_ENABLED=0 go test -count=1 ./... | Stub compilation/vet/tests | `ossl-go/Makefile` (target `nocgo`) |
| api-parity | Two go doc -all ./ossl invocations, second with CGO_ENABLED=0; grep/sed/sort and diff | Textual exported declaration parity, not field/value equality | `ossl-go/Makefile` (target `api-parity`) |
| make ci | vet fmt-check test-race cgocheck2 nocgo api-parity | Prerequisite gate; no explicit build target | `ossl-go/Makefile` (target `ci`) |
| scripts/ci.sh | Preflight, then make fmt-check, vet, build, test-race, cgocheck2, nocgo, api-parity | GitHub gate, stops at first failure | `ossl-go/scripts/ci.sh` |
| preflight only | ./scripts/ci.sh --preflight-only | Prefix, libcrypto.pc version, Go, CGO_ENABLED, optional FIPS/PKCS#11; no gate | `ossl-go/scripts/ci.sh` (`head_`) |

Plain `make` prints help (`ossl-go/Makefile`). `make test` (no `-race`) is not in any gate.
`make fmt` writes Go files; `clean` invokes go clean. Do not run either as a read-only check.
`api-parity` writes fixed files `/tmp/ossl-api-cgo.txt` and `/tmp/ossl-api-nocgo.txt`; parallel invocations can overwrite each other (`ossl-go/Makefile` (target `api-parity`)).

## Linters, tags, hooks and absent checks

- No `.golangci.yml`, depguard, forbidigo, gosec, revive, goimports, buf, pre-commit or pre-push check is configured in this repo.
- Default Go vet and gofmt are the only static gates. No validation hook ships in the repo.
- cgo files and tests use `//go:build cgo`; `nocgo.go`/`nocgo_test.go` use `!cgo`. No file uses a `race` tag.
- There is no `openssl`, `cgo_leakcheck`, sanitizer or FIPS build tag.
- No fuzz entry point, ASAN, Valgrind, general native alloc/free counter or coverage threshold is configured.
- Leak balance is tested only where an exact secure-heap counter exists (`ossl-go/ossl/concurrency_test.go`).
- An older design plan's sanitizer/leakcheck/Pinner/finalizer proposals are not mechanical checks; that plan is not in any repository.

## Running the checks locally

Put Go, a C compiler and pkg-config on PATH. Set `OPENSSL_PREFIX` to the OpenSSL installation prefix;
CI's prefix is `env.OPENSSL_PREFIX` in the workflow. Keep headers, runtime libraries and CLI from the same installation.

```sh
export OPENSSL_PREFIX=/path/to/openssl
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
| Known answers | digest_test, mac_test, kdf_test, cipher_sym tests | `ossl-go/ossl/digest_test.go`; `ossl-go/ossl/mac_test.go` (`TestMACVariants`) |
| Interop | CLI/stdlib checks and message/raw-digest cross-verification | `ossl-go/ossl/sign_digest_test.go` (`TestSignDigestNoDoubleHashEd25519`); `ossl-go/ossl/asym_test.go` |
| Abuse/negative | nil/empty/closed handles, sizes, options, tampering | `ossl-go/ossl/abuse_test.go`; `ossl-go/ossl/hardening_test.go` (`TestAEADSealErrNeverPanics`) |
| Concurrency | Separate accumulators, shared immutable keys/context, cipher Close | `ossl-go/ossl/concurrency_test.go`; `ossl-go/ossl/hardening_test.go` (`TestAEADCloseIsSafeAgainstInFlightOperations`) |
| API examples | example_test.go; examples with Output comments execute; TestDualProviderRouting asserts the FIPS one | `ossl-go/README.md` (§ A first program); `ossl-go/ossl/fips_test.go` (`TestDualProviderRouting`) |
| FIPS | fips_test and capability tests require the runtime ConfigDir's fipsmodule.cnf and ModulesDir's fips.so | `ossl-go/ossl/fips_test.go` (`fipsConfig`); `ossl-go/ossl/capability_test.go` (`TestCapabilityIsContextScoped`) |
| PKCS#11 | store tests, optional provider and SoftHSM | `ossl-go/scripts/ci.sh` (`head_`); `ossl-go/ossl/store_test.go` |

The binding's FIPS helper does not read OPENSSL_FIPS_CONFIG; server smoke's helper does (`citius-server/test/smoke/crypto/crypto_smoke_test.go` (`activatingFIPSConfig`)).
The preflight searches `<prefix>/ssl/fipsmodule.cnf`, while tests use runtime ConfigDir/ModulesDir. Those are not necessarily the same on vendor builds.

## Observed results

Run on a disposable copy of main with a newer vendor (distribution) OpenSSL 3.5 build than CI's, in a user sysroot (lib64). FIPS and PKCS#11 were absent, so their tests skipped.

| Check | Result |
|---|---|
| go list | One package; imports are C plus stdlib only |
| Preflight | Passed; warned FIPS module and PKCS#11 absent |
| fmt-check / vet / build | Passed |
| Script / test-race | Compiles and runs (the old `fipsConfig` compile failure is gone). Fails only on the two vendor assertions below; no data race reported |
| Normal tests / cgocheck2 | Same two failures: fewer usable curves than the hardcoded list (`ossl-go/ossl/capability_test.go` (`TestCurveSupportExceedsTLSGroups`)); SM4-CBC and SM4-GCM unavailable (`ossl-go/ossl/names_test.go` (`TestEveryCipherConstantResolves`)). No cgo pointer violation |
| nocgo | Build, vet and test passed |
| api-parity | Passed |
| Vendor FIPS setup (earlier review) | Server fips_setup.sh activated the self-checking vendor module in a temporary directory; CLI SHA256 passed and MD5 was rejected under fips=yes |

The source those probes exercised is unchanged on main. They are observations, not installed repo tests.
Because the script stops at test-race, such a vendor host never reaches cgocheck2/nocgo/api-parity through `scripts/ci.sh`; run those targets directly.
CI's own toolchain and upstream OpenSSL build were not executed here. The observed vendor mix is not a certification statement.
PKCS#11 hardware/token execution, native sanitizer/leak checks, timing measurements and the full server smoke/CI gate remain unconfirmed.