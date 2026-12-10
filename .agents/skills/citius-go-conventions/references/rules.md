# Go rules, enforcement, exceptions and findings

Evidence paths are relative to the parent directory containing the sibling Citius checkouts.
Cited disk lines were verified with `grep -n`.
Snapshot HEADs: core `2d50ccb`, server `7df13bd`, SDK `0855763`, ossl-go `279f497`.
Existing uncommitted config/workflow edits are part of the inspected working tree; HEAD alone is not a complete reproduction.

## Context, interfaces and errors

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R1.1–R1.3 | Core is adapter-free; root/errors are leaves; domain siblings do not import each other. | `citius-core/.golangci.yml:30`/`:42`/`:55`/`:125`. | lint (depguard) |
| R1.5 | Handlers use narrow factories; never cache a returned request-scoped instance. | `citius-server/.golangci.yml:37`; `citius-core/policy/engine.go:87`. | lint; caching: review |
| R1.8 | Small consumer/domain interfaces; implementations may return concrete types; service factories intentionally expose ports. | Boundary style `citius-server/Boundary-Patterns/Boundary (HashiCorp)/Go Style & Architecture Guidelines for Boundary.md:300`/`:322`/`:337`; `citius-core/key/repository.go:14`; factory `citius-core/service/key_orchestrator.go:71`. | review |
| R6.2 | ctx first in request operations; propagate cancellation; derive timeouts with deferred cancel, never store request ctx in a long-lived object. | `citius-plans/GOLDEN_RULES.md:77`; SDK helper `citius-go-sdk/client/keymanagement/client.go:75`/`:78`/`:79`; Boundary style guide `:412`. | review |
| R6.2 | Low-level OpenSSL Context has library/provider lifetime, not request cancellation; do not add context.Context mechanically to synchronous C APIs. | `ossl-go/ossl/libctx.go:17`/`:42`/`:55`; synchronous baseline Boundary style guide `:378`. | review |
| R2.1–R2.2 | Core/server services return domain errors; const op identifies the operation; wrap lower-layer/validator errors. | `citius-core/errors/errors.go:3`/`:19`/`:30`/`:39`; `citius-plans/GOLDEN_RULES.md:31`/`:32`. | lint (forbidigo); op format: review |
| R2.1 | Pure key/policy/template validator fmt.Errorf is an explicit exception, not permission for service errors. | `citius-core/.golangci.yml:193`/`:194`; `citius-core/key/key.go:109`. | lint scope; review |
| R2.1 | SDK private errors and %w dial wrappers are a separate consumer model; ossl.Error represents OpenSSL queues. Do not require core errors in these layers. | `citius-go-sdk/client/internal/errors/errors.go:31`/`:37`; `citius-go-sdk/client/internal/dial/dial.go:30`; `ossl-go/ossl/doc.go:33`. | review |
| R2.3 | Is/As and explicit codes, not message substrings; client/domain/proto numeric vocabularies are not interchangeable. | `citius-core/errors/codes.go:62`/`:71`/`:80`; SDK abbreviated iota `citius-go-sdk/client/internal/errors/errors.go:11`/`:15`; `ossl-go/ossl/doc.go:37`. | lint (errorlint, partial); test; review |
| R2.4 | One domain→gRPC mapper; handlers do not create grpc/status errors directly. | `citius-server/.golangci.yml:83`/`:84`; `citius-server/internal/grpc/status/status.go:41`; core adapter denylist `citius-core/.golangci.yml:125`. | lint (forbidigo/depguard) |
| R2.5–R2.6 | A1 sends outer domain message only; A2 logs direct unexpected errors and returns Internal `internal error`. Wrapped causes are not automatically logged by A2. | `citius-server/internal/grpc/status/status.go:41`/`:49`/`:54`; decisions `citius-server/docs/design-2026/RETAIN_FOLLOWUPS_PLAN.md:16`/`:17`. | review |
| R2.8 | No production panic/Exit/Fatal outside allowed core/server entrypoints/tests; local contract stubs never ship. | `citius-core/.golangci.yml:158`/`:160`/`:162`; server entrypoint exception `citius-server/.golangci.yml:117`/`:120`; `citius-plans/GOLDEN_RULES.md:112`/`:113`. | lint (default build scope) |
| R2.8 | ossl AEAD.Seal panic preserves cipher.AEAD's no-error contract; use SealErr at fallible service boundaries. Params use-after-free panic is a documented misuse guard, not normal control flow. | `ossl-go/ossl/cipher.go:194`/`:205`/`:211`; `ossl-go/ossl/params.go:167`/`:171`. | review; tests |

## Logging, naming and formatting

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R6.4 | Server structured slog keys/values; core no logging; fmt.Print is prohibited. Do not claim all logging APIs are mechanically denied. | `citius-plans/GOLDEN_RULES.md:79`; `citius-server/internal/grpc/status/status.go:49`; `citius-core/.golangci.yml:154`. | lint (fmt.Print); remaining rule: review |
| R5.5 | Never log material, PINs or credentials; log stable IDs/operations, not secret payloads. | `citius-plans/GOLDEN_RULES.md:70`; older guide agrees on sensitive data `citius-server/docs/GO_CODING_GUIDELINES.md:662`. | review |
| R6.5 | Aliases match lowercase regex; Go filenames snake_case; document exported identifiers and consistent receivers. | `citius-core/.golangci.yml:170`/`:177`/`:179`/`:180`/`:182`; golden `citius-plans/GOLDEN_RULES.md:80`. | lint (core/server revive); review (SDK/ossl) |
| R6.5 | Use Go initialisms for handwritten identifiers; don't copy Boundary's Id exception over Citius's ID APIs or rename generated fields by hand. | Boundary exception `citius-server/Boundary-Patterns/Boundary (HashiCorp)/Go Style & Architecture Guidelines for Boundary.md:102`; actual core `citius-core/key/repository.go:14`; SDK alias migration described `citius-server/docs/design-2026/CODE_SHARING_MODULE_TOPOLOGY.md:248`. | lint (var-naming, partial); review |
| GO-4 | gofmt/goimports for handwritten code; configured formatters are distinct from enabled linters. Never invent a format --check flag. | `citius-core/.golangci.yml:208`/`:210`/`:211`; `citius-server/.golangci.yml:138`; ossl explicit check `ossl-go/Makefile:80`/`:81`. | CI (ossl); core/server formatting coverage: review |
| R6.1 | Comments explain why; no plan/finding/ticket IDs in code. Existing comments need review; new process IDs are diff-checked. | `citius-plans/GOLDEN_RULES.md:76`; `citius-core/Makefile:100`/`:101`; `citius-server/Makefile:188`/`:189`. | hook/lint-diff (added comments); review |

## Tests, generics and concurrency

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R4.1 | Scenario table tests, t.Run and require for prerequisites; helpers call t.Helper; testify is test-only. SDK also uses assert for nonfatal checks. | `citius-core/service/key_transform_orchestrator_test.go:18`/`:53`/`:66`; SDK `citius-go-sdk/client/keymanagement/keymanagement_test.go:15`/`:16`/`:106`/`:254`; core prod depguard `citius-core/.golangci.yml:142`. | lint (prod dependency); test design: review |
| R4.2 | Negative transport tests assert exact status.Code; ordinary verification false is not necessarily an error. | `citius-server/test/smoke/crypto/provider_requirements_smoke_test.go:88`; core verification `citius-core/service/crypto_orchestrator_impl.go:318`; golden `citius-plans/GOLDEN_RULES.md:55`. | test; review |
| R4.3 | Use real wiring/backend contracts, and state which backends are actually exercised. | `citius-server/internal/cmd/server/testable.go:45`; contract list `citius-server/internal/provider/contract_test.go:29`/`:30`. | test (partial provider coverage) |
| R4.4–R4.7 | Negative controls, unchanged conformance assertions and independent vectors; scenario results, not mock/getter-only tests. | `citius-plans/GOLDEN_RULES.md:57`/`:58`/`:59`/`:60`. | review; hook warns on changed assertions |
| GO-1 | Constrain reusable generic helpers according to actual operations: comparable intersection/cache keys, any result for timeout wrappers. Do not force generics into every API. | `citius-core/service/transfer_plan.go:149`; `citius-server/vault-storage/key/cache.go:5`/`:18`; SDK timeout `citius-go-sdk/client/keymanagement/client.go:75`. | review |
| GO-2 | Synchronous APIs first; goroutines have known shutdown/lifetime; synchronize all shared mutation. RLock cannot protect mutating LRU get. | Boundary style guide `citius-server/Boundary-Patterns/Boundary (HashiCorp)/Go Style & Architecture Guidelines for Boundary.md:378`/`:390`; `citius-server/vault-storage/key/cache.go:40`; `citius-server/vault-storage/key/vault_repository.go:388`. | race tests (configured scopes); review |
| GO-3 | C owners must be explicitly closed/unloaded; missed Close leaks; most stateful handles are not concurrent-safe. Check latched Hash/MAC Err before trusting bytes. | `ossl-go/ossl/doc.go:8`/`:9`/`:19`/`:39`; secure buffer cleanup `ossl-go/ossl/secure.go:171`/`:176`. | ossl test/race/cgocheck2; review |

## Exact core/server lint configuration

Both use golangci config version 2, `linters.default: none`, module download mode readonly.
Evidence: `citius-core/.golangci.yml:1`/`:3`/`:5`; `citius-server/.golangci.yml:1`/`:3`/`:5`.
The complete enabled list is identical, at lines 7–21 in both files:

| Linter | What to review |
|---|---|
| cyclop | Complexity max 15. |
| depguard | Import-layer and test-dependency policies. |
| errcheck | Returned errors; tests are excluded from this linter. |
| errorlint | Wrapping and Is/As mistakes, not all semantic code checks. |
| exhaustive | Enum switches; default-signifies-exhaustive is enabled. |
| forbidigo | Specific prohibited calls, with package/file exclusions. |
| gocognit | Cognitive complexity threshold 20. |
| gosec | Static security hints; tests excluded; not a security audit. |
| govet | enable-all except fieldalignment. |
| ineffassign | Ineffective assignments. |
| misspell | Spelling. |
| nilerr | Suspicious nil error returns. |
| revive | Exported docs, var/receiver naming, deep-exit, dot imports, alias and filename regex. |
| staticcheck | Static Go correctness checks. |
| unused | Unused declarations. |

Settings evidence: `citius-core/.golangci.yml:24`/`:149`/`:165`/`:167`/`:169`/`:170`/`:179`/`:182`.
Do not add “golint”, “gofmt” or “goimports” to the linter count.

| Enforcement detail | Checked evidence |
|---|---|
| Core strict root/errors leaf allowlists; five sibling deny rules. | `citius-core/.golangci.yml:30`/`:42`/`:55`/`:68`/`:81`/`:94`/`:109`. |
| Core denies server, HashiCorp, ossl-go, Zitadel and grpc/status adapters. | `citius-core/.golangci.yml:125`. |
| Server non-test handlers deny core key/store, server storage/db/provider/app, Vault and ossl-go. | `citius-server/.golangci.yml:37`/`:46`/`:50`/`:52`/`:54`/`:56`/`:58`. |
| Generated provider ProviderInfo is explicitly allowed in handlers as a core port type, not an adapter bypass. | `citius-server/.golangci.yml:47`/`:48`/`:49`. |
| Testify denied in production in both repos. | `citius-core/.golangci.yml:142`; `citius-server/.golangci.yml:63`. |
| Core forbids fmt.Print, fmt.Errorf, os.Exit, log.Fatal/Panic and panic; pure entity fmt.Errorf exception. | `citius-core/.golangci.yml:154`/`:156`/`:158`/`:160`/`:162`/`:193`/`:194`. |
| Server also centralizes grpc/status constructors; main/interactive-login exempt from forbidigo; mapper exempt for status calls. | `citius-server/.golangci.yml:75`/`:83`/`:86`/`:117`/`:120`/`:124`. |
| Tests exclude cyclop/errcheck/forbidigo/gosec; generated-lax and standard presets apply. | `citius-core/.golangci.yml:184`/`:196`/`:197`/`:198`/`:199`/`:200`; server `:108`/`:131`. |
| Core excludes store/gen/vendor/third_party/builtin/examples; server excludes generated/vendor-like trees. Check exclusions before relying on a clean result. | `citius-core/.golangci.yml:201`/`:202`; `citius-server/.golangci.yml:108`. |
| Configured formatters: gofmt/goimports; no explicit core/server fmt-check target in make ci. | `citius-core/.golangci.yml:208`; `citius-server/.golangci.yml:138`; core/server ci dependencies `citius-core/Makefile:51`; `citius-server/Makefile:83`. |
| Hosted golangci-lint tool version v2.14.0; action itself is tag-pinned, not SHA-pinned. | `citius-core/.github/workflows/ci.yml:32`/`:37`; `citius-server/.github/workflows/ci.yml:63`/`:68`. |

## Modules and real checks

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| GO-5 | Read module paths/go directives, not folder guesses; main SDK stays remote-only and embedded remains opt-in. | `citius-go-sdk/go.mod:1`/`:3`; `citius-go-sdk/embedded/go.mod:1`; topology decision `citius-server/docs/design-2026/MODULE_TOPOLOGY_EXECUTION_PLAN.md:356`/`:377`. | review; build |
| GO-5 | Server go.work includes root/vault-storage only; setup-auth is separate with GOWORK=off. Do not assume root checks reach every module. | `citius-server/go.work:3`/`:5`; `citius-server/Makefile:149`/`:150`. | CI (explicit subset); review |
| GO-5 | Core local API/provider replace is an unreleased development snapshot; server vault-storage co-location replacement is deliberate; dependency replaces are not inherited by consumers. Verify releases without relying on a developer workspace. | `citius-core/go.mod:30`/`:34`/`:35`; `citius-server/go.mod:116`; embedded explicit replacements `citius-go-sdk/embedded/go.mod:114`/`:117`/`:119`/`:122`/`:127`. | review |
| R6.6 | Run affected repo gate, preserve hook requirements, stage explicit paths; no bypass/amend, push only when asked. | `citius-plans/GOLDEN_RULES.md:81`; core/server CI lines below. | hook; review |

Commands below are from checked files. They are not claims of execution or read-only operation.
Use the appropriate module root. Generation, format-write, test artifacts and hook setup can write state.

| Repo | Exact command/target | Scope and evidence |
|---|---|---|
| Core | `make ci BASE=origin/main` | `Makefile:51`/`:88`/`:99`; hosted `citius-core/.github/workflows/ci.yml:43` selects PR base/main. |
| Core | `golangci-lint run ./...`; from proto `buf lint` | `citius-core/Makefile:91`/`:94`; lint-diff at `:101`. |
| Core | `go test ./... -race -count=1` | `citius-core/Makefile:72`. |
| Core | `make proto` | Writes canonical store generation; `citius-core/Makefile:113`/`:116`. |
| Server | `make ci BASE=origin/main` | `citius-server/Makefile:83`; hosted workflow `:74`; hosted `make proto` at `citius-server/.github/workflows/ci.yml:60` writes output first. |
| Server | `golangci-lint run ./...`; from vault-storage same command | `citius-server/Makefile:172`/`:179`; nested module uses parent settings. |
| Server | `go test ./internal/... ./vault-storage/... ./bootstrap/zitadel/interactive-login -race -count=1` | `citius-server/Makefile:148`; setup-auth separate `GOWORK=off go test ./... -race -count=1` at `:150`. |
| Server | `go test ./test/smoke/... -v -count=1` | `citius-server/Makefile:161`; smoke is not run with race here. |
| Server | From proto `buf lint`; `make proto` | `citius-server/Makefile:182`/`:206`; top comment says breaking, but actual target does not run buf breaking. |
| SDK | `make ci`; `go test ./client/... -race -count=1`; `go vet ./client/...` | `citius-go-sdk/Makefile:62`/`:34`/`:45`; lint command `:50`. No embedded coverage in this target. |
| OpenSSL | `./scripts/ci.sh`; `./scripts/ci.sh --preflight-only` | `ossl-go/scripts/ci.sh:23`/`:113`/`:119`; preflight is not crypto execution. |
| OpenSSL | `make ci` | `ossl-go/Makefile:86`; vet, fmt-check, race, cgocheck2, nocgo, api-parity. Script additionally builds. |
| OpenSSL | `gofmt -l .`; `GOEXPERIMENT=cgocheck2 go test -count=1 ./...` | `ossl-go/Makefile:81`/`:72`; non-cgo build/vet/test at `:42`/`:43`/`:44`. |


## Verification limits

- Read-only core import inspection/vet passed; core lint found exactly GO-F1's three forbidigo issues.
- gofmt listing across four Go roots reported no unformatted files; this is a snapshot check, not a persistent CI guarantee.
- Installed Go 1.26.0 cannot satisfy SDK's 1.26.1 minimum (`citius-go-sdk/go.mod:3`); SDK full gate was not executed.
- OpenSSL preflight found 3.5.8 with no optional FIPS/PKCS#11 infrastructure; no certified-provider execution established.
- Full/race/smoke suites, embedded module, native Vault tag, publication and vulnerability scan outcomes are unconfirmed.
