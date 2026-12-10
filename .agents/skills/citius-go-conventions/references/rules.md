# Go rules, enforcement, exceptions and findings

Evidence paths are relative to the parent directory containing the sibling Citius checkouts.
Evidence is each repo's default branch. Re-check paths, symbols and config before relying on them.
Server pins a released core in `citius-server/go.mod`, so server code may still use core's older `service` package names.

## Context, interfaces and errors

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R1.1–R1.3 | Core is adapter-free; root/errors are leaves; domain siblings do not import each other. | `citius-core/.golangci.yml` (`core-is-leaf`, `errors-is-leaf`, `policy-no-siblings`); `citius-core/go.mod` requires no adapter module. | lint (core depguard: leaves, siblings); adapters: review |
| R1.5 | Handlers take narrow factories; never cache a returned request-scoped instance. | `citius-server/internal/grpc/keymanagement/register.go` (`New`); `citius-core/policy/engine.go` (`EngineFactory`). | review |
| R1.8 | Small consumer/domain interfaces; implementations may return concrete types; service factories intentionally expose ports. | `citius-core/key/repository.go` (`ReadOnlyRepository`); `citius-core/service/key/key_orchestrator.go` (`OrchestratorFactory`). | review |
| R6.2 | ctx first in request operations; propagate cancellation; derive timeouts with deferred cancel, never store request ctx in a long-lived object. | `citius-plans/GOLDEN_RULES.md` (§ 6. Style and commits); SDK helper `citius-go-sdk/client/keymanagement/client.go` (`execWithTimeout`, `Client.CreateKey`). | review |
| R6.2 | OpenSSL Context has library/provider lifetime, not request cancellation; do not add context.Context mechanically to synchronous C APIs. | `ossl-go/ossl/libctx.go` (`NewContext`). | review |
| R2.1–R2.2 | Core/server services return domain errors; const op identifies the operation; wrap lower-layer/validator errors. | `citius-core/errors/errors.go` (`Op`, `New`, `Wrap`); `citius-plans/GOLDEN_RULES.md` (§ 2. Errors). | lint (forbidigo `fmt.Errorf`); op format: review |
| R2.1 | Pure key/policy/template validator fmt.Errorf is an explicit exception, not permission for service errors. | `citius-core/.golangci.yml` (`linters.exclusions.rules`); `citius-core/key/key.go` (`Key.CanPerformOriginatingCrypto`). | lint scope; review |
| R2.1 | SDK private errors and %w dial wrappers are a separate consumer model; ossl.Error represents OpenSSL queues. Do not require core errors in these layers. | `citius-go-sdk/client/internal/errors/errors.go`; `citius-go-sdk/client/internal/dial/dial.go` (`Connect`); `ossl-go/ossl/doc.go`. SDK lint does not forbid `fmt.Errorf`: `citius-go-sdk/.golangci.yml`. | review |
| R2.3 | Is/As and explicit codes, not message substrings; client/domain/proto numeric vocabularies are not interchangeable. | `citius-core/errors/codes.go` (`IsKeyNotFound`, `IsPolicyViolation`, `IsNotImplemented`); `citius-go-sdk/client/internal/errors/errors.go` (`CodeInternal`, `CodeNotImplemented`); `ossl-go/ossl/doc.go`. | lint (errorlint, partial); test; review |
| R2.4 | One domain→gRPC mapper; handlers do not create grpc/status errors directly. | `citius-server/internal/grpc/status/status.go` (`ToStatusError`). | review |
| R2.5–R2.6 | A1 sends outer domain message only; A2 logs direct unexpected errors and returns Internal `internal error`. Wrapped causes are not automatically logged by A2. | `citius-server/internal/grpc/status/status.go` (`ToStatusError`, `internalErrorMessage`); `citius-plans/GOLDEN_RULES.md` (§ 2. Errors). | review |
| R2.8 | No production panic/Exit/Fatal outside allowed core/server entrypoints/tests; local contract stubs never ship. | forbidigo and revive `deep-exit` in `citius-core/.golangci.yml` and `citius-server/.golangci.yml`; server entrypoint exclusions in `citius-server/.golangci.yml` (`linters.exclusions.rules`); `citius-plans/GOLDEN_RULES.md` (§ 2. Errors). | lint (os.Exit, log.Fatal/Panic, deep-exit); bare panic: review |
| R2.8 | ossl AEAD.Seal panic preserves cipher.AEAD's no-error contract; use SealErr at fallible service boundaries. Params use-after-free panic is a documented misuse guard, not normal control flow. | `ossl-go/ossl/cipher.go` (`AEAD.Seal`, `AEAD.SealErr`); `ossl-go/ossl/params.go` (`params.c`). | review; tests |

## Logging, naming and formatting

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R6.4 | Server structured slog keys/values; core no logging; fmt.Print is prohibited. Do not claim all logging APIs are mechanically denied. | `citius-plans/GOLDEN_RULES.md` (§ 6. Style and commits); `citius-server/internal/grpc/status/status.go` (`ToStatusError`); forbidigo `fmt.Print` in `citius-core/.golangci.yml` and `citius-server/.golangci.yml`. | lint (fmt.Print); remaining rule: review |
| R5.5 | Never log material, PINs or credentials; log stable IDs/operations, not secret payloads. | `citius-plans/GOLDEN_RULES.md` (§ 5. Security). | review |
| R6.5 | Aliases match a lowercase regex; Go filenames snake_case; document exported identifiers; consistent receivers. | revive `import-alias-naming`, `filename-format`, `exported`, `receiver-naming` in `citius-core/.golangci.yml`, `citius-server/.golangci.yml`, `citius-go-sdk/.golangci.yml`. | lint (revive: core/server/SDK); review (ossl-go) |
| R6.5 | Use Go initialisms for handwritten identifiers (`ID`, not `Id`); do not rename generated fields by hand. | `citius-core/id.go` (`NewID`). | lint (revive `var-naming`, partial); review |
| GO-4 | gofmt/goimports for handwritten code. Never invent a format `--check` flag. | `formatters` in `citius-core/.golangci.yml`, `citius-server/.golangci.yml`, `citius-go-sdk/.golangci.yml` (golangci-lint `run` reports unformatted files outside excluded paths); `ossl-go/Makefile` (target `fmt-check`). | lint (core/server/SDK); CI (ossl-go) |
| R6.1 | Comments explain why; no plan/finding/ticket IDs in code. | `citius-plans/GOLDEN_RULES.md` (§ 6. Style and commits). | review |

## Tests, generics and concurrency

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R4.1 | Scenario table tests, t.Run and require for prerequisites; helpers call t.Helper; testify is test-only. SDK also uses assert for nonfatal checks. | `citius-core/service/key/key_transform_orchestrator_test.go`; `citius-go-sdk/client/keymanagement/keymanagement_test.go` (`startServer`, `TestCreateKey`); depguard `no-test-deps-in-prod` in core/server/SDK `.golangci.yml`. | lint (testify fence); test design: review |
| R4.2 | Negative transport tests assert exact status.Code; ordinary verification false is not necessarily an error. | `citius-server/test/smoke/crypto/provider_requirements_smoke_test.go` (`TestSmoke_CreateKey_providerRequirementsChooseTheProvider`); `citius-core/service/crypto/crypto_orchestrator_impl.go`; `citius-plans/GOLDEN_RULES.md` (§ 4. Tests). | test; review |
| R4.3 | Use real wiring/backend contracts, and state which backends are actually exercised. | `citius-server/internal/cmd/server/testable.go` (`NewTestableServer`); `citius-server/internal/provider/contract_test.go` (`TestBackends_alwaysSetProviderOutput`). | test (partial provider coverage) |
| R4.4–R4.7 | Negative controls, unchanged conformance assertions and independent vectors; scenario results, not mock/getter-only tests. | `citius-plans/GOLDEN_RULES.md` (§ 4. Tests). | review |
| GO-1 | Constrain reusable generic helpers to the operations they need: comparable for set/cache keys, any for timeout results. Do not force generics into every API. | `citius-core/service/key/transfer_plan.go` (`sharesAny`); `citius-server/vault-storage/key/cache.go` (`cache`, `lruCache`); `citius-go-sdk/client/keymanagement/client.go` (`execWithTimeout`). | review |
| GO-2 | Synchronous APIs first; goroutines have known shutdown/lifetime; synchronize all shared mutation. RLock cannot protect a mutating LRU get. | `citius-server/vault-storage/key/cache.go` (`lruCache.get`); `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository.GetKeyByName`). | race tests (configured scopes); review |
| GO-3 | C owners must be explicitly closed/unloaded; missed Close leaks; most stateful handles are not concurrent-safe. Check latched Hash/MAC Err before trusting bytes. | `ossl-go/ossl/doc.go`; `ossl-go/ossl/secure.go` (`SecureBuffer.Close`). | ossl test/race/cgocheck2; review |

## Lint configuration

Core, server and SDK each have a golangci-lint v2 config with `linters.default: none`; read the enabled list and settings there, not a copy.
ossl-go has no golangci config; its gate is `ossl-go/scripts/ci.sh`.
The golangci-lint version is pinned per repo in CI: `citius-core/.github/workflows/ci.yml`, `citius-server/.github/workflows/ci.yml`, `citius-go-sdk/.github/workflows/merge-gate.yml`. They differ; use the one pinned for the repo you change.

| Enforcement detail | Where to check |
|---|---|
| Core root/errors leaf allowlists and sibling deny rules for policy, key, provider, template and crypto. `service/` is deliberately not covered. | `citius-core/.golangci.yml` (`core-is-leaf`, `errors-is-leaf`, `*-no-siblings`). |
| No depguard rule for core adapters or thin server handlers; these are review. | `citius-core/.golangci.yml`; `citius-server/.golangci.yml`. |
| Testify denied in production code. | `no-test-deps-in-prod` in core, server and SDK `.golangci.yml`. |
| forbidigo: fmt.Print, os.Exit, log.Fatal/Panic everywhere; fmt.Errorf in core/server only, with core's entity-validator exception. Not log.Printf, not panic, not grpc/status. | forbidigo `forbid` in each `.golangci.yml`. |
| Server forbidigo exemptions for `internal/cmd/server/main/` and `bootstrap/zitadel/interactive-login/`. | `citius-server/.golangci.yml` (`linters.exclusions.rules`). |
| Tests exclude cyclop/errcheck/forbidigo/gosec (SDK also gocognit). | `linters.exclusions.rules` in each `.golangci.yml`. |
| Excluded paths (core also `store`): check before relying on a clean result. | `linters.exclusions.paths` and `formatters.exclusions.paths` in each `.golangci.yml`. |

## Modules and real checks

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| GO-5 | Read module paths/go directives, not folder guesses; the SDK depends on `citius-api-go`, never the server. Embedded mode lives in the server. | `citius-go-sdk/go.mod`; `citius-server/embed/embed.go`. | review; build |
| GO-5 | Server go.work includes root/vault-storage only; setup-auth is separate with GOWORK=off. Root `./...` does not reach vault-storage. | `citius-server/go.work`; `citius-server/Makefile` (targets `test-race`, `lint-go`). | CI (explicit subset); review |
| GO-5 | Server's vault-storage replace is deliberate co-location; replaces are not inherited by consumers. SDK examples are separate modules outside its CI. | `citius-server/go.mod`; `citius-go-sdk/examples/mtls/go.mod`. | review |
| R6.6 | Run the affected repo gate, stage explicit paths; no bypass/amend, push only when asked. | `citius-plans/GOLDEN_RULES.md` (§ 6. Style and commits); `citius-server/.githooks/pre-push`. | hook (server pre-push, after `make hooks`); review |

Commands below are from checked files; they are not claims of execution or read-only operation.
Use the module root. Generation, format-write and test artifacts write state. Check `make help` or the workflow first; targets change.

| Repo | Command | Scope and evidence |
|---|---|---|
| Core | `go build ./...`; `go vet ./...`; `go test ./... -race -count=1`; `golangci-lint run` | No Makefile or hooks on main; steps from `citius-core/.github/workflows/ci.yml`. Store generation config: `citius-core/proto/buf.gen.yaml`. |
| Server | `make ci` | `citius-server/Makefile` (target `ci`: lint, test-race, smoke). CI runs `make proto` first: `citius-server/.github/workflows/ci.yml`. |
| Server | `make test-race`; `make smoke`; `make lint-go` | `citius-server/Makefile` (targets `test-race`, `smoke`, `lint-go`). Smoke does not run with race. |
| Server | `make lint-proto`; `make proto` | `citius-server/Makefile` (targets `lint-proto`, `proto`); the header comment mentions buf breaking, check the target. |
| SDK | `golangci-lint run ./client/...`; `go test ./client/... -race -count=1` | No `ci` target; steps from `citius-go-sdk/.github/workflows/merge-gate.yml`; `citius-go-sdk/Makefile` (targets `lint-go`, `test-race`). |
| OpenSSL | `./scripts/ci.sh`; `./scripts/ci.sh --preflight-only` | `ossl-go/scripts/ci.sh` (CI runs it); preflight is not crypto execution. |
| OpenSSL | `make ci` | `ossl-go/Makefile` (target `ci`); the script additionally builds. |


## Verification limits

- Claims come from reading each default branch; no repo gate was run for them.
- The `vault_plugin` tag, optional OpenSSL FIPS/PKCS#11 modes and SDK example modules are outside the default gates.
