---
name: citius-go-conventions
description: "Use before changing or reviewing handwritten Go across citius-core, citius-server, citius-go-sdk and ossl-go: context, errors, slog, naming, tests, concurrency, generics, formatting and module boundaries. Includes exact enforcement scopes and deliberate low-level exceptions."
---
# Cross-repo Go conventions

Use with the affected repo's conventions, not instead of them.
Core/server have shared domain rules; SDK and OpenSSL are consumers with different error and lifetime contracts.
Generated Go is governed by `agilecrypto-contracts`, not handwritten-style edits.

## Layout and dependency direction

| Location | Owns | Dependencies |
|---|---|---|
| Core root and `errors/` | Shared vocabulary; domain errors. | Explicit depguard leaf allowlists. |
| Core domain packages | Entities, ports, options, validators. | No sibling-context imports. |
| Core `service/` | Cross-domain use cases. | Core ports; no server/Vault/ossl/Zitadel adapter. |
| Server handlers | Transport, authorization, request/response plumbing. | Narrow factories; no direct storage/provider implementation. |
| Server wiring/adapters; `vault-storage/` module | Composition and implementation. | Core plus backend libraries; nested module needs its own checks. |
| SDK `client/` | Remote client API and local error model. | API/core contracts; no server in main SDK module. |
| SDK `embedded/` | Opt-in direct handler clients, separate module. | Server embed package and main SDK. |
| `ossl-go/ossl/` | OpenSSL/cgo ownership and low-level errors. | OpenSSL and standard library; explicit Close/Unload. |

Directory names are not module paths: SDK is `github.com/agile-crypto/go-sdk`.
The server's go.work includes root and vault-storage, not every sibling repo or setup-auth module.
See [rules and topology](references/rules.md) before changing go.mod/go.work/replace.

## Before you change code

1. Identify the module and package; read its go.mod, Makefile and effective lint config.
2. Navigate with the existing graph, then confirm definitions and callers in source.
3. Preserve core leaves, sibling isolation and thin handlers (R1.1–R1.5).
4. Determine the package's error model: domain, SDK, or OpenSSL; do not equate numeric codes.
5. Trace ctx from caller through helper, timeout and factory; record any long-lived context explicitly.
6. Identify mutable state, cancellation, goroutine shutdown, locks and C handle ownership.
7. Add scenario tests and exact error/code assertions before implementation changes.
8. Read existing exceptions/findings before copying code or adding lint exclusions.
9. For public signatures, generated types or dependency versions, use `agilecrypto-contracts`.

## Important rules

1. **R6.2:** ctx first in request APIs; propagate it and cancel derived timeouts. OpenSSL Context is not request context.
2. **R1.8:** Define focused consumer/domain ports. Return concrete implementations where useful; factories intentionally return service interfaces.
3. **R2.1–R2.2:** Core/server services use domain New/Wrap with op; pure entity validators may return ordinary errors for wrapping.
4. **R2.3–R2.6:** Use Is/As and exact codes; central gRPC mapping; preserve A1/A2 disclosure limits.
5. **R6.4:** Server uses slog key/value logging; core has no logging. Never log key bytes or credentials.
6. **R2.8:** No production panic/Exit/Fatal in core/server outside allowed entrypoints; contract stubs must not ship.
7. **R6.5:** Lowercase import aliases, snake_case filenames, documented exports and consistent initialisms.
8. **R4.1–R4.2:** Table tests with t.Run, t.Helper and require for prerequisites; assert exact domain/gRPC errors.
9. **R4.4–R4.7:** Negative controls and independent crypto results; no weakened assertions or mock-only success proof.
10. **GO-1:** Use constrained generics for real reusable behavior, as in cache/intersection/timeout helpers; avoid needless abstraction.
11. **GO-2:** Prefer synchronous APIs; goroutines have an owner and shutdown path. Protect all mutations, including LRU reads.
12. **GO-3:** Close/Unload C handles explicitly and obey documented concurrency; no finalizer safety net.
13. **GO-4:** Format handwritten Go with gofmt/goimports; configured formatters are not an automatic formatting gate in every repo.
14. **GO-5:** Check every affected module separately; local replace/go.work can mask release-time dependencies.
15. **R6.1/R6.6:** Explain why in comments; no process IDs in code; explicit staging, no bypass/amend, push only when asked.

## Before you commit

These are real repo targets. Run them only with an appropriate toolchain and normal change authorization.
Full gate results remain unconfirmed; some generate/build/test steps write files.

| Repo | Local gate and scope | Evidence |
|---|---|---|
| Core | `make ci BASE=origin/main`: hooks, lint and race tests. | `citius-core/Makefile:51`/`:88`; CI `:43`. |
| Server | `make ci BASE=origin/main`: lint, races, smoke; includes vault-storage and separate setup-auth tests. | `citius-server/Makefile:83`/`:148`/`:150`/`:161`. |
| SDK | `make ci`: client lint and race tests only. | `citius-go-sdk/Makefile:62`/`:34`/`:50`. |
| OpenSSL wrapper | `./scripts/ci.sh`: format, vet, build, race, cgocheck2, non-cgo and API parity. | `ossl-go/scripts/ci.sh:113`/`:119`. |

Core/server CI pins golangci-lint v2.14.0, not a single universal config for all Go repos.
Both enable exactly 15 linters: cyclop, depguard, errcheck, errorlint, exhaustive,
forbidigo, gocognit, gosec, govet, ineffassign, misspell, nilerr, revive, staticcheck, unused.
gofmt/goimports are formatters, not two extra linters.
SDK has a lint target but no repo-local config/hosted workflow was found; OpenSSL uses its own script.
Review generated/test/build-tag exclusions and missing modules before describing a gate as complete.
Do not run format-write, tidy or generation as a supposedly read-only check.

## Reviewer checklist

- [ ] Correct module and dependency direction; no accidental SDK remote→server dependency.
- [ ] ctx and error model match this layer; no string-based error classification.
- [ ] Logs use structured safe values and never expose key/credential data.
- [ ] Goroutines/locks/C handles have ownership, shutdown and concurrent-use tests.
- [ ] Table tests cover failure paths and exact codes; crypto uses independent reference evidence.
- [ ] All affected nested modules/build tags are checked; skips and toolchain failures are named.
- [ ] Changes to lint exclusions or assertions have specific evidence, not convenience rationale.


## References

- [Full rules, exact linters, commands, exceptions and findings](references/rules.md).
- [Compact AGENTS rules](RULES.md).
- Use `citius-boundary-pattern` for architecture and `citius-security-review` for sensitive changes.
