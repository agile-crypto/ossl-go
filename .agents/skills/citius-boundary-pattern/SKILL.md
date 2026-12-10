---
name: citius-boundary-pattern
description: "Use before planning, changing or reviewing Citius Go architecture: Boundary-inspired repositories, domain wrappers, functional options, errors, factories and thin handlers. Distinguish implemented patterns, documented differences and unexplained deviations."
---
# Citius Boundary pattern

Citius borrows patterns from HashiCorp Boundary; it is not a Boundary clone.
The implementation is the authority. A design diagram is not implementation evidence.
Use this with the repo-specific conventions and `citius-go-conventions`.

## Scope and source order

| Repo | Application of this skill |
|---|---|
| `citius-core` | Vocabulary, bounded contexts, ports, domain wrappers and application services. |
| `citius-server` | Composition, gRPC handlers, provider adapters and nested `vault-storage`. |
| `citius-go-sdk` | Consumer ports, shared vocabulary and options; remote clients only, not a domain repository layer. |
| `ossl-go` | Provider-side dependency boundary and explicit lifetimes; not the server architecture or its error model. |

Read current code and lint config first, then `citius-plans/GOLDEN_RULES.md` and `citius-plans/DESIGN_GOALS.md`.
Boundary examples and older plans explain intent, not current paths or guarantees.
Evidence paths in the references are relative to the Citius workspace root and taken from each default branch.
Re-check them against the change's working tree before using them in a review.

## Layout

| Path | Owns | May depend on |
|---|---|---|
| `citius-core/` root; `errors/` | Vocabulary; domain error leaf. | Their explicit depguard allowlists. |
| Core `key/`, `policy/`, `provider/`, `template/`, `crypto/` | Single bounded contexts and contracts. | Vocabulary and declared external types; no sibling context imports. |
| Core `service/`, `service/key/`, `service/crypto/` | Cross-context use cases. | Domain ports, not server adapters. |
| Core `proto/store/` → `store/` | Canonical persistence messages. | Generated protobuf runtime. |
| Server `internal/grpc/` | Per-service transport and resource authorization. | Narrow core factories and contract messages. |
| Server `internal/cmd/server/`, `internal/app/` | Deployment composition and startup checks. | Ports and concrete adapters. |
| Server `vault-storage/`, `internal/provider/` | Storage and crypto adapters. | Core contracts, backend libraries. |
| Server `embed/` | In-process embedded mode over the same wiring. | Server wiring. |
| SDK `client/` | Remote clients. | `citius-api-go` only; never the server. |
| `ossl-go/ossl/` | OpenSSL/cgo handles. | OpenSSL and Go standard library. |

## Before you change code

1. Identify the bounded context, application service, adapter and consumer affected.
2. Consult the existing graph for navigation; verify its locations in source.
3. Read [the pattern map](references/patterns.md), including the difference column.
4. Trace one request through authorization, conversion, factory, service and repository/provider.
5. Record dependency direction, ownership, request lifetime and concurrency guarantees.
6. Decide whether a port is local or remotable. Do not remote raw key repository writes.
7. Name unsupported fields and operations; return an error rather than pretending success.
8. Read [known findings](references/findings.md) before copying an existing implementation.
9. For contract changes also use `agilecrypto-contracts`; for key/auth/storage use `citius-security-review`.

## Important rules

1. **R1.1–R1.3:** Core is adapter-free; vocabulary/error leaves and sibling isolation are enforced separately.
2. **R1.4:** Cross-aggregate workflows live in core `service/`, not in a handler or a domain sibling.
3. **R1.5:** A handler calls only its injected factories. Do not retain a returned request-scoped object.
4. **R1.8:** Consumers take the narrowest useful port; read-only does not mean material-free.
5. **R1.9:** New remotable ports use explicit semantics, ctx, errors and pagination; legacy local key writes are a documented exception.
6. **R6.2:** Options resolve defaults inside their owning domain; do not pass closures across a remote boundary.
7. **R2.1–R2.4:** Core/server services return domain errors and use the single gRPC mapper.
8. **R2.5–R2.6:** Preserve A1 outer-message disclosure and A2 unexpected-error sanitization.
9. **R3.1–R3.4:** Validate cheap inputs, authorize before protected access, reject unconsumed fields, and validate again in the service.
10. **R1.6/R5.1:** Core owns mappings; clone catalogue messages before returning them. Do not confuse metadata with stored material.
11. **BP-1:** Prove aggregate atomicity and shared synchronization; a repository-local lock is not a deployment-wide transaction.
12. **BP-2:** A wrapping comment or ciphertext field does not encrypt data; prove the runtime wrapping path.
13. **BP-3:** Deferred events, schedulers, oplogs and native Vault wiring are not production capabilities.
14. **R2.8/R4.1–R4.6:** No shipping panic stubs; test negative behavior, real wiring and independent crypto results.
15. **R1.10:** Respect each generation owner: generated-only repos and canonical core `store/` are explicit exceptions; never commit `graphify-out/`.

## Before you commit

Run from the affected module root. Gates differ per repo; check `make help` and the CI workflow on main before relying on this table.

| Repo | Local gate | Source |
|---|---|---|
| Core | No Makefile: run the CI steps (build, vet, race tests, golangci-lint at the pinned version). | `citius-core/.github/workflows/ci.yml`. |
| Server | `make ci` (lint, race tests, smoke); `make hooks` installs the pre-push hook that runs it. | `citius-server/Makefile` (targets `ci`, `hooks`); `citius-server/.githooks/pre-push`; `citius-server/.github/workflows/ci.yml`. |
| SDK | No `ci` target: lint and race-test `./client/...` as CI does. | `citius-go-sdk/.github/workflows/merge-gate.yml`; `citius-go-sdk/Makefile`. |
| OpenSSL wrapper | `./scripts/ci.sh` | `ossl-go/scripts/ci.sh`; reports optional infrastructure separately. |

Server CI runs `make proto` before `make ci`; generation writes files and needs deliberate ownership review.
Lint is not a proof of caching safety, wrapping, audit or every build tag.
Use a compatible toolchain and report skips rather than broadening exclusions.
Re-check the diff, tests and consumers; stage explicit paths only.
Do not bypass hooks, amend or push without the required human instruction (R6.6).

## Reviewer checklist

- [ ] Correct layer and narrow port; no sibling/adaptor shortcut.
- [ ] Actual request ctx and dependencies reach the factory and service.
- [ ] Authorization precedes protected reads/writes; unsupported fields fail explicitly.
- [ ] Storage messages, public metadata and provider envelopes have distinct ownership.
- [ ] Atomicity, retry/idempotency, compensation and concurrent use are demonstrated where needed.
- [ ] Wrapping/audit claims have runtime evidence, not tag comments or response metadata.
- [ ] Each architectural departure is a cited decision or a finding, never an invented rationale.


## References

- [Pattern rules, use, decisions and evidence](references/patterns.md).
- [Findings, documented deferrals and verification limits](references/findings.md).
- [Compact rules embedded into AGENTS](RULES.md).
