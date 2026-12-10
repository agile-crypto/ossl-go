# Citius Boundary rules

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