# Cross-repo Go rules

Scope: handwritten Go in core/server/SDK/ossl-go; package error and OpenSSL lifetime exceptions are intentional, not universal core conventions.
Evidence, exact gates and findings: `.agents/skills/citius-go-conventions/references/rules.md`.

| ID | Rule | Enforced |
|---|---|---|
| R1.1–R1.5 | Preserve core leaf/sibling boundaries and adapter-free services; handlers depend only on narrow factories. | lint (core depguard: leaves, siblings); adapters/handlers: review |
| R1.8/R6.2 | Focus interfaces; ctx first and propagated in request APIs; cancel derived timeouts. OpenSSL Context is not request ctx. | review |
| R2.1–R2.2 | Core/server services use domain New/Wrap with op; entity validators may return ordinary errors. SDK/ossl keep their documented models. | lint (core/server forbidigo, partial); review |
| R2.3–R2.6 | Is/As or exact codes, never string classification; central gRPC mapper, A1 outer message, A2 sanitized direct unexpected errors. | lint (partial); test; review |
| R6.4/R5.5 | Structured slog in server; core does not log. Never log key bytes, PINs or credentials. | lint (fmt.Print only, partial); review |
| R2.8 | Core/server must not ship panic/Exit/Fatal outside allowed entrypoints/tests. Documented ossl AEAD compatibility panic is not a general exception. | lint (os.Exit, log.Fatal/Panic, deep-exit); bare panic: review |
| R6.5 | Lowercase aliases, snake_case Go filenames, documented exports and consistent Go initialisms. | lint (revive: core/server/SDK); review (ossl-go) |
| R4.1–R4.2 | Table tests/t.Run/t.Helper; require for prerequisites and exact domain/gRPC error checks; testify stays out of production. | lint (depguard testify fence: core/server/SDK); test; review |
| R4.4–R4.7 | Negative controls, independent crypto vectors and scenario assertions; never weaken existing tests to pass. | test; review |
| GO-1 | Use constrained generics for demonstrated shared behavior; do not force generic APIs or unsafe casts. | review |
| GO-2 | Prefer synchronous APIs; own goroutine shutdown and cancellation; synchronize every shared mutation, including LRU get. | test (race where configured); review |
| GO-3 | Close/Unload C owners explicitly; obey each handle's concurrency and error-latching contract; no finalizer fallback. | test (ossl CI); review |
| GO-4 | Format handwritten Go with gofmt/goimports; check excluded paths before calling a tree formatted. | lint (golangci formatters: core/server/SDK); CI (ossl-go `fmt-check`) |
| GO-5 | Check affected modules/build tags separately; distinguish development replacements from deployable released dependencies. | CI (partial); review |
| R6.1/R6.6 | Comments explain why, not process IDs; use real gates, explicit staging, no bypass/amend, push only when asked. | hook (core/server); review |