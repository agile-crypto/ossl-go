# Public contracts

## Module and build variants

| Surface | Contract | Evidence |
|---|---|---|
| Import | `github.com/agile-crypto/ossl-go/ossl`; module Go floor is 1.25.7 | `ossl-go/go.mod:1`; `ossl-go/go.mod:3` |
| cgo build | Real libcrypto implementation; pkg-config supplies compile/link flags | `ossl-go/ossl/ossl.go:1`; `ossl-go/ossl/ossl.go:6` |
| !cgo build | Same exported API; fallible crypto paths return ErrUnavailable; capability probes report unavailable | `ossl-go/ossl/nocgo.go:1`; `ossl-go/ossl/nocgo.go:29`; `ossl-go/ossl/nocgo.go:513` |
| !cgo exceptions | Cleanup is a no-op; Zero/EqualMAC still work; AEAD.Seal panics because its interface cannot return an error | `ossl-go/ossl/nocgo.go:33`; `ossl-go/ossl/nocgo.go:124`; `ossl-go/ossl/nocgo.go:186` |
| Versioning | GitHub main, HEAD and tag v0.1.0 all resolve to 279f497; server requires v0.1.0 | `citius-server/go.mod:11`; read-only `git rev-parse` verification |
| Generation | None. names/errors declarations and nocgo mirror are handwritten Go, not proto output | `ossl-go/ossl/nocgo.go:10`; `ossl-go/Makefile:3` |

Do not infer the OpenSSL floor from `CheckVersion`: it compares runtime/header version strings, not the minimum required release (`ossl-go/ossl/ossl.go:53`).
The documented floor is 3.5; the preflight checks it, and CI builds 3.5.2 (`ossl-go/README.md:13`; `ossl-go/scripts/ci.sh:64`; `ossl-go/.github/workflows/ci.yml:9`).

## Go API families

| Family | Public entry points and result semantics | Evidence |
|---|---|---|
| Runtime/configuration | Version/BuildVersion/VersionNumber/AtLeast/CheckVersion; ConfigDir/ModulesDir; NewContext, Default, properties/config/provider loading | `ossl-go/ossl/ossl.go:18`; `ossl-go/ossl/libctx.go:45`; `ossl-go/ossl/fips.go:19` |
| FIPS | NewFIPSContext/EnableFIPS load config, acquire reference, self-test, set fips properties; FIPSEnabled is a restriction flag | `ossl-go/ossl/fips.go:104`; `ossl-go/ossl/fips.go:131` |
| Names | DigestName/CipherName/MACName/KDFName/KeyAlgorithm/Curve/ProviderName/PropertyQuery/ParamKey are open named string types | `ossl-go/ossl/names.go:15`; `ossl-go/ossl/names.go:24` |
| Hash | Context.NewHash returns hash.Hash-compatible Hash; Sum is non-destructive but latches failures; SumXOF consumes state | `ossl-go/ossl/digest.go:17`; `ossl-go/ossl/digest.go:112`; `ossl-go/ossl/digest.go:147` |
| MAC | NewMAC and HMAC/CMAC/KMAC/GMAC helpers; MAC is hash.Hash-compatible; EqualMAC is constant-time for equal-length tags | `ossl-go/ossl/mac.go:18`; `ossl-go/ossl/mac.go:150`; `ossl-go/ossl/mac.go:329` |
| KDF | DeriveKDF/KDFParams; HKDF, HKDFExpand, PBKDF2, Argon2/Argon2id; outputs are ordinary Go byte slices | `ossl-go/ossl/kdf.go:76`; `ossl-go/ossl/kdf.go:101`; `ossl-go/ossl/kdf.go:244` |
| AEAD | Context.NewAEAD; cipher.AEAD-compatible Seal/Open and fallible SealErr; output is ciphertext followed by tag | `ossl-go/ossl/cipher.go:18`; `ossl-go/ossl/cipher.go:211`; `ossl-go/ossl/cipher.go:342` |
| Cipher/key wrap | NewCipher Encrypt/Decrypt is unauthenticated; NewKeyWrap Wrap/Unwrap implements AES-KW/KWP | `ossl-go/ossl/cipher_sym.go:63`; `ossl-go/ossl/cipher_sym.go:451` |
| Keys | GenerateKey/options; Type/Bits/SecurityBits/Size; DER/PEM/raw codecs and Public; caller closes all returned Key handles | `ossl-go/ossl/pkey.go:16`; `ossl-go/ossl/pkey.go:120`; `ossl-go/ossl/pkey_pem.go:64` |
| Signatures | Key.Sign/Verify consume messages; SignDigest/VerifyDigest consume the caller's digest without rehashing | `ossl-go/ossl/sign.go:412`; `ossl-go/ossl/sign_digest.go:73` |
| Streaming | NewSigner/NewVerifier implement io.Writer, not crypto.Signer; state is single-use and algorithms hashing internally reject streaming | `ossl-go/ossl/signer.go:18`; `ossl-go/ossl/signer.go:27` |
| Asymmetric crypto | RSA-OAEP/PKCS1v15; Encapsulate/Decapsulate; Derive; caller owns returned Go secrets and protocol authentication | `ossl-go/ossl/asym.go:157`; `ossl-go/ossl/asym.go:347`; `ossl-go/ossl/asym.go:500` |
| Store | LoadKey/LoadPublicKey/ListStore accept file/third-party URIs; the library does not prompt interactively | `ossl-go/ossl/store.go:45`; `ossl-go/ossl/store.go:84` |
| Secure heap | Init/DoneSecureHeap; NewSecureBuffer; Bytes aliases C allocation; Zero is best-effort | `ossl-go/ossl/secure.go:26`; `ossl-go/ossl/secure.go:148`; `ossl-go/ossl/ossl.go:67` |
| Capability | Only package-defined values implement the interface's private methods; Signature/AEAD/CipherCapability and Context Supports/VerifyCapability | `ossl-go/ossl/capability.go:35`; `ossl-go/ossl/capability.go:305` |

There is no public random-bytes API or Citius provider implementation in ossl-go.
`citius-server/internal/provider/openssl/symmetric.go:62` uses Go crypto/rand for AES key bytes.
OpenSSL availability does not automatically add a server provider arm or template advertisement.

## Error contract

- OpenSSL faults produce `*ossl.Error{Op, Codes, Msgs}`; the queue is drained (`ossl-go/ossl/errors_common.go:20`; `ossl-go/ossl/errors.go:24`).
- Sentinels are ErrVerification, ErrClosed and ErrUnavailable (`ossl-go/ossl/errors_common.go:48`).
- `errors.Is` detects a wrapped verification rejection. A malformed signature can include diagnostic text while still wrapping ErrVerification (`ossl-go/ossl/sign.go:548`).
- Verification initialization/option errors remain ordinary faults. Do not treat every non-nil error as a valid=false result.
- Server `verifyOutcome` returns false,nil for ErrVerification and wraps other errors (`citius-server/internal/provider/openssl/sign.go:74`).
- The wrapper has no domain error codes. `errors.Wrap` in core assigns CodeInternal to non-domain errors; no automatic ErrUnavailable→CodeUnavailable mapping exists in the current constructor (`citius-core/errors/errors.go:43`; `citius-server/internal/provider/openssl/provider.go:58`).
- Error.Reason currently masks only 12 bits; inspect the documented limitation in findings before relying on larger reason values (`ossl-go/ossl/errors_common.go:37`).

## Encoding and compatibility

Do not conflate key size with strength: Bits is algorithm-specific; SecurityBits is the cross-family estimate (`ossl-go/ossl/pkey.go:120`).
Keep nil/empty domain contexts distinct for Ed25519; non-nil empty selects Ed25519ctx (`ossl-go/ossl/sign.go:87`).
RSA signatures default to PSS; PKCS1v15 must be explicit (`ossl-go/ossl/sign.go:100`).
The key's Context is retained for codecs, raw-digest, KEM and agreement paths; this is not proof that every message-signing fetch threads that context (see findings).
ParseSEC1 rejects non-EC keys but also accepts PKCS#8 EC input because OpenSSL's structure hint is advisory (`ossl-go/ossl/pkey_pem.go:225`).
Do not promise strict encoding rejection without an independent parser/negative test.
Server output declares SEC1/SPKI for EC, PKCS8/SPKI for RSA/Ed25519, PKCS8/raw for ML-DSA, raw for symmetric keys (`citius-server/internal/provider/openssl/encoding.go:18`; `citius-server/internal/provider/openssl/mldsa.go:36`).

## API-parity limits

`make api-parity` compares sorted `go doc -all` declaration lines for the two builds (`ossl-go/Makefile:53`).
It normalizes struct headers and omits field bodies and individual constant values.
Therefore it catches many signature/name differences, not all public-field or constant-value drift.
Both builds, API-parity, caller compilation and semantic tests are required for a public change.
No documented blanket wire/version compatibility guarantee exists beyond these current contracts.