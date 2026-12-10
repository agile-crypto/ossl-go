# Public contracts

## Module and build variants

| Surface | Contract | Evidence |
|---|---|---|
| Import | `github.com/agile-crypto/ossl-go/ossl`; module Go floor is set in go.mod | `ossl-go/go.mod` |
| cgo build | Real libcrypto implementation; pkg-config supplies compile/link flags | `ossl-go/ossl/ossl.go` |
| !cgo build | Same exported API; fallible crypto paths return ErrUnavailable; capability probes report unavailable | `ossl-go/ossl/nocgo.go` (`CheckVersion`, `Context.Supports`) |
| !cgo exceptions | Cleanup is a no-op; Zero/EqualMAC still work; AEAD.Seal panics because its interface cannot return an error | `ossl-go/ossl/nocgo.go` (`Zero`, `EqualMAC`, `AEAD.Seal`) |
| Versioning | Releases are git tags; the version the server uses is pinned in its go.mod. Check `git tag` and that pin before assuming the server builds main | `citius-server/go.mod` |
| Generation | None. names/errors declarations and nocgo mirror are handwritten Go, not proto output | `ossl-go/ossl/nocgo.go`; `ossl-go/Makefile` |

Do not infer the OpenSSL floor from `CheckVersion`: it compares runtime/header version strings, not the minimum required release (`ossl-go/ossl/ossl.go` (`CheckVersion`)).
The documented floor is in the README; the preflight checks it, and CI builds the release named in `env.OPENSSL_VERSION` (`ossl-go/README.md` (§ Requirements); `ossl-go/scripts/ci.sh` (`head_`); `ossl-go/.github/workflows/ci.yml` (`env.OPENSSL_VERSION`)).

## Go API families

| Family | Public entry points and result semantics | Evidence |
|---|---|---|
| Runtime/configuration | Version/BuildVersion/VersionNumber/AtLeast/CheckVersion; ConfigDir/ModulesDir; NewContext, Default, properties/config/provider loading | `ossl-go/ossl/ossl.go`; `ossl-go/ossl/libctx.go` (`Default`); `ossl-go/ossl/fips.go` |
| FIPS | NewFIPSContext/EnableFIPS load config, acquire reference, self-test, set fips properties; FIPSEnabled is a restriction flag | `ossl-go/ossl/fips.go` (`Context.EnableFIPS`, `Context.FIPSEnabled`) |
| Names | DigestName/CipherName/MACName/KDFName/KeyAlgorithm/Curve/ProviderName/PropertyQuery/ParamKey are open named string types | `ossl-go/ossl/names.go` |
| Hash | Context.NewHash returns hash.Hash-compatible Hash; Sum is non-destructive but latches failures; SumXOF consumes state | `ossl-go/ossl/digest.go` (`Hash.Sum`) |
| MAC | NewMAC and HMAC/CMAC/KMAC/GMAC helpers; MAC is hash.Hash-compatible; EqualMAC is constant-time for equal-length tags | `ossl-go/ossl/mac.go` (`Context.NewMAC`, `EqualMAC`) |
| KDF | DeriveKDF/KDFParams; HKDF, HKDFExpand, PBKDF2, Argon2/Argon2id; outputs are ordinary Go byte slices | `ossl-go/ossl/kdf.go` (`Context.DeriveKDF`, `Context.HKDF`, `Context.Argon2`) |
| AEAD | Context.NewAEAD; cipher.AEAD-compatible Seal/Open and fallible SealErr; output is ciphertext followed by tag | `ossl-go/ossl/cipher.go` (`AEAD.SealErr`) |
| Cipher/key wrap | NewCipher Encrypt/Decrypt is unauthenticated; NewKeyWrap Wrap/Unwrap implements AES-KW/KWP | `ossl-go/ossl/cipher_sym.go` |
| Keys | GenerateKey/options; Type/Bits/SecurityBits/Size; DER/PEM/raw codecs and Public; caller closes all returned Key handles | `ossl-go/ossl/pkey.go`; `ossl-go/ossl/pkey_pem.go` |
| Signatures | Key.Sign/Verify consume messages; SignDigest/VerifyDigest consume the caller's digest without rehashing | `ossl-go/ossl/sign.go`; `ossl-go/ossl/sign_digest.go` |
| Streaming | NewSigner/NewVerifier implement io.Writer, not crypto.Signer; state is single-use and algorithms hashing internally reject streaming | `ossl-go/ossl/signer.go` |
| Asymmetric crypto | RSA-OAEP/PKCS1v15; Encapsulate/Decapsulate; Derive; caller owns returned Go secrets and protocol authentication | `ossl-go/ossl/asym.go` (`Key.Decrypt`, `Key.Derive`) |
| Store | LoadKey/LoadPublicKey/ListStore accept file/third-party URIs; the library does not prompt interactively | `ossl-go/ossl/store.go` (`Context.loadKey`) |
| Secure heap | Init/DoneSecureHeap; NewSecureBuffer; Bytes aliases C allocation; Zero is best-effort | `ossl-go/ossl/secure.go` (`secureHeapMu`); `ossl-go/ossl/ossl.go` |
| Capability | Only package-defined values implement the interface's private methods; Signature/AEAD/CipherCapability and Context Supports/VerifyCapability | `ossl-go/ossl/capability.go` (`Capability`) |

There is no public random-bytes API or Citius provider implementation in ossl-go.
`citius-server/internal/provider/openssl/symmetric.go` (`generateAESKey`) uses Go crypto/rand for AES key bytes.
OpenSSL availability does not automatically add a server provider arm or template advertisement.

## Error contract

- OpenSSL faults produce `*ossl.Error{Op, Codes, Msgs}`; the queue is drained (`ossl-go/ossl/errors_common.go` (`Error`); `ossl-go/ossl/errors.go` (`newError`)).
- Sentinels are ErrVerification, ErrClosed and ErrUnavailable (`ossl-go/ossl/errors_common.go` (`ErrVerification`)).
- `errors.Is` detects a wrapped verification rejection. A malformed signature can include diagnostic text while still wrapping ErrVerification (`ossl-go/ossl/sign.go` (`Key.Verify`)).
- Verification initialization/option errors remain ordinary faults. Do not treat every non-nil error as a valid=false result.
- Server `verifyOutcome` returns false,nil for ErrVerification and wraps other errors (`citius-server/internal/provider/openssl/sign.go` (`verifyOutcome`)).
- The wrapper has no domain error codes. `errors.Wrap` in core assigns CodeInternal to non-domain errors; no automatic ErrUnavailable→CodeUnavailable mapping exists in the current constructor (`citius-core/errors/errors.go` (`Wrap`); `citius-server/internal/provider/openssl/provider.go` (`New`)).
- Error.Reason currently masks only 12 bits; inspect the documented limitation in findings before relying on larger reason values (`ossl-go/ossl/errors_common.go` (`Error.Reason`)).

## Encoding and compatibility

Do not conflate key size with strength: Bits is algorithm-specific; SecurityBits is the cross-family estimate (`ossl-go/ossl/pkey.go`).
Keep nil/empty domain contexts distinct for Ed25519; non-nil empty selects Ed25519ctx (`ossl-go/ossl/sign.go` (`SignOptions`)).
RSA signatures default to PSS; PKCS1v15 must be explicit (`ossl-go/ossl/sign.go` (`SignOptions`)).
The key's Context is retained for codecs, raw-digest, KEM and agreement paths; this is not proof that every message-signing fetch threads that context (see findings).
ParseSEC1 rejects non-EC keys but also accepts PKCS#8 EC input because OpenSSL's structure hint is advisory (`ossl-go/ossl/pkey_pem.go`).
Do not promise strict encoding rejection without an independent parser/negative test.
Server output declares SEC1/SPKI for EC, PKCS8/SPKI for RSA/Ed25519, PKCS8/raw for ML-DSA, raw for symmetric keys (`citius-server/internal/provider/openssl/encoding.go` (`privateKeyEncoding`); `citius-server/internal/provider/openssl/mldsa.go`).

## API-parity limits

`make api-parity` compares sorted `go doc -all` declaration lines for the two builds (`ossl-go/Makefile` (target `api-parity`)).
It normalizes struct headers and omits field bodies and individual constant values.
Therefore it catches many signature/name differences, not all public-field or constant-value drift.
Both builds, API-parity, caller compilation and semantic tests are required for a public change.
No documented blanket wire/version compatibility guarantee exists beyond these current contracts.