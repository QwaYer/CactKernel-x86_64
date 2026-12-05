# crypto — the kernel crypto provider (Rust)

The Rust crate `cact_crypto`: the TLS 1.3 crypto provider for vendored rustls,
ECDSA P-256 module-signature verification, HMAC/HKDF behind `/dev/crypto`, and
the CSPRNG.

**Language / build:** Rust crate `cact_crypto` · meson directory `Cact/crypto`.
Vendored: `vendor/rustls-0.23.40` and `vendor/rustls-webpki` (see
`vendor/UPSTREAM.md`).

## Responsibility

- **TLS 1.3 provider** — plug the algorithms below into the vendored `rustls`
  (`provider.rs`, `signer.rs`), used by the in-kernel HTTPS client and rustls
  chain validation via `webpki`.
- **Algorithms** — hashes (`hash.rs`, `sha2` force-soft), HMAC/HKDF
  (`hkdf.rs`), AEAD (`aead.rs`, AES-GCM/ChaCha20-Poly1305), key exchange
  (`kx.rs`, X25519/P-256/P-384), signatures (`sig.rs`, ECDSA/RSA), X.509 chain
  verify (`x509.rs`).
- **Module signing** — the ECDSA P-256 verify path used by
  `kernel/elf/mod_tag.c`.
- **Randomness** — a CSPRNG (`rng.rs`/`random.rs`, IRQ-safe mutex from
  `kernel_rust`).

## Layout

| Path | Role |
|------|------|
| `src/provider.rs`, `src/signer.rs` | rustls provider / signer integration |
| `src/hash.rs`, `src/hkdf.rs`, `src/aead.rs`, `src/crypt.rs` | hashes, HKDF, AEAD, symmetric |
| `src/kx.rs`, `src/sig.rs`, `src/x509.rs` | key exchange, signatures, chain verify |
| `src/rng.rs`, `src/random.rs` | CSPRNG |
| `src/ffi.rs`, `src/lib.rs` | C ABI and crate root |
| `modsign/` | build-time key material (gitignored) and the derived public-key header |
| `vendor/` | vendored rustls / webpki |

## Interfaces

- **ioctl:** `CACT_CRYPTCTL_*` (`0x3700`) on `/dev/crypto` — `random`, `hash`,
  `hmac`, `hkdf`, `aead`, X25519/P-256 key exchange, signature verify, X.509
  chain verify.
- **Exports (ksym, to modules):** the module-signature verifier called by
  `kernel/elf`.

## Dependencies

- **Calls into:** `kernel_rust` (randomness mutex), the vendored `rustls`/`webpki`
  and pure-Rust no_std crates (`sha2` force-soft, `aes-gcm`, `chacha20`,
  `p256`/`p384`, `rsa`, `x25519-dalek`, …).
- **Called by:** `cact_net` (TLS/HTTPS), `kernel/elf` (module verify).

## State & gaps

- `sha2` is deliberately **force-soft**: the cpufeatures SIMD backends are
  unusable in kernel mode (`-mno-sse`, and `fpu_hd.c` enables only
  `CR4.OSFXSR` — never `OSXSAVE`), so an AVX2 backend would take `#UD`.
- This crate superseded the older `cact_shim` / `cact_hmac_ffi` split. The
  vendored trees are upstream *pruned and patched*, never edited in place.
