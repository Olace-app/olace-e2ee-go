# Changelog

Wire compatibility rule: any change to wire bytes (salts, transcripts,
AAD, envelope fields, key derivation) is a new minor version with a wire
compatibility note here. Never a patch release.

## v0.1.4

- `CryptoContext.Decrypt` returns an error for a nonce that is not 12
  bytes or a tag that is not 16 bytes. No wire change: every envelope
  this library or its Dart mirror writes already uses those sizes.
- Project Wycheproof vectors (AES-256-GCM, X25519 including low-order
  points, HKDF-SHA256, HMAC-SHA256) run against the primitives as this
  package calls them.

## v0.1.3

- `Available()` on macOS skips its write probe when the user has no
  keychain file under `$HOME/Library/Keychains`, so the host falls back
  to the machine-id path without a system dialog. Linux and Windows
  unchanged. No wire change.

## v0.1.2

- `LoadEncryptedIdentity`: a keystore that answers a lookup with
  "not found" but cannot pass the availability probe now returns
  `ErrIdentityUnavailable` instead of quarantining `identity.enc` and
  reporting corruption. The existing identity and its pairings are kept.
  No wire change.

## v0.1.1

- Documentation: package-level security model doc, cross-platform
  machine-id wording, package comments. No code behavior change.
- `GetMachineID` unexported (internal v1-fallback detail, no external
  consumers).
- CI: race detector, restricted workflow permissions.

## v0.1.0

Initial public release, extracted verbatim from the Olace daemon:
X25519 + HKDF-SHA256 + AES-256-GCM session crypto with replay
protection, canonical handshake transcripts, identity.enc v1/v2 wrap
formats with OS keystore backing, atomic file persistence, and the
shared cross-implementation test vectors.
