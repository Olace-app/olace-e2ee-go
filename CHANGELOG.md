# Changelog

Wire compatibility rule: any change to wire bytes (salts, transcripts,
AAD, envelope fields, key derivation) is a new minor version with a wire
compatibility note here. Never a patch release.

## v0.1.3

- `Available()` on macOS no longer runs its write probe when there is no
  keychain file under `$HOME/Library/Keychains`. go-keyring writes by
  shelling out to `security`, and with no default keychain to be found
  the Security framework does not return an error: it raises a modal
  dialog offering to reset the user's keychain configuration. A
  background process must never do that, so the probe is gated and the
  host falls back to the machine-id path instead. Detects a MISSING
  keychain only: one that is present but corrupt or not the default
  still reaches the dialog. Linux and Windows unchanged. No wire change.

## v0.1.2

- `LoadEncryptedIdentity`: a keystore that answers a lookup with
  "not found" but cannot pass the availability probe now returns
  `ErrIdentityUnavailable` instead of quarantining `identity.enc` and
  reporting corruption. Previously a keyring reset or an item in another
  collection made the daemon mint a fresh keypair and silently break every
  pairing. No wire change.

## v0.1.1

- Documentation: package-level security model doc, cross-platform
  machine-id wording, public-audience comments. No code behavior change.
- `GetMachineID` unexported (internal v1-fallback detail, no external
  consumers).
- CI: race detector, restricted workflow permissions.

## v0.1.0

Initial public release, extracted verbatim from the Olace daemon:
X25519 + HKDF-SHA256 + AES-256-GCM session crypto with replay
protection, canonical handshake transcripts, identity.enc v1/v2 wrap
formats with OS keystore backing, atomic file persistence, and the
shared cross-implementation test vectors.
