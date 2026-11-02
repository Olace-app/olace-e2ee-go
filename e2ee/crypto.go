package e2ee

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/hkdf"
)

// CryptoContext holds one session's AES-256-GCM state. Both peers hold
// the same 32-byte SessionKey and encrypt under it with independently
// random 96-bit nonces, so nonce reuse across the two senders is a
// collision probability question (2^-96 per pair), not a protocol risk.
// The AAD "sessionId|seq|senderKeyVersion" pins every frame to its
// position: recvSeq is a high-water mark, and any frame at or below it
// is rejected as a replay. One CryptoContext per session per peer;
// contexts are never reused across sessions or rekeys.
type CryptoContext struct {
	SessionID       string
	SessionKey      []byte // 32 bytes
	LocalKeyVersion int
	sendSeq         atomic.Int64
	recvSeq         atomic.Int64 // replay high-water mark, only goes up
}

// NewCryptoContext creates a CryptoContext with recvSeq initialized to -1
// so the first received frame (seq=0) passes the replay check.
func NewCryptoContext(sessionID string, sessionKey []byte, localKeyVersion int) *CryptoContext {
	c := &CryptoContext{
		SessionID:       sessionID,
		SessionKey:      sessionKey,
		LocalKeyVersion: localKeyVersion,
	}
	c.recvSeq.Store(-1)
	return c
}

// Encrypt encrypts a payload using AES-256-GCM with sequence-based AAD.
func (c *CryptoContext) Encrypt(payload map[string]any) (map[string]any, error) {
	seq := c.sendSeq.Add(1) - 1 // start from 0

	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	aad := []byte(fmt.Sprintf("%s|%d|%d", c.SessionID, seq, c.LocalKeyVersion))

	cleartext, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	ciphertext, tag, err := sealGCM(c.SessionKey, nonce, cleartext, aad)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"type":               "enc",
		"v":                  1,
		"session_id":         c.SessionID,
		"seq":                seq,
		"sender_key_version": c.LocalKeyVersion,
		"nonce":              base64.StdEncoding.EncodeToString(nonce),
		"ciphertext":         base64.StdEncoding.EncodeToString(ciphertext),
		"tag":                base64.StdEncoding.EncodeToString(tag),
	}, nil
}

// Decrypt decrypts an encrypted envelope using AES-256-GCM.
func (c *CryptoContext) Decrypt(envelope map[string]any) (map[string]any, error) {
	session, _ := envelope["session_id"].(string)
	if session != c.SessionID {
		return nil, fmt.Errorf("session mismatch")
	}

	seqF, _ := envelope["seq"].(float64)
	seq := int64(seqF)
	if seq <= c.recvSeq.Load() {
		return nil, fmt.Errorf("replay detected: seq %d <= %d", seq, c.recvSeq.Load())
	}

	nonceB64, _ := envelope["nonce"].(string)
	cipherB64, _ := envelope["ciphertext"].(string)
	tagB64, _ := envelope["tag"].(string)

	if nonceB64 == "" || cipherB64 == "" || tagB64 == "" {
		return nil, fmt.Errorf("missing envelope fields")
	}

	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(cipherB64)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	tag, err := base64.StdEncoding.DecodeString(tagB64)
	if err != nil {
		return nil, fmt.Errorf("decode tag: %w", err)
	}

	senderKeyVersion := 0
	if v, ok := envelope["sender_key_version"].(float64); ok {
		senderKeyVersion = int(v)
	}
	aad := []byte(fmt.Sprintf("%s|%d|%d", c.SessionID, seq, senderKeyVersion))

	cleartext, err := openGCM(c.SessionKey, nonce, ciphertext, tag, aad)
	if err != nil {
		return nil, err
	}

	c.recvSeq.Store(seq)

	var result map[string]any
	if err := json.Unmarshal(cleartext, &result); err != nil {
		return nil, fmt.Errorf("unmarshal decrypted payload: %w", err)
	}
	return result, nil
}

// gcmNonceSize and gcmTagSize are the only sizes the wire format allows.
// They are checked before cipher.AEAD.Open, which panics on a nonce of
// any other length: the envelope arrives before authentication, so a
// malformed one must fail as an error, never crash the process.
const (
	gcmNonceSize = 12
	gcmTagSize   = 16
)

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return gcm, nil
}

func sealGCM(key, nonce, cleartext, aad []byte) (ciphertext, tag []byte, err error) {
	if len(nonce) != gcmNonceSize {
		return nil, nil, fmt.Errorf("nonce must be %d bytes, got %d", gcmNonceSize, len(nonce))
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	sealed := gcm.Seal(nil, nonce, cleartext, aad)
	return sealed[:len(sealed)-gcmTagSize], sealed[len(sealed)-gcmTagSize:], nil
}

func openGCM(key, nonce, ciphertext, tag, aad []byte) ([]byte, error) {
	if len(nonce) != gcmNonceSize {
		return nil, fmt.Errorf("decrypt: nonce must be %d bytes, got %d", gcmNonceSize, len(nonce))
	}
	if len(tag) != gcmTagSize {
		return nil, fmt.Errorf("decrypt: tag must be %d bytes, got %d", gcmTagSize, len(tag))
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, 0, len(ciphertext)+len(tag))
	sealed = append(append(sealed, ciphertext...), tag...)
	cleartext, err := gcm.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return cleartext, nil
}

// --- Key derivation functions ---

// DeriveForwardSecretSessionKey derives a session key using ephemeral-only ECDH.
// Used for secure relay (via backend tunnel).
// Salt: "olace-paired-e2ee-relay-fs-v2"
func DeriveForwardSecretSessionKey(
	localEphemeralPrivate *ecdh.PrivateKey,
	remoteEphemeralPublic *ecdh.PublicKey,
	info string,
) ([]byte, error) {
	shared, err := localEphemeralPrivate.ECDH(remoteEphemeralPublic)
	if err != nil {
		return nil, fmt.Errorf("ephemeral ECDH: %w", err)
	}

	return hkdfDerive(shared, "olace-paired-e2ee-relay-fs-v2", info)
}

// DeriveSessionKey derives a session key using both static + ephemeral ECDH.
// Used for P2P LAN direct connections.
// Salt: "olace-p2p-session-v1"
func DeriveSessionKey(
	localStaticPrivate *ecdh.PrivateKey,
	remoteStaticPublic *ecdh.PublicKey,
	localEphemeralPrivate *ecdh.PrivateKey,
	remoteEphemeralPublic *ecdh.PublicKey,
	info string,
) ([]byte, error) {
	staticShared, err := localStaticPrivate.ECDH(remoteStaticPublic)
	if err != nil {
		return nil, fmt.Errorf("static ECDH: %w", err)
	}

	ephemeralShared, err := localEphemeralPrivate.ECDH(remoteEphemeralPublic)
	if err != nil {
		return nil, fmt.Errorf("ephemeral ECDH: %w", err)
	}

	// Merge: static || ephemeral
	merged := make([]byte, len(staticShared)+len(ephemeralShared))
	copy(merged, staticShared)
	copy(merged[len(staticShared):], ephemeralShared)

	return hkdfDerive(merged, "olace-p2p-session-v1", info)
}

// DeriveAuthKey derives an HMAC auth key from static ECDH for signing hello/ack.
// Salt: "olace-p2p-auth-v1"
// Info: sorted device IDs joined by "|"
func DeriveAuthKey(
	localStaticPrivate *ecdh.PrivateKey,
	remoteStaticPublic *ecdh.PublicKey,
	localDeviceID, remoteDeviceID string,
) ([]byte, error) {
	shared, err := localStaticPrivate.ECDH(remoteStaticPublic)
	if err != nil {
		return nil, fmt.Errorf("static ECDH: %w", err)
	}

	devices := []string{localDeviceID, remoteDeviceID}
	sort.Strings(devices)
	info := strings.Join(devices, "|")

	return hkdfDerive(shared, "olace-p2p-auth-v1", info)
}

// SignTranscript HMAC-SHA256 signs a transcript with the auth key.
func SignTranscript(authKey []byte, transcript string) string {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte(transcript))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyTranscript verifies an HMAC-SHA256 signature.
func VerifyTranscript(authKey []byte, transcript, signature string) bool {
	expected := SignTranscript(authKey, transcript)
	expectedBytes, err1 := base64.StdEncoding.DecodeString(expected)
	signatureBytes, err2 := base64.StdEncoding.DecodeString(signature)
	if err1 != nil || err2 != nil {
		return false
	}
	return hmac.Equal(expectedBytes, signatureBytes)
}

// NewEphemeralKeyPair generates a new X25519 key pair.
func NewEphemeralKeyPair() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// RandomBytes generates cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

func hkdfDerive(secret []byte, salt, info string) ([]byte, error) {
	hkdfReader := hkdf.New(sha256.New, secret, []byte(salt), []byte(info))
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, key); err != nil {
		return nil, fmt.Errorf("HKDF derive: %w", err)
	}
	return key, nil
}
