package e2ee

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// wycheproof_test runs the primitives exactly as this package calls them
// against Project Wycheproof's known-answer and known-bad vectors
// (testdata/wycheproof, filtered to the sizes the wire format uses).

type wycheproofFile[T any] struct {
	NumberOfTests int `json:"numberOfTests"`
	TestGroups    []struct {
		IVSize int `json:"ivSize"`
		Tests  []T `json:"tests"`
	} `json:"testGroups"`
}

type wycheproofCase struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Result  string   `json:"result"`
	Flags   []string `json:"flags"`
}

func loadWycheproof[T any](t *testing.T, name string) []T {
	t.Helper()
	raw, err := os.ReadFile("testdata/wycheproof/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var f wycheproofFile[T]
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var out []T
	for _, g := range f.TestGroups {
		out = append(out, g.Tests...)
	}
	if len(out) == 0 || len(out) != f.NumberOfTests {
		t.Fatalf("%s: loaded %d of %d tests", name, len(out), f.NumberOfTests)
	}
	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWycheproofAESGCM(t *testing.T) {
	type tc struct {
		wycheproofCase
		IV, Key, Msg, AAD, CT, Tag string
	}
	ran := 0
	for _, c := range loadWycheproof[tc](t, "aes_gcm_test") {
		iv, key, msg, aad := unhex(t, c.IV), unhex(t, c.Key), unhex(t, c.Msg), unhex(t, c.AAD)
		ct, tag := unhex(t, c.CT), unhex(t, c.Tag)

		got, err := openGCM(key, iv, ct, tag, aad)
		if len(iv) != gcmNonceSize {
			if err == nil {
				t.Errorf("tc %d (%s): accepted a %d-byte nonce", c.TcID, c.Comment, len(iv))
			}
			if _, _, err := sealGCM(key, iv, msg, aad); err == nil {
				t.Errorf("tc %d: sealed with a %d-byte nonce", c.TcID, len(iv))
			}
			continue
		}
		ran++
		switch c.Result {
		case "valid":
			if err != nil || !bytes.Equal(got, msg) {
				t.Errorf("tc %d (%s): open = %x, %v", c.TcID, c.Comment, got, err)
			}
			gotCT, gotTag, err := sealGCM(key, iv, msg, aad)
			if err != nil || !bytes.Equal(gotCT, ct) || !bytes.Equal(gotTag, tag) {
				t.Errorf("tc %d (%s): seal = %x|%x, %v", c.TcID, c.Comment, gotCT, gotTag, err)
			}
		case "invalid":
			if err == nil {
				t.Errorf("tc %d (%s): accepted an invalid ciphertext", c.TcID, c.Comment)
			}
		}
	}
	if ran == 0 {
		t.Fatal("no 96-bit nonce vectors ran")
	}
}

func TestDecryptRejectsMalformedEnvelopeWithoutPanicking(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	for _, tc := range []struct {
		name       string
		nonce, tag []byte
	}{
		{"short nonce", []byte{1, 2, 3}, make([]byte, 16)},
		{"long nonce", make([]byte, 16), make([]byte, 16)},
		{"short tag", make([]byte, 12), make([]byte, 4)},
	} {
		c := NewCryptoContext("s", make([]byte, 32), 1)
		_, err := c.Decrypt(map[string]any{
			"session_id": "s", "seq": float64(0),
			"nonce": b64(tc.nonce), "ciphertext": b64([]byte{1}), "tag": b64(tc.tag),
		})
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestWycheproofX25519(t *testing.T) {
	type tc struct {
		wycheproofCase
		Public, Private, Shared string
	}
	for _, c := range loadWycheproof[tc](t, "x25519_test") {
		priv, err := ecdh.X25519().NewPrivateKey(unhex(t, c.Private))
		if err != nil {
			t.Fatalf("tc %d: private key: %v", c.TcID, err)
		}
		want := unhex(t, c.Shared)
		pub, err := ecdh.X25519().NewPublicKey(unhex(t, c.Public))
		var shared []byte
		var authErr error
		if err == nil {
			shared, err = priv.ECDH(pub)
			_, authErr = DeriveAuthKey(priv, pub, "a", "b")
		}
		if (err == nil) != (authErr == nil) {
			t.Errorf("tc %d: DeriveAuthKey err %v disagrees with ECDH err %v", c.TcID, authErr, err)
		}
		zero := slices.Contains(c.Flags, "ZeroSharedSecret")
		switch {
		case zero && err == nil:
			t.Errorf("tc %d (%s): all-zero shared secret accepted", c.TcID, c.Comment)
		case c.Result == "valid" && (err != nil || !bytes.Equal(shared, want)):
			t.Errorf("tc %d (%s): shared = %x, %v", c.TcID, c.Comment, shared, err)
		case c.Result == "acceptable" && err == nil && !bytes.Equal(shared, want):
			t.Errorf("tc %d (%s): wrong shared secret %x", c.TcID, c.Comment, shared)
		case c.Result == "invalid" && err == nil && bytes.Equal(shared, want):
			t.Errorf("tc %d (%s): invalid case accepted", c.TcID, c.Comment)
		}
	}
}

func TestWycheproofHKDFSHA256(t *testing.T) {
	type tc struct {
		wycheproofCase
		IKM, Salt, Info, OKM string
	}
	for _, c := range loadWycheproof[tc](t, "hkdf_sha256_test") {
		got, err := hkdfDerive(unhex(t, c.IKM), string(unhex(t, c.Salt)), string(unhex(t, c.Info)))
		ok := err == nil && bytes.Equal(got, unhex(t, c.OKM))
		if (c.Result == "valid") != ok {
			t.Errorf("tc %d (%s): result %s, got %x, %v", c.TcID, c.Comment, c.Result, got, err)
		}
	}
}

func TestWycheproofHMACSHA256(t *testing.T) {
	type tc struct {
		wycheproofCase
		Key, Msg, Tag string
	}
	for _, c := range loadWycheproof[tc](t, "hmac_sha256_test") {
		key, msg := unhex(t, c.Key), string(unhex(t, c.Msg))
		sig := base64.StdEncoding.EncodeToString(unhex(t, c.Tag))
		ok := VerifyTranscript(key, msg, sig)
		if (c.Result == "valid") != ok {
			t.Errorf("tc %d (%s): result %s, verify %v", c.TcID, c.Comment, c.Result, ok)
		}
		if c.Result == "valid" && SignTranscript(key, msg) != sig {
			t.Errorf("tc %d (%s): sign mismatch", c.TcID, c.Comment)
		}
	}
}
