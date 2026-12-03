package denygo

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestHoneyVersionContract(t *testing.T) {
	b, s := make([]byte, 64), make([]byte, SaltLength)
	old, e := GenerateHoneyDecoy("iban", b, s, -1)
	if e != nil {
		t.Fatal(e)
	}
	explicit, e := GenerateHoneyDecoyVersion("iban", b, s, -1, HoneyV1, 64)
	if e != nil || old != explicit {
		t.Fatal("absent/explicit v1 mismatch", e)
	}
	for _, v := range []string{"", "unknown", "deny-sh/honey/v3"} {
		if _, e := DeriveHoneySeedVersion(b, s, "iban", v); e == nil {
			t.Fatal("version accepted", v)
		}
		if _, e := GenerateHoneyDecoyVersion("iban", b, s, -1, v, 64); e == nil {
			t.Fatal("version accepted", v)
		}
		for _, pw := range []string{"correct", "wrong"} {
			if _, e := DecryptHoneyVersion(nil, nil, pw, "pw", "iban", 64, v); e == nil || e.Error() != "decrypt failed or malformed input" {
				t.Fatal("version not rejected first", e)
			}
		}
	}
	for _, typ := range []string{"github-oauth-token", "github-user-token", "jwt-token", "postgres-uri", "mongodb-uri", "mysql-uri", "redis-uri", "gcp-service-account-key"} {
		if _, e := GenerateHoneyDecoy(typ, b, s, -1); e == nil {
			t.Fatal("new type accepted under v1")
		}
		if _, e := GenerateHoneyDecoyVersion(typ, b, s, -1, HoneyV1, 64); e == nil {
			t.Fatal("new type accepted under explicit v1")
		}
	}
	for _, typ := range []string{"generic", "freeform-secret", "unknown"} {
		if IsHoneyEligibleVersion(typ, HoneyV2) {
			t.Fatal("ineligible type accepted")
		}
	}
	for _, c := range []struct {
		typ  string
		band int
	}{{"github-oauth-token", 256}, {"github-user-token", 256}, {"iban", 256}, {"credit-card", 256}, {"phone-e164", 256}, {"jwt-token", 64}, {"jwt-token", 4096}, {"postgres-uri", 1024}, {"mongodb-uri", 1024}, {"mysql-uri", 1024}, {"redis-uri", 1024}} {
		if _, e := GenerateHoneyDecoyVersion(c.typ, b, s, -1, HoneyV2, c.band); e == nil {
			t.Fatal("unsupported generate band", c)
		}
		if _, e := DecryptHoneyVersion(nil, nil, "a", "b", c.typ, c.band, HoneyV2); e == nil || e.Error() != "decrypt failed or malformed input" {
			t.Fatal("unsupported decrypt band", c, e)
		}
		n := c.band - 4
		if _, e := EncryptHoney(strings.Repeat("x", n), "a", "b", c.typ); e == nil {
			t.Fatal("unsupported encrypt band", c)
		}
	}
}

func TestHoneyV2ShapesAndRoundtrip(t *testing.T) {
	cases := []struct {
		typ  string
		band int
	}{{"iban", 64}, {"jwt-token", 256}, {"jwt-token", 1024}, {"postgres-uri", 64}, {"postgres-uri", 256}, {"mongodb-uri", 64}, {"mongodb-uri", 256}, {"mysql-uri", 64}, {"mysql-uri", 256}, {"redis-uri", 64}, {"redis-uri", 256}}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s-%d", c.typ, c.band), func(t *testing.T) {
			var secret string
			for i := 0; i < 2000; i++ {
				v, e := GenerateHoneyDecoyVersion(c.typ, []byte(fmt.Sprint(i)), make([]byte, SaltLength), -1, HoneyV2, c.band)
				if e != nil || !validHoneyV2(v, c.typ, c.band) || BucketedPayloadLength(len(v)+4) != c.band {
					t.Fatalf("seed %d: %v", i, e)
				}
				secret = v
			}
			enc, e := EncryptHoneyVersion(secret, "real1", "real2", c.typ)
			if e != nil {
				t.Fatal(e)
			}
			if enc.HoneyVersion != HoneyV2 || enc.Band != c.band {
				t.Fatal("wrong metadata")
			}
			real, e := DecryptHoneyVersion(enc.Ciphertext, enc.RealCtrl, "real1", "real2", c.typ, enc.Band, enc.HoneyVersion)
			if e != nil || real.Value != secret {
				t.Fatal("real roundtrip", e)
			}
			a, e := DecryptHoneyVersion(enc.Ciphertext, enc.RealCtrl, "wrong1", "real2", c.typ, enc.Band, enc.HoneyVersion)
			if e != nil {
				t.Fatal(e)
			}
			b, e := DecryptHoneyVersion(enc.Ciphertext, enc.RealCtrl, "wrong1", "real2", c.typ, enc.Band, enc.HoneyVersion)
			if e != nil {
				t.Fatal(e)
			}
			d, e := DecryptHoneyVersion(enc.Ciphertext, enc.RealCtrl, "wrong2", "real2", c.typ, enc.Band, enc.HoneyVersion)
			if e != nil {
				t.Fatal(e)
			}
			if a.Value != b.Value || a.Value == d.Value || a.Value == secret || !validHoneyV2(a.Value, c.typ, c.band) || !validHoneyV2(d.Value, c.typ, c.band) {
				t.Fatal("wrong-password invariants")
			}
		})
	}
}

// Keep original downstream unkeyed literals source-compatible.
var _ = EncryptHoneyResult{nil, nil, 64, "iban"}

func TestHoneyRealPathGeneratesFakeBeforeSelection(t *testing.T) {
	// Source-order regression guard avoids production hooks or shared counters.
	source, err := os.ReadFile("honey.go")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.SplitN(string(source), "func decryptHoneyVersionWithBranch(", 2)[1]
	body = strings.SplitN(body, "// IsWellFormedFrame", 2)[0]
	generate := strings.Index(body, "fake, err := GenerateHoneyDecoyVersion(")
	selectReal := strings.Index(body, "if recovered.wellFormed {")
	if generate < 0 || selectReal <= generate {
		t.Fatal("fake generation must precede real selection")
	}
	if strings.Contains(body[generate:selectReal], "return decryptHoneyInternalResult{}, err") {
		t.Fatal("generator error must wait until frame selection")
	}
	const secret = "DE89370400440532013000"
	enc, err := EncryptHoney(secret, "right1", "right2", "iban")
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{HoneyV1, HoneyV2} {
		real, err := DecryptHoneyVersion(enc.Ciphertext, enc.RealCtrl, "right1", "right2", "iban", enc.Band, version)
		if err != nil || real.Value != secret {
			t.Fatalf("%s real roundtrip: %v", version, err)
		}
	}
}
