package denygo

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestHoneyGCPKeyParses(t *testing.T) {
	value, err := GenerateHoneyDecoyVersion("gcp-service-account-key", make([]byte, 4096), make([]byte, 32), -1, HoneyV2, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if !validHoneyV2(value, "gcp-service-account-key", 4096) || BucketedPayloadLength(len(value)+4) != 4096 {
		t.Fatal("invalid construction")
	}
	var obj map[string]string
	if err = json.Unmarshal([]byte(value), &obj); err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode([]byte(obj["private_key"]))
	if block == nil || len(rest) != 0 || block.Type != "PRIVATE KEY" {
		t.Fatal("invalid PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := key.(*rsa.PrivateKey)
	if !ok || r.N.BitLen() != 2048 || r.E != 65537 {
		t.Fatal("invalid RSA shape")
	}
	if err = r.Validate(); err != nil {
		t.Fatal(err)
	}
	if validHoneyGCP(strings.Replace(value, "-----BEGIN PRIVATE KEY-----", "invalid", 1)) {
		t.Fatal("invalid PEM accepted")
	}
	if validHoneyGCP(strings.Replace(value, `"project_id"`, `"wrong_key"`, 1)) {
		t.Fatal("invalid key order accepted")
	}
}
func TestHoneyGCPRefusedBands(t *testing.T) {
	for _, band := range []int{64, 256, 1024, 16384} {
		if _, err := GenerateHoneyDecoyVersion("gcp-service-account-key", make([]byte, band), make([]byte, 32), -1, HoneyV2, band); err == nil {
			t.Fatalf("generation accepted %d", band)
		}
		if _, err := EncryptHoney(strings.Repeat("x", band-4), "p", "q", "gcp-service-account-key"); err == nil {
			t.Fatalf("encrypt accepted %d", band)
		}
		if _, err := DecryptHoneyVersion(make([]byte, band+48), make([]byte, band), "p", "q", "gcp-service-account-key", band, HoneyV2); err == nil {
			t.Fatalf("decrypt accepted %d", band)
		}
	}
}
func TestHoneyGCPMeanMS(t *testing.T) {
	start := time.Now()
	for i := 0; i < 10; i++ {
		var seed [32]byte
		seed[31] = byte(i)
		if !strings.HasPrefix(honeyRSAPrivateKeyPEM(seed), "-----BEGIN PRIVATE KEY-----") {
			t.Fatal("invalid PEM")
		}
	}
	fmt.Printf("Go RSA mean ms/key (10 seeds): %.3f\n", float64(time.Since(start).Nanoseconds())/1e7)
}
