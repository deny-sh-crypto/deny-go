package denygo

import (
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestHoneyEncryptTableMatchesTS(t *testing.T) {
	source, err := os.ReadFile("../src/honey-constructions.ts")
	if os.IsNotExist(err) {
		t.Skip("TypeScript source not present; this cross-check runs in the multi-language source tree")
	}
	if err != nil {
		t.Fatal(err)
	}
	block := strings.Split(strings.Split(string(source), "HONEY_ENCRYPT_BANDS:")[1], "};")[0]
	rows := regexp.MustCompile(`"([^"]+)": \[([0-9, ]+)\]`).FindAllStringSubmatch(block, -1)
	if len(rows) != len(honeyEncryptBands) {
		t.Fatal("table row count differs")
	}
	for i, row := range rows {
		var bands []int
		for _, n := range strings.Split(row[2], ",") {
			v, err := strconv.Atoi(strings.TrimSpace(n))
			if err != nil {
				t.Fatal(err)
			}
			bands = append(bands, v)
		}
		if row[1] != honeyEncryptBands[i].typ || !reflect.DeepEqual(bands, honeyEncryptBands[i].bands) {
			t.Fatalf("table differs at %s", row[1])
		}
	}
}

func TestHoneyRefusesUnsupportedWriterBands(t *testing.T) {
	for _, c := range []struct {
		typ    string
		length int
		size   string
	}{
		{"github-pat-fine", 15, "short"}, {"ethereum-private-key", 15, "short"},
		{"huggingface-token", 100, "long"}, {"iban", 70, "long"},
	} {
		_, err := EncryptHoney(strings.Repeat("x", c.length), "one", "two", c.typ)
		want := "The value is too " + c.size + " for that type in Honey Mode."
		if err == nil || err.Error() != want {
			t.Fatalf("%s: %v", c.typ, err)
		}
	}
}

func TestHoneyLegacyShortFrameSurvivesGeneratorFailure(t *testing.T) {
	// Lower-level envelope: 60 bytes plus its length prefix fills band 64 exactly.
	secret := strings.Repeat("x", 60)
	ciphertext, control, err := Encrypt([]byte(secret), "one", "two", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{HoneyV1, HoneyV2} {
		if _, err := GenerateHoneyDecoyVersion("github-pat-fine", make([]byte, 64), make([]byte, SaltLength), 60, version, 64); err == nil {
			t.Fatal("expected actual generator failure")
		}
		got, err := DecryptHoneyVersion(ciphertext, control, "one", "two", "github-pat-fine", 64, version)
		if err != nil || got.Value != secret {
			t.Fatalf("%s: %v %v", version, got, err)
		}
		if _, err := DecryptHoneyVersion(ciphertext, control, "wrong", "two", "github-pat-fine", 64, version); err == nil {
			t.Fatal("malformed frame must propagate generator error")
		}
	}
}
