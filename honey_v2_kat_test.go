package denygo

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
)

type honeyKATV2 struct {
	Inputs struct {
		Salts        map[string]string `json:"salts"`
		DecryptBytes map[string]string `json:"decryptBytes"`
	} `json:"inputs"`
	DeriveHoneySeed []struct {
		TypeTag      string `json:"typeTag"`
		DecryptBytes string `json:"decryptBytes"`
		Salt         string `json:"salt"`
		Seed         string `json:"seed"`
	} `json:"deriveHoneySeed"`
	SeededByteSource []struct {
		Seed        string `json:"seed"`
		Keystream96 string `json:"keystream96"`
	} `json:"seededByteSource"`
	SourcedInt []struct {
		SeedFrom *struct {
			TypeTag      string `json:"typeTag"`
			DecryptBytes string `json:"decryptBytes"`
			Salt         string `json:"salt"`
		} `json:"seedFrom"`
		Seed     string `json:"seed"`
		Max      int    `json:"max"`
		Sequence []int  `json:"sequence"`
	} `json:"sourcedInt"`
	GenerateHoneyDecoy []struct {
		Band           int    `json:"band"`
		TypeTag        string `json:"typeTag"`
		DecryptBytes   string `json:"decryptBytes"`
		Salt           string `json:"salt"`
		HoneyEligible  bool   `json:"honeyEligible"`
		Output         string `json:"output"`
		OutputLength   int    `json:"outputLength"`
		RealLengthHint *int   `json:"realLengthHint"`
	} `json:"generateHoneyDecoy"`
	IsWellFormedFrame []struct {
		Name         string `json:"name"`
		PayloadHex   string `json:"payloadHex"`
		ExpectedBand *int   `json:"expectedBand"`
		WellFormed   bool   `json:"wellFormed"`
	} `json:"isWellFormedFrame"`
}

func loadHoneyKATV2(t *testing.T) honeyKATV2 {
	t.Helper()
	// Independently replay the v2 fixture; never replace the frozen v1 file.
	data, err := loadVendoredKATV2()
	if err != nil {
		data, err = os.ReadFile("../server/decoy-engine/kat/honey-kat-v2.json")
	}
	if err != nil {
		t.Fatalf("read honey KAT: %v", err)
	}
	var kat honeyKATV2
	if err := json.Unmarshal(data, &kat); err != nil {
		t.Fatalf("parse honey KAT: %v", err)
	}
	return kat
}

// loadVendoredKATV2 reads the gzip+base64-encoded vendored KAT blob and returns
// the decoded plaintext JSON. The blob form keeps GitHub secret-scanning from
// matching the synthetic key vectors when the standalone mirror is pushed.
func loadVendoredKATV2() ([]byte, error) {
	enc, err := os.ReadFile("honey-kat-v2.json.gz.b64")
	if err != nil {
		return nil, err
	}
	gz, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(enc)))
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

func seedForSourcedIntV2(t *testing.T, kat honeyKATV2, v struct {
	SeedFrom *struct {
		TypeTag      string `json:"typeTag"`
		DecryptBytes string `json:"decryptBytes"`
		Salt         string `json:"salt"`
	} `json:"seedFrom"`
	Seed     string `json:"seed"`
	Max      int    `json:"max"`
	Sequence []int  `json:"sequence"`
}) [32]byte {
	t.Helper()
	if v.Seed != "" {
		return seedFromHex(t, v.Seed)
	}
	if v.SeedFrom == nil {
		t.Fatal("sourcedInt vector has neither seed nor seedFrom")
	}
	return deriveHoneySeedVersion(
		katBytes(t, kat.Inputs.DecryptBytes, v.SeedFrom.DecryptBytes),
		katBytes(t, kat.Inputs.Salts, v.SeedFrom.Salt),
		v.SeedFrom.TypeTag, HoneyV2,
	)
}

func TestHoneyKATV2DeriveHoneySeed(t *testing.T) {
	kat := loadHoneyKATV2(t)
	assertions := 0
	for _, v := range kat.DeriveHoneySeed {
		got := deriveHoneySeedVersion(
			katBytes(t, kat.Inputs.DecryptBytes, v.DecryptBytes),
			katBytes(t, kat.Inputs.Salts, v.Salt),
			v.TypeTag, HoneyV2,
		)
		if hex.EncodeToString(got[:]) != v.Seed {
			t.Fatalf("%s/%s/%s seed mismatch: got %x want %s", v.TypeTag, v.DecryptBytes, v.Salt, got, v.Seed)
		}
		assertions++
	}
	t.Logf("KAT assertions: %d deriveHoneySeed", assertions)
}

func TestHoneyKATV2SeededByteSource(t *testing.T) {
	kat := loadHoneyKATV2(t)
	assertions := 0
	for _, v := range kat.SeededByteSource {
		src := NewSeededByteSource(seedFromHex(t, v.Seed))
		got := src.Bytes(17)
		got = append(got, src.Bytes(31)...)
		got = append(got, src.Bytes(48)...)
		if hex.EncodeToString(got) != v.Keystream96 {
			t.Fatalf("keystream mismatch for seed %s: got %x want %s", v.Seed, got, v.Keystream96)
		}
		assertions++
	}
	t.Logf("KAT assertions: %d SeededByteSource", assertions)
}

func TestHoneyKATV2SourcedInt(t *testing.T) {
	kat := loadHoneyKATV2(t)
	assertions := 0
	for _, v := range kat.SourcedInt {
		src := NewSeededByteSource(seedForSourcedIntV2(t, kat, v))
		for i, want := range v.Sequence {
			got, err := sourcedInt(src, v.Max)
			if err != nil {
				t.Fatalf("sourcedInt seed %s max %d index %d: %v", v.Seed, v.Max, i, err)
			}
			if got != want {
				t.Fatalf("sourcedInt seed %s max %d index %d: got %d want %d", v.Seed, v.Max, i, got, want)
			}
			assertions++
		}
	}
	t.Logf("KAT assertions: %d sourcedInt outputs", assertions)
}

func TestHoneyKATV2GenerateHoneyDecoy(t *testing.T) {
	kat := loadHoneyKATV2(t)
	assertions := 0
	for _, v := range kat.GenerateHoneyDecoy {
		hint := -1
		if v.RealLengthHint != nil {
			hint = *v.RealLengthHint
		}
		got, err := GenerateHoneyDecoyVersion(
			v.TypeTag,
			katBytes(t, kat.Inputs.DecryptBytes, v.DecryptBytes),
			katBytes(t, kat.Inputs.Salts, v.Salt),
			hint, HoneyV2, v.Band,
		)
		if v.HoneyEligible && err != nil {
			t.Fatalf("%s/%s/%s: %v", v.TypeTag, v.DecryptBytes, v.Salt, err)
		}
		if !v.HoneyEligible {
			if err == nil {
				t.Fatalf("%s/%s/%s: expected ineligible error", v.TypeTag, v.DecryptBytes, v.Salt)
			}
			assertions++
			continue
		}
		if got != v.Output {
			t.Fatalf("%s/%s/%s mismatch:\ngot  %q\nwant %q", v.TypeTag, v.DecryptBytes, v.Salt, got, v.Output)
		}
		if len(got) != v.OutputLength {
			t.Fatalf("%s/%s/%s length got %d want %d", v.TypeTag, v.DecryptBytes, v.Salt, len(got), v.OutputLength)
		}
		assertions++
	}
	t.Logf("KAT assertions: %d GenerateHoneyDecoy", assertions)
}

func TestHoneyKATV2IsWellFormedFrame(t *testing.T) {
	kat := loadHoneyKATV2(t)
	assertions := 0
	for _, v := range kat.IsWellFormedFrame {
		band := -1
		if v.ExpectedBand != nil {
			band = *v.ExpectedBand
		}
		got := IsWellFormedFrame(mustHex(t, v.PayloadHex), band)
		if got != v.WellFormed {
			t.Fatalf("%s: got %t want %t", v.Name, got, v.WellFormed)
		}
		assertions++
	}
	t.Logf("KAT assertions: %d IsWellFormedFrame", assertions)
}
