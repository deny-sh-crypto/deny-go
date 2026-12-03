package denygo

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"regexp"
	"strings"
)

// Deterministic RSA for synthetic Honey Mode credentials only.
func honeyRSAPrivateKeyPEM(seed [32]byte) string {
	lower, _ := new(big.Int).SetString("b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84ced17ac85833399154afc83043ab8a2c3a8b1fe6fdc83db390f74a85e439c7b4a780487363dfa2768d2202e8742af1f4e53059c6011bc337bcab1bc911688458a460abc722f7c4e33c6d5a8a38bb7e9dccb2a634331f3c84df52f120f836e582eeaa4a0899040ca4b", 16)
	src := NewSeededByteSource(seed)
	one, e := big.NewInt(1), big.NewInt(65537)
	draw := func() *big.Int {
		for {
			c := new(big.Int).SetBytes(src.Bytes(128))
			c.SetBit(c, 1023, 1)
			c.SetBit(c, 0, 1)
			if c.Cmp(lower) < 0 || new(big.Int).Mod(c, e).Cmp(one) == 0 {
				continue
			}
			if c.ProbablyPrime(20) {
				return c
			}
		}
	}
	p, q := draw(), draw()
	distance := new(big.Int).Lsh(big.NewInt(1), 924)
	for new(big.Int).Abs(new(big.Int).Sub(p, q)).Cmp(distance) <= 0 {
		q = draw()
	}
	if p.Cmp(q) < 0 {
		p, q = q, p
	}
	pm, qm := new(big.Int).Sub(p, one), new(big.Int).Sub(q, one)
	lcm := new(big.Int).Mul(new(big.Int).Quo(pm, new(big.Int).GCD(nil, nil, pm, qm)), qm)
	d := new(big.Int).ModInverse(e, lcm)
	numbers := []*big.Int{big.NewInt(0), new(big.Int).Mul(p, q), e, d, p, q, new(big.Int).Mod(d, pm), new(big.Int).Mod(d, qm), new(big.Int).ModInverse(q, p)}
	inner := []byte{}
	for _, n := range numbers {
		inner = append(inner, honeyDERInteger(n)...)
	}
	algorithm, _ := hex.DecodeString("300d06092a864886f70d0101010500")
	body := append(honeyDERInteger(big.NewInt(0)), algorithm...)
	body = append(body, honeyDERTLV(4, honeyDERTLV(48, inner))...)
	encoded := base64.StdEncoding.EncodeToString(honeyDERTLV(48, body))
	var pem strings.Builder
	pem.WriteString("-----BEGIN PRIVATE KEY-----\n")
	for len(encoded) > 64 {
		pem.WriteString(encoded[:64])
		pem.WriteByte('\n')
		encoded = encoded[64:]
	}
	pem.WriteString(encoded)
	pem.WriteString("\n-----END PRIVATE KEY-----\n")
	return pem.String()
}
func honeyDERTLV(tag byte, body []byte) []byte {
	length := []byte{byte(len(body))}
	if len(body) >= 128 {
		raw := big.NewInt(int64(len(body))).Bytes()
		length = append([]byte{0x80 + byte(len(raw))}, raw...)
	}
	out := append([]byte{tag}, length...)
	return append(out, body...)
}
func honeyDERInteger(n *big.Int) []byte {
	raw := n.Bytes()
	if len(raw) == 0 {
		raw = []byte{0}
	} else if raw[0]&0x80 != 0 {
		raw = append([]byte{0}, raw...)
	}
	return honeyDERTLV(2, raw)
}

var honeyGCPKeys = []string{"type", "project_id", "private_key_id", "private_key", "client_email", "client_id", "auth_uri", "token_uri", "auth_provider_x509_cert_url", "client_x509_cert_url", "universe_domain"}
var honeyGCPPEM = regexp.MustCompile(`^-----BEGIN PRIVATE KEY-----\n(?:[A-Za-z0-9+/]{64}\n)*[A-Za-z0-9+/]{1,64}={0,2}\n-----END PRIVATE KEY-----\n$`)

// Structural retry gate only: never parse or re-test RSA here.
func validHoneyGCP(value string) bool {
	if !json.Valid([]byte(value)) {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(value))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	for _, key := range honeyGCPKeys {
		token, err = dec.Token()
		if err != nil || token != key {
			return false
		}
		var field json.RawMessage
		if dec.Decode(&field) != nil {
			return false
		}
		if key == "type" || key == "private_key" {
			var text string
			if json.Unmarshal(field, &text) != nil {
				return false
			}
			if key == "type" && text != "service_account" {
				return false
			}
			if key == "private_key" && !honeyGCPPEM.MatchString(text) {
				return false
			}
		}
	}
	token, err = dec.Token()
	return err == nil && token == json.Delim('}')
}
