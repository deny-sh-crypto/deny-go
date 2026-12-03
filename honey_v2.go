package denygo

import (
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"regexp"
	"strconv"
	"strings"
)

const HoneyV1 = "deny-sh/honey/v1"
const HoneyV2 = "deny-sh/honey/v2"
const honeyDigitsAlphabet = "0123456789"
const honeyUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
const honeyLower = "abcdefghijklmnopqrstuvwxyz"

func validHoneyVersion(v string) bool { return v == HoneyV1 || v == HoneyV2 }
func honeyConstruction(t string) bool {
	return t == "jwt-token" || t == "postgres-uri" || t == "mongodb-uri" || t == "mysql-uri" || t == "redis-uri" || t == "gcp-service-account-key"
}
func honeyRealism(t string) bool {
	return t == "iban" || t == "credit-card" || t == "phone-e164" || t == "github-pat-classic" || t == "github-oauth-token" || t == "github-user-token"
}

// IsHoneyEligibleVersion checks eligibility without treating unknown versions as v1.
func IsHoneyEligibleVersion(t, version string) bool {
	if !validHoneyVersion(version) {
		return false
	}
	if _, ok := honeyV1Types[t]; !ok {
		return false
	}
	if t == "github-oauth-token" || t == "github-user-token" {
		return version == HoneyV2
	}
	return IsHoneyEligible(t) || (version == HoneyV2 && honeyConstruction(t))
}
func honeyBandCompatible(t string, band int, version string) bool {
	if band < 64 || BucketedPayloadLength(band) != band {
		return false
	}
	if version == HoneyV1 {
		return true
	}
	switch t {
	case "iban", "credit-card", "phone-e164", "github-oauth-token", "github-user-token":
		return band == 64
	case "gcp-service-account-key":
		return band == 4096
	case "jwt-token":
		return band == 256 || band == 1024
	case "postgres-uri", "mongodb-uri", "mysql-uri", "redis-uri":
		return band == 64 || band == 256
	}
	return true
}

// DeriveHoneySeedVersion selects an explicit seed domain. Empty versions are invalid.
func DeriveHoneySeedVersion(b, s []byte, t, v string) ([32]byte, error) {
	if !validHoneyVersion(v) {
		return [32]byte{}, fmt.Errorf("unknown Honey Mode version")
	}
	return deriveHoneySeedVersion(b, s, t, v), nil
}

// DecryptHoneyVersion is the version-aware reader; the original reader means v1.
func DecryptHoneyVersion(c, ctrl []byte, p1, p2, t string, band int, v string) (DecryptHoneyResult, error) {
	r, e := decryptHoneyVersionWithBranch(c, ctrl, p1, p2, t, band, v)
	return DecryptHoneyResult{Value: r.Value}, e
}

// GenerateHoneyDecoyVersion selects version and public record band explicitly.
// A negative band uses the decrypt byte length, matching omitted TS metadata.
func GenerateHoneyDecoyVersion(t string, b, s []byte, hint int, v string, band int) (string, error) {
	if !validHoneyVersion(v) {
		return "", fmt.Errorf("unknown Honey Mode version")
	}
	if !IsHoneyEligibleVersion(t, v) {
		return "", fmt.Errorf("unsupported honey type")
	}
	if v == HoneyV1 {
		return GenerateHoneyDecoy(t, b, s, hint)
	}
	if band < 0 {
		band = len(b)
	}
	if (honeyConstruction(t) || (honeyRealism(t) && t != "github-pat-classic")) && !honeyBandCompatible(t, band, v) {
		return "", fmt.Errorf("unsupported Honey Mode type/band: %s/%d", t, band)
	}
	if hint < 0 {
		hint = defaultHoneyLengths[t]
	}
	for attempt := 0; attempt < 16; attempt++ {
		tag := t
		if attempt > 0 {
			tag += fmt.Sprintf("#retry%d", attempt)
		}
		src := NewSeededByteSource(deriveHoneySeedVersion(b, s, tag, v))
		var value string
		var err error
		if honeyConstruction(t) || honeyRealism(t) {
			value, err = generateHoneyV2(src, t, band)
		} else {
			return generateLocalHoneyDecoy(src, dummyRealForHoneyType(t, hint), t)
		}
		if err != nil {
			return "", err
		}
		if validHoneyV2(value, t, band) {
			return value, nil
		}
	}
	return "", fmt.Errorf("could not generate plausible Honey Mode value")
}

type honeySegment struct {
	n        int
	alphabet string
}
type honeyIBANRow struct {
	cc       string
	length   int
	segments []honeySegment
}

// Factual IBAN structures: https://raw.githubusercontent.com/arthurdejong/python-stdnum/master/stdnum/iban.dat
var honeyIBANRows = []honeyIBANRow{
	{"GB", 22, []honeySegment{{4, honeyUpper}, {6, honeyDigitsAlphabet}, {8, honeyDigitsAlphabet}}},
	{"DE", 22, []honeySegment{{8, honeyDigitsAlphabet}, {10, honeyDigitsAlphabet}}},
	{"FR", 27, []honeySegment{{5, honeyDigitsAlphabet}, {5, honeyDigitsAlphabet}, {11, alnumUpper}, {2, honeyDigitsAlphabet}}},
	{"ES", 24, []honeySegment{{4, honeyDigitsAlphabet}, {4, honeyDigitsAlphabet}, {1, honeyDigitsAlphabet}, {1, honeyDigitsAlphabet}, {10, honeyDigitsAlphabet}}},
	{"IT", 27, []honeySegment{{1, honeyUpper}, {5, honeyDigitsAlphabet}, {5, honeyDigitsAlphabet}, {12, alnumUpper}}},
	{"NL", 18, []honeySegment{{4, honeyUpper}, {10, honeyDigitsAlphabet}}},
	{"BE", 16, []honeySegment{{3, honeyDigitsAlphabet}, {7, honeyDigitsAlphabet}, {2, honeyDigitsAlphabet}}},
	{"AT", 20, []honeySegment{{5, honeyDigitsAlphabet}, {11, honeyDigitsAlphabet}}},
	{"CH", 21, []honeySegment{{5, honeyDigitsAlphabet}, {12, alnumUpper}}},
	{"IE", 22, []honeySegment{{4, honeyUpper}, {6, honeyDigitsAlphabet}, {8, honeyDigitsAlphabet}}},
	{"PT", 25, []honeySegment{{4, honeyDigitsAlphabet}, {4, honeyDigitsAlphabet}, {11, honeyDigitsAlphabet}, {2, honeyDigitsAlphabet}}},
	{"NO", 15, []honeySegment{{4, honeyDigitsAlphabet}, {6, honeyDigitsAlphabet}, {1, honeyDigitsAlphabet}}},
}

type honeyCardRow struct {
	prefixes [][2]int
	lengths  []int
}

// Factual network subset: https://raw.githubusercontent.com/braintree/credit-card-type/main/src/lib/card-types.ts
var honeyCardRows = []honeyCardRow{{[][2]int{{4, 4}}, []int{16, 19}}, {[][2]int{{51, 55}, {2221, 2720}}, []int{16}}, {[][2]int{{34, 34}, {37, 37}}, []int{15}}, {[][2]int{{6011, 6011}, {644, 649}, {65, 65}}, []int{16, 19}}}

type honeyPhoneRow struct {
	cc, prefix  string
	lo, span, n int
}

// Factual mobile subset: https://raw.githubusercontent.com/google/libphonenumber/master/resources/PhoneNumberMetadata.xml
var honeyPhoneRows = []honeyPhoneRow{{"1", "201", 2, 8, 6}, {"44", "740", 0, 0, 7}, {"49", "151", 0, 0, 8}, {"33", "61", 0, 0, 7}, {"34", "6", 0, 0, 8}, {"39", "32", 0, 0, 8}, {"31", "61", 0, 0, 7}, {"61", "41", 0, 0, 7}, {"64", "21", 0, 0, 7}, {"81", "90", 1, 9, 7}, {"65", "81", 0, 0, 6}}
var honeyPGUsers = []string{"postgres", "admin", "root", "app", "app_user", "dbuser", "service", "readonly", "master", "pguser"}
var honeyMongoUsers = []string{"mongodb", "admin", "root", "app", "app_user", "dbuser", "service", "readonly", "master", "mongo"}

// https://dev.mysql.com/doc/refman/8.4/en/connecting-using-uri-or-key-value-pairs.html
var honeyMySQLUsers = []string{"mysql", "admin", "root", "app", "app_user", "dbuser", "service", "readonly", "master", "webapp"}

// https://redis.io/docs/latest/develop/clients/connection-urls/
var honeyRedisUsers = []string{"default", "admin", "app", "app_user", "cache", "worker", "service", "readonly", "api", "queue"}

func honeyURIShape(t string, band int) (users []string, scheme, port, suffix string) {
	users, scheme, port, suffix = honeyPGUsers, "postgres", "5432", ".render.com"
	switch t {
	case "mongodb-uri":
		users, scheme, port, suffix = honeyMongoUsers, "mongodb", "27017", ".mongodb.net"
	case "mysql-uri":
		users, scheme, port, suffix = honeyMySQLUsers, "mysql", "3306", ".mysql.database.azure.com"
	case "redis-uri":
		users, scheme, port, suffix = honeyRedisUsers, "rediss", "6380", ".redis.cache.windows.net"
		if band == 64 {
			scheme, port = "redis", "6379"
		}
	}
	if band == 64 {
		suffix = ""
	}
	return
}

var honeyDBs = []string{"app", "prod", "main", "users", "data", "core", "api", "service", "production", "analytics", "auth"}

// CRC32/ISO-HDLC: https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/
func honeyGithubChecksum(body string) string {
	n := crc32.ChecksumIEEE([]byte(body))
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := ""
	for {
		out = string(alphabet[n%62]) + out
		n /= 62
		if n == 0 {
			break
		}
	}
	return strings.Repeat("0", 6-len(out)) + out
}
func generateHoneyV2(src *SeededByteSource, t string, band int) (string, error) {
	var drawErr error
	integer := func(n int) int {
		if drawErr != nil {
			return 0
		}
		v, e := sourcedInt(src, n)
		drawErr = e
		return v
	}
	chars := func(a string, n int) string {
		if drawErr != nil {
			return ""
		}
		v, e := honeyChars(src, a, n)
		drawErr = e
		return v
	}
	var out string
	switch t {
	case "gcp-service-account-key":
		project := chars(honeyLower, 12)
		account := "svc-" + chars(honeyLower, 12)
		keyID := chars("0123456789abcdef", 40)
		clientID := strconv.Itoa(1+integer(9)) + chars(honeyDigitsAlphabet, 20)
		var seed [32]byte
		copy(seed[:], src.Bytes(32))
		pem := strings.ReplaceAll(honeyRSAPrivateKeyPEM(seed), "\n", "\\n")
		out = fmt.Sprintf(`{
  "type": "service_account",
  "project_id": "%s",
  "private_key_id": "%s",
  "private_key": "%s",
  "client_email": "%s@%s.iam.gserviceaccount.com",
  "client_id": "%s",
  "auth_uri": "https://accounts.google.com/o/oauth2/auth",
  "token_uri": "https://oauth2.googleapis.com/token",
  "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
  "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/%s%%40%s.iam.gserviceaccount.com",
  "universe_domain": "googleapis.com"
}`, project, keyID, pem, account, project, clientID, account, project)
	case "iban":
		r := honeyIBANRows[integer(len(honeyIBANRows))]
		body := ""
		for _, seg := range r.segments {
			body += chars(seg.alphabet, seg.n)
		}
		out = r.cc + ibanCheckDigits(r.cc, body) + body
	case "credit-card":
		r := honeyCardRows[integer(len(honeyCardRows))]
		p := r.prefixes[integer(len(r.prefixes))]
		n := p[0]
		if p[0] != p[1] {
			n += integer(p[1] - p[0] + 1)
		}
		prefix := strconv.Itoa(n)
		length := r.lengths[integer(len(r.lengths))]
		body := prefix + chars(honeyDigitsAlphabet, length-1-len(prefix))
		out = body + strconv.Itoa(luhnCheckDigit(body))
	case "phone-e164":
		r := honeyPhoneRows[integer(len(honeyPhoneRows))]
		out = "+" + r.cc + r.prefix
		if r.span != 0 {
			out += strconv.Itoa(r.lo + integer(r.span))
		}
		out += chars(honeyDigitsAlphabet, r.n)
	case "github-pat-classic", "github-oauth-token", "github-user-token":
		body := chars(alnum, 30)
		prefix := map[string]string{"github-pat-classic": "ghp_", "github-oauth-token": "gho_", "github-user-token": "ghu_"}[t]
		out = prefix + body + honeyGithubChecksum(body)
	case "jwt-token":
		var h, p string
		sig := 32
		if band == 256 {
			h = `{"alg":"HS256","typ":"JWT"}`
			sub := chars(alnum, 16)
			iat := 1700000000 + integer(90000000)
			life := 3600 + integer(86400)
			jti := chars(alnum, 16)
			p = fmt.Sprintf(`{"sub":"%s","iat":%d,"exp":%d,"jti":"%s"}`, sub, iat, iat+life, jti)
		} else {
			kid := chars(hexAlphabet, 40)
			issuer := chars(honeyLower, 12)
			sub := chars(hexAlphabet, 24)
			aud := chars(honeyLower, 12)
			iat := 1700000000 + integer(90000000)
			life := 3600 + integer(86400)
			jti := chars(alnum, 16)
			h = fmt.Sprintf(`{"alg":"RS256","typ":"JWT","kid":"%s"}`, kid)
			p = fmt.Sprintf(`{"iss":"https://%s.auth0.com/","sub":"auth0|%s","aud":"https://api.%s.com","iat":%d,"exp":%d,"jti":"%s"}`, issuer, sub, aud, iat, iat+life, jti)
			sig = 256
		}
		enc := base64.RawURLEncoding.EncodeToString
		out = enc([]byte(h)) + "." + enc([]byte(p)) + "." + enc(src.Bytes(sig))
	case "postgres-uri", "mongodb-uri", "mysql-uri", "redis-uri":
		users, scheme, port, suffix := honeyURIShape(t, band)
		user := users[integer(10)]
		pn, hn := 20, 12
		if band == 64 {
			pn, hn, suffix = 12, 8, ""
		}
		pass := chars(alnum, pn)
		host := chars(honeyLower, hn)
		var db string
		if t == "redis-uri" {
			db = strconv.Itoa(integer(16))
		} else {
			db = honeyDBs[integer(11)]
		}
		out = scheme + "://" + user + ":" + pass + "@" + host + suffix + ":" + port + "/" + db
	}
	return out, drawErr
}
func honeyAlphabet(s, a string) bool {
	for _, ch := range s {
		if !strings.ContainsRune(a, ch) {
			return false
		}
	}
	return true
}
func validHoneyV2(s, t string, band int) bool {
	switch t {
	case "iban":
		for _, r := range honeyIBANRows {
			if len(s) != r.length || !strings.HasPrefix(s, r.cc) {
				continue
			}
			if !honeyAlphabet(s[2:4], honeyDigitsAlphabet) {
				return false
			}
			pos := 4
			for _, seg := range r.segments {
				if !honeyAlphabet(s[pos:pos+seg.n], seg.alphabet) {
					return false
				}
				pos += seg.n
			}
			return s[2:4] == ibanCheckDigits(r.cc, s[4:])
		}
		return false
	case "credit-card":
		if len(s) < 2 || !honeyAlphabet(s, honeyDigitsAlphabet) {
			return false
		}
		if strconv.Itoa(luhnCheckDigit(s[:len(s)-1])) != s[len(s)-1:] {
			return false
		}
		for _, r := range honeyCardRows {
			for _, n := range r.lengths {
				if len(s) != n {
					continue
				}
				for _, p := range r.prefixes {
					v, _ := strconv.Atoi(s[:len(strconv.Itoa(p[0]))])
					if v >= p[0] && v <= p[1] {
						return true
					}
				}
			}
		}
		return false
	case "phone-e164":
		for _, r := range honeyPhoneRows {
			prefix := "+" + r.cc + r.prefix
			if !strings.HasPrefix(s, prefix) {
				continue
			}
			tail := s[len(prefix):]
			if r.span > 0 {
				if len(tail) == 0 || int(tail[0]-'0') < r.lo || int(tail[0]-'0') >= r.lo+r.span {
					continue
				}
				tail = tail[1:]
			}
			if len(tail) == r.n && honeyAlphabet(tail, honeyDigitsAlphabet) {
				return true
			}
		}
		return false
	case "github-pat-classic", "github-oauth-token", "github-user-token":
		prefix := map[string]string{"github-pat-classic": "ghp_", "github-oauth-token": "gho_", "github-user-token": "ghu_"}[t]
		return len(s) == 40 && strings.HasPrefix(s, prefix) && honeyAlphabet(s[4:], alnum) && s[34:] == honeyGithubChecksum(s[4:34])
	}
	if BucketedPayloadLength(len(s)+4) != band {
		return false
	}
	if t == "gcp-service-account-key" {
		return band == 4096 && validHoneyGCP(s)
	}
	if t == "jwt-token" {
		return validHoneyJWT(s, band)
	}
	if band != 64 && band != 256 {
		return false
	}
	users, scheme, port, suffix := honeyURIShape(t, band)
	suffix = regexp.QuoteMeta(suffix)
	pn, hn := 20, 12
	if band == 64 {
		pn, hn, suffix = 12, 8, ""
	}
	dbPattern := strings.Join(honeyDBs, "|")
	if t == "redis-uri" {
		dbPattern = `[0-9]|1[0-5]`
	}
	pattern := fmt.Sprintf(`^%s://(%s):[A-Za-z0-9]{%d}@[a-z]{%d}%s:%s/(%s)$`, scheme, strings.Join(users, "|"), pn, hn, suffix, port, dbPattern)
	return regexp.MustCompile(pattern).MatchString(s)
}
func validHoneyJWT(s string, band int) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	decoded := make([]string, 3)
	for i, p := range parts {
		b, e := base64.RawURLEncoding.DecodeString(p)
		if e != nil || base64.RawURLEncoding.EncodeToString(b) != p {
			return false
		}
		decoded[i] = string(b)
	}
	hpattern := `^\{"alg":"HS256","typ":"JWT"\}$`
	ppattern := `^\{"sub":"[A-Za-z0-9]{16}","iat":([0-9]+),"exp":([0-9]+),"jti":"[A-Za-z0-9]{16}"\}$`
	sig := 32
	if band == 1024 {
		hpattern = `^\{"alg":"RS256","typ":"JWT","kid":"[0-9a-f]{40}"\}$`
		ppattern = `^\{"iss":"https://[a-z]{12}\.auth0\.com/","sub":"auth0\|[0-9a-f]{24}","aud":"https://api\.[a-z]{12}\.com","iat":([0-9]+),"exp":([0-9]+),"jti":"[A-Za-z0-9]{16}"\}$`
		sig = 256
	}
	if !regexp.MustCompile(hpattern).MatchString(decoded[0]) || len(decoded[2]) != sig {
		return false
	}
	m := regexp.MustCompile(ppattern).FindStringSubmatch(decoded[1])
	if m == nil {
		return false
	}
	iat, e1 := strconv.ParseInt(m[1], 10, 64)
	exp, e2 := strconv.ParseInt(m[2], 10, 64)
	return e1 == nil && e2 == nil && iat >= 1700000000 && iat < 1790000000 && exp-iat >= 3600 && exp-iat < 90000
}

// EncryptHoneyVersionResult preserves the original result shape while adding record metadata.
type EncryptHoneyVersionResult struct {
	EncryptHoneyResult
	HoneyVersion string
}

// EncryptHoneyVersion writes v2 records and returns their explicit version metadata.
func EncryptHoneyVersion(secret, password1, password2, honeyType string) (EncryptHoneyVersionResult, error) {
	result, err := EncryptHoney(secret, password1, password2, honeyType)
	if err != nil {
		return EncryptHoneyVersionResult{}, err
	}
	return EncryptHoneyVersionResult{EncryptHoneyResult: result, HoneyVersion: HoneyV2}, nil
}
