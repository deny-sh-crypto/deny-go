package denygo

import "errors"

// Writer policy only; legacy reader metadata validation remains separate.
var honeyEncryptBands = []struct {
	typ   string
	bands []int
}{
	{"stripe-test-key", []int{64, 256, 1024, 4096, 16384}},
	{"stripe-live-key", []int{64, 256, 1024, 4096, 16384}},
	{"github-oauth-token", []int{64}},
	{"github-user-token", []int{64}},
	{"github-pat-classic", []int{64, 256, 1024, 4096, 16384}},
	{"github-pat-fine", []int{256, 1024, 4096, 16384}},
	{"openai-key", []int{64, 256, 1024, 4096, 16384}},
	{"anthropic-key", []int{256, 1024, 4096, 16384}},
	{"resend-key", []int{64, 256, 1024, 4096, 16384}},
	{"aws-access-key", []int{64, 256, 1024, 4096, 16384}},
	{"bip39-phrase", []int{64, 256, 1024, 4096, 16384}},
	{"jwt-token", []int{256, 1024}},
	{"gcp-service-account-key", []int{4096}},
	{"iban", []int{64}},
	{"credit-card", []int{64}},
	{"private-key-pem", []int{64, 256, 1024, 4096, 16384}},
	{"postgres-uri", []int{64, 256}},
	{"mongodb-uri", []int{64, 256}},
	{"mysql-uri", []int{64, 256}},
	{"redis-uri", []int{64, 256}},
	{"slack-bot-token", []int{64, 256, 1024, 4096, 16384}},
	{"slack-user-token", []int{256, 1024, 4096, 16384}},
	{"discord-bot-token", []int{64, 256, 1024, 4096, 16384}},
	{"digitalocean-pat", []int{256, 1024, 4096, 16384}},
	{"gcp-api-key", []int{64, 256, 1024, 4096, 16384}},
	{"azure-client-secret", []int{64, 256, 1024, 4096, 16384}},
	{"azure-storage-key", []int{256, 1024, 4096, 16384}},
	{"twilio-auth-token", []int{64, 256, 1024, 4096, 16384}},
	{"sendgrid-key", []int{256, 1024, 4096, 16384}},
	{"huggingface-token", []int{64}},
	{"npm-publish-token", []int{64, 256, 1024, 4096, 16384}},
	{"pypi-token", []int{256, 1024, 4096, 16384}},
	{"gitlab-pat", []int{64, 256, 1024, 4096, 16384}},
	{"mailgun-api-key", []int{64, 256, 1024, 4096, 16384}},
	{"linear-api-key", []int{64, 256, 1024, 4096, 16384}},
	{"notion-token", []int{64}},
	{"shopify-token", []int{64, 256, 1024, 4096, 16384}},
	{"square-token", []int{256, 1024, 4096, 16384}},
	{"cloudflare-api-token", []int{64}},
	{"ethereum-private-key", []int{256, 1024, 4096, 16384}},
	{"bitcoin-wif", []int{64, 256, 1024, 4096, 16384}},
	{"solana-private-key", []int{256, 1024, 4096, 16384}},
	{"uk-nhs-number", []int{64, 256, 1024, 4096, 16384}},
	{"us-ssn", []int{64, 256, 1024, 4096, 16384}},
	{"uk-ni-number", []int{64, 256, 1024, 4096, 16384}},
	{"us-npi", []int{64, 256, 1024, 4096, 16384}},
	{"us-dea-number", []int{64, 256, 1024, 4096, 16384}},
	{"us-medicare-mbi", []int{64, 256, 1024, 4096, 16384}},
	{"us-ndc", []int{64, 256, 1024, 4096, 16384}},
	{"lei", []int{64, 256, 1024, 4096, 16384}},
	{"isin", []int{64, 256, 1024, 4096, 16384}},
	{"cusip", []int{64, 256, 1024, 4096, 16384}},
	{"us-ein", []int{64, 256, 1024, 4096, 16384}},
	{"duns", []int{64, 256, 1024, 4096, 16384}},
	{"us-routing-number", []int{64, 256, 1024, 4096, 16384}},
	{"us-bank-account", []int{64, 256, 1024, 4096, 16384}},
	{"bic-swift", []int{64, 256, 1024, 4096, 16384}},
	{"us-itin", []int{64, 256, 1024, 4096, 16384}},
	{"passport-mrz", []int{64, 256, 1024, 4096, 16384}},
	{"us-passport", []int{64, 256, 1024, 4096, 16384}},
	{"uscis-number", []int{64, 256, 1024, 4096, 16384}},
	{"aadhaar", []int{64, 256, 1024, 4096, 16384}},
	{"eidas-id", []int{64, 256, 1024, 4096, 16384}},
	{"email-address", []int{64, 256, 1024, 4096, 16384}},
	{"ipv4-address", []int{64, 256, 1024, 4096, 16384}},
	{"ipv6-address", []int{64, 256, 1024, 4096, 16384}},
	{"mac-address", []int{64, 256, 1024, 4096, 16384}},
	{"imei", []int{64, 256, 1024, 4096, 16384}},
	{"vin", []int{64, 256, 1024, 4096, 16384}},
	{"uuid", []int{64, 256, 1024, 4096, 16384}},
	{"phone-e164", []int{64}},
}

func validateHoneyEncryptBand(typ string, band int) error {
	for _, row := range honeyEncryptBands {
		if row.typ == typ {
			for _, allowed := range row.bands {
				if band == allowed {
					return nil
				}
			}
			if band < row.bands[0] {
				return errors.New("The value is too short for that type in Honey Mode.")
			}
			break
		}
	}
	return errors.New("The value is too long for that type in Honey Mode.")
}
