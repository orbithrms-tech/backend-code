// Package phone normalises phone numbers from any country to E.164 (e.g. +919876543210).
package phone

import (
	"errors"
	"strings"

	"github.com/nyaruka/phonenumbers"
)

var ErrInvalid = errors.New("invalid phone number")

// Normalize parses raw using region (ISO 3166-1 alpha-2, e.g. "IN", "AU", "US") when raw has no
// leading "+", validates it against that country's numbering plan and returns E.164.
func Normalize(raw, region string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrInvalid
	}
	region = strings.ToUpper(strings.TrimSpace(region))
	num, err := phonenumbers.Parse(raw, region)
	if err != nil {
		return "", ErrInvalid
	}
	if !phonenumbers.IsValidNumber(num) {
		return "", ErrInvalid
	}
	return phonenumbers.Format(num, phonenumbers.E164), nil
}

// Mask shows only the country code and last four digits: +91******3210.
func Mask(e164 string) string {
	if len(e164) <= 6 {
		return e164
	}
	num, err := phonenumbers.Parse(e164, "")
	prefix := "+"
	if err == nil {
		prefix += itoa(int(num.GetCountryCode()))
	}
	last := e164[len(e164)-4:]
	stars := len(e164) - len(prefix) - 4
	if stars < 0 {
		stars = 0
	}
	return prefix + strings.Repeat("*", stars) + last
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
