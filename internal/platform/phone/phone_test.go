package phone

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct{ raw, region, want string }{
		{"98765 43210", "IN", "+919876543210"},
		{"+91 98765-43210", "", "+919876543210"},
		{"0412 345 678", "AU", "+61412345678"},
		{"(415) 555-0134", "US", "+14155550134"},
		{"07400 123456", "GB", "+447400123456"},
		{"050 123 4567", "AE", "+971501234567"},
	}
	for _, c := range cases {
		got, err := Normalize(c.raw, c.region)
		if err != nil || got != c.want {
			t.Errorf("Normalize(%q,%q) = %q, %v; want %q", c.raw, c.region, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "12345", "abcdefghij"} {
		if _, err := Normalize(bad, "IN"); err == nil {
			t.Errorf("expected %q to be invalid", bad)
		}
	}
}

func TestMask(t *testing.T) {
	if got := Mask("+919876543210"); got != "+91******3210" {
		t.Errorf("Mask = %q", got)
	}
}
