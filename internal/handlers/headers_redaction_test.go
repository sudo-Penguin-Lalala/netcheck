package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeadersDenylistRedact(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/headers", nil)
	req.Host = "netcheck.example.test"
	req.Header.Set("User-Agent", "NetCheck-Tester/2.0")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.Header.Set("CF-Ray", "abc123-SIN")
	req.Header.Set("X-Custom-Header", "Hello-NetCheck")
	req.Header.Set("X-Custom-Secret", "SECRET-CUSTOM")
	secrets := map[string]string{
		"Api-Key":                 "SECRET-API-KEY",
		"X-Amz-Security-Token":    "SECRET-AMZ-TOKEN",
		"Cf-Access-Client-Id":     "SECRET-CF-CLIENT",
		"Cf-Access-Client-Secret": "SECRET-CF-SECRET",
		"Authorization":           "Bearer SECRET-BEARER",
		"Cookie":                  "session=SECRET-COOKIE",
		"X-Session-Id":            "SECRET-SESSION",
		"X-Signature":             "SECRET-SIG",
		"X-Password":              "SECRET-PW",
		"X-Credential":            "SECRET-CRED",
		"X-Bearer":                "SECRET-BEARER",
		"X-Jwt":                   "SECRET-JWT",
		"X-Passwd":                "SECRET-PASSWD",
		"X-Otp":                   "SECRET-OTP",
		"X-Private-Data":          "SECRET-PRIVATE",
		"X-Vault-Token":           "SECRET-VAULT",
		"X-Csrf":                  "SECRET-CSRF",
		"X-Xsrf":                  "SECRET-XSRF",
		"X-Pwd":                   "SECRET-PWD",
	}
	for k, v := range secrets {
		req.Header.Set(k, v)
	}
	req.Header.Set("Referer", "https://x.test/page?token=SECRET-REFERER")

	rec := httptest.NewRecorder()
	HeadersHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	for name, v := range secrets {
		if strings.Contains(body, v) {
			t.Errorf("header %s value leaked: %s", name, body)
		}
	}
	if strings.Contains(body, "SECRET-CUSTOM") || strings.Contains(body, "SECRET-REFERER") {
		t.Errorf("secret value leaked: %s", body)
	}
	var res struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"host":            "netcheck.example.test",
		"user-agent":      "NetCheck-Tester/2.0",
		"accept-language": "en",
		"sec-fetch-site":  "same-origin",
		"x-forwarded-for": "203.0.113.10",
		"cf-ray":          "abc123-SIN",
		"x-custom-header": "Hello-NetCheck",
		"x-custom-secret": "REDACTED",
		"referer":         "REDACTED",
	}
	for k, v := range want {
		if res.Headers[k] != v {
			t.Errorf("headers[%q] = %q, want %q", k, res.Headers[k], v)
		}
	}
	for name := range secrets {
		if got := res.Headers[strings.ToLower(name)]; got != "REDACTED" {
			t.Errorf("headers[%q] = %q, want REDACTED", strings.ToLower(name), got)
		}
	}
}

func TestRefererRedaction(t *testing.T) {
	cases := map[string]string{
		"https://x.test/page":                       "https://x.test/page",
		"https://x.test/reset/SECRET":               "https://x.test/reset/REDACTED",
		"https://x.test/page?a=1":                   "REDACTED",
		"https://user:pass@x.test/":                 "REDACTED",
		"https://x.test/auth/SECRET/next":           "https://x.test/auth/REDACTED/next",
		"https://x.test/page#SECRET":                "REDACTED",
		"https://x.test/app;jsessionid=SECRET":      "https://x.test/app;jsessionid=REDACTED",
		"https://x.test/app;jsessionid=SECRET/home": "https://x.test/app;jsessionid=REDACTED/home",
		"https://x.test/%72eset/SECRET":             "REDACTED",
		"https://x.test/reset%2fSECRET":             "REDACTED",
		"https://x.test/reset-token/SECRET":         "https://x.test/reset-token/REDACTED",
		"https://x.test/auth=SECRET":                "https://x.test/auth=REDACTED",
		"https://x.test/page%3ftoken=SECRET":        "REDACTED",
		"https://x.test/author/monkey":              "https://x.test/author/monkey",
	}
	for in, want := range cases {
		if got := redactReferer(in); got != want {
			t.Errorf("redactReferer(%q) = %q, want %q", in, got, want)
		}
	}
}
