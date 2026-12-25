package engine

import (
	"strings"
	"testing"
	"unicode"
)

func TestSanitizeLogMessageSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   string
		leak string
	}{
		{"path reset", "GET https://x.test/reset/RESETSECRET123 HTTP/1.1", "RESETSECRET123"},
		{"bare path verify", "link /verify/VERIFYSECRET99 done", "VERIFYSECRET99"},
		{"path api key", "https://x.test/api/key/APIKEYSECRET/end", "APIKEYSECRET"},
		{"long path segment", "https://x.test/p/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 next", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"},
		{"bare token", "failed token=BARETOKENSECRET retry", "BARETOKENSECRET"},
		{"bare key", "failed key=BAREKEYSECRET, retry", "BAREKEYSECRET"},
		{"bare secret", "secret: BARESECRETVALUE end", "BARESECRETVALUE"},
		{"json api_key", `{"api_key":"JSONKEYSECRET","ok":false}`, "JSONKEYSECRET"},
		{"json token", `{"access_token": "JSONTOKENSECRET"}`, "JSONTOKENSECRET"},
		{"bearer", "Authorization: Bearer BEARERSECRET123", "BEARERSECRET123"},
		{"basic", "authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="},
		{"cookie session", "Cookie: session=COOKIESECRET; theme=dark", "COOKIESECRET"},
		{"bare auth", "failed auth=AUTHSECRET1 end", "AUTHSECRET1"},
		{"x-auth", "x-auth: XAUTHSECRET2 end", "XAUTHSECRET2"},
		{"auth code json", `{"auth_code":"AUTHCODESECRET3"}`, "AUTHCODESECRET3"},
		{"bare otp", "otp=123456SECRET end", "123456SECRET"},
		{"bare sig", "sig=SIGSECRET4 end", "SIGSECRET4"},
		{"bare signature", "signature=SIGSECRET5 end", "SIGSECRET5"},
		{"bare code", "code=CODESECRET6 end", "CODESECRET6"},
		{"path otp", "https://x.test/otp/OTPSECRET7", "OTPSECRET7"},
		{"path code", "https://x.test/code/CODESECRET8", "CODESECRET8"},
		{"path reset-token", "https://x.test/reset-token/RESETTOKSECRET9", "RESETTOKSECRET9"},
		{"path auth-code", "https://x.test/auth-code/AUTHCODESECRET10", "AUTHCODESECRET10"},
		{"path double slash", "https://x.test/reset//DOUBLESECRET", "DOUBLESECRET"},
		{"userinfo with at sign", "https://user:p@ssword@example.com/path", "ssword"},
		{"userinfo query fragment", "https://user:pw@x.test/p?token=QUERYSECRET#FRAGSECRET", "QUERYSECRET"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeLogMessage(tc.in)
			if strings.Contains(got, tc.leak) {
				t.Fatalf("leak %q in %q", tc.leak, got)
			}
			if !strings.Contains(got, "***") {
				t.Fatalf("expected redaction marker in %q", got)
			}
		})
	}
}

func TestSanitizeLogMessageControlChars(t *testing.T) {
	got := SanitizeLogMessage("line1\r\n[FAKE] injected\tline\x00\x1b[31mred\x7f")
	for _, r := range got {
		if unicode.IsControl(r) {
			t.Fatalf("control char %q survived in %q", r, got)
		}
	}
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("newline survived: %q", got)
	}
}

func TestSanitizeLogMessageKeepsDiagnostics(t *testing.T) {
	got := SanitizeLogMessage("ping example.com 4 packets, 0% loss, keyboard=us monkey=see")
	for _, want := range []string{"example.com", "0% loss", "keyboard=us", "monkey=see"} {
		if !strings.Contains(got, want) {
			t.Fatalf("diagnostic %q lost in %q", want, got)
		}
	}
}

func TestSanitizeLogMessageHugeInput(t *testing.T) {
	// Pre-truncation bounds regex work; early secret still redacted,
	// output stays capped.
	in := "token=HUGESECRET " + strings.Repeat("a=b /reset/SECRET ", 60000)
	got := SanitizeLogMessage(in)
	if strings.Contains(got, "HUGESECRET") {
		t.Fatalf("secret leaked in %q", got)
	}
	if len(got) > 200 {
		t.Fatalf("output %d bytes, want <=200", len(got))
	}
	if got := SanitizeLogMessage("author=alice keyboard=us"); !strings.Contains(got, "author=alice") {
		t.Fatalf("diagnostic lost in %q", got)
	}
}
