package stalker

import (
	"strings"
	"testing"
)

func TestAcceptHandshake(t *testing.T) {
	cases := []struct {
		name, body string
		valid      bool
	}{
		{"token", `{"js":{"token":"new-token"}}`, true},
		{"empty array", `{"js":[],"text":"server diagnostics"}`, false},
		{"missing", `{}`, false},
		{"null", `{"js":null}`, false},
		{"empty token", `{"js":{"token":""}}`, false},
		{"numeric token", `{"js":{"token":123}}`, false},
		{"HTML", `<html>secret</html>`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Portal{Token: "old-token"}
			err := p.acceptHandshake([]byte(tc.body))
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected result: %v", err)
			}
			if tc.valid && p.Token != "new-token" {
				t.Fatal("token not updated")
			}
			if !tc.valid && p.Token != "old-token" {
				t.Fatal("failed handshake changed token")
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatal("response leaked")
			}
		})
	}
}

func TestResponseShapeOmitsValues(t *testing.T) {
	body := []byte(`{"js":{"token":"SECRET_TOKEN","id":"SECRET_ID","password":"SECRET_PASSWORD"},"text":"SECRET_TEXT"}`)
	got := responseShape(body)
	if strings.Contains(got, "SECRET") {
		t.Fatal("response values leaked")
	}
	if got != "js object; token field=true; id field=true" {
		t.Fatalf("unexpected shape: %s", got)
	}
}
