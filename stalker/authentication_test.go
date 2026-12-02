package stalker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestDeviceProfileSessionAndSignature(t *testing.T) {
	for _, signature := range []string{"", defaultSignature, "explicit-signature"} {
		t.Run(signature, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("action") == "handshake" {
					http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "session-secret", Path: "/"})
					w.Write([]byte(`{"js":{"token":"token-secret","random":"challenge-from-server","not_valid":0}}`))
					return
				}
				cookie, err := r.Cookie("PHPSESSID")
				if err != nil || cookie.Value != "session-secret" {
					t.Error("session cookie not preserved")
				}
				var metrics map[string]string
				if err := json.Unmarshal([]byte(r.URL.Query().Get("metrics")), &metrics); err != nil {
					t.Errorf("invalid metrics: %v", err)
				}
				if metrics["random"] != "challenge-from-server" || metrics["mac"] != "test-mac" || metrics["model"] != "MAG250" || metrics["sn"] != "test-serial" || metrics["type"] != "STB" {
					t.Error("profile metrics do not match handshake and device")
				}
				for key, expected := range map[string]string{"not_valid_token": "0", "video_out": "hdmi", "num_banks": "2", "hw_version_2": "v2"} {
					if r.URL.Query().Get(key) != expected {
						t.Errorf("missing profile parameter %s", key)
					}
				}
				expected := signature
				if expected == defaultSignature {
					expected = ""
				}
				value, present := r.URL.Query()["signature"]
				if expected == "" && present {
					t.Error("placeholder signature sent")
				}
				if expected != "" && (!present || value[0] != expected) {
					t.Error("explicit signature not sent")
				}
				if r.Header.Get("Authorization") != "Bearer token-secret" {
					t.Error("missing bearer token")
				}
				w.Write([]byte(`{"js":{"id":123}}`))
			}))
			defer server.Close()
			p := &Portal{Location: server.URL, Signature: signature, MAC: "test-mac", Model: "MAG250", SerialNumber: "test-serial"}
			if err := p.handshake(); err != nil {
				t.Fatal(err)
			}
			if err := p.authenticateWithDeviceIDs(); err != nil {
				t.Fatal(err)
			}
			other := &Portal{}
			if len(other.sessionClient().Jar.Cookies(mustURL(server.URL))) != 0 {
				t.Fatal("cookies shared across profiles")
			}
		})
	}
}

func TestDiagnosticFlags(t *testing.T) {
	got := responseShape([]byte(`{"js":{"not_valid":true,"error":"PRIVATE_MESSAGE","error_code":403},"text":"PRIVATE_TEXT"}`))
	if !strings.Contains(got, "js.not_valid=true") || !strings.Contains(got, "js.error_code=403") {
		t.Fatalf("missing flags: %s", got)
	}
	if strings.Contains(got, "PRIVATE") {
		t.Fatal("private values leaked")
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

func TestHandshakeChallengeLifecycle(t *testing.T) {
	p := &Portal{}
	if err := p.acceptHandshake([]byte(`{"js":{"token":"first","random":"first-challenge"}}`)); err != nil {
		t.Fatal(err)
	}
	if p.handshakeRandom != "first-challenge" {
		t.Fatal("challenge not stored")
	}
	if err := p.acceptHandshake([]byte(`{"js":{"token":"legacy"}}`)); err != nil {
		t.Fatal(err)
	}
	if p.handshakeRandom != "" {
		t.Fatal("stale challenge retained")
	}
	if err := p.acceptHandshake([]byte(`{"js":{"token":"rejected","random":"invalid-challenge","not_valid":1}}`)); err == nil {
		t.Fatal("invalid token accepted")
	}
	if p.Token != "legacy" || p.handshakeRandom != "" {
		t.Fatal("rejected handshake changed session")
	}
}
