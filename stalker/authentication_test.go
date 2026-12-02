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

func TestSTBEmuTVRequestFlow(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("User-Agent") != "StbEmuTV/1011.6 CFNetwork/3896.100.1.1.1 Darwin/27.0.0" {
			t.Error("wrong client identity")
		}
		if r.Header.Get("Accept-Language") != "en-us" {
			t.Error("wrong language")
		}
		for _, key := range []string{"X-User-Agent", "Origin", "Referer"} {
			if r.Header.Get(key) != "" {
				t.Errorf("unexpected header %s", key)
			}
		}
		for key, expected := range map[string]string{"mac": "00:1A:79:00:00:01", "stb_lang": "en_GB", "timezone": "Europe/London"} {
			cookie, err := r.Cookie(key)
			if err != nil || cookie.Value != expected {
				t.Errorf("incorrect cookie %s", key)
			}
		}
		if _, err := r.Cookie("sn"); err == nil {
			t.Error("serial cookie should be omitted")
		}
		q := r.URL.Query()
		if q.Get("action") == "handshake" {
			if _, exists := q["token"]; exists {
				t.Error("token query must be omitted")
			}
			if r.Header.Get("Authorization") != "Bearer previous-token" {
				t.Error("resume token must be in bearer header")
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "fresh", Path: "/"})
			w.Write([]byte(`{"js":{"token":"new-token","random":"fresh-random","not_valid":0}}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer new-token" {
			t.Error("fresh token not used")
		}
		if _, exists := q["stb_type"]; exists {
			t.Error("extra stb_type query parameter")
		}
		var metrics map[string]string
		if err := json.Unmarshal([]byte(q.Get("metrics")), &metrics); err != nil {
			t.Fatal(err)
		}
		if metrics["random"] != "fresh-random" || metrics["model"] != "MAG250" {
			t.Error("incorrect metrics")
		}
		if cookie, err := r.Cookie("session"); err != nil || cookie.Value != "fresh" {
			t.Error("session cookie lost")
		}
		w.Write([]byte(`{"js":{"id":"test-account","status":"0","blocked":"0"}}`))
	}))
	defer server.Close()
	p := &Portal{STBEmuTV: true, Location: server.URL, Token: "previous-token", MAC: "00:1A:79:00:00:01", Model: "MAG250", SerialNumber: "test-serial", TimeZone: "Europe/London"}
	if err := p.handshake(); err != nil {
		t.Fatal(err)
	}
	if err := p.authenticateWithDeviceIDs(); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Fatalf("unexpected request count: %d", requests)
	}
}

func TestStandardHeadersUnchanged(t *testing.T) {
	p := &Portal{}
	req := httptest.NewRequest("GET", "http://example.test/?action=handshake&token=legacy", nil)
	req.Header.Set("User-Agent", "legacy-client")
	req.Header.Set("Cookie", "sn=legacy; mac=encoded")
	p.applySTBEmuTVHeaders(req)
	if req.Header.Get("User-Agent") != "legacy-client" || req.Header.Get("Cookie") != "sn=legacy; mac=encoded" || req.URL.Query().Get("token") != "legacy" {
		t.Fatal("standard mode changed")
	}
}
