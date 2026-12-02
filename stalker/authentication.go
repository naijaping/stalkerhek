package stalker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Handshake reserves a offered token in Portal. If offered token is not available - new one will be issued by stalker portal, reservedMAG254 and Stalker's config will be updated.
func (p *Portal) handshake() error {
	// This HTTP request has different headers from the rest of HTTP requests, so perform it manually

	req, err := http.NewRequest("GET", p.Location+"?type=stb&action=handshake&token="+p.Token+"&JsHttpRequest=1-xml", nil)
	if err != nil {
		return err
	}

	req.Header.Set("User-Agent", "Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 (KHTML, like Gecko) MAG200 stbapp ver: 4 rev: 2116 Mobile Safari/533.3")
	req.Header.Set("X-User-Agent", "Model: "+p.Model+"; Link: Ethernet")
	req.Header.Set("Cookie", "sn="+p.SerialNumber+"; mac="+p.MAC+"; stb_lang=en; timezone="+p.TimeZone)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	if u, err := url.Parse(p.Location); err == nil {
		req.Header.Set("Referer", u.Scheme+"://"+u.Host+"/")
		req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	}

	p.applySTBEmuTVHeaders(req)
	resp, err := p.sessionClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("handshake rejected: HTTP %d", resp.StatusCode)
	}
	contents, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	return p.acceptHandshake(contents)
}

// Authenticate associates credentials with token. In other words - logs you in
func (p *Portal) authenticate() (err error) {
	// This HTTP request has different headers from the rest of HTTP requests, so perform it manually
	type tmpStruct struct {
		Js   bool   `json:"js"`
		Text string `json:"text"`
	}
	var tmp tmpStruct

	// Build POST request to avoid logging password in URL
	formData := url.Values{}
	formData.Set("type", "stb")
	formData.Set("action", "do_auth")
	formData.Set("login", p.Username)
	formData.Set("password", p.Password)
	formData.Set("device_id", p.DeviceID)
	formData.Set("device_id2", p.DeviceID2)
	formData.Set("JsHttpRequest", "1-xml")

	req, err := http.NewRequest("POST", p.Location, strings.NewReader(formData.Encode()))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 (KHTML, like Gecko) MAG200 stbapp ver: 4 rev: 2116 Mobile Safari/533.3")
	req.Header.Set("X-User-Agent", "Model: "+p.Model+"; Link: Ethernet")
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	if u, err := url.Parse(p.Location); err == nil {
		req.Header.Set("Referer", u.Scheme+"://"+u.Host+"/")
		req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	}
	cookieText := "sn=" + url.QueryEscape(p.SerialNumber) + "; mac=" + url.QueryEscape(p.MAC) + "; stb_lang=en; timezone=" + url.QueryEscape(p.TimeZone) + ";"
	req.Header.Set("Cookie", cookieText)

	p.applySTBEmuTVHeaders(req)
	resp, err := p.sessionClient().Do(req)
	if err != nil {
		log.Println("HTTP authentication request failed")
		return err
	}
	defer resp.Body.Close()

	content, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		log.Println("HTTP authentication request failed")
		return err
	}

	if err = json.Unmarshal(content, &tmp); err != nil {
		log.Println("parsing authentication response failed")
		return err
	}

	log.Println("Logging in to Stalker says:")
	log.Println(tmp.Text)

	if tmp.Js {
		// all good
		return nil
	}

	// questionable, but probably bad credentials
	return errors.New("invalid credentials")
}

// Authenticate with Device IDs
func (p *Portal) authenticateWithDeviceIDs() (err error) {
	// This HTTP request has different headers from the rest of HTTP requests, so perform it manually
	type tmpStruct struct {
		Js struct {
			Id    any    `json:"id"`
			Fname string `json:"fname"`
		} `json:"js"`
		Text string `json:"text"`
	}
	var tmp tmpStruct

	log.Println("Authenticating with DeviceId and DeviceId2")
	endpoint, err := url.Parse(p.Location)
	if err != nil {
		return err
	}
	query := endpoint.Query()
	for key, value := range map[string]string{
		"type": "stb", "action": "get_profile", "JsHttpRequest": "1-xml",
		"hd": "1", "sn": p.SerialNumber, "stb_type": p.Model,
		"device_id": p.DeviceID, "device_id2": p.DeviceID2,
		"auth_second_step": "1",
		"not_valid_token":  "0", "video_out": "hdmi", "num_banks": "2", "hw_version_2": "v2",
	} {
		query.Set(key, value)
	}
	if p.handshakeRandom != "" {
		metrics, err := json.Marshal(map[string]string{
			"mac": p.MAC, "model": p.Model, "type": "STB",
			"random": p.handshakeRandom, "sn": p.SerialNumber,
		})
		if err != nil {
			return err
		}
		query.Set("metrics", string(metrics))
	}
	if p.STBEmuTV {
		query.Del("stb_type")
	}
	query.Del("signature")
	if signature := strings.TrimSpace(p.Signature); signature != "" && !strings.EqualFold(signature, defaultSignature) {
		query.Set("signature", signature)
	}
	endpoint.RawQuery = query.Encode()
	content, err := p.httpRequest(endpoint.String())

	if err != nil {
		log.Println("HTTP authentication request failed")
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber()
	if err = dec.Decode(&tmp); err != nil {
		log.Println("Device profile response:", responseShape(content))
		return err
	}

	log.Println("Device profile response:", responseShape(content))

	id := ""
	switch v := tmp.Js.Id.(type) {
	case string:
		id = v
	case float64:
		id = strconv.FormatInt(int64(v), 10)
	case json.Number:
		id = v.String()
	}
	if id != "" {
		p.captureAccountInfo(content)
		log.Println("Authenticated as " + tmp.Js.Fname)
		return nil
	}

	// Report the observed failure without assuming credentials are wrong.
	return fmt.Errorf("device profile rejected: no usable account ID (%s)", responseShape(content))
}

// responseShape reports only JSON types and known field presence, never values.
func responseShape(body []byte) string {
	var envelope map[string]json.RawMessage
	if json.Unmarshal(body, &envelope) != nil {
		return "invalid JSON; body omitted"
	}
	raw := bytes.TrimSpace(envelope["js"])
	if len(raw) == 0 {
		return "js missing"
	}
	if bytes.Equal(raw, []byte("null")) {
		return "js null"
	}
	if raw[0] == '[' {
		return "js array"
	}
	if raw[0] != '{' {
		return "js scalar"
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return "js invalid object"
	}
	_, token := fields["token"]
	_, id := fields["id"]
	summary := fmt.Sprintf("js object; token field=%t; id field=%t", token, id)
	// Only named protocol flags are inspected. Text and arbitrary values stay private.
	for _, key := range []string{"status", "error", "error_code", "not_valid", "blocked", "auth", "auth_second_step"} {
		for _, scope := range []struct {
			name   string
			fields map[string]json.RawMessage
		}{{"js", fields}, {"response", envelope}} {
			raw, exists := scope.fields[key]
			if !exists {
				continue
			}
			var flag bool
			if json.Unmarshal(raw, &flag) == nil {
				summary += fmt.Sprintf("; %s.%s=%t", scope.name, key, flag)
				continue
			}
			var number json.Number
			if len(raw) > 0 && raw[0] != '"' && json.Unmarshal(raw, &number) == nil && len(number.String()) <= 10 {
				summary += fmt.Sprintf("; %s.%s=%s", scope.name, key, number.String())
				continue
			}
			summary += fmt.Sprintf("; %s.%s present (value omitted)", scope.name, key)
		}
	}
	return summary
}

func (p *Portal) acceptHandshake(body []byte) error {
	p.handshakeRandom = ""
	var envelope struct {
		JS json.RawMessage `json:"js"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return errors.New("handshake rejected: invalid JSON; body omitted")
	}
	var payload struct {
		Token    string `json:"token"`
		Random   string `json:"random"`
		NotValid int    `json:"not_valid"`
	}
	if err := json.Unmarshal(envelope.JS, &payload); err != nil {
		return fmt.Errorf("handshake rejected: expected token object (%s)", responseShape(body))
	}
	if strings.TrimSpace(payload.Token) == "" {
		return fmt.Errorf("handshake rejected: no non-empty token (%s)", responseShape(body))
	}
	if payload.NotValid != 0 {
		return errors.New("handshake rejected: server marked token invalid")
	}
	p.handshakeRandom = payload.Random
	p.Token = payload.Token
	return nil
}
