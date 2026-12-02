package stalker

import (
	"encoding/json"
	"strings"
	"time"
)

// AccountInfo is a read-only snapshot of fields supplied by get_profile.
// Status is the provider's code; its meaning is not assumed across portals.
type AccountInfo struct {
	Status        string `json:"status,omitempty"`
	Blocked       string `json:"blocked,omitempty"`
	TariffExpiry  string `json:"tariff_expiry,omitempty"`
	BillingExpiry string `json:"billing_expiry,omitempty"`
	CheckedAt     string `json:"checked_at,omitempty"`
}

func (p *Portal) AccountInfo() AccountInfo {
	p.accountMu.RLock()
	defer p.accountMu.RUnlock()
	return p.accountInfo
}

func (p *Portal) captureAccountInfo(body []byte) {
	var response struct {
		JS map[string]json.RawMessage `json:"js"`
	}
	if json.Unmarshal(body, &response) != nil {
		return
	}
	info := AccountInfo{CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	info.Status = accountCode(response.JS["status"])
	switch strings.ToLower(accountCode(response.JS["blocked"])) {
	case "0", "false":
		info.Blocked = "No"
	case "1", "true":
		info.Blocked = "Yes"
	}
	info.TariffExpiry = accountDate(response.JS["tariff_expired_date"])
	info.BillingExpiry = accountDate(response.JS["expire_billing_date"])
	p.accountMu.Lock()
	p.accountInfo = info
	p.accountMu.Unlock()
}

func accountCode(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		value = string(raw)
	}
	value = strings.TrimSpace(value)
	if value == "true" || value == "false" {
		return value
	}
	if len(value) == 0 || len(value) > 6 {
		return ""
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return ""
		}
	}
	return value
}

func accountDate(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	value = strings.TrimSpace(value)
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02", time.RFC3339} {
		if _, err := time.Parse(layout, value); err == nil {
			return value
		}
	}
	return ""
}
