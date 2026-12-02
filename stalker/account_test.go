package stalker

import (
	"testing"
	"time"
)

func TestCaptureAccountInfo(t *testing.T) {
	p := &Portal{}
	p.captureAccountInfo([]byte(`{"js":{"id":"private-id","status":"0","blocked":"0","expire_billing_date":"0000-00-00 00:00:00","tariff_expired_date":"2027-03-11 00:00:00","password":"private-password"}}`))
	info := p.AccountInfo()
	if info.Status != "0" || info.Blocked != "No" || info.TariffExpiry != "2027-03-11 00:00:00" || info.BillingExpiry != "" {
		t.Fatalf("unexpected account metadata: %+v", info)
	}
	if _, err := time.Parse(time.RFC3339, info.CheckedAt); err != nil {
		t.Fatal("missing check time")
	}
	// A later response with missing fields must replace the previous snapshot.
	p.captureAccountInfo([]byte(`{"js":{"id":"other-id"}}`))
	info = p.AccountInfo()
	if info.Status != "" || info.Blocked != "" || info.TariffExpiry != "" {
		t.Fatal("stale account information retained")
	}
}

func TestAccountMetadataVariants(t *testing.T) {
	for _, body := range []string{
		`{"js":{"status":1,"blocked":true,"expire_billing_date":"2027-01-02"}}`,
		`{"js":{"status":"1","blocked":"1","expire_billing_date":"2027-01-02"}}`,
	} {
		p := &Portal{}
		p.captureAccountInfo([]byte(body))
		info := p.AccountInfo()
		if info.Status != "1" || info.Blocked != "Yes" || info.BillingExpiry != "2027-01-02" {
			t.Fatalf("unexpected metadata: %+v", info)
		}
	}
	p := &Portal{}
	p.captureAccountInfo([]byte(`{"js":{"status":"private arbitrary text","blocked":null,"tariff_expired_date":"not-a-date"}}`))
	info := p.AccountInfo()
	if info.Status != "" || info.Blocked != "" || info.TariffExpiry != "" {
		t.Fatal("invalid metadata not omitted")
	}
}
