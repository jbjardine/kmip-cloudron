package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

func TestPendingQueryEvidence(t *testing.T) {
	app, r, _, _ := testApp(t)
	bootstrap(t, app)
	csr := func() string {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	old, err := r.Issue("", "Studio", csr())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Issue(old.ID, "", csr()); err != nil {
		t.Fatal(err)
	}
	d := r.Devices()[0]
	seen := func() bool {
		state := decodeResponse(t, callAPI(app, "admin", "GET", "state", "", nil))
		nas := state["devices"].([]any)[0].(map[string]any)
		return nas["pendingSeen"] != nil
	}
	app.ObserveQuery(old.ID, d.Fingerprint)
	if seen() {
		t.Fatal("old certificate mistaken for replacement")
	}
	app.ObserveQuery(old.ID, d.PendingFingerprint)
	app.ObserveQuery(old.ID, d.Fingerprint)
	if !seen() {
		t.Fatal("replacement query missing")
	}
	if err = r.Confirm(old.ID); err != nil {
		t.Fatal(err)
	}
	if seen() {
		t.Fatal("retained pending state after confirmation")
	}
}

func TestRenewalModeAndSchedule(t *testing.T) {
	app, r, v, dir := testApp(t)
	bootstrap(t, app)
	app.sendMail = nil
	expectCode(t, callAPI(app, "viewer", "POST", "serverRenewal", `{"mode":"manual"}`, nil), 403)
	expectCode(t, callAPI(app, "viewer", "POST", "renewServer", "{}", nil), 403)
	expectCode(t, callAPI(app, "admin", "POST", "serverRenewal", `{"mode":"manual"}`, nil), 200)
	app, err := New(dir, false, fakeIdentity, r, v, app.host, app.port)
	if err != nil {
		t.Fatal(err)
	}
	app.sendMail = nil
	old, _ := r.ServiceExpiry()
	now := old.Add(-20 * 24 * time.Hour)
	app.checkAlerts(now)
	if got, _ := r.ServiceExpiry(); !got.Equal(old) {
		t.Fatal("manual mode ignored")
	}
	expectCode(t, callAPI(app, "admin", "POST", "serverRenewal", `{"mode":"auto"}`, nil), 200)
	app.checkAlerts(now)
	if got, _ := r.ServiceExpiry(); !got.After(old) {
		t.Fatal("automatic renewal requires mail")
	}
}
