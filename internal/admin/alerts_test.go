package admin

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"
)

func TestCloudronRelayAddress(t *testing.T) {
	t.Setenv("CLOUDRON_APP_DOMAIN", "kmip.example.test")
	if got := relayAddress("smtp.example.test", "2465"); got != "mail:2465" {
		t.Fatal(got)
	}
	t.Setenv("CLOUDRON_APP_DOMAIN", "")
	if got := relayAddress("smtp.example.test", "2465"); got != "smtp.example.test:2465" {
		t.Fatal(got)
	}
}

func TestExpiryWindows(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		hours int
		label string
	}{{721, ""}, {720, "30 days"}, {169, "30 days"}, {168, "7 days"}, {25, "7 days"}, {24, "24 hours"}, {1, "24 hours"}, {0, "expired"}, {-1, "expired"}} {
		w, ok := expiryWarning(now, now.Add(time.Duration(tc.hours)*time.Hour), "Test", "settings")
		if ok != (tc.label != "") || !strings.Contains(w.Title, tc.label) {
			t.Fatalf("%d: %+v", tc.hours, w)
		}
	}
}
func TestAlertsOptInAndRetry(t *testing.T) {
	app, reg, v, dir := testApp(t)
	bootstrap(t, app)
	now := time.Now()
	var messages []string
	failSend := false
	send := func(to, subject, body string) error {
		if to != "ops@example.test" || strings.Contains(body, "private detail") {
			t.Fatal("unexpected recipient or content")
		}
		messages = append(messages, subject+body)
		if failSend {
			return errors.New("private detail")
		}
		return nil
	}
	app.sendMail = send
	check := func() { app.checkAlerts(now) }
	post := func(who, action, body string, code int) {
		t.Helper()
		expectCode(t, callAPI(app, who, "POST", action, body, nil), code)
	}
	const settings = `{"email":"ops@example.test"}`
	check()
	post("viewer", "alerts", settings, 403)
	post("admin", "alerts", `{"email":"ops@example.test\\r\\nBcc: other@example.test"}`, 400)
	post("admin", "alerts", settings, 200)
	expectCode(t, callAPI(app, "admin", "POST", "role", `{"id":"viewer-id","role":"observer"}`, nil), 200)
	viewer := decodeResponse(t, callAPI(app, "viewer", "GET", "state", "", nil))
	if _, ok := viewer["alerts"]; ok {
		t.Fatal("observer saw recipient settings")
	}
	post("viewer", "testAlerts", "{}", 403)
	if len(messages) != 0 {
		t.Fatal("sent before opt-in")
	}
	failSend = true
	check()
	if app.accounts.Alerts.Status != "failed" {
		t.Fatal("no failure status")
	}
	failSend = false
	check()
	check()
	if len(messages) != 2 || !strings.Contains(messages[1], "Vault locked") {
		t.Fatal(messages)
	}
	reloaded, err := New(dir, false, fakeIdentity, reg, v, app.host, app.port)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.sendMail = send
	reloaded.checkAlerts(now)
	if len(messages) != 2 {
		t.Fatal("duplicate on restart")
	}
	reloaded.host = "clone.example.test"
	reloaded.accounts.Alerts.Sent = ""
	reloaded.checkAlerts(now)
	if len(messages) != 2 {
		t.Fatal("clone mailed original recipient")
	}
	v.state = "ready"
	check()
	app.Observe("device", "Read record", fs.ErrNotExist)
	check()
	check()
	if len(messages) != 3 || !strings.Contains(messages[2], "not found") {
		t.Fatal(messages)
	}
	post("admin", "ackMissing", "{}", 200)
	check()
	post("admin", "testAlerts", "{}", 200)
	check()
	if len(messages) != 4 || app.accounts.Alerts.Status != "tested" {
		t.Fatal("test email missing")
	}
	post("admin", "alerts", `{"email":""}`, 200)
	v.state = "sealed"
	check()
	if len(messages) != 4 {
		t.Fatal("mail sent after opt-out")
	}
}
func TestAlertsNoMail(t *testing.T) {
	app, _, _, _ := testApp(t)
	bootstrap(t, app)
	app.sendMail = nil
	expectCode(t, callAPI(app, "admin", "POST", "alerts", `{"email":"ops@example.test"}`, nil), 400)
	result := decodeResponse(t, callAPI(app, "admin", "GET", "state", "", nil))
	if len(result["warnings"].([]any)) == 0 {
		t.Fatal("missing dashboard warning")
	}
}
