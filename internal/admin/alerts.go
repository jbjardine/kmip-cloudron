package admin

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"strings"
	"time"
)

type alertSettings struct {
	Host, Email, Sent, Status string
	Test                      bool
}

func validMailbox(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && !strings.ContainsAny(s, "\r\n")
}

// Cloudron can map its public mail FQDN to the dashboard gateway. Route
// through the internal mail service but authenticate the configured FQDN.
func relayAddress(host, port string) string {
	if os.Getenv("CLOUDRON_APP_DOMAIN") != "" && net.ParseIP(host) == nil {
		return net.JoinHostPort("mail", port)
	}
	return net.JoinHostPort(host, port)
}

// Cloudron provides the authenticated relay. Never fall back to plaintext.
func cloudronSender() func(string, string, string) error {
	host, port := os.Getenv("CLOUDRON_MAIL_SMTP_SERVER"), os.Getenv("CLOUDRON_MAIL_SMTPS_PORT")
	user, pass, from := os.Getenv("CLOUDRON_MAIL_SMTP_USERNAME"), os.Getenv("CLOUDRON_MAIL_SMTP_PASSWORD"), os.Getenv("CLOUDRON_MAIL_FROM")
	if host == "" || port == "" || user == "" || pass == "" || !validMailbox(from) {
		return nil
	}
	return func(to, subject, body string) error {
		if !validMailbox(to) || strings.ContainsAny(subject, "\r\n") {
			return fmt.Errorf("invalid email")
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", relayAddress(host, port), &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
		defer conn.Close()
		if err = conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
			return err
		}
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			return err
		}
		defer c.Close()
		if err = c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
			return err
		}
		if err = c.Mail(from); err != nil {
			return err
		}
		if err = c.Rcpt(to); err != nil {
			return err
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n", from, to, time.Now().Format(time.RFC1123Z), subject, body)
		if err != nil {
			return err
		}
		return w.Close()
	}
}

type warning struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Page   string `json:"page"`
}

func expiryWarning(now, expiry time.Time, label, page string) (warning, bool) {
	if expiry.IsZero() {
		return warning{label + " expiry unavailable", "Check the certificate in Settings.", page}, true
	}
	left := expiry.Sub(now)
	var title string
	switch {
	case left <= 0:
		title = " expired"
	case left <= 24*time.Hour:
		title = " expires within 24 hours"
	case left <= 7*24*time.Hour:
		title = " expires within 7 days"
	case left <= 30*24*time.Hour:
		title = " expires within 30 days"
	default:
		return warning{}, false
	}
	return warning{label + title, expiry.UTC().Format("02 Jan 2006, 15:04 UTC"), page}, true
}

func (app *App) warnings(now time.Time, state string, missing bool) []warning {
	out := []warning{}
	if missing {
		out = append(out, warning{"A requested key was not found", "Check the requesting NAS in Activity before changing the vault.", "activity"})
	}
	switch state {
	case "sealed":
		out = append(out, warning{"Vault locked", "Unlock the vault to make keys available.", "settings"})
	case "unavailable":
		out = append(out, warning{"Vault unavailable", "Check OpenBao and its connection settings.", "settings"})
	case "recovery-required":
		out = append(out, warning{"Recovery required", "Restore the vault with its recovery file.", "settings"})
	}
	server, ca := app.registry.ServiceExpiry()
	add := func(t time.Time, label, page string) {
		if w, ok := expiryWarning(now, t, label, page); ok {
			out = append(out, w)
		}
	}
	add(server, "Server certificate", "settings")
	add(ca, "Certificate authority", "settings")
	for _, d := range app.registry.Devices() {
		if d.Status != "active" {
			continue
		}
		expiry, _ := time.Parse(time.RFC3339, d.Expires)
		add(expiry, d.Name+" certificate", "certificates")
	}
	return out
}

func (app *App) wakeAlerts() {
	select {
	case app.alertWake <- struct{}{}:
	default:
	}
}

// Called under the account lock after authorization. No network I/O here.
func (app *App) changeAlerts(w http.ResponseWriter, u user, action, email string) {
	a := app.accounts
	n := a.copy()
	switch action {
	case "alerts":
		email = strings.TrimSpace(email)
		if email != "" && (!validMailbox(email) || app.sendMail == nil) {
			fail(w, 400, "Check the email address and Cloudron mail settings.")
			return
		}
		if email == "" {
			n.Alerts = alertSettings{}
		} else if n.Alerts.Email != email || n.Alerts.Host != app.host {
			n.Alerts = alertSettings{Host: app.host, Email: email}
		}
	case "testAlerts":
		if n.Alerts.Email == "" || n.Alerts.Host != app.host || app.sendMail == nil {
			fail(w, 400, "Save a recipient and configure Cloudron mail first.")
			return
		}
		n.Alerts.Test = true
		n.Alerts.Status = "queued"
	case "ackMissing":
		n.MissingKey = false
	}
	n.log(u.Name, action, "success")
	if a.save(n) != nil {
		fail(w, 503, "Unable to save alert settings.")
		return
	}
	app.wakeAlerts()
	reply(w, 200, object{"ok": true})
}

func (app *App) RunAlerts(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	app.wakeAlerts()
	for {
		select {
		case <-ctx.Done():
			return
		case <-app.alertWake:
		case <-ticker.C:
		}
		app.checkAlerts(time.Now())
	}
}

// One worker. A slow relay must not hold the account lock or delay KMIP.
func (app *App) checkAlerts(now time.Time) {
	a := app.accounts
	a.Lock()
	if !a.ManualServerRenewal {
		changed, err := app.registry.RenewServer(now, false)
		if changed || err != nil {
			result := "success"
			if err != nil {
				result = "failed"
			}
			if changed || len(a.Events) == 0 || a.Events[0].Action != "renewServer" || a.Events[0].Result != result {
				next := a.copy()
				next.log("KMIP Server", "renewServer", result)
				if a.save(next) != nil {
					a.record = next
				}
			}
		}
	}
	cfg, missing := a.Alerts, a.MissingKey
	a.Unlock()
	if app.sendMail == nil || cfg.Email == "" || cfg.Host != app.host {
		return
	}
	_, state := app.vault.Status()
	alerts := app.warnings(now, state, missing)
	var key, body string
	subject := "KMIP Server - action needed"
	for _, w := range alerts {
		key += w.Title + "\x00" + w.Detail + "\n"
		body += "- " + w.Title + " (" + w.Detail + ")\n"
	}
	if key != "" {
		key = digest(key)
	}
	next := cfg
	if cfg.Test {
		subject = "KMIP Server - test email"
		body = "Your test notification is working. This message does not verify NAS volume unlock.\n"
		next.Test = false
	} else if key == cfg.Sent && cfg.Status != "failed" {
		return
	} else if key == cfg.Sent {
		body = ""
		next.Status = ""
	} else if key == "" {
		next.Sent = ""
		next.Status = ""
	}
	if body != "" {
		a.Lock()
		current := a.Alerts == cfg && a.MissingKey == missing
		a.Unlock()
		if !current {
			return
		}
		if err := app.sendMail(cfg.Email, subject, body+"\nOpen the dashboard: https://"+app.host+"/#overview"); err != nil {
			next.Status = "failed"
			if cfg.Test {
				next.Status = "testFailed"
			}
		} else if cfg.Test {
			next.Status = "tested"
		} else {
			next.Sent = key
			next.Status = "sent"
		}
	}
	a.Lock()
	defer a.Unlock()
	if a.Alerts != cfg || next == cfg {
		return
	}
	n := a.copy()
	n.Alerts = next
	if err := a.save(n); err != nil {
		a.Alerts = next
	}
}
