package admin

import (
	"encoding/json"
	"errors"
	"github.com/jbjardine/kmip-cloudron/internal/keygen"
	"github.com/jbjardine/kmip-cloudron/internal/pki"
	"github.com/jbjardine/kmip-cloudron/internal/webui"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"
)

type Vault interface {
	Status() (string, string)
	Setup(mode, url, mount, token string) (string, error)
	Unseal(string) error
}
type recoveryKit interface {
	PendingRecovery() (string, error)
	AcknowledgeRecovery() error
}

type App struct {
	accounts   *accounts
	auth       Authenticate
	registry   *pki.Registry
	vault      Vault
	host, port string
	web        http.Handler
	lastSeen   map[string]string
	alertWake  chan struct{}
	sendMail   func(string, string, string) error
}

func New(dir string, fresh bool, auth Authenticate, reg *pki.Registry, v Vault, host, port string) (*App, error) {
	a, err := openAccounts(dir, fresh)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/keygen.js", keygen.Handler())
	mux.Handle("/", webui.Live())
	return &App{a, auth, reg, v, host, port, mux, make(map[string]string), make(chan struct{}, 1), cloudronSender()}, nil
}

// ObserveQuery keeps the two certificates of a rotating NAS distinct.
func (app *App) ObserveQuery(owner, fingerprint string) {
	app.accounts.Lock()
	defer app.accounts.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	app.lastSeen[owner] = now
	app.lastSeen["query:"+fingerprint] = now
	app.accounts.record.log(owner, "KMIP capabilities requested", "success")
}

// Observe records only completed storage operations, never an object name or value.
func (app *App) Observe(owner, action string, err error) {
	a := app.accounts
	a.Lock()
	defer a.Unlock()
	result := "failed"
	if err == nil {
		app.lastSeen[owner] = time.Now().UTC().Format(time.RFC3339)
		result = "success"
	}
	a.record.log(owner, action, result)
	if action == "Read record" && errors.Is(err, fs.ErrNotExist) && !a.MissingKey {
		next := a.copy()
		next.MissingKey = true
		if a.save(next) != nil {
			a.MissingKey = true
		}
		app.wakeAlerts()
	}
}

type object = map[string]any

func reply(w http.ResponseWriter, status int, data object) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func fail(w http.ResponseWriter, status int, msg string) { reply(w, status, object{"error": msg}) }
func (app *App) state(u user, p Principal) object {
	a := app.accounts
	out := object{"user": u, "eligible": p.Eligible, "initialized": a.Recovery != "", "hostname": app.host, "port": app.port, "devices": []pki.Device{}, "users": []user{}, "events": []event{}, "vault": object{"state": "unavailable", "mode": ""}}
	if u.Role == "admin" || u.Role == "observer" {
		mode, state := app.vault.Status()
		out["vault"] = object{"mode": mode, "state": state}
		if devices := app.registry.Devices(); devices != nil {
			for i := range devices {
				devices[i].LastSeen = app.lastSeen[devices[i].ID]
				if devices[i].Pending {
					devices[i].PendingSeen = app.lastSeen["query:"+devices[i].PendingFingerprint]
				}
			}
			out["devices"] = devices
		}
		out["events"] = append([]event{}, a.Events...)
		server, ca := app.registry.ServiceExpiry()
		out["serverCertificate"] = object{"automatic": !a.ManualServerRenewal, "expires": server, "authorityExpires": ca, "renewAt": server.Add(-pki.RenewalWindow), "canExtend": ca.After(server)}
		out["warnings"] = app.warnings(time.Now(), state, a.MissingKey)
		if u.Role == "admin" {
			out["ipAccess"] = a.Access
			out["lastPeer"] = a.lastPeer
			cfg := a.Alerts
			if cfg.Host != app.host {
				cfg = alertSettings{}
			}
			out["alerts"] = object{"available": app.sendMail != nil, "email": cfg.Email, "status": cfg.Status, "missing": a.MissingKey}
			list := make([]user, 0, len(a.Users))
			for _, v := range a.Users {
				list = append(list, v)
			}
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			out["users"] = list
			out["ca"] = app.registry.CA()
			if kit, ok := app.vault.(recoveryKit); ok {
				_, err := kit.PendingRecovery()
				out["pendingRecovery"] = err == nil
			}
		}
	}
	return out
}
func (app *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.URL.Path == "/health" && r.Method == "GET" {
		w.WriteHeader(200)
		return
	}
	p, err := app.auth(r)
	if err != nil || p.ID == "" {
		fail(w, 403, "Cloudron identity required")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		app.web.ServeHTTP(w, r)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/")
	var body struct{ ID, Role, Name, CSR, Code, Mode, URL, Mount, Token, Key, Bundle, Email, Addresses string }
	if action == "state" {
		if r.Method != "GET" {
			fail(w, 405, "GET required")
			return
		}
	} else {
		typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Method != "POST" || typ != "application/json" || r.Header.Get("X-KMIP-Request") != "1" || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			fail(w, 403, "Same-origin JSON required")
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(&struct{}{}) != io.EOF {
			fail(w, 400, "Invalid request")
			return
		}
	}
	a := app.accounts
	a.Lock()
	defer a.Unlock()
	u, err := a.ensure(p)
	if err != nil {
		fail(w, 503, "Account storage unavailable")
		return
	}
	if action == "state" {
		reply(w, 200, app.state(u, p))
		return
	}
	if action == "bootstrap" || action == "recover" {
		code, err := a.claim(p, action, body.Code)
		if err != nil {
			fail(w, 403, "Cannot claim administration")
			return
		}
		reply(w, 200, object{"ok": true, "code": code})
		return
	}
	if u.Role != "admin" {
		fail(w, 403, "Administrator required")
		return
	}
	out := object{"ok": true}
	switch action {
	case "ipAccess":
		policy, err := parsePolicy(body.Mode, body.Addresses)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		next := a.copy()
		next.Access = policy
		next.log(u.Name, "ipAccess", "success")
		if a.save(next) != nil {
			fail(w, 503, "Unable to save the IP filter.")
			return
		}
		a.disconnectDenied()
		reply(w, 200, out)
		return
	case "serverRenewal":
		if body.Mode != "auto" && body.Mode != "manual" {
			fail(w, 400, "Choose automatic or manual renewal.")
			return
		}
		next := a.copy()
		next.ManualServerRenewal = body.Mode == "manual"
		next.log(u.Name, "serverRenewal", "success")
		if a.save(next) != nil {
			fail(w, 503, "Unable to save the renewal setting.")
			return
		}
		if !next.ManualServerRenewal {
			app.wakeAlerts()
		}
		reply(w, 200, out)
		return
	case "renewServer":
		var changed bool
		changed, err = app.registry.RenewServer(time.Now(), true)
		if err != nil {
			fail(w, 409, "Could not extend the server certificate. Check the authority expiry and storage.")
			return
		}
		if !changed {
			fail(w, 409, "The server certificate already has the maximum validity available.")
			return
		}
	case "alerts", "testAlerts", "ackMissing":
		app.changeAlerts(w, u, action, body.Email)
		return
	case "role":
		err = a.assign(u.Name, body.ID, body.Role)
	case "setup":
		if body.Mode != "auto" && body.Mode != "manual" && body.Mode != "external" {
			fail(w, 400, "Unknown vault mode")
			return
		}
		if body.Mode != "external" {
			body.Mount = "kmip"
		} else if !strings.HasPrefix(body.URL, "https://") {
			fail(w, 400, "External OpenBao requires HTTPS")
			return
		}
		out["recovery"], err = app.vault.Setup(body.Mode, body.URL, body.Mount, body.Token)
	case "unseal":
		err = app.vault.Unseal(body.Key)
	case "restore":
		recoverer, ok := app.vault.(interface{ Recover(string) error })
		if !ok {
			fail(w, 409, "This vault does not support recovery")
			return
		}
		if _, state := app.vault.Status(); state != "recovery-required" || body.Bundle == "" {
			fail(w, 409, "Recovery is not pending or the file is absent")
			return
		}
		err = recoverer.Recover(body.Bundle)
	case "pending", "acknowledge":
		kit, ok := app.vault.(recoveryKit)
		if !ok {
			fail(w, 409, "Recovery file unavailable")
			return
		}
		if action == "pending" {
			out["recovery"], err = kit.PendingRecovery()
		} else {
			err = kit.AcknowledgeRecovery()
		}
	case "issue":
		if _, state := app.vault.Status(); state != "ready" {
			fail(w, 409, "Vault is not ready")
			return
		}
		var cert pki.Certificate
		cert, err = app.registry.Issue(body.ID, body.Name, body.CSR)
		out["id"], out["cert"], out["ca"] = cert.ID, cert.Cert, cert.CA
	case "confirm":
		err = app.registry.Confirm(body.ID)
	case "revoke":
		err = app.registry.Revoke(body.ID)
	default:
		fail(w, 404, "Unknown action")
		return
	}
	if action != "role" {
		result := "success"
		if err != nil {
			result = "failed"
		}
		next := a.copy()
		next.log(u.Name, action, result)
		if saveErr := a.save(next); saveErr != nil {
			out["warning"] = "Event log unavailable"
		}
	}
	if err != nil {
		fail(w, 409, "Operation failed. Check the current state before retrying.")
		return
	}
	reply(w, 200, out)
}
