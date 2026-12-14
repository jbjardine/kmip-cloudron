// Package webui serves a local, read-only demonstration of the approved UI.
package webui

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed templates/page.html static/app.css
var assets embed.FS

var pageTemplate = template.Must(template.ParseFS(assets, "templates/page.html"))

type page struct {
	Title       string
	Selected    string
	Description string
	Overview    bool
	Columns     []string
	Rows        [][]string
}

var pages = map[string]page{
	"/": {
		Title: "Overview", Selected: "Overview", Overview: true,
		Description: "Monday, December 14, 2026 · Sample data",
	},
	"/nas": {
		Title: "NAS devices", Selected: "NAS devices",
		Description: "Example devices and their last successful KMIP exchange.",
		Columns:     []string{"Device", "Last exchange", "Volume status"},
		Rows: [][]string{
			{"Studio NAS", "Today, 09:42", "Unconfirmed"},
			{"Office NAS", "Today, 08:15", "Unconfirmed"},
			{"Archive NAS", "Yesterday, 21:30", "Unconfirmed"},
		},
	},
	"/certificates": {
		Title: "Certificates", Selected: "Certificates",
		Description: "Example client certificates and their expiration dates.",
		Columns:     []string{"Device", "Expires", "Status"},
		Rows: [][]string{
			{"Studio NAS", "December 21, 2026", "7 days left"},
			{"Office NAS", "June 1, 2027", "Valid"},
			{"Archive NAS", "September 1, 2027", "Valid"},
		},
	},
	"/activity": {
		Title: "Activity", Selected: "Activity",
		Description: "Example events. No keys or secrets are displayed.",
		Columns:     []string{"Time", "Device", "Event", "Result"},
		Rows: [][]string{
			{"09:42", "Studio NAS", "Key request", "Granted"},
			{"09:41", "Studio NAS", "Certificate check", "7 days left"},
			{"08:15", "Office NAS", "Key request", "Granted"},
		},
	},
	"/users": {
		Title: "Users", Selected: "Users",
		Description: "Example roles used to illustrate the planned access model.",
		Columns:     []string{"User", "Role"},
		Rows:        [][]string{{"Demo administrator", "Administrator"}, {"Demo observer", "Observer"}},
	},
	"/settings": {
		Title: "Settings", Selected: "Settings",
		Description: "Example configuration. This demonstration does not connect to a vault.",
		Columns:     []string{"Setting", "Example value"},
		Rows:        [][]string{{"Vault", "Embedded OpenBao"}, {"Unseal", "Automatic"}, {"Authentication", "Cloudron SSO"}},
	},
}

// Handler returns a read-only demonstration handler. Its host must bind the
// HTTP listener to localhost; it does not implement Cloudron authentication.
func Handler() http.Handler {
	static, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p, ok := pages[r.URL.Path]
		if !ok || strings.Contains(r.URL.Path, "//") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		if err := pageTemplate.Execute(w, p); err != nil {
			return
		}
	})
	return mux
}
