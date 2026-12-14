// Package keygen serves the browser-only PKCS#10 enrollment helper.
package keygen

import (
	_ "embed"
	"net/http"
)

//go:embed keygen.js
var source []byte

func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(source)
	})
}
