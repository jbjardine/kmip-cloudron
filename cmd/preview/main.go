// Command preview serves the KMIP dashboard locally with sample data only.
package main

import (
	"log"
	"net/http"
	"time"

	"github.com/jbjardine/kmip-cloudron/internal/webui"
)

func main() {
	srv := &http.Server{
		Addr:              "127.0.0.1:18746",
		Handler:           webui.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	log.Printf("Sample dashboard: http://%s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}
