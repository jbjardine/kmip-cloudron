// Command kmip-cloudron is the private Cloudron qualification entry point.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jbjardine/kmip-cloudron/internal/admin"
	"github.com/jbjardine/kmip-cloudron/internal/pki"
	"github.com/jbjardine/kmip-cloudron/internal/protocol"
	"github.com/jbjardine/kmip-cloudron/internal/vault"
)

type activeStore struct {
	v   *vault.Manager
	app *admin.App
}

func (s activeStore) ObserveQuery(owner, fingerprint string) {
	s.app.ObserveQuery(owner, fingerprint)
}

func (s activeStore) Put(ctx context.Context, o, id, n string, b []byte) error {
	c, e := s.v.Client()
	if e != nil {
		return e
	}
	e = c.Put(ctx, o, id, n, b)
	s.app.Observe(o, "Register", e)
	return e
}
func (s activeStore) Get(ctx context.Context, o, id string) ([]byte, error) {
	c, e := s.v.Client()
	if e != nil {
		return nil, e
	}
	b, e := c.Get(ctx, o, id)
	s.app.Observe(o, "Read record", e)
	return b, e
}
func (s activeStore) Locate(ctx context.Context, o, n string) ([]string, error) {
	c, e := s.v.Client()
	if e != nil {
		return nil, e
	}
	ids, e := c.Locate(ctx, o, n)
	s.app.Observe(o, "Locate", e)
	return ids, e
}
func (s activeStore) Update(ctx context.Context, o, id string, b, a []byte, n string) error {
	c, e := s.v.Client()
	if e != nil {
		return e
	}
	e = c.Update(ctx, o, id, b, a, n)
	s.app.Observe(o, "Update record", e)
	return e
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
func run() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	data, seal, host := os.Getenv("KMIP_DATA_DIR"), os.Getenv("KMIP_SEAL_DIR"), os.Getenv("CLOUDRON_APP_DOMAIN")
	if !filepath.IsAbs(data) || !filepath.IsAbs(seal) || data == seal {
		return errors.New("Cloudron storage is required")
	}
	dir := filepath.Join(data, "vault")
	mode := "serve"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if mode == "cloudron-backup" {
		return vault.Backup(ctx, dir, seal)
	}
	if mode != "serve" && mode != "cloudron-restore" {
		return errors.New("unknown command")
	}
	root := filepath.Join(data, "management")
	// Cloudron executes hooks in temporary containers without the web
	// environment. Bind the restored server certificate only on normal boot.
	marker := filepath.Join(root, ".restore-domain")
	if mode == "cloudron-restore" {
		if err := os.WriteFile(marker, []byte("pending"), 0600); err != nil {
			return err
		}
		if err := vault.Restore(ctx, dir, seal); err != nil {
			return err
		}
		return os.WriteFile(marker, []byte("ready"), 0600)
	}
	if host == "" {
		return errors.New("missing Cloudron app domain")
	}
	auth, err := admin.Cloudron()
	if err != nil {
		return err
	}
	fresh := false
	if _, err := os.Stat(root); os.IsNotExist(err) && mode == "serve" {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			return errors.New("missing management state")
		}
		if err := os.Mkdir(root, 0700); err != nil {
			return err
		}
		fresh = true
	}
	pkidir := filepath.Join(root, "pki")
	if !fresh {
		if _, err := os.Stat(pkidir); err != nil {
			return errors.New("missing certificate registry")
		}
	}
	open := pki.Open
	restoreState, markerErr := os.ReadFile(marker)
	if markerErr == nil {
		if string(restoreState) != "ready" {
			return errors.New("incomplete restore hook")
		}
		open = pki.OpenForRestore
	} else if !os.IsNotExist(markerErr) {
		return markerErr
	}
	reg, err := open(pkidir, host)
	if err != nil {
		return fmt.Errorf("certificate registry: %w", err)
	}
	defer reg.Close()
	if markerErr == nil {
		if err := os.Remove(marker); err != nil {
			return err
		}
	}
	// Initialize accounts before starting OpenBao so a failed launch cannot
	// turn a new installation into a partial one with a missing account file.
	if fresh {
		if err := admin.Initialize(root); err != nil {
			return err
		}
	}
	v, err := vault.Open(ctx, dir, seal)
	if err != nil {
		return err
	}
	defer v.Close()
	port := os.Getenv("KMIP_PORT")
	app, err := admin.New(root, false, auth, reg, v, host, port)
	if err != nil {
		return err
	}
	done := make(chan error, 2)
	go app.RunAlerts(ctx)
	srv := &http.Server{Addr: ":8080", Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second}
	if port != "" {
		l, err := net.Listen("tcp", ":5696")
		if err != nil {
			return err
		}
		defer l.Close()
		go func() {
			done <- protocol.ServeAuthorized(app.KMIPListener(l), reg.TLSConfig(), activeStore{v, app}, reg.Resolve)
		}()
	}
	go func() { done <- srv.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, release := context.WithTimeout(context.Background(), 8*time.Second)
		defer release()
		return srv.Shutdown(stop)
	}
}
