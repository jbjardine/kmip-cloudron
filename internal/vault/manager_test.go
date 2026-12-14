package vault

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testOwner = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const testID = "01234567-89ab-4cde-8f01-23456789abcd"
const testAfterSnapshot = "01234567-89ab-4cde-8f01-23456789abce"

func paths(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	return filepath.Join(root, "data"), filepath.Join(root, "seal")
}

func TestExternalAndIncompleteState(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/health" || r.URL.Path == "/v1/auth/token/lookup-self" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s.Close()
	d, seal := paths(t)
	m, err := Open(context.Background(), d, seal)
	if err != nil {
		t.Fatal(err)
	}
	if mode, state := m.Status(); mode != "" || state != "unconfigured" {
		t.Fatalf("initial: %s %s", mode, state)
	}
	if _, err = m.Setup("external", s.URL, "kmip", "synthetic-token"); err != nil {
		t.Fatal(err)
	}
	if mode, state := m.Status(); mode != "external" || state != "ready" {
		t.Fatalf("external: %s %s", mode, state)
	}
	if _, err = m.Setup("external", s.URL, "kmip", "other-token"); !errors.Is(err, ErrAlreadySetup) {
		t.Fatalf("duplicate setup: %v", err)
	}
	if _, err = m.Client(); err != nil {
		t.Fatalf("client: %v", err)
	}
	stateBytes, err := os.ReadFile(filepath.Join(d, markerName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateBytes), "synthetic-token") {
		t.Fatal("credential in app data")
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = Open(context.Background(), d, seal)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, state := m.Status(); state != "ready" {
		t.Fatalf("reopen: %s", state)
	}
}

func TestNoImplicitResetAndPrivateDirectories(t *testing.T) {
	d, seal := paths(t)
	if err := os.MkdirAll(seal, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seal, "existing"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), d, seal); err == nil {
		t.Fatal("orphaned secret accepted as fresh vault")
	}
	root := t.TempDir()
	if _, err := Open(context.Background(), filepath.Join(root, "data"), filepath.Join(root, "data", "seal")); err == nil {
		t.Fatal("overlapping directories accepted")
	}
	bad := filepath.Join(root, "bad")
	if err := os.Mkdir(bad, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), bad, filepath.Join(root, "good")); err == nil {
		t.Fatal("public directory accepted")
	}
}

func TestRealOpenBaoLifecycle(t *testing.T) {
	if os.Getenv("KMIP_TEST_REAL_BAO") != "1" {
		t.Skip("set KMIP_TEST_REAL_BAO=1 with bao in PATH")
	}
	if _, err := exec.LookPath("bao"); err != nil {
		t.Fatal("OpenBao executable unavailable")
	}
	for _, mode := range []string{"auto", "manual"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			d, seal := paths(t)
			m, err := Open(ctx, d, seal)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := m.Setup(mode, "", "kmip", "")
			if err != nil {
				m.Close()
				t.Fatal(err)
			}
			var recovery struct {
				Mode     string   `json:"mode"`
				Unseal   []string `json:"unseal_keys"`
				Recovery []string `json:"recovery_keys"`
				Auto     string   `json:"auto_unseal_key"`
				Root     string   `json:"root_token"`
			}
			if json.Unmarshal([]byte(bundle), &recovery) != nil || recovery.Mode != mode || recovery.Root == "" {
				m.Close()
				t.Fatal("invalid recovery bundle")
			}
			pending, pendingErr := m.PendingRecovery()
			if pendingErr != nil || pending != bundle {
				m.Close()
				t.Fatal("recovery kit unavailable before acknowledgement")
			}
			if err = m.AcknowledgeRecovery(); err != nil {
				m.Close()
				t.Fatal(err)
			}
			if _, err = m.PendingRecovery(); err == nil {
				m.Close()
				t.Fatal("acknowledged recovery kit remains")
			}
			if mode == "manual" && len(recovery.Unseal) != 1 {
				m.Close()
				t.Fatal("manual unseal key missing")
			}
			if mode == "auto" && (recovery.Auto == "" || len(recovery.Recovery) != 1) {
				m.Close()
				t.Fatal("automatic recovery material missing")
			}
			if _, state := m.Status(); state != "ready" {
				m.Close()
				t.Fatalf("after setup: %s", state)
			}
			if mode == "manual" {
				if err = m.Close(); err != nil {
					t.Fatal(err)
				}
				m, err = Open(ctx, d, seal)
				if err != nil {
					t.Fatal(err)
				}
				if _, state := m.Status(); state != "sealed" {
					m.Close()
					t.Fatalf("manual ordinary restart: %s", state)
				}
				if err = m.Unseal(recovery.Unseal[0]); err != nil {
					m.Close()
					t.Fatalf("manual unseal: %v", err)
				}
			}
			client, err := m.Client()
			if err != nil {
				m.Close()
				t.Fatal(err)
			}
			if err = client.Put(ctx, testOwner, testID, "test", []byte("synthetic")); err != nil {
				m.Close()
				t.Fatal(err)
			}
			if err = Backup(ctx, d, seal); err != nil {
				m.Close()
				t.Fatalf("snapshot: %v", err)
			}
			snapshotBytes, err := os.ReadFile(filepath.Join(d, "raft.snap"))
			if err != nil {
				m.Close()
				t.Fatal(err)
			}
			z, err := gzip.NewReader(bytes.NewReader(snapshotBytes))
			if err != nil {
				m.Close()
				t.Fatal("snapshot is not gzip")
			}
			uncompressed, err := io.ReadAll(z)
			z.Close()
			if err != nil {
				m.Close()
				t.Fatal(err)
			}
			for _, secret := range []string{recovery.Root, recovery.Auto} {
				if secret != "" && (bytes.Contains(snapshotBytes, []byte(secret)) || bytes.Contains(uncompressed, []byte(secret))) {
					m.Close()
					t.Fatal("recovery secret found in snapshot")
				}
			}
			if recovery.Auto != "" {
				raw, decodeErr := base64.StdEncoding.DecodeString(recovery.Auto)
				if decodeErr != nil || bytes.Contains(snapshotBytes, raw) || bytes.Contains(uncompressed, raw) {
					m.Close()
					t.Fatal("automatic seal key found in snapshot")
				}
			}
			d2, seal2 := paths(t)
			if err = os.MkdirAll(d2, 0700); err != nil {
				m.Close()
				t.Fatal(err)
			}
			for _, name := range []string{markerName, "raft.snap"} {
				data, readErr := os.ReadFile(filepath.Join(d, name))
				if readErr != nil {
					m.Close()
					t.Fatal(readErr)
				}
				if err = os.WriteFile(filepath.Join(d2, name), data, 0600); err != nil {
					m.Close()
					t.Fatal(err)
				}
			}
			if err = Restore(ctx, d2, seal2); err != nil {
				m.Close()
				t.Fatalf("stage fresh restore: %v", err)
			}
			fresh, err := Open(ctx, d2, seal2)
			if err != nil {
				m.Close()
				t.Fatal(err)
			}
			if _, state := fresh.Status(); state != "recovery-required" {
				fresh.Close()
				m.Close()
				t.Fatalf("fresh state: %s", state)
			}
			if _, err = fresh.Client(); !errors.Is(err, ErrRecoveryRequired) {
				fresh.Close()
				m.Close()
				t.Fatalf("fresh client: %v", err)
			}
			if err = fresh.Recover(`{"version":1}`); err == nil {
				fresh.Close()
				m.Close()
				t.Fatal("invalid recovery kit accepted")
			}
			if err = fresh.Recover(bundle); err != nil {
				fresh.Close()
				m.Close()
				t.Fatalf("fresh recover: %v", err)
			}
			freshClient, err := fresh.Client()
			if err != nil {
				fresh.Close()
				m.Close()
				t.Fatal(err)
			}
			freshValue, err := freshClient.Get(ctx, testOwner, testID)
			if err != nil || string(freshValue) != "synthetic" {
				fresh.Close()
				m.Close()
				t.Fatalf("fresh restored record: %v", err)
			}
			fresh.Close()
			if err = client.Put(ctx, testOwner, testAfterSnapshot, "later", []byte("later-synthetic")); err != nil {
				m.Close()
				t.Fatal(err)
			}
			if err = Restore(ctx, d, seal); err == nil {
				m.Close()
				t.Fatal("restoration accepted while manager is running")
			}
			if _, err = os.Stat(filepath.Join(seal, "restore.pending")); !errors.Is(err, os.ErrNotExist) {
				m.Close()
				t.Fatal("failed restore altered live state")
			}
			if err = m.Close(); err != nil {
				t.Fatal(err)
			}
			if err = Restore(ctx, d, seal); err != nil {
				t.Fatalf("restore: %v", err)
			}
			m, err = Open(ctx, d, seal)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			if mode == "manual" {
				if _, state := m.Status(); state != "recovery-required" {
					t.Fatalf("manual reopen: %s", state)
				}
				if _, err = m.Client(); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("expected recovery-required: %v", err)
				}
				if err = m.Recover(bundle); err != nil {
					t.Fatal(err)
				}
			}
			deadline := time.Now().Add(25 * time.Second)
			for {
				if _, state := m.Status(); state == "ready" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("reopened vault did not become ready")
				}
				time.Sleep(100 * time.Millisecond)
			}
			client, err = m.Client()
			if err != nil {
				t.Fatal(err)
			}
			value, err := client.Get(ctx, testOwner, testID)
			if err != nil || string(value) != "synthetic" {
				t.Fatalf("record missing after restart: %v", err)
			}
			if _, err = client.Get(ctx, testOwner, testAfterSnapshot); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("post-snapshot record unexpectedly present: %v", err)
			}
		})
	}
}
