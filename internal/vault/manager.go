// Package vault manages an OpenBao process for local qualification.
// It must not be used for real keys until the recovery path has been reviewed
// and demonstrated against the deployment environment.
package vault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jbjardine/kmip-cloudron/internal/bao"
)

var (
	ErrNotConfigured = errors.New("vault: not configured")
	ErrUnavailable   = errors.New("vault: unavailable")
	ErrSealed        = errors.New("vault: sealed")
	ErrAlreadySetup  = errors.New("vault: setup has already started")
)

const markerName = "config.json"

type config struct {
	Version int    `json:"version"`
	ID      string `json:"vault_id"`
	Mode    string `json:"mode"`
	Phase   string `json:"phase"`
	Mount   string `json:"mount"`
	URL     string `json:"url,omitempty"`
}

// Manager owns one embedded OpenBao process, or connects to an external one.
// Its context must remain valid while the manager is in use.
type Manager struct {
	mu        sync.Mutex
	ctx       context.Context
	dataDir   string
	sealDir   string
	config    config
	endpoint  string
	cmd       *exec.Cmd
	lock      *os.File
	closed    bool
	stop      chan struct{}
	renewOnce sync.Once
}

// Open loads an existing configuration or opens an empty application storage.
// An incomplete setup remains unavailable and is never initialized again.
// Paths must be distinct and inaccessible to other local users.
func Open(ctx context.Context, dataDir, sealDir string) (*Manager, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("vault: active context required")
	}
	dataDir, err := privateDir(dataDir)
	if err != nil {
		return nil, err
	}
	sealDir, err = privateDir(sealDir)
	if err != nil {
		return nil, err
	}
	if overlaps(dataDir, sealDir) {
		return nil, errors.New("vault: data and seal directories must be separate")
	}
	lock, err := os.OpenFile(filepath.Join(sealDir, "manager.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, errors.New("vault: cannot open manager lock")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("vault: another manager is using this storage")
	}
	m := &Manager{ctx: ctx, dataDir: dataDir, sealDir: sealDir, lock: lock, stop: make(chan struct{})}
	contents, err := os.ReadFile(filepath.Join(dataDir, markerName))
	if errors.Is(err, os.ErrNotExist) {
		// A missing marker alongside existing state is not a new installation.
		entries, readErr := os.ReadDir(sealDir)
		if readErr != nil {
			m.Close()
			return nil, errors.New("vault: cannot inspect seal storage")
		}
		for _, entry := range entries {
			if entry.Name() != "manager.lock" {
				m.Close()
				return nil, errors.New("vault: existing state has no configuration marker")
			}
		}
		entries, readErr = os.ReadDir(dataDir)
		if readErr != nil || len(entries) != 0 {
			m.Close()
			return nil, errors.New("vault: existing data has no configuration marker")
		}
		return m, nil
	}
	if err != nil || json.Unmarshal(contents, &m.config) != nil || !validConfig(m.config) {
		m.Close()
		return nil, errors.New("vault: invalid configuration marker")
	}
	if m.config.Phase == "initializing" {
		return m, nil
	}
	if _, err := m.readSecret("app.token"); err != nil {
		return m, nil
	}
	if m.config.Mode == "external" {
		if _, err := bao.New(m.config.URL, m.config.Mount, "validation"); err != nil {
			m.Close()
			return nil, errors.New("vault: invalid external configuration")
		}
		m.endpoint = m.config.URL
		return m, nil
	}
	// OpenBao's integrated storage keeps barrier data in vault.db and its
	// Raft log under raft/raft.db, both relative to the configured path.
	if _, err := os.Stat(filepath.Join(sealDir, "raft", "vault.db")); err != nil {
		return m, nil
	}
	if m.config.Mode == "auto" {
		key, err := m.readSecret("auto-unseal.key")
		if err != nil || len(key) != 32 {
			return m, nil
		}
	}
	if err := m.start(); err != nil {
		return m, nil
	}
	if err := m.saveRuntime(); err != nil {
		m.Close()
		return nil, err
	}
	m.startRenewal()
	return m, nil
}

func validMode(mode string) bool { return mode == "auto" || mode == "manual" || mode == "external" }

func validConfig(c config) bool {
	if c.Version != 1 || !validVaultID(c.ID) || !validMode(c.Mode) || (c.Phase != "ready" && c.Phase != "initializing") {
		return false
	}
	endpoint := "http://127.0.0.1:1"
	if c.Mode == "external" {
		endpoint = c.URL
	} else if c.URL != "" {
		return false
	}
	_, err := bao.New(endpoint, c.Mount, "validation")
	return err == nil
}

func validVaultID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

func privateDir(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) {
		return "", errors.New("vault: absolute directory required")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return "", errors.New("vault: cannot create private directory")
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return "", errors.New("vault: directory must be private and not a symlink")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", errors.New("vault: cannot resolve private directory")
	}
	return filepath.Clean(resolved), nil
}

func overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) || strings.HasPrefix(b, a+string(os.PathSeparator))
}

func writeExclusive(path string, value []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(value); err != nil {
		return err
	}
	return f.Sync()
}

func writeAtomic(path string, value []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".vault-write-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(value)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (m *Manager) saveConfig(c config, exclusive bool) error {
	encoded, err := json.Marshal(c)
	if err != nil {
		return errors.New("vault: cannot encode configuration")
	}
	path := filepath.Join(m.dataDir, markerName)
	if exclusive {
		err = writeExclusive(path, encoded)
	} else {
		err = writeAtomic(path, encoded)
	}
	if err != nil {
		return errors.New("vault: cannot save configuration")
	}
	m.config = c
	return nil
}

func (m *Manager) readSecret(name string) ([]byte, error) {
	path := filepath.Join(m.sealDir, name)
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return nil, errors.New("vault: required secret is unavailable")
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return nil, errors.New("vault: required secret is unavailable")
	}
	return b, nil
}

// Setup configures exactly one vault. Embedded modes initialize a new Raft
// store and return a JSON recovery bundle once. The caller must deliver it
// securely and confirm that it was stored before using this for real data.
// An interrupted setup deliberately remains marked as initializing.
func (m *Manager) Setup(mode, remoteURL, mount, token string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil {
		return "", ErrUnavailable
	}
	if m.config.Phase != "" {
		return "", ErrAlreadySetup
	}
	if !validMode(mode) {
		return "", errors.New("vault: invalid mode")
	}
	if mount == "" {
		return "", errors.New("vault: KV mount required")
	}
	checkURL := "http://127.0.0.1:1"
	checkToken := "validation"
	if mode == "external" {
		checkURL, checkToken = remoteURL, token
	} else if remoteURL != "" || token != "" {
		return "", errors.New("vault: embedded mode does not accept a URL or token")
	}
	if _, err := bao.New(checkURL, mount, checkToken); err != nil {
		return "", errors.New("vault: invalid vault connection")
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", errors.New("vault: identity generation failed")
	}
	c := config{Version: 1, ID: hex.EncodeToString(id), Mode: mode, Phase: "initializing", Mount: strings.TrimSuffix(mount, "/"), URL: remoteURL}
	if err := m.saveConfig(c, true); err != nil {
		return "", ErrAlreadySetup
	}
	if mode == "external" {
		if err := writeExclusive(filepath.Join(m.sealDir, "app.token"), []byte(token)); err != nil {
			return "", errors.New("vault: cannot save external credential")
		}
		c.Phase = "ready"
		if err := m.saveConfig(c, false); err != nil {
			return "", err
		}
		m.endpoint = remoteURL
		return "", nil
	}
	if err := os.Mkdir(filepath.Join(m.sealDir, "raft"), 0700); err != nil {
		return "", errors.New("vault: existing or inaccessible Raft storage")
	}
	var autoKey []byte
	if mode == "auto" {
		autoKey = make([]byte, 32)
		if _, err := rand.Read(autoKey); err != nil {
			return "", errors.New("vault: key generation failed")
		}
		if err := writeExclusive(filepath.Join(m.sealDir, "auto-unseal.key"), autoKey); err != nil {
			return "", errors.New("vault: cannot save seal key")
		}
	}
	if err := m.start(); err != nil {
		return "", err
	}
	initParams := map[string]any{"secret_shares": 1, "secret_threshold": 1}
	if mode == "auto" {
		initParams = map[string]any{"recovery_shares": 1, "recovery_threshold": 1}
	}
	var initResult struct {
		RootToken string   `json:"root_token"`
		Keys      []string `json:"keys_base64"`
		Recovery  []string `json:"recovery_keys_base64"`
	}
	if err := m.jsonCall(m.ctx, http.MethodPut, "/v1/sys/init", "", initParams, &initResult, http.StatusOK); err != nil {
		return "", err
	}
	if initResult.RootToken == "" {
		return "", errors.New("vault: initialization returned no root credential")
	}
	// Retain the kit privately until the administrator acknowledges receipt.
	// This permits retry after an interrupted UI response. It is never stored in
	// app backup data; the caller must authorize access to PendingRecovery.
	result := map[string]any{"version": 1, "vault_id": c.ID, "mode": mode, "root_token": initResult.RootToken, "unseal_keys": initResult.Keys, "recovery_keys": initResult.Recovery}
	if mode == "auto" {
		result["auto_unseal_key"] = base64.StdEncoding.EncodeToString(autoKey)
	}
	pending, err := json.Marshal(result)
	if err != nil || writeExclusive(filepath.Join(m.sealDir, "recovery.pending"), pending) != nil {
		return "", errors.New("vault: cannot retain recovery material")
	}
	if mode == "manual" {
		if len(initResult.Keys) != 1 {
			return "", errors.New("vault: initialization returned no unseal key")
		}
		if err := m.unseal(initResult.Keys[0]); err != nil {
			return "", err
		}
	} else if len(initResult.Recovery) != 1 {
		return "", errors.New("vault: initialization returned no recovery key")
	}
	if err := m.waitReady(m.ctx); err != nil {
		return "", err
	}
	if err := m.jsonCall(m.ctx, http.MethodPost, "/v1/sys/mounts/"+c.Mount, initResult.RootToken, map[string]any{"type": "kv", "options": map[string]any{"version": "2"}}, nil, http.StatusNoContent); err != nil {
		return "", err
	}
	tokens, err := m.provisionTokens(initResult.RootToken, c.Mount)
	if err != nil {
		return "", err
	}
	for name, value := range tokens {
		if err := writeExclusive(filepath.Join(m.sealDir, name+".token"), []byte(value)); err != nil {
			return "", errors.New("vault: cannot save service credential")
		}
	}
	result["service_tokens"] = tokens
	pending, err = json.Marshal(result)
	if err != nil || writeAtomic(filepath.Join(m.sealDir, "recovery.pending"), pending) != nil {
		return "", errors.New("vault: cannot update recovery material")
	}
	c.Phase = "ready"
	if err := m.saveConfig(c, false); err != nil {
		return "", err
	}
	if err := m.saveRuntime(); err != nil {
		return "", err
	}
	m.startRenewal()
	return string(pending), nil
}

// PendingRecovery returns the setup kit until its receipt is acknowledged.
// Callers must restrict this sensitive operation to an authorized administrator.
func (m *Manager) PendingRecovery() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.config.Mode == "external" {
		return "", ErrUnavailable
	}
	b, err := m.readSecret("recovery.pending")
	if err != nil {
		return "", errors.New("vault: no pending recovery kit")
	}
	return string(b), nil
}

// AcknowledgeRecovery removes the pending kit after explicit confirmation.
// Its separate operator-managed copy remains necessary for disaster recovery.
func (m *Manager) AcknowledgeRecovery() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.config.Phase != "ready" {
		return ErrUnavailable
	}
	if err := os.Remove(filepath.Join(m.sealDir, "recovery.pending")); err != nil {
		return errors.New("vault: no pending recovery kit")
	}
	return nil
}

// Status returns configuration mode and one of unconfigured, sealed, ready or
// unavailable. A ready health endpoint does not prove a DSM client is connected.
func (m *Manager) Status() (string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config.Phase == "" {
		return "", "unconfigured"
	}
	if !m.closed && m.config.Phase == "ready" && m.restorePending() {
		return m.config.Mode, "recovery-required"
	}
	if m.closed || m.config.Phase != "ready" || m.endpoint == "" {
		return m.config.Mode, "unavailable"
	}
	ctx, cancel := context.WithTimeout(m.ctx, 3*time.Second)
	defer cancel()
	code, err := health(ctx, m.endpoint)
	if err != nil {
		return m.config.Mode, "unavailable"
	}
	if code == http.StatusServiceUnavailable {
		return m.config.Mode, "sealed"
	}
	if code != http.StatusOK {
		return m.config.Mode, "unavailable"
	}
	// An unsealed server may still reject an expired or revoked app credential.
	token, err := m.readSecret("app.token")
	if err != nil || m.jsonCall(ctx, http.MethodGet, "/v1/auth/token/lookup-self", string(token), nil, nil, http.StatusOK) != nil {
		return m.config.Mode, "unavailable"
	}
	return m.config.Mode, "ready"
}

// Client returns a KV v2 client only when the configured OpenBao is ready.
func (m *Manager) Client() (*bao.Client, error) {
	_, state := m.Status()
	if state == "unconfigured" {
		return nil, ErrNotConfigured
	}
	if state == "sealed" {
		return nil, ErrSealed
	}
	if state == "recovery-required" {
		return nil, ErrRecoveryRequired
	}
	if state != "ready" {
		return nil, ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrUnavailable
	}
	token, err := m.readSecret("app.token")
	if err != nil {
		return nil, ErrUnavailable
	}
	return bao.New(m.endpoint, m.config.Mount, string(token))
}

// Unseal supplies a Shamir key to an existing manual-mode embedded vault.
func (m *Manager) Unseal(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.config.Phase != "ready" || m.config.Mode != "manual" || m.endpoint == "" {
		return ErrUnavailable
	}
	if key == "" {
		return errors.New("vault: unseal key required")
	}
	if err := m.unseal(key); err != nil {
		return err
	}
	if err := m.waitReady(m.ctx); err != nil {
		return err
	}
	if m.restorePending() {
		if err := m.completeRestore(m.ctx, key); err != nil {
			return err
		}
	}
	m.startRenewal()
	return nil
}

func (m *Manager) unseal(key string) error {
	return m.jsonCall(m.ctx, http.MethodPut, "/v1/sys/unseal", "", map[string]any{"key": key}, nil, http.StatusOK)
}

// Close stops the embedded process and releases the storage lock.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	close(m.stop)
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Signal(syscall.SIGTERM)
		finished := make(chan struct{})
		go func() { _ = m.cmd.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			_ = m.cmd.Process.Kill()
			<-finished
		}
		m.cmd = nil
	}
	_ = os.Remove(filepath.Join(m.sealDir, "runtime.json"))
	if m.lock != nil {
		_ = syscall.Flock(int(m.lock.Fd()), syscall.LOCK_UN)
		_ = m.lock.Close()
		m.lock = nil
	}
	return nil
}
