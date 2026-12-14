package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// ErrRecoveryRequired means a snapshot is present but its original seal
// material and Raft state are unavailable. Do not initialize a new vault.
var ErrRecoveryRequired = errors.New("vault: original seal material and Raft state required for restoration")

type restoreMarker struct {
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
}

func hookConfig(dataDir, sealDir string) (config, error) {
	var c config
	data, err := privateDir(dataDir)
	if err != nil {
		return c, err
	}
	seal, err := privateDir(sealDir)
	if err != nil {
		return c, err
	}
	if overlaps(data, seal) {
		return c, errors.New("vault: data and seal directories must be separate")
	}
	b, err := os.ReadFile(filepath.Join(data, markerName))
	if errors.Is(err, os.ErrNotExist) {
		return c, ErrNotConfigured
	}
	if err != nil || json.Unmarshal(b, &c) != nil || !validConfig(c) || c.Phase != "ready" {
		return c, errors.New("vault: invalid or incomplete configuration")
	}
	return c, nil
}

func hookRuntime(sealDir string) (runtimeInfo, error) {
	var rt runtimeInfo
	m := &Manager{sealDir: sealDir}
	b, err := m.readSecret("runtime.json")
	if err != nil || json.Unmarshal(b, &rt) != nil || rt.Version != 1 || rt.PID <= 0 {
		return rt, ErrUnavailable
	}
	u, err := url.Parse(rt.URL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return rt, ErrUnavailable
	}
	ip := net.ParseIP(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if ip == nil || !ip.IsLoopback() || err != nil || port <= 0 || port > 65535 {
		return rt, ErrUnavailable
	}
	return rt, nil
}

func snapshotRequest(ctx context.Context, endpoint, token string) (*http.Response, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, ErrUnavailable
	}
	u.Path += "/v1/sys/storage/raft/snapshot"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("X-Vault-Token", token)
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		resp.Body.Close()
		return nil, ErrSealed
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("vault: snapshot failed with status %d", resp.StatusCode)
	}
	return resp, nil
}

func writeSnapshot(ctx context.Context, endpoint, token, destination string) error {
	resp, err := snapshotRequest(ctx, endpoint, token)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.CreateTemp(filepath.Dir(destination), ".snapshot-")
	if err != nil {
		return errors.New("vault: cannot stage snapshot")
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return errors.New("vault: cannot protect snapshot")
	}
	n, err := io.Copy(f, resp.Body)
	if err == nil && n == 0 {
		err = errors.New("empty snapshot")
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("vault: snapshot incomplete")
	}
	if err = os.Rename(name, destination); err != nil {
		return errors.New("vault: cannot save snapshot")
	}
	return nil
}

// Backup writes a consistent Raft snapshot inside dataDir. It never includes
// the auto-unseal key or tokens in sealDir. An external vault is not backed up
// by this hook. The vault must be unsealed; failures leave the previous file.
func Backup(ctx context.Context, dataDir, sealDir string) error {
	c, err := hookConfig(dataDir, sealDir)
	if errors.Is(err, ErrNotConfigured) {
		return nil
	}
	if err != nil {
		return err
	}
	if c.Mode == "external" {
		return nil
	}
	if _, err = os.Stat(filepath.Join(sealDir, "restore.pending")); err == nil {
		return errors.New("vault: restore is pending")
	}
	rt, err := hookRuntime(sealDir)
	if err != nil {
		return err
	}
	m := &Manager{sealDir: sealDir}
	token, err := m.readSecret("backup.token")
	if err != nil {
		return err
	}
	return writeSnapshot(ctx, rt.URL, string(token), filepath.Join(dataDir, "raft.snap"))
}

func snapshotDigest(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return "", errors.New("vault: protected snapshot unavailable")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("vault: cannot read snapshot")
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil || n == 0 {
		return "", errors.New("vault: cannot verify snapshot")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Restore stages a consistent snapshot. Automatic mode completes restoration
// immediately on the same host. Manual mode remains sealed until Unseal is
// called; that call completes the restore before a Client is made available.
// On a fresh host it leaves an explicit recovery-required state for Recover.
func Restore(ctx context.Context, dataDir, sealDir string) error {
	c, err := hookConfig(dataDir, sealDir)
	if errors.Is(err, ErrNotConfigured) {
		return nil
	}
	if err != nil {
		return err
	}
	if c.Mode == "external" {
		return nil
	}
	// Obtain the application storage lock before staging restoration. A
	// running application must not be changed by an attempted restore.
	m, err := Open(ctx, dataDir, sealDir)
	if err != nil {
		return err
	}
	defer m.Close()
	_, raftErr := os.Stat(filepath.Join(sealDir, "raft", "vault.db"))
	fresh := errors.Is(raftErr, os.ErrNotExist)
	if raftErr != nil && !fresh {
		return ErrUnavailable
	}
	if !fresh && m.endpoint == "" {
		return ErrRecoveryRequired
	}
	markerPath := filepath.Join(sealDir, "restore.pending")
	digest, err := snapshotDigest(filepath.Join(dataDir, "raft.snap"))
	if err != nil {
		return err
	}
	markerBytes, _ := json.Marshal(restoreMarker{Version: 1, SHA256: digest})
	if err = writeExclusive(markerPath, markerBytes); err != nil {
		b, readErr := os.ReadFile(markerPath)
		var existing restoreMarker
		if readErr != nil || json.Unmarshal(b, &existing) != nil || existing.Version != 1 || existing.SHA256 != digest {
			return errors.New("vault: another restore is pending")
		}
	}
	if fresh {
		// A successful Cloudron hook only stages the snapshot. Open will expose
		// recovery-required and the application must not accept KMIP traffic.
		return nil
	}
	if c.Mode == "manual" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.endpoint == "" {
		return ErrUnavailable
	}
	if err = m.waitReady(ctx); err != nil {
		return err
	}
	return m.completeRestore(ctx, "")
}

func (m *Manager) restorePending() bool {
	_, err := os.Stat(filepath.Join(m.sealDir, "restore.pending"))
	return err == nil
}

// completeRestore is called while the manager mutex is held. A local rollback
// snapshot is retained before replacing live Raft state.
func (m *Manager) completeRestore(ctx context.Context, unsealKey string) error {
	path := filepath.Join(m.sealDir, "restore.pending")
	b, err := os.ReadFile(path)
	var marker restoreMarker
	if err != nil || json.Unmarshal(b, &marker) != nil || marker.Version != 1 {
		return errors.New("vault: invalid restore marker")
	}
	snapshot := filepath.Join(m.dataDir, "raft.snap")
	digest, err := snapshotDigest(snapshot)
	if err != nil || digest != marker.SHA256 {
		return errors.New("vault: snapshot changed since restore was staged")
	}
	backupToken, err := m.readSecret("backup.token")
	if err != nil {
		return err
	}
	rollback, err := os.CreateTemp(m.sealDir, "rollback-*.snap")
	if err != nil {
		return errors.New("vault: cannot preserve rollback")
	}
	rollbackPath := rollback.Name()
	_ = rollback.Close()
	if err = writeSnapshot(ctx, m.endpoint, string(backupToken), rollbackPath); err != nil {
		return err
	}
	restoreToken, err := m.readSecret("restore.token")
	if err != nil {
		return err
	}
	f, err := os.Open(snapshot)
	if err != nil {
		return errors.New("vault: cannot open snapshot")
	}
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint+"/v1/sys/storage/raft/snapshot", f)
	if err != nil {
		return ErrUnavailable
	}
	req.Header.Set("X-Vault-Token", string(restoreToken))
	req.Header.Set("Content-Type", "application/octet-stream")
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("vault: restore outcome unknown; manual recovery required")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("vault: restore failed with status %d", resp.StatusCode)
	}
	if err = m.restart(); err != nil {
		return err
	}
	if m.config.Mode == "manual" {
		if unsealKey == "" {
			return ErrSealed
		}
		if err = m.unseal(unsealKey); err != nil {
			return err
		}
	}
	if err = m.waitReady(ctx); err != nil {
		return err
	}
	// Make sure the configured token is accepted after the snapshot restore.
	token, err := m.readSecret("app.token")
	if err != nil {
		return err
	}
	if err = m.jsonCall(ctx, http.MethodGet, "/v1/auth/token/lookup-self", string(token), nil, nil, http.StatusOK); err != nil {
		return errors.New("vault: restored credential could not be verified")
	}
	if err = os.Remove(path); err != nil {
		return errors.New("vault: cannot finalize restore")
	}
	return nil
}

// restart waits for OpenBao's prior process to stop before reopening its Raft
// directory. The caller holds the manager mutex.
func (m *Manager) restart() error {
	if m.cmd == nil || m.cmd.Process == nil {
		return ErrUnavailable
	}
	_ = m.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = m.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = m.cmd.Process.Kill()
		<-done
	}
	m.cmd = nil
	m.endpoint = ""
	if err := m.start(); err != nil {
		return err
	}
	return m.saveRuntime()
}
