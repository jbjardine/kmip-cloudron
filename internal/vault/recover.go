package vault

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type recoveryBundle struct {
	Version   int      `json:"version"`
	VaultID   string   `json:"vault_id"`
	Mode      string   `json:"mode"`
	RootToken string   `json:"root_token"`
	Unseal    []string `json:"unseal_keys"`
	AutoKey   string   `json:"auto_unseal_key"`
}

// Recover completes a staged restoration on a fresh machine using the
// original recovery kit. Callers must authorize this sensitive operation.
// A temporary Raft instance is initialized and force-restored in an isolated
// directory. Its root token is never persisted. The restored root credential
// is verified, then new least-privilege service tokens are generated.
func (m *Manager) Recover(bundle string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || m.config.Phase != "ready" || m.config.Mode == "external" || !m.restorePending() {
		return ErrRecoveryRequired
	}
	var kit recoveryBundle
	if json.Unmarshal([]byte(bundle), &kit) != nil || kit.Version != 1 || kit.VaultID != m.config.ID || kit.Mode != m.config.Mode || kit.RootToken == "" {
		return errors.New("vault: invalid recovery kit")
	}
	var autoKey []byte
	var err error
	if kit.Mode == "auto" {
		autoKey, err = base64.StdEncoding.DecodeString(kit.AutoKey)
		if err != nil || len(autoKey) != 32 {
			return errors.New("vault: invalid recovery kit")
		}
	} else if len(kit.Unseal) != 1 || kit.Unseal[0] == "" {
		return errors.New("vault: invalid recovery kit")
	}
	// An in-place manual restore is staged while the existing store is sealed.
	// Recover uses its original unseal key, verifies the original root token,
	// then follows the same snapshot procedure as Unseal without re-locking.
	_, raftErr := os.Stat(filepath.Join(m.sealDir, "raft", "vault.db"))
	if raftErr == nil {
		if m.endpoint == "" || m.cmd == nil {
			return ErrRecoveryRequired
		}
		if kit.Mode == "manual" {
			if err = m.unseal(kit.Unseal[0]); err != nil {
				return err
			}
		} else {
			existing, readErr := m.readSecret("auto-unseal.key")
			if readErr != nil || subtle.ConstantTimeCompare(existing, autoKey) != 1 {
				return errors.New("vault: recovery kit does not match local seal")
			}
		}
		if err = m.waitReady(m.ctx); err != nil {
			return err
		}
		if err = m.verifyRoot(m.ctx, kit.RootToken); err != nil {
			return err
		}
		key := ""
		if kit.Mode == "manual" {
			key = kit.Unseal[0]
		}
		if err = m.completeRestore(m.ctx, key); err != nil {
			return err
		}
		m.startRenewal()
		return nil
	}
	if !errors.Is(raftErr, os.ErrNotExist) {
		return ErrUnavailable
	}
	// Never overwrite an existing or partially recovered Raft store or token.
	targets := []string{"raft", "app.token", "backup.token", "restore.token"}
	if kit.Mode == "auto" {
		targets = append(targets, "auto-unseal.key")
	}
	for _, name := range targets {
		if _, err := os.Lstat(filepath.Join(m.sealDir, name)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("vault: existing recovery state requires manual inspection")
		}
	}
	if m.endpoint != "" || m.cmd != nil {
		return errors.New("vault: recovery requires a fresh Raft store")
	}
	markerBytes, err := os.ReadFile(filepath.Join(m.sealDir, "restore.pending"))
	var marker restoreMarker
	if err != nil || json.Unmarshal(markerBytes, &marker) != nil || marker.Version != 1 {
		return errors.New("vault: invalid restore marker")
	}
	snapshot := filepath.Join(m.dataDir, "raft.snap")
	digest, err := snapshotDigest(snapshot)
	if err != nil || digest != marker.SHA256 {
		return errors.New("vault: snapshot changed since restore was staged")
	}
	work, err := os.MkdirTemp(m.sealDir, ".recovery-")
	if err != nil {
		return errors.New("vault: cannot stage recovery")
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(work)
		}
	}()
	if err = os.Mkdir(filepath.Join(work, "raft"), 0700); err != nil {
		return errors.New("vault: cannot create recovery storage")
	}
	if kit.Mode == "auto" {
		if err = writeExclusive(filepath.Join(work, "auto-unseal.key"), autoKey); err != nil {
			return errors.New("vault: cannot stage seal key")
		}
	}
	tmp := &Manager{ctx: m.ctx, dataDir: m.dataDir, sealDir: work, config: m.config, stop: make(chan struct{})}
	defer tmp.Close()
	if err = tmp.start(); err != nil {
		return err
	}
	params := map[string]any{"secret_shares": 1, "secret_threshold": 1}
	if kit.Mode == "auto" {
		params = map[string]any{"recovery_shares": 1, "recovery_threshold": 1}
	}
	var temporary struct {
		RootToken string   `json:"root_token"`
		Keys      []string `json:"keys_base64"`
	}
	if err = tmp.jsonCall(m.ctx, http.MethodPut, "/v1/sys/init", "", params, &temporary, http.StatusOK); err != nil {
		return err
	}
	if temporary.RootToken == "" {
		return errors.New("vault: temporary initialization failed")
	}
	if kit.Mode == "manual" {
		if len(temporary.Keys) != 1 {
			return errors.New("vault: temporary unseal key unavailable")
		}
		if err = tmp.unseal(temporary.Keys[0]); err != nil {
			return err
		}
	}
	if err = tmp.waitReady(m.ctx); err != nil {
		return err
	}
	if err = tmp.forceSnapshot(m.ctx, snapshot, temporary.RootToken); err != nil {
		return err
	}
	if err = tmp.waitRestored(m.ctx, kit); err != nil {
		return err
	}
	// Verify the restored store also survives a full process restart.
	if err = tmp.restart(); err != nil {
		return err
	}
	if kit.Mode == "manual" {
		if err = tmp.unseal(kit.Unseal[0]); err != nil {
			return err
		}
	}
	if err = tmp.waitReady(m.ctx); err != nil {
		return err
	}
	if err = tmp.verifyRoot(m.ctx, kit.RootToken); err != nil {
		return err
	}
	tokens, err := tmp.provisionTokens(kit.RootToken, m.config.Mount)
	if err != nil {
		return err
	}
	for name, value := range tokens {
		if err = writeExclusive(filepath.Join(work, name+".token"), []byte(value)); err != nil {
			return errors.New("vault: cannot stage recovered credentials")
		}
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	// Move only files that were verified absent above. If a move fails, put
	// every item already moved back into the isolated staging directory.
	moved := []string{}
	for _, name := range targets {
		if _, err = os.Lstat(filepath.Join(m.sealDir, name)); !errors.Is(err, os.ErrNotExist) {
			cleanup = false
			return errors.New("vault: recovery destination changed")
		}
		if err = os.Rename(filepath.Join(work, name), filepath.Join(m.sealDir, name)); err != nil {
			for i := len(moved) - 1; i >= 0; i-- {
				if e := os.Rename(filepath.Join(m.sealDir, moved[i]), filepath.Join(work, moved[i])); e != nil {
					cleanup = false
				}
			}
			return errors.New("vault: could not install recovered state")
		}
		moved = append(moved, name)
	}
	if err = m.start(); err != nil {
		return err
	}
	if kit.Mode == "manual" {
		if err = m.unseal(kit.Unseal[0]); err != nil {
			return err
		}
	}
	if err = m.waitReady(m.ctx); err != nil {
		return err
	}
	if err = m.verifyAppToken(m.ctx); err != nil {
		return err
	}
	if err = m.saveRuntime(); err != nil {
		return err
	}
	if err = os.Remove(filepath.Join(m.sealDir, "restore.pending")); err != nil {
		return errors.New("vault: cannot finalize recovery")
	}
	m.startRenewal()
	return nil
}

func (m *Manager) forceSnapshot(ctx context.Context, snapshot, root string) error {
	f, err := os.Open(snapshot)
	if err != nil {
		return errors.New("vault: cannot open snapshot")
	}
	defer f.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint+"/v1/sys/storage/raft/snapshot-force", f)
	if err != nil {
		return ErrUnavailable
	}
	req.Header.Set("X-Vault-Token", root)
	req.Header.Set("Content-Type", "application/octet-stream")
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("vault: isolated restore outcome unknown")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("vault: isolated restore failed")
	}
	return nil
}

func (m *Manager) verifyRoot(ctx context.Context, token string) error {
	if err := m.jsonCall(ctx, http.MethodGet, "/v1/auth/token/lookup-self", token, nil, nil, http.StatusOK); err != nil {
		return errors.New("vault: recovery kit could not authenticate restored vault")
	}
	return nil
}

func (m *Manager) verifyAppToken(ctx context.Context) error {
	token, err := m.readSecret("app.token")
	if err != nil {
		return err
	}
	if err = m.jsonCall(ctx, http.MethodGet, "/v1/auth/token/lookup-self", string(token), nil, nil, http.StatusOK); err != nil {
		return errors.New("vault: recovered credential could not be verified")
	}
	return nil
}

func (m *Manager) waitRestored(parent context.Context, kit recoveryBundle) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	for {
		code, err := health(ctx, m.endpoint)
		if err == nil && code == http.StatusServiceUnavailable && kit.Mode == "manual" {
			_ = m.unseal(kit.Unseal[0])
		}
		if err == nil && code == http.StatusOK && m.verifyRoot(ctx, kit.RootToken) == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("vault: restored state could not be verified")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
