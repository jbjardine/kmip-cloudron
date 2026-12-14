package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"time"
)

func allocateAddresses() (string, string, error) {
	a, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", errors.New("vault: cannot reserve local listener")
	}
	defer a.Close()
	b, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", errors.New("vault: cannot reserve local cluster listener")
	}
	defer b.Close()
	return a.Addr().String(), b.Addr().String(), nil
}

func (m *Manager) start() error {
	if m.cmd != nil {
		return errors.New("vault: server already started")
	}
	address, cluster, err := allocateAddresses()
	if err != nil {
		return err
	}
	binary, err := exec.LookPath("bao")
	if err != nil {
		return errors.New("vault: OpenBao executable unavailable")
	}
	m.endpoint = "http://" + address
	cfg := fmt.Sprintf("api_addr = %q\ncluster_addr = %q\nstorage \"raft\" {\n path = %q\n node_id = \"kmip-cloudron\"\n}\nlistener \"tcp\" {\n address = %q\n tls_disable = true\n}\n", m.endpoint, "https://"+cluster, filepath.Join(m.sealDir, "raft"), address)
	if m.config.Mode == "auto" {
		cfg += fmt.Sprintf("seal \"static\" {\n current_key = %q\n current_key_id = \"kmip-cloudron-v1\"\n}\n", "file://"+filepath.Join(m.sealDir, "auto-unseal.key"))
	}
	path := filepath.Join(m.sealDir, "runtime.hcl")
	if err := writeAtomic(path, []byte(cfg)); err != nil {
		m.endpoint = ""
		return errors.New("vault: cannot write runtime configuration")
	}
	cmd := exec.CommandContext(m.ctx, binary, "server", "-config", path)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		m.endpoint = ""
		return errors.New("vault: cannot start OpenBao")
	}
	m.cmd = cmd
	ctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
	defer cancel()
	for {
		code, err := health(ctx, m.endpoint)
		if err == nil && (code == http.StatusOK || code == http.StatusServiceUnavailable || code == http.StatusNotImplemented || code == http.StatusTooManyRequests) {
			return nil
		}
		select {
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			m.cmd = nil
			m.endpoint = ""
			return errors.New("vault: OpenBao did not become reachable")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (m *Manager) waitReady(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	for {
		code, err := health(ctx, m.endpoint)
		if err == nil && code == http.StatusOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("vault: OpenBao did not become ready")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func health(ctx context.Context, endpoint string) (int, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return 0, ErrUnavailable
	}
	u.Path += "/v1/sys/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, ErrUnavailable
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, ErrUnavailable
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func (m *Manager) jsonCall(ctx context.Context, method, path, token string, body, out any, expected int) error {
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return errors.New("vault: could not encode request")
		}
	}
	u, err := url.Parse(m.endpoint)
	if err != nil {
		return ErrUnavailable
	}
	u.Path += path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(data))
	if err != nil {
		return ErrUnavailable
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		return fmt.Errorf("vault: operation failed with status %d", resp.StatusCode)
	}
	if out != nil && json.NewDecoder(resp.Body).Decode(out) != nil {
		return errors.New("vault: invalid response")
	}
	return nil
}

func (m *Manager) provisionTokens(rootToken, mount string) (map[string]string, error) {
	renew := `path "auth/token/renew-self" { capabilities = ["update"] }` + "\n"
	lookup := `path "auth/token/lookup-self" { capabilities = ["read"] }` + "\n"
	policies := map[string]string{
		"app":     fmt.Sprintf("path %q { capabilities = [\"create\", \"update\", \"read\"] }\npath %q { capabilities = [\"list\"] }\n", mount+"/data/*", mount+"/metadata/*") + renew + lookup,
		"backup":  `path "sys/storage/raft/snapshot" { capabilities = ["read"] }` + "\n" + renew,
		"restore": `path "sys/storage/raft/snapshot" { capabilities = ["update", "sudo"] }` + "\n" + renew,
	}
	tokens := make(map[string]string, len(policies))
	for _, name := range []string{"app", "backup", "restore"} {
		policyName := "kmip-cloudron-" + name
		if err := m.jsonCall(m.ctx, http.MethodPut, "/v1/sys/policies/acl/"+policyName, rootToken, map[string]any{"policy": policies[name]}, nil, http.StatusNoContent); err != nil {
			return nil, err
		}
		var result struct {
			Auth struct {
				Token     string `json:"client_token"`
				Renewable bool   `json:"renewable"`
			} `json:"auth"`
		}
		if err := m.jsonCall(m.ctx, http.MethodPost, "/v1/auth/token/create-orphan", rootToken, map[string]any{"policies": []string{policyName}, "no_default_policy": true, "period": "768h"}, &result, http.StatusOK); err != nil {
			return nil, err
		}
		if result.Auth.Token == "" || !result.Auth.Renewable {
			return nil, errors.New("vault: OpenBao did not issue renewable credentials")
		}
		tokens[name] = result.Auth.Token
	}
	return tokens, nil
}

type runtimeInfo struct {
	Version int    `json:"version"`
	URL     string `json:"url"`
	PID     int    `json:"pid"`
}

func (m *Manager) saveRuntime() error {
	if m.cmd == nil || m.cmd.Process == nil {
		return ErrUnavailable
	}
	b, err := json.Marshal(runtimeInfo{Version: 1, URL: m.endpoint, PID: m.cmd.Process.Pid})
	if err != nil {
		return ErrUnavailable
	}
	if err = writeAtomic(filepath.Join(m.sealDir, "runtime.json"), b); err != nil {
		return errors.New("vault: cannot save runtime connection")
	}
	return nil
}

func (m *Manager) startRenewal() { m.renewOnce.Do(func() { go m.renewLoop() }) }

func (m *Manager) renewLoop() {
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-m.stop:
			return
		case <-ticker.C:
			m.mu.Lock()
			if m.closed {
				m.mu.Unlock()
				return
			}
			for _, name := range []string{"app", "backup", "restore"} {
				token, err := m.readSecret(name + ".token")
				if err != nil {
					continue
				}
				ctx, cancel := context.WithTimeout(m.ctx, 10*time.Second)
				_ = m.jsonCall(ctx, http.MethodPost, "/v1/auth/token/renew-self", string(token), map[string]any{}, nil, http.StatusOK)
				cancel()
			}
			m.mu.Unlock()
		}
	}
}
