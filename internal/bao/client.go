// Package bao stores opaque KMIP records in an OpenBao KV v2 mount.
// It does not authenticate KMIP clients. Callers must derive owner from a
// verified identity and enforce authorization before calling this package.
package bao

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	ownerPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	pathPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
)

// Client connects to a KV v2 mount. Its token must be scoped to the adapter's
// data and metadata paths. It must not be shared with callers or logged.
type Client struct {
	baseURL *url.URL
	mount   string
	token   string
	http    *http.Client
}

// New configures an OpenBao client. HTTPS uses the system trust store and
// verifies hostnames. Unencrypted HTTP is accepted only for literal loopback
// IP addresses, which is useful for isolated local tests. Redirects are never
// followed because the request includes a bearer token.
func New(baseURL, mount, token string) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("openbao: invalid base URL")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("openbao: HTTPS required outside literal loopback IPs")
		}
	}
	// A base path supports a reverse proxy, but must not contain path traversal
	// or escaped separators that could cause different interpretations.
	if u.RawPath != "" || strings.Contains(u.EscapedPath(), "%") {
		return nil, errors.New("openbao: escaped base path is not supported")
	}
	for _, segment := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if segment != "" && (!pathPattern.MatchString(segment) || segment == "." || segment == "..") {
			return nil, errors.New("openbao: invalid base path")
		}
	}
	mount = strings.TrimSuffix(mount, "/")
	if mount == "" {
		return nil, errors.New("openbao: mount is required")
	}
	for _, segment := range strings.Split(mount, "/") {
		if !pathPattern.MatchString(segment) || segment == "." || segment == ".." {
			return nil, errors.New("openbao: invalid mount path")
		}
	}
	if token == "" || strings.TrimSpace(token) != token || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("openbao: invalid token")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return &Client{
		baseURL: u,
		mount:   mount,
		token:   token,
		http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

type record struct {
	Schema int    `json:"schema"`
	Name   string `json:"name"`
	Value  []byte `json:"value"`
}

func validateOwner(owner string) error {
	if !ownerPattern.MatchString(owner) {
		return errors.New("openbao: invalid owner")
	}
	return nil
}

func validateID(id string) error {
	if !idPattern.MatchString(id) {
		return errors.New("openbao: invalid ID")
	}
	return nil
}

func validateName(name string, allowEmpty bool) error {
	if (!allowEmpty && name == "") || !utf8.ValidString(name) || strings.ContainsRune(name, '\x00') {
		return errors.New("openbao: invalid name")
	}
	return nil
}

func (c *Client) endpoint(kind, owner, id string) string {
	u := *c.baseURL
	u.Path += "/v1/" + c.mount + "/" + kind + "/" + owner
	if id != "" {
		u.Path += "/" + id
	}
	return u.String()
}

// request sends a request without exposing the token, secret body or remote
// response in returned errors. The context controls timeout and cancellation.
func (c *Client) request(ctx context.Context, method, endpoint string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("openbao: could not construct request")
	}
	req.Header.Set("X-Vault-Token", c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("openbao: request interrupted: %w", ctx.Err())
		}
		return nil, errors.New("openbao: request failed")
	}
	return resp, nil
}

// missing reports only the standard empty-error 404 response as an absent
// secret. A route or mount error must not be silently treated as an empty vault.
func missing(body io.Reader) bool {
	var envelope struct {
		Errors json.RawMessage `json:"errors"`
	}
	if json.NewDecoder(body).Decode(&envelope) != nil || len(envelope.Errors) == 0 {
		return false
	}
	return bytes.Equal(bytes.TrimSpace(envelope.Errors), []byte("[]"))
}

// Put creates an opaque record for a verified owner. KV v2 CAS=0 prevents
// overwriting an existing record, including one that was soft-deleted.
func (c *Client) Put(ctx context.Context, owner, id, name string, data []byte) error {
	if err := validateOwner(owner); err != nil {
		return err
	}
	if err := validateID(id); err != nil {
		return err
	}
	if err := validateName(name, true); err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Options struct {
			CAS int `json:"cas"`
		} `json:"options"`
		Data record `json:"data"`
	}{Data: record{Schema: 1, Name: name, Value: data}})
	if err != nil {
		return errors.New("openbao: could not encode record")
	}
	resp, err := c.request(ctx, http.MethodPost, c.endpoint("data", owner, id), body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("openbao: write failed with status %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) read(ctx context.Context, owner, id string) (record, error) {
	var out record
	resp, err := c.request(ctx, http.MethodGet, c.endpoint("data", owner, id), nil)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		if missing(resp.Body) {
			return out, fs.ErrNotExist
		}
		return out, errors.New("openbao: read path unavailable")
	}
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("openbao: read failed with status %d", resp.StatusCode)
	}
	var env struct {
		Data struct {
			Data json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if json.NewDecoder(resp.Body).Decode(&env) != nil || len(env.Data.Data) == 0 {
		return out, errors.New("openbao: invalid read response")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(env.Data.Data, &fields) != nil || fields["schema"] == nil || fields["name"] == nil || bytes.Equal(bytes.TrimSpace(fields["name"]), []byte("null")) || fields["value"] == nil || json.Unmarshal(env.Data.Data, &out) != nil || out.Schema != 1 || validateName(out.Name, true) != nil {
		return record{}, errors.New("openbao: invalid stored record")
	}
	return out, nil
}

// Get returns an owner's opaque record by ID. An absent key returns an error
// matching fs.ErrNotExist. It cannot retrieve a different owner's record.
func (c *Client) Get(ctx context.Context, owner, id string) ([]byte, error) {
	if err := validateOwner(owner); err != nil {
		return nil, err
	}
	if err := validateID(id); err != nil {
		return nil, err
	}
	r, err := c.read(ctx, owner, id)
	if err != nil {
		return nil, err
	}
	return r.Value, nil
}

// Locate returns IDs belonging to owner, optionally matching the exact name.
// Metadata listing and reads are not atomic; a concurrent deletion or failed
// read returns an error rather than silently returning an incomplete list.
func (c *Client) Locate(ctx context.Context, owner, name string) ([]string, error) {
	if err := validateOwner(owner); err != nil {
		return nil, err
	}
	if err := validateName(name, true); err != nil {
		return nil, err
	}
	resp, err := c.request(ctx, "LIST", c.endpoint("metadata", owner, ""), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		if missing(resp.Body) {
			return []string{}, nil
		}
		return nil, errors.New("openbao: list path unavailable")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("openbao: list failed with status %d", resp.StatusCode)
	}
	var env struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if json.NewDecoder(resp.Body).Decode(&env) != nil || env.Data.Keys == nil {
		return nil, errors.New("openbao: invalid list response")
	}
	ids := make([]string, 0, len(env.Data.Keys))
	seen := make(map[string]bool, len(env.Data.Keys))
	for _, id := range env.Data.Keys {
		if validateID(id) != nil || seen[id] {
			return nil, errors.New("openbao: unexpected metadata entry")
		}
		seen[id] = true
		r, err := c.read(ctx, owner, id)
		if err != nil {
			return nil, errors.New("openbao: could not validate listed record")
		}
		if name == "" || r.Name == name {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, nil
}
