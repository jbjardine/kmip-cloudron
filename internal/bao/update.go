package bao

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
)

// Update replaces an existing record only when its current opaque value equals
// before. KV v2 check-and-set additionally requires the exact version read, so
// a concurrent write cannot be lost between the read and the update. name is
// the new record name and may differ from the prior one.
//
// A stale value, version conflict, malformed response or missing version is
// reported as an error without exposing record contents or the remote body.
// Callers must explicitly re-read after a conflict; Update never retries.
func (c *Client) Update(ctx context.Context, owner, id string, before, after []byte, name string) error {
	if err := validateOwner(owner); err != nil {
		return err
	}
	if err := validateID(id); err != nil {
		return err
	}
	if err := validateName(name, true); err != nil {
		return err
	}

	current, version, err := c.readForUpdate(ctx, owner, id)
	if err != nil {
		return err
	}
	if !bytes.Equal(current.Value, before) {
		return errors.New("openbao: record changed")
	}

	body, err := json.Marshal(struct {
		Options struct {
			CAS uint64 `json:"cas"`
		} `json:"options"`
		Data record `json:"data"`
	}{
		Options: struct {
			CAS uint64 `json:"cas"`
		}{CAS: version},
		Data: record{Schema: 1, Name: name, Value: after},
	})
	if err != nil {
		return errors.New("openbao: could not encode record")
	}
	resp, err := c.request(ctx, http.MethodPost, c.endpoint("data", owner, id), body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("openbao: update failed with status %d", resp.StatusCode)
	}
	return nil
}

// readForUpdate obtains the record and its current KV version in one read.
// A 404 is considered missing only if OpenBao returns its standard empty-error
// response, consistent with Get. Unknown/malformed metadata fails closed.
func (c *Client) readForUpdate(ctx context.Context, owner, id string) (record, uint64, error) {
	resp, err := c.request(ctx, http.MethodGet, c.endpoint("data", owner, id), nil)
	if err != nil {
		return record{}, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		if missing(resp.Body) {
			return record{}, 0, fs.ErrNotExist
		}
		return record{}, 0, errors.New("openbao: update read path unavailable")
	}
	if resp.StatusCode != http.StatusOK {
		return record{}, 0, fmt.Errorf("openbao: update read failed with status %d", resp.StatusCode)
	}
	var env struct {
		Data struct {
			Data     json.RawMessage `json:"data"`
			Metadata *struct {
				Version      *uint64 `json:"version"`
				DeletionTime string  `json:"deletion_time"`
				Destroyed    bool    `json:"destroyed"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if json.NewDecoder(resp.Body).Decode(&env) != nil || len(env.Data.Data) == 0 || env.Data.Metadata == nil || env.Data.Metadata.Version == nil || *env.Data.Metadata.Version == 0 || env.Data.Metadata.DeletionTime != "" || env.Data.Metadata.Destroyed {
		return record{}, 0, errors.New("openbao: invalid update read response")
	}
	var fields map[string]json.RawMessage
	var current record
	if json.Unmarshal(env.Data.Data, &fields) != nil || fields["schema"] == nil || fields["name"] == nil || bytes.Equal(bytes.TrimSpace(fields["name"]), []byte("null")) || fields["value"] == nil || json.Unmarshal(env.Data.Data, &current) != nil || current.Schema != 1 || validateName(current.Name, true) != nil {
		return record{}, 0, errors.New("openbao: invalid stored record")
	}
	return current, *env.Data.Metadata.Version, nil
}
