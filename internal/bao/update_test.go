package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	updateOwner = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	updateID    = "11111111-2222-4333-8444-555555555555"
	updateToken = "synthetic-update-token"
)

type updateKV struct {
	mu            sync.Mutex
	value         record
	version       uint64
	writes        int
	forceConflict bool
	readBarrier   chan struct{}
	readsArrived  chan struct{}
}

func (k *updateKV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != updateToken || r.URL.Path != "/v1/kmip/data/"+updateOwner+"/"+updateID {
		http.Error(w, "unexpected fixture request", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet:
		k.mu.Lock()
		value, version := k.value, k.version
		barrier, arrived := k.readBarrier, k.readsArrived
		k.mu.Unlock()
		if version == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"errors":[]}`)
			return
		}
		if barrier != nil {
			arrived <- struct{}{}
			select {
			case <-barrier:
			case <-r.Context().Done():
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": value, "metadata": map[string]any{"version": version, "deletion_time": "", "destroyed": false}}})
	case http.MethodPost:
		var payload struct {
			Options struct {
				CAS *uint64 `json:"cas"`
			} `json:"options"`
			Data record `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Options.CAS == nil {
			http.Error(w, "missing CAS", http.StatusBadRequest)
			return
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		k.writes++
		if k.forceConflict {
			k.value = record{Schema: 1, Name: "concurrent", Value: []byte("concurrent-value")}
			k.version++
			k.forceConflict = false
		}
		if *payload.Options.CAS != k.version || k.version == 0 {
			http.Error(w, "check-and-set conflict", http.StatusBadRequest)
			return
		}
		k.value = payload.Data
		k.version++
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func newUpdateFixture(t *testing.T, k *updateKV) *Client {
	t.Helper()
	server := httptest.NewServer(k)
	t.Cleanup(server.Close)
	client, err := New(server.URL, "kmip", updateToken)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestUpdateUsesReadVersionAndAllowsRename(t *testing.T) {
	k := &updateKV{version: 7, value: record{Schema: 1, Name: "old-name", Value: []byte("before")}}
	c := newUpdateFixture(t, k)
	if err := c.Update(context.Background(), updateOwner, updateID, []byte("before"), []byte("after"), "new-name"); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.version != 8 || k.writes != 1 || k.value.Name != "new-name" || string(k.value.Value) != "after" {
		t.Fatal("update did not preserve the CAS version and new record")
	}
}

func TestUpdatePreservesAnAbsentName(t *testing.T) {
	k := &updateKV{version: 1, value: record{Schema: 1, Name: "", Value: []byte("before")}}
	c := newUpdateFixture(t, k)
	if err := c.Update(context.Background(), updateOwner, updateID, []byte("before"), []byte("after"), ""); err != nil {
		t.Fatalf("update unnamed record: %v", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.version != 2 || k.value.Name != "" || string(k.value.Value) != "after" {
		t.Fatal("unnamed update did not persist correctly")
	}
}

func TestUpdateRejectsStaleBytesWithoutWriting(t *testing.T) {
	k := &updateKV{version: 3, value: record{Schema: 1, Name: "current", Value: []byte("current-value")}}
	c := newUpdateFixture(t, k)
	if err := c.Update(context.Background(), updateOwner, updateID, []byte("old-value"), []byte("replacement"), "replacement"); err == nil {
		t.Fatal("stale data was accepted")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.writes != 0 || k.version != 3 || string(k.value.Value) != "current-value" {
		t.Fatal("stale update changed the existing record")
	}
}

func TestUpdateFailsWhenConcurrentWriteChangesVersion(t *testing.T) {
	k := &updateKV{version: 3, value: record{Schema: 1, Name: "current", Value: []byte("before")}, forceConflict: true}
	c := newUpdateFixture(t, k)
	if err := c.Update(context.Background(), updateOwner, updateID, []byte("before"), []byte("replacement"), "replacement"); err == nil {
		t.Fatal("update ignored a version conflict")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.version != 4 || k.value.Name != "concurrent" || string(k.value.Value) != "concurrent-value" {
		t.Fatal("update overwrote the concurrent writer")
	}
}

func TestConcurrentUpdateOnlyOneWriterSucceeds(t *testing.T) {
	k := &updateKV{
		version: 1, value: record{Schema: 1, Name: "old", Value: []byte("before")},
		readBarrier: make(chan struct{}), readsArrived: make(chan struct{}, 2),
	}
	c := newUpdateFixture(t, k)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results := make(chan error, 2)
	for _, value := range []string{"writer-one", "writer-two"} {
		go func(value string) {
			results <- c.Update(ctx, updateOwner, updateID, []byte("before"), []byte(value), "new")
		}(value)
	}
	for range 2 {
		select {
		case <-k.readsArrived:
		case <-ctx.Done():
			close(k.readBarrier)
			t.Fatal("timed out waiting for both version reads")
		}
	}
	close(k.readBarrier)
	successes := 0
	for range 2 {
		if err := <-results; err == nil {
			successes++
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if successes != 1 || k.version != 2 || (string(k.value.Value) != "writer-one" && string(k.value.Value) != "writer-two") {
		t.Fatalf("expected one successful concurrent writer, got %d", successes)
	}
}

func TestUpdateMissingRecordDoesNotCreateIt(t *testing.T) {
	k := &updateKV{}
	c := newUpdateFixture(t, k)
	err := c.Update(context.Background(), updateOwner, updateID, []byte("before"), []byte("after"), "name")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing record should return fs.ErrNotExist: %v", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.writes != 0 {
		t.Fatal("update attempted to create a missing record")
	}
}

func TestUpdateRejectsInvalidMetadataAndRecords(t *testing.T) {
	const validRecord = `{"schema":1,"name":"name","value":"YmVmb3Jl"}`
	for _, tc := range []struct{ name, response string }{
		{"missing metadata", `{"data":{"data":` + validRecord + `}}`},
		{"missing version", `{"data":{"data":` + validRecord + `,"metadata":{}}}`},
		{"zero version", `{"data":{"data":` + validRecord + `,"metadata":{"version":0}}}`},
		{"negative version", `{"data":{"data":` + validRecord + `,"metadata":{"version":-1}}}`},
		{"fractional version", `{"data":{"data":` + validRecord + `,"metadata":{"version":1.5}}}`},
		{"string version", `{"data":{"data":` + validRecord + `,"metadata":{"version":"1"}}}`},
		{"deleted", `{"data":{"data":` + validRecord + `,"metadata":{"version":1,"deletion_time":"2026-01-01T00:00:00Z"}}}`},
		{"destroyed", `{"data":{"data":` + validRecord + `,"metadata":{"version":1,"destroyed":true}}}`},
		{"missing value", `{"data":{"data":{"schema":1,"name":"name"},"metadata":{"version":1}}}`},
		{"null name", `{"data":{"data":{"schema":1,"name":null,"value":"YmVmb3Jl"},"metadata":{"version":1}}}`},
		{"invalid schema", `{"data":{"data":{"schema":2,"name":"name","value":"YmVmb3Jl"},"metadata":{"version":1}}}`},
		{"truncated", `{"data":{"data":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					writes.Add(1)
				}
				_, _ = fmt.Fprint(w, tc.response)
			}))
			defer server.Close()
			client, err := New(server.URL, "kmip", updateToken)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Update(context.Background(), updateOwner, updateID, []byte("before"), []byte("after"), "name"); err == nil {
				t.Fatal("invalid read response was accepted")
			}
			if writes.Load() != 0 {
				t.Fatal("invalid read response caused a write")
			}
		})
	}
}

func TestUpdateErrorsDoNotExposeSecretOrRemoteBody(t *testing.T) {
	const sensitive = "synthetic-secret-never-return"
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"route missing", http.StatusNotFound, `{"errors":["` + sensitive + `"]}`},
		{"server failed", http.StatusInternalServerError, sensitive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			client, err := New(server.URL, "kmip", sensitive)
			if err != nil {
				t.Fatal(err)
			}
			err = client.Update(context.Background(), updateOwner, updateID, []byte(sensitive), []byte("after"), "name")
			if err == nil || errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), sensitive) {
				t.Fatalf("unsafe update error: %v", err)
			}
		})
	}
}
