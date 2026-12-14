package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jbjardine/kmip-cloudron/internal/bao"
)

func TestBaoUpdateOverKVFixture(t *testing.T) {
	server := httptest.NewServer(newKVFixture())
	t.Cleanup(server.Close)
	client, err := bao.New(server.URL, "secret", "synthetic-test-token")
	if err != nil {
		t.Fatalf("construct KV adapter: %v", err)
	}
	runBaoUpdateLifecycle(t, client)
}

// TestBaoUpdateWithOpenBaoDev validates the version/CAS wire contract on a
// real throwaway local server when the dev environment is explicitly supplied.
func TestBaoUpdateWithOpenBaoDev(t *testing.T) {
	addr, token, mount := os.Getenv("KMIP_BAO_DEV_URL"), os.Getenv("KMIP_BAO_DEV_TOKEN"), os.Getenv("KMIP_BAO_DEV_MOUNT")
	if addr == "" && token == "" && mount == "" {
		t.Skip("set KMIP_BAO_DEV_URL, KMIP_BAO_DEV_TOKEN and KMIP_BAO_DEV_MOUNT for a disposable local OpenBao dev server")
	}
	parsed, err := url.Parse(addr)
	if err != nil || parsed.Scheme != "http" || net.ParseIP(parsed.Hostname()) == nil || !net.ParseIP(parsed.Hostname()).IsLoopback() || token == "" || mount == "" {
		t.Fatal("OpenBao dev test requires an HTTP loopback IP, a token and a dedicated test mount")
	}
	client, err := bao.New(addr, mount, token)
	if err != nil {
		t.Fatalf("construct real OpenBao KV adapter: %v", err)
	}
	runBaoUpdateLifecycle(t, client)
}

func runBaoUpdateLifecycle(t *testing.T, client *bao.Client) {
	t.Helper()
	var ownerBytes [32]byte
	var idBytes [16]byte
	if _, err := rand.Read(ownerBytes[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(idBytes[:]); err != nil {
		t.Fatal(err)
	}
	idBytes[6] = (idBytes[6] & 0x0f) | 0x40
	idBytes[8] = (idBytes[8] & 0x3f) | 0x80
	owner := hex.EncodeToString(ownerBytes[:])
	id := fmt.Sprintf("%x-%x-%x-%x-%x", idBytes[:4], idBytes[4:6], idBytes[6:8], idBytes[8:10], idBytes[10:])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before, after := []byte{0, 1, 127, 128, 255}, []byte("new synthetic record")
	if err := client.Put(ctx, owner, id, "old-name", before); err != nil {
		t.Fatalf("create dummy record: %v", err)
	}
	if err := client.Update(ctx, owner, id, before, after, "new-name"); err != nil {
		t.Fatalf("update dummy record with current value: %v", err)
	}
	if got, err := client.Get(ctx, owner, id); err != nil || !bytes.Equal(got, after) {
		t.Fatalf("updated dummy record differs from expected value: %v", err)
	}
	if err := client.Update(ctx, owner, id, before, []byte("stale replacement"), "stale"); err == nil {
		t.Fatal("stale update unexpectedly succeeded")
	}
	if got, err := client.Get(ctx, owner, id); err != nil || !bytes.Equal(got, after) {
		t.Fatalf("stale update changed the dummy record: %v", err)
	}
	if ids, err := client.Locate(ctx, owner, "new-name"); err != nil || !slices.Equal(ids, []string{id}) {
		t.Fatalf("updated name did not locate the dummy record: %v", err)
	}
	if ids, err := client.Locate(ctx, owner, "old-name"); err != nil || len(ids) != 0 {
		t.Fatalf("old name still locates the dummy record: %v", err)
	}
}
