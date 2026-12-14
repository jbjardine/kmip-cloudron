package integration

import (
	"context"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/jbjardine/kmip-cloudron/internal/vault"
)

func TestExternalManagerWithOpenBaoDev(t *testing.T) {
	addr, token, mount := os.Getenv("KMIP_BAO_DEV_URL"), os.Getenv("KMIP_BAO_DEV_TOKEN"), os.Getenv("KMIP_BAO_DEV_MOUNT")
	if addr == "" && token == "" && mount == "" {
		t.Skip("requires disposable local OpenBao")
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() || token == "" || mount == "" {
		t.Fatal("requires explicit loopback development fixture")
	}
	root := t.TempDir()
	data, seal := filepath.Join(root, "data"), filepath.Join(root, "seal")
	ctx := context.Background()
	m, err := vault.Open(ctx, data, seal)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err = m.Setup("external", addr, mount, token); err != nil {
		t.Fatal(err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := vault.Open(ctx, data, seal)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	client, err := reopened.Client()
	if err != nil {
		t.Fatal(err)
	}
	runTwoClientSuite(t, client, nil)
}
