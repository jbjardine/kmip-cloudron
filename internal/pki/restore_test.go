package pki

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenForRestoreChangesHostnameAndQuarantinesEveryClient(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "registry")
	r, err := Open(dir, "original.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	aCSR, _ := request(t)
	bCSR, _ := request(t)
	cCSR, _ := request(t)
	pendingCSR, _ := request(t)
	a, err := r.Issue("", "A", aCSR)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Issue("", "B", bCSR)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.Issue("", "C", cCSR)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := r.Issue(a.ID, "", pendingCSR)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Revoke(c.ID); err != nil {
		t.Fatal(err)
	}
	oldCA := r.CA()
	oldServer := serverDER(t, r)
	if _, err = OpenForRestore(dir, "clone.example.test"); err == nil {
		t.Fatal("restore acquired a registry that is already in use")
	}
	expectOwner(t, r, fingerprint(t, a.Cert), a.ID)
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, "clone.example.test"); err == nil {
		t.Fatal("normal open accepted another hostname")
	}
	// A rejected ordinary open must not alter existing identities.
	r, err = Open(dir, "original.example.test")
	if err != nil {
		t.Fatal(err)
	}
	expectOwner(t, r, fingerprint(t, a.Cert), a.ID)
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}

	r, err = OpenForRestore(dir, "clone.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if r.CA() != oldCA {
		t.Fatal("restoration replaced the CA")
	}
	newServer := serverDER(t, r)
	if bytes.Equal(oldServer, newServer) {
		t.Fatal("changed hostname reused the old server certificate")
	}
	leaf, err := x509.ParseCertificate(newServer)
	if err != nil {
		t.Fatal(err)
	}
	if err = leaf.VerifyHostname("clone.example.test"); err != nil {
		t.Fatalf("new hostname: %v", err)
	}
	if err = leaf.VerifyHostname("original.example.test"); err == nil {
		t.Fatal("new server certificate accepts old hostname")
	}
	ca, _, err := parseCA(r.state.CACert, r.state.CAKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = leaf.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("new server identity not signed by preserved CA: %v", err)
	}
	expectDenied(t, r, fingerprint(t, a.Cert))
	expectDenied(t, r, fingerprint(t, pending.Cert))
	expectDenied(t, r, fingerprint(t, b.Cert))
	expectDenied(t, r, fingerprint(t, c.Cert))
	devices := r.Devices()
	if len(devices) != 3 || devices[0].ID != a.ID || devices[0].Status != "suspended" || devices[0].Pending || devices[1].ID != b.ID || devices[1].Status != "suspended" || devices[2].ID != c.ID || devices[2].Status != "revoked" {
		t.Fatalf("restoration did not preserve and quarantine identities: %+v", devices)
	}
	if _, err = os.Stat(filepath.Join(dir, restoreMarkerFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful restore marker remains: %v", err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, "original.example.test"); err == nil {
		t.Fatal("old hostname accepted after restoration")
	}
	r, err = Open(dir, "clone.example.test")
	if err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, fingerprint(t, a.Cert))
	expectDenied(t, r, fingerprint(t, pending.Cert))
	expectDenied(t, r, fingerprint(t, b.Cert))
	newCSR, _ := request(t)
	fresh, err := r.Issue(a.ID, "", newCSR)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ID != a.ID {
		t.Fatal("re-enrollment changed stable identity")
	}
	expectOwner(t, r, fingerprint(t, fresh.Cert), a.ID)
	if err = r.Confirm(a.ID); err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, fingerprint(t, a.Cert))
	expectDenied(t, r, fingerprint(t, pending.Cert))
	expectDenied(t, r, fingerprint(t, b.Cert))
	expectOwner(t, r, fingerprint(t, fresh.Cert), a.ID)
}

func TestOpenForRestoreRequiresExistingValidState(t *testing.T) {
	parent := t.TempDir()
	missing := filepath.Join(parent, "missing")
	if _, err := OpenForRestore(missing, "localhost"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("missing directory: %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing directory was silently initialized")
	}
	empty := filepath.Join(parent, "empty")
	if err := os.Mkdir(empty, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenForRestore(empty, "localhost"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("empty registry: %v", err)
	}
	if _, err := Open(empty, "localhost"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("ordinary open bypassed failed restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(empty, stateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("empty registry was silently initialized")
	}

	dir := filepath.Join(parent, "corrupt")
	r, err := Open(dir, "original.example.test")
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := request(t)
	client, err := r.Issue("", "A", csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, stateFile)
	good, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(statePath, []byte(`{"version":1,"broken":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenForRestore(dir, "clone.example.test"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("corrupt restore: %v", err)
	}
	if err = os.WriteFile(statePath, good, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, "original.example.test"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("interrupted restore marker bypassed: %v", err)
	}
	r, err = OpenForRestore(dir, "clone.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	expectDenied(t, r, fingerprint(t, client.Cert))
	if _, err = os.Stat(filepath.Join(dir, restoreMarkerFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retry did not complete quarantine")
	}
}

func TestOpenForRestoreAcceptsInterruptedMarkerAndSameHostname(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "registry")
	r, err := Open(dir, "original.example.test")
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := request(t)
	client, err := r.Issue("", "A", csr)
	if err != nil {
		t.Fatal(err)
	}
	oldCA := r.CA()
	oldServer := serverDER(t, r)
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, restoreMarkerFile), []byte(restoreMarkerContents), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, "original.example.test"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("interrupted restore accepted: %v", err)
	}
	r, err = OpenForRestore(dir, "original.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if oldCA != r.CA() || !bytes.Equal(oldServer, serverDER(t, r)) {
		t.Fatal("same-host retry unnecessarily replaced the server identity")
	}
	expectDenied(t, r, fingerprint(t, client.Cert))
	if events := r.Events(); len(events) == 0 || !strings.EqualFold(events[len(events)-1].Action, "restore_quarantined") {
		t.Fatal("restoration not recorded")
	}
}
