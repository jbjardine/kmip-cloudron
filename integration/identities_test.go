package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jbjardine/kmip-cloudron/internal/bao"
	"github.com/jbjardine/kmip-cloudron/internal/pki"
	"github.com/jbjardine/kmip-cloudron/internal/protocol"
	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/kmipclient"
)

// TestRegisteredIdentitiesOverTLS exercises issuance, rotation, persistence
// and revocation over actual localhost mTLS with a simulated KV backend.
func TestRegisteredIdentitiesOverTLS(t *testing.T) {
	fixture := newKVFixture()
	server := httptest.NewServer(fixture)
	t.Cleanup(server.Close)
	store, err := bao.New(server.URL, "secret", "synthetic-test-token")
	if err != nil {
		t.Fatalf("construct KV adapter: %v", err)
	}
	runIdentityLifecycle(t, store)
}

// TestRegisteredIdentitiesWithOpenBaoDev adds the same K1 lifecycle against
// an explicitly designated, disposable OpenBao dev server on loopback only.
func TestRegisteredIdentitiesWithOpenBaoDev(t *testing.T) {
	addr := os.Getenv("KMIP_BAO_DEV_URL")
	token := os.Getenv("KMIP_BAO_DEV_TOKEN")
	mount := os.Getenv("KMIP_BAO_DEV_MOUNT")
	if addr == "" && token == "" && mount == "" {
		t.Skip("set KMIP_BAO_DEV_URL, KMIP_BAO_DEV_TOKEN and KMIP_BAO_DEV_MOUNT for a disposable local OpenBao dev server")
	}
	parsed, err := url.Parse(addr)
	if err != nil || parsed.Scheme != "http" || net.ParseIP(parsed.Hostname()) == nil || !net.ParseIP(parsed.Hostname()).IsLoopback() || token == "" || mount == "" {
		t.Fatal("OpenBao dev test requires an HTTP loopback IP, a token and a dedicated test mount")
	}
	store, err := bao.New(addr, mount, token)
	if err != nil {
		t.Fatalf("construct real OpenBao KV adapter: %v", err)
	}
	runIdentityLifecycle(t, store)
}

func runIdentityLifecycle(t *testing.T, store protocol.Store) {
	t.Helper()
	registryDir := filepath.Join(t.TempDir(), "private-registry")
	registry, err := pki.Open(registryDir, "127.0.0.1")
	if err != nil {
		t.Fatalf("open synthetic registry: %v", err)
	}
	defer registry.Close()
	caPEM := registry.CA()

	firstCSR, firstKey := syntheticCSR(t)
	secondCSR, secondKey := syntheticCSR(t)
	firstIssued, err := registry.Issue("", "first NAS", firstCSR)
	if err != nil {
		t.Fatalf("register first synthetic NAS: %v", err)
	}
	secondIssued, err := registry.Issue("", "second NAS", secondCSR)
	if err != nil {
		t.Fatalf("register second synthetic NAS: %v", err)
	}
	if firstIssued.ID == "" || secondIssued.ID == "" || firstIssued.ID == secondIssued.ID {
		t.Fatal("device identities must be stable, distinct, nonempty IDs")
	}
	firstCert, firstFingerprint := issuedTLSCert(t, firstIssued.Cert, firstKey)
	secondCert, secondFingerprint := issuedTLSCert(t, secondIssued.Cert, secondKey)
	assertResolve(t, registry, firstFingerprint, firstIssued.ID)
	assertResolve(t, registry, secondFingerprint, secondIssued.ID)

	addr, stop := startAuthorizedKMIP(t, registry, store)
	first := dialClient(t, addr, []byte(registry.CA()), &firstCert)
	second := dialClient(t, addr, []byte(registry.CA()), &secondCert)
	firstSecret := []byte{0x00, 0x7f, 0x80, 0xff, 'a'}
	secondSecret := []byte("second synthetic K1 secret")
	firstObject := registerWithDefaultPolicy(t, first, "same-name", firstSecret)
	secondObject := registerSecret(t, second, "same-name", secondSecret)
	assertSecret(t, first, firstObject, firstSecret)
	assertSecret(t, second, secondObject, secondSecret)
	assertLocate(t, first, "same-name", firstObject, secondObject)
	assertLocate(t, second, "same-name", secondObject, firstObject)
	assertDenied(t, first, secondObject)
	assertDenied(t, second, firstObject)
	renamed := exerciseSyntheticDSMLifecycle(t, first, second, firstObject)
	assertLocate(t, first, renamed, firstObject, secondObject)
	unnamedObject := exerciseUnnamedSecret(t, first, secondObject)

	// Rotate the first client's public key. Both certificates resolve to the
	// same identity until confirmation, so rotation must preserve its objects.
	rotatedCSR, rotatedKey := syntheticCSR(t)
	rotatedIssued, err := registry.Issue(firstIssued.ID, "", rotatedCSR)
	if err != nil {
		t.Fatalf("stage synthetic certificate rotation: %v", err)
	}
	if rotatedIssued.ID != firstIssued.ID {
		t.Fatal("rotation changed the device identity")
	}
	rotatedCert, rotatedFingerprint := issuedTLSCert(t, rotatedIssued.Cert, rotatedKey)
	if firstFingerprint == rotatedFingerprint {
		t.Fatal("rotation did not issue a distinct certificate")
	}
	assertResolve(t, registry, firstFingerprint, firstIssued.ID)
	assertResolve(t, registry, rotatedFingerprint, firstIssued.ID)
	rotated := dialClient(t, addr, []byte(registry.CA()), &rotatedCert)
	assertSecret(t, rotated, firstObject, firstSecret)
	assertDenied(t, rotated, secondObject)

	if err := registry.Confirm(firstIssued.ID); err != nil {
		t.Fatalf("confirm synthetic certificate rotation: %v", err)
	}
	assertUnresolved(t, registry, firstFingerprint)
	assertResolve(t, registry, rotatedFingerprint, firstIssued.ID)
	// Reuse the pre-existing TLS connection. Rechecking authorization on every
	// request is needed to prevent retired certificates remaining active.
	assertDenied(t, first, firstObject)
	assertSecret(t, rotated, firstObject, firstSecret)
	assertSecret(t, rotated, unnamedObject, []byte("unnamed synthetic secret"))
	assertSecret(t, second, secondObject, secondSecret)

	_ = first.Close()
	_ = second.Close()
	_ = rotated.Close()
	stop()
	if err := registry.Close(); err != nil {
		t.Fatalf("close synthetic registry: %v", err)
	}

	// Reload persistent PKI state and start a fresh protocol server. The KV
	// objects and their stable device ownership must remain unchanged.
	reloaded, err := pki.Open(registryDir, "127.0.0.1")
	if err != nil {
		t.Fatalf("reload synthetic registry: %v", err)
	}
	defer reloaded.Close()
	if reloaded.CA() != caPEM {
		t.Fatal("registry reload changed the CA")
	}
	assertUnresolved(t, reloaded, firstFingerprint)
	assertResolve(t, reloaded, rotatedFingerprint, firstIssued.ID)
	assertResolve(t, reloaded, secondFingerprint, secondIssued.ID)
	addr, stop = startAuthorizedKMIP(t, reloaded, store)
	defer stop()
	rotated = dialClient(t, addr, []byte(reloaded.CA()), &rotatedCert)
	defer rotated.Close()
	second = dialClient(t, addr, []byte(reloaded.CA()), &secondCert)
	defer second.Close()
	assertSecret(t, rotated, firstObject, firstSecret)
	assertSecret(t, rotated, unnamedObject, []byte("unnamed synthetic secret"))
	assertSecret(t, second, secondObject, secondSecret)
	assertLocate(t, rotated, renamed, firstObject, secondObject)
	assertActiveName(t, rotated, firstObject, renamed)
	assertDenied(t, second, firstObject)

	if err := reloaded.Revoke(firstIssued.ID); err != nil {
		t.Fatalf("revoke first synthetic NAS: %v", err)
	}
	assertUnresolved(t, reloaded, rotatedFingerprint)
	assertDenied(t, rotated, firstObject)
	assertSecret(t, second, secondObject, secondSecret)
	assertLocate(t, second, "same-name", secondObject, firstObject)

	// Reloading must preserve revocations, rather than silently re-enabling a
	// device that an administrator had already revoked.
	_ = rotated.Close()
	_ = second.Close()
	stop()
	if err := reloaded.Close(); err != nil {
		t.Fatalf("close revoked synthetic registry: %v", err)
	}
	reloadedAgain, err := pki.Open(registryDir, "127.0.0.1")
	if err != nil {
		t.Fatalf("reload revoked registry: %v", err)
	}
	defer reloadedAgain.Close()
	assertUnresolved(t, reloadedAgain, rotatedFingerprint)
	assertResolve(t, reloadedAgain, secondFingerprint, secondIssued.ID)
}

func registerWithDefaultPolicy(t *testing.T, client *kmipclient.Client, name string, value []byte) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := client.Register().Secret(kmip.SecretDataTypePassword, value).WithName(name).
		WithAttribute(kmip.AttributeNameOperationPolicyName, "default").ExecContext(ctx)
	if err != nil {
		t.Fatalf("register dummy secret with default policy: %v", err)
	}
	return res.UniqueIdentifier
}

func exerciseUnnamedSecret(t *testing.T, client *kmipclient.Client, otherObject string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := client.Register().Secret(kmip.SecretDataTypePassword, []byte("unnamed synthetic secret")).
		WithAttribute(kmip.AttributeNameOperationPolicyName, "default").ExecContext(ctx)
	if err != nil {
		t.Fatalf("register unnamed dummy secret: %v", err)
	}
	id := res.UniqueIdentifier
	if _, err := client.Activate(id).ExecContext(ctx); err != nil {
		t.Fatalf("activate unnamed dummy secret: %v", err)
	}
	attrs, err := client.GetAttributes(id, kmip.AttributeNameState, kmip.AttributeNameName).ExecContext(ctx)
	if err != nil || attrValue(attrs.Attribute, kmip.AttributeNameState) != kmip.StateActive || attrValue(attrs.Attribute, kmip.AttributeNameName) != nil {
		t.Fatalf("unnamed active record has incorrect attributes: %v", err)
	}
	loc, err := client.Locate().ExecContext(ctx)
	if err != nil || !slices.Contains(loc.UniqueIdentifier, id) || slices.Contains(loc.UniqueIdentifier, otherObject) {
		t.Fatalf("unnamed record was not listed with its owner alone: %v", err)
	}
	return id
}

func exerciseSyntheticDSMLifecycle(t *testing.T, owner, other *kmipclient.Client, id string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	attrs, err := owner.GetAttributes(id, kmip.AttributeNameState, kmip.AttributeNameName).ExecContext(ctx)
	if err != nil || attrValue(attrs.Attribute, kmip.AttributeNameState) != kmip.StatePreActive {
		t.Fatalf("new dummy record must be pre-active: %v", err)
	}
	if _, err := other.Activate(id).ExecContext(ctx); err == nil {
		t.Fatal("other device activated the dummy record")
	}
	if _, err := owner.Activate(id).ExecContext(ctx); err != nil {
		t.Fatalf("activate own dummy record: %v", err)
	}
	if _, err := owner.Activate(id).ExecContext(ctx); err == nil {
		t.Fatal("duplicate activation unexpectedly succeeded")
	}
	newName := kmip.Name{NameValue: "first-renamed", NameType: kmip.NameTypeUninterpretedTextString}
	if _, err := other.ModifyAttribute(id, kmip.AttributeNameName, newName).ExecContext(ctx); err == nil {
		t.Fatal("other device renamed the dummy record")
	}
	if _, err := owner.ModifyAttribute(id, kmip.AttributeNameName, newName).ExecContext(ctx); err != nil {
		t.Fatalf("rename own dummy record: %v", err)
	}
	assertActiveName(t, owner, id, newName.NameValue)
	loc, err := owner.Locate().WithName("same-name").ExecContext(ctx)
	if err != nil || len(loc.UniqueIdentifier) != 0 {
		t.Fatalf("old name unexpectedly located the renamed record: %v", err)
	}
	return newName.NameValue
}

func assertActiveName(t *testing.T, client *kmipclient.Client, id, wantName string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	attrs, err := client.GetAttributes(id, kmip.AttributeNameState, kmip.AttributeNameName, kmip.AttributeNameActivationDate).ExecContext(ctx)
	if err != nil {
		t.Fatalf("get dummy record attributes: %v", err)
	}
	name, ok := attrValue(attrs.Attribute, kmip.AttributeNameName).(kmip.Name)
	_, hasActivationDate := attrValue(attrs.Attribute, kmip.AttributeNameActivationDate).(time.Time)
	if !ok || name.NameValue != wantName || attrValue(attrs.Attribute, kmip.AttributeNameState) != kmip.StateActive || !hasActivationDate {
		t.Fatal("active record attributes did not persist")
	}
}

func attrValue(attrs []kmip.Attribute, name kmip.AttributeName) any {
	for _, a := range attrs {
		if a.AttributeName == name {
			return a.AttributeValue
		}
	}
	return nil
}

func startAuthorizedKMIP(t *testing.T, registry *pki.Registry, store protocol.Store) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on localhost: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- protocol.ServeAuthorized(listener, registry.TLSConfig(), store, registry.Resolve) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = listener.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("authorized KMIP listener did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return listener.Addr().String(), stop
}

func syntheticCSR(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Identical CN values ensure the identity is resolved from the registered
	// certificate rather than from an arbitrary caller-supplied display name.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "same synthetic name"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), key
}

func issuedTLSCert(t *testing.T, certPEM string, key *ecdsa.PrivateKey) (tls.Certificate, string) {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("issued certificate is not PEM")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	fingerprint := sha256.Sum256(block.Bytes)
	return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}, hex.EncodeToString(fingerprint[:])
}

func assertResolve(t *testing.T, registry *pki.Registry, fingerprint, want string) {
	t.Helper()
	got, err := registry.Resolve(fingerprint)
	if err != nil || got != want {
		t.Fatalf("certificate did not resolve to the expected device: %v", err)
	}
}

func assertUnresolved(t *testing.T, registry *pki.Registry, fingerprint string) {
	t.Helper()
	if _, err := registry.Resolve(fingerprint); err == nil {
		t.Fatal("retired or revoked certificate still resolves to a device")
	}
}

// Test adapter must expose the same context-aware store contract as the server.
var _ protocol.Store = (*bao.Client)(nil)
