package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func request(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "untrusted name"}, DNSNames: []string{"untrusted.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), key
}

func fingerprint(t *testing.T, value string) string {
	t.Helper()
	b, _ := pem.Decode([]byte(value))
	if b == nil {
		t.Fatal("invalid certificate")
	}
	return certFingerprint(b.Bytes)
}

func expectOwner(t *testing.T, r *Registry, fp, id string) {
	t.Helper()
	actual, err := r.Resolve(fp)
	if err != nil || actual != id {
		t.Fatalf("Resolve() = %q, %v; want %q", actual, err, id)
	}
}

func expectDenied(t *testing.T, r *Registry, fp string) {
	t.Helper()
	if _, err := r.Resolve(fp); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("Resolve() = %v; want denial", err)
	}
}

func TestEnrollmentRotationRevocationAndRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "registry")
	r, err := Open(dir, "kmip.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := Open(dir, "kmip.example.test"); err == nil {
		t.Fatal("second registry acquired the lock")
	}
	csrA, _ := request(t)
	csrB, _ := request(t)
	csrA2, _ := request(t)
	a, err := r.Issue("", "NAS A", csrA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Issue("", "NAS B", csrB)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == b.ID || !hexID.MatchString(a.ID) {
		t.Fatal("device IDs must be unique stable 64-character hex strings")
	}
	aFP, bFP := fingerprint(t, a.Cert), fingerprint(t, b.Cert)
	expectOwner(t, r, aFP, a.ID)
	expectOwner(t, r, bFP, b.ID)
	if a.CA != r.CA() {
		t.Fatal("returned CA did not match")
	}
	certBlock, _ := pem.Decode([]byte(a.Cert))
	issued, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Subject.CommonName != a.ID || len(issued.DNSNames) != 1 || issued.DNSNames[0] != "nas-"+a.ID[:32]+".kmip.invalid" || len(issued.ExtKeyUsage) != 1 || issued.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || issued.IsCA {
		t.Fatal("CSR names or non-client privileges leaked into certificate")
	}
	if _, err = r.Issue("", "NAS C", csrA); err == nil {
		t.Fatal("client key reused across devices")
	}
	if _, err = r.Issue(a.ID, "another name", csrA2); err == nil {
		t.Fatal("rotation unexpectedly renamed device")
	}
	rotated, err := r.Issue(a.ID, "", csrA2)
	if err != nil {
		t.Fatal(err)
	}
	a2FP := fingerprint(t, rotated.Cert)
	expectOwner(t, r, aFP, a.ID)
	expectOwner(t, r, a2FP, a.ID)
	if len(r.Devices()) != 2 || !r.Devices()[0].Pending {
		t.Fatal("pending rotation not reported")
	}
	if _, err = r.Issue(a.ID, "", csrA2); err == nil {
		t.Fatal("second concurrent rotation was accepted")
	}
	if err = r.Confirm(a.ID); err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, aFP)
	expectOwner(t, r, a2FP, a.ID)
	expectOwner(t, r, bFP, b.ID)
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = Open(dir, "KMIP.EXAMPLE.TEST.")
	if err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, aFP)
	expectOwner(t, r, a2FP, a.ID)
	expectOwner(t, r, bFP, b.ID)
	if err = r.Revoke(a.ID); err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, a2FP)
	expectOwner(t, r, bFP, b.ID)
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = Open(dir, "kmip.example.test")
	if err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, a2FP)
	expectOwner(t, r, bFP, b.ID)
	if devices := r.Devices(); len(devices) != 2 || devices[0].Status != "revoked" || devices[0].LastSeen != "" {
		t.Fatalf("unexpected public device status: %+v", devices)
	}
	if _, err = r.Reenroll(a.ID, csrA2); err == nil {
		t.Fatal("re-enrollment accepted a previously used client key")
	}
	csrA3, _ := request(t)
	reenrolled, err := r.Reenroll(a.ID, csrA3)
	if err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, a2FP)
	expectOwner(t, r, fingerprint(t, reenrolled.Cert), a.ID)
	if err = r.Confirm(a.ID); err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, a2FP)
	expectOwner(t, r, fingerprint(t, reenrolled.Cert), a.ID)
	for _, event := range r.Events() {
		if strings.Contains(event.Action, "PRIVATE KEY") {
			t.Fatal("secret in event")
		}
	}
}

func TestRestoreQuarantinesOldCredentialsUntilReenrollment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "registry")
	r, err := Open(dir, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	csrA, _ := request(t)
	csrB, _ := request(t)
	csrBPending, _ := request(t)
	a, err := r.Issue("", "A", csrA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Issue("", "B", csrB)
	if err != nil {
		t.Fatal(err)
	}
	bPending, err := r.Issue(b.ID, "", csrBPending)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Revoke(b.ID); err != nil {
		t.Fatal(err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	// An older synthetic backup cannot know the subsequent revocation.
	if err = os.WriteFile(filepath.Join(dir, stateFile), snapshot, 0600); err != nil {
		t.Fatal(err)
	}
	r, err = Open(dir, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if err = r.SuspendAll(); err != nil {
		t.Fatal(err)
	}
	expectDenied(t, r, fingerprint(t, a.Cert))
	expectDenied(t, r, fingerprint(t, b.Cert))
	expectDenied(t, r, fingerprint(t, bPending.Cert))
	if ds := r.Devices(); len(ds) != 2 || ds[0].Status != "suspended" || ds[1].Status != "suspended" || ds[1].Pending {
		t.Fatalf("unexpected quarantined devices %+v", ds)
	}
	if _, err = r.Issue(a.ID, "", csrA); err == nil {
		t.Fatal("restored device accepted a previously used client key")
	}
	// Only a deliberately re-enrolled, fresh credential becomes usable.
	freshCSR, _ := request(t)
	fresh, err := r.Issue(a.ID, "", freshCSR)
	if err != nil {
		t.Fatal(err)
	}
	expectOwner(t, r, fingerprint(t, fresh.Cert), a.ID)
	expectDenied(t, r, fingerprint(t, a.Cert))
	expectDenied(t, r, fingerprint(t, b.Cert))
	if err = r.Confirm(a.ID); err != nil {
		t.Fatal(err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = Open(dir, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	expectOwner(t, r, fingerprint(t, fresh.Cert), a.ID)
	expectDenied(t, r, fingerprint(t, b.Cert))
	if err = r.Revoke(b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Issue(b.ID, "", freshCSR); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("revoked device enrollment: %v", err)
	}
}

func TestTLSRequiresEnrolledClientAndHonorsRevocation(t *testing.T) {
	r, err := Open(filepath.Join(t.TempDir(), "registry"), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	csr, key := request(t)
	cert, err := r.Issue("", "client", csr)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := privatePEM(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(cert.Cert), []byte(priv))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(r.CA())) {
		t.Fatal("parse CA")
	}
	clientCfg := &tls.Config{RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	handshake := func(config *tls.Config) error {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		_ = server.SetDeadline(time.Now().Add(5 * time.Second))
		result := make(chan error, 1)
		go func() {
			err := tls.Server(server, r.TLSConfig()).Handshake()
			if err != nil {
				_ = server.Close()
			}
			result <- err
		}()
		clientErr := tls.Client(client, config).Handshake()
		serverErr := <-result
		if serverErr != nil {
			return serverErr
		}
		return clientErr
	}
	if err = handshake(clientCfg); err != nil {
		t.Fatalf("enrolled client: %v", err)
	}
	missing := clientCfg.Clone()
	missing.Certificates = nil
	if err = handshake(missing); err == nil {
		t.Fatal("missing certificate accepted")
	}
	if err = r.Revoke(cert.ID); err != nil {
		t.Fatal(err)
	}
	if err = handshake(clientCfg); err == nil {
		t.Fatal("revoked certificate accepted")
	}
}

func TestInvalidOrIncompleteStateNeverRegeneratesCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "registry")
	r, err := Open(dir, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := request(t)
	if _, err = r.Issue("", "A", csr); err != nil {
		t.Fatal(err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, "other.example"); err == nil {
		t.Fatal("changed hostname silently accepted")
	}
	for _, name := range []string{stateFile, markerFile, lockFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0077 != 0 {
			t.Fatalf("%s is not private", name)
		}
	}
	if err = os.Remove(filepath.Join(dir, stateFile)); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, "localhost"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("missing state: %v", err)
	}
	if _, err = os.Stat(filepath.Join(dir, stateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing state was silently recreated")
	}
}

func TestRejectsMalformedRequestsAndWeakKeys(t *testing.T) {
	r, err := Open(filepath.Join(t.TempDir(), "registry"), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	csr, _ := request(t)
	if _, err = r.Issue("", "A", csr+"\nPRIVATE DATA"); err == nil {
		t.Fatal("accepted trailing private data")
	}
	if _, err = r.Issue("", "\n", csr); err == nil {
		t.Fatal("accepted control character in device name")
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, weak)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Issue("", "A", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))); err == nil {
		t.Fatal("weak RSA key accepted")
	}
	if len(r.Devices()) != 0 {
		t.Fatal("invalid inputs changed state")
	}
}

func TestConcurrentEnrollment(t *testing.T) {
	r, err := Open(filepath.Join(t.TempDir(), "registry"), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	requests := make([]string, 8)
	for i := range requests {
		requests[i], _ = request(t)
	}
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cert, err := r.Issue("", fmt.Sprintf("NAS %d", i), requests[i])
			if err != nil {
				t.Error(err)
				return
			}
			if id, err := r.Resolve(fingerprint(t, cert.Cert)); err != nil || id != cert.ID {
				t.Errorf("resolve concurrent client: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if got := len(r.Devices()); got != len(requests) {
		t.Fatalf("got %d devices", got)
	}
}
