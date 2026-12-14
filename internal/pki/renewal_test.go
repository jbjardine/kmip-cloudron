package pki

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func serverDER(t *testing.T, r *Registry) []byte {
	t.Helper()
	cfg := r.TLSConfig()
	if cfg == nil || cfg.GetCertificate == nil {
		t.Fatal("missing server identity")
	}
	pair, err := cfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pair.Certificate[0]
}
func TestLiveServerRenewal(t *testing.T) {
	dir := t.TempDir() + "/pki"
	r, err := Open(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { r.Close() }()
	csr, key := request(t)
	issued, err := r.Issue("", "Test NAS", csr)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := privatePEM(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(issued.Cert), []byte(priv))
	if err != nil {
		t.Fatal(err)
	}
	ca := r.CA()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(ca))
	expiry, _ := r.ServiceExpiry()
	now := expiry.Add(-RenewalWindow)
	if changed, err := r.RenewServer(now.Add(-time.Second), false); err != nil || changed {
		t.Fatal("early renewal", err)
	}
	// Reuse a single config throughout. An IP client sends no SNI.
	cfg := r.TLSConfig()
	connect := func() (*tls.Conn, *tls.Conn) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		a.SetDeadline(time.Now().Add(10 * time.Second))
		b.SetDeadline(time.Now().Add(10 * time.Second))
		client := tls.Client(a, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", Time: func() time.Time { return now }, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
		server := tls.Server(b, cfg)
		ch := make(chan error, 1)
		go func() { ch <- server.Handshake() }()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-ch; err != nil {
			t.Fatal(err)
		}
		return client, server
	}
	first, peer := connect()
	old := first.ConnectionState().PeerCertificates[0]
	if changed, err := r.RenewServer(now, false); err != nil || !changed {
		t.Fatal("renewal", err)
	}
	second, _ := connect()
	next := second.ConnectionState().PeerCertificates[0]
	if bytes.Equal(next.Raw, old.Raw) || !next.NotAfter.After(expiry) || ca != r.CA() {
		t.Fatal("unexpected leaf or authority")
	}
	go func() { peer.Write([]byte("ok")) }()
	var buf [2]byte
	if n, err := first.Read(buf[:]); err != nil || n != 2 || string(buf[:]) != "ok" {
		t.Fatal("existing connection lost", err)
	}
	if changed, err := r.RenewServer(now, false); changed || err != nil {
		t.Fatal("duplicate renewal", err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Open(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	r = reloaded
	if !bytes.Equal(serverDER(t, r), next.Raw) || r.CA() != ca {
		t.Fatal("renewal not persisted")
	}
	expectOwner(t, r, fingerprint(t, issued.Cert), issued.ID)
}
func TestRenewalWriteErrorKeepsCurrentIdentity(t *testing.T) {
	r, err := Open(t.TempDir()+"/pki", "kmip.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := serverDER(t, r)
	exp, _ := r.ServiceExpiry()
	r.dir = t.TempDir() + "/missing/state"
	if changed, err := r.RenewServer(exp.Add(-time.Hour), false); changed || err == nil {
		t.Fatal("failed write reported success")
	}
	if !bytes.Equal(old, serverDER(t, r)) {
		t.Fatal("uncommitted server certificate served")
	}
}

func TestServerRenewalCALimit(t *testing.T) {
	r, err := Open(t.TempDir()+"/pki", "kmip.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, ca := r.ServiceExpiry()
	if changed, err := r.RenewServer(ca.Add(-60*24*time.Hour), false); !changed || err != nil {
		t.Fatal(err)
	}
	before := serverDER(t, r)
	if changed, err := r.RenewServer(ca.Add(-RenewalWindow), false); changed || err == nil {
		t.Fatal("unexpected renewal at CA limit")
	}
	if !bytes.Equal(before, serverDER(t, r)) {
		t.Fatal("replaced a valid certificate without extending expiry")
	}
}
