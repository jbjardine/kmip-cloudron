// Package integration exercises the prototype entirely on localhost with
// synthetic certificates and dummy data. It does not establish Synology DSM
// compatibility or authorize production use.
package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jbjardine/kmip-cloudron/internal/bao"
	"github.com/jbjardine/kmip-cloudron/internal/protocol"
	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/kmipclient"
)

// TestKMIPOverTLSAndKVFixture uses a small localhost-only KV v2 fixture to
// exercise the entire adapter. It is not a test of a real OpenBao server.
func TestKMIPOverTLSAndKVFixture(t *testing.T) {
	fixture := newKVFixture()
	server := httptest.NewServer(fixture)
	t.Cleanup(server.Close)
	store, err := bao.New(server.URL, "secret", "synthetic-test-token")
	if err != nil {
		t.Fatalf("construct KV adapter: %v", err)
	}
	runTwoClientSuite(t, store, fixture.setUnavailable)
}

// TestKMIPWithOpenBaoDev requires an explicitly provided, disposable dev server.
// It refuses to connect to anything except a literal loopback IP. The dev
// server owns the test mount and is responsible for deleting it on shutdown.
func TestKMIPWithOpenBaoDev(t *testing.T) {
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
	runTwoClientSuite(t, store, nil)
}

func runTwoClientSuite(t *testing.T, store protocol.Store, setUnavailable func(bool)) {
	t.Helper()
	certs := newTestCertificates(t)
	serverAddr, stop := startKMIP(t, certs.serverConfig, store)
	first := dialClient(t, serverAddr, certs.caPEM, &certs.first)
	second := dialClient(t, serverAddr, certs.caPEM, &certs.second)

	// Identical display names are deliberate. Authorization must derive from
	// the verified certificate, never from a caller-selected common name.
	firstSecret := []byte{0x00, 0x01, 0x7f, 0x80, 0xff, 'a'}
	secondSecret := []byte("second synthetic secret")
	firstID := registerSecret(t, first, "same-name", firstSecret)
	secondID := registerSecret(t, second, "same-name", secondSecret)
	if firstID == "" || secondID == "" || firstID == secondID {
		t.Fatal("register did not return distinct nonempty identifiers")
	}
	assertSecret(t, first, firstID, firstSecret)
	assertSecret(t, second, secondID, secondSecret)
	assertLocate(t, first, "same-name", firstID, secondID)
	assertLocate(t, second, "same-name", secondID, firstID)
	assertDenied(t, first, secondID)
	assertDenied(t, second, firstID)
	t.Run("clients can read concurrently without crossing identities", func(t *testing.T) {
		type task struct {
			client *kmipclient.Client
			id     string
			want   []byte
		}
		errs := make(chan error, 2)
		for _, tc := range []task{{first, firstID, firstSecret}, {second, secondID, secondSecret}} {
			go func(tc task) {
				for range 8 {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					res, err := tc.client.Get(tc.id).ExecContext(ctx)
					cancel()
					if err != nil {
						errs <- fmt.Errorf("concurrent get failed: %w", err)
						return
					}
					got, err := res.Secret()
					if err != nil || !slices.Equal(got, tc.want) {
						errs <- fmt.Errorf("concurrent get returned different data")
						return
					}
				}
				errs <- nil
			}(tc)
		}
		for range 2 {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	})
	t.Run("unsupported constraints are not silently ignored", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := first.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic")).
			WithName("unsupported").WithAttribute(kmip.AttributeNameSensitive, true).ExecContext(ctx)
		if err == nil {
			t.Error("register accepted an unsupported sensitivity attribute")
		}
	})
	t.Run("default client negotiates a supported version", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		client, err := kmipclient.DialContext(ctx, serverAddr,
			kmipclient.WithRootCAPem(certs.caPEM), kmipclient.WithClientCert(certs.first))
		if err != nil {
			t.Fatalf("negotiate KMIP version: %v", err)
		}
		defer client.Close()
		assertSecret(t, client, firstID, firstSecret)
	})
	if setUnavailable != nil {
		t.Run("storage outage does not return a false success", func(t *testing.T) {
			setUnavailable(true)
			defer setUnavailable(false)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := first.Get(firstID).ExecContext(ctx)
			if err == nil {
				t.Fatal("get succeeded while the KV backend was unavailable")
			}
			if strings.Contains(err.Error(), "synthetic-test-token") || strings.Contains(err.Error(), string(secondSecret)) {
				t.Fatal("storage failure exposed synthetic credential or secret")
			}
			if _, err := first.Locate().WithName("same-name").ExecContext(ctx); err == nil {
				t.Fatal("locate returned a false success while the KV backend was unavailable")
			}
			if _, err := first.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic")).WithName("outage").ExecContext(ctx); err == nil {
				t.Fatal("register returned a false success while the KV backend was unavailable")
			}
		})
		assertSecret(t, first, firstID, firstSecret)
	}

	t.Run("client certificates required", func(t *testing.T) {
		assertConnectionDenied(t, serverAddr, certs.caPEM, nil)
	})
	t.Run("untrusted client certificate rejected", func(t *testing.T) {
		assertConnectionDenied(t, serverAddr, certs.caPEM, &certs.untrusted)
	})

	if err := first.Close(); err != nil {
		t.Fatalf("close first client: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("close second client: %v", err)
	}
	stop()

	// The same store and the same authenticated client must recover the
	// original object after the protocol server has restarted.
	serverAddr, stop = startKMIP(t, certs.serverConfig, store)
	defer stop()
	first = dialClient(t, serverAddr, certs.caPEM, &certs.first)
	defer first.Close()
	second = dialClient(t, serverAddr, certs.caPEM, &certs.second)
	defer second.Close()
	assertSecret(t, first, firstID, firstSecret)
	assertSecret(t, second, secondID, secondSecret)
	assertLocate(t, first, "same-name", firstID, secondID)
	assertDenied(t, second, firstID)
}

func startKMIP(t *testing.T, config *tls.Config, store protocol.Store) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on localhost: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- protocol.Serve(listener, config, store) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = listener.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("KMIP listener did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return listener.Addr().String(), stop
}

func dialClient(t *testing.T, addr string, caPEM []byte, cert *tls.Certificate) *kmipclient.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	opts := []kmipclient.Option{kmipclient.WithRootCAPem(caPEM), kmipclient.EnforceVersion(kmip.V1_4)}
	if cert != nil {
		opts = append(opts, kmipclient.WithClientCert(*cert))
	}
	client, err := kmipclient.DialContext(ctx, addr, opts...)
	if err != nil {
		t.Fatalf("dial KMIP over mTLS: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func assertConnectionDenied(t *testing.T, addr string, caPEM []byte, cert *tls.Certificate) {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("parse synthetic server CA")
	}
	// Restrict this negative control to TLS 1.2 so the client must receive
	// the server's acceptance or rejection before Dial returns. A later
	// application-level denial alone would not demonstrate mTLS enforcement.
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	if cert != nil {
		// Force presentation even when the server's advertised CA list does
		// not include the issuer. Otherwise Go silently sends no certificate,
		// making this a duplicate of the missing-certificate test.
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cert, nil
		}
	}
	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, config)
	if err != nil {
		return
	}
	defer client.Close()
	t.Fatal("TLS handshake succeeded without a trusted client certificate")
}

func registerSecret(t *testing.T, client *kmipclient.Client, name string, value []byte) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := client.Register().Secret(kmip.SecretDataTypePassword, value).WithName(name).ExecContext(ctx)
	if err != nil {
		t.Fatalf("register dummy SecretData: %v", err)
	}
	return res.UniqueIdentifier
}

func assertSecret(t *testing.T, client *kmipclient.Client, id string, want []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := client.Get(id).ExecContext(ctx)
	if err != nil {
		t.Fatalf("get own dummy object: %v", err)
	}
	got, err := res.Secret()
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("get own dummy object did not return the registered bytes (error: %v)", err)
	}
}

func assertLocate(t *testing.T, client *kmipclient.Client, name, ownID, otherID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := client.Locate().WithName(name).ExecContext(ctx)
	if err != nil {
		t.Fatalf("locate own object: %v", err)
	}
	if !slices.Contains(res.UniqueIdentifier, ownID) || slices.Contains(res.UniqueIdentifier, otherID) {
		t.Fatal("locate did not isolate the two identities")
	}
}

func assertDenied(t *testing.T, client *kmipclient.Client, otherID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.Get(otherID).ExecContext(ctx); err == nil {
		t.Fatal("cross-client get unexpectedly succeeded")
	}
}

type testCertificates struct {
	serverConfig *tls.Config
	caPEM        []byte
	first        tls.Certificate
	second       tls.Certificate
	untrusted    tls.Certificate
}

func newTestCertificates(t *testing.T) testCertificates {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "KMIP synthetic test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, usage x509.ExtKeyUsage, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "same synthetic name"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		if usage == x509.ExtKeyUsageServerAuth {
			tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	untrustedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rogueTemplate := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "untrusted CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rogueDER, err := x509.CreateCertificate(rand.Reader, rogueTemplate, rogueTemplate, &untrustedKey.PublicKey, untrustedKey)
	if err != nil {
		t.Fatal(err)
	}
	rogueCA, err := x509.ParseCertificate(rogueDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return testCertificates{
		serverConfig: &tls.Config{Certificates: []tls.Certificate{issue(2, x509.ExtKeyUsageServerAuth, ca, caKey)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12},
		caPEM:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		first:        issue(3, x509.ExtKeyUsageClientAuth, ca, caKey),
		second:       issue(4, x509.ExtKeyUsageClientAuth, ca, caKey),
		untrusted:    issue(5, x509.ExtKeyUsageClientAuth, rogueCA, untrustedKey),
	}
}

// kvFixture implements just the independently documented KV v2 write, read
// and list responses. It is intentionally not exposed outside this process.
type kvFixture struct {
	mu          sync.Mutex
	objects     map[string]json.RawMessage
	versions    map[string]uint64
	unavailable bool
}

func newKVFixture() *kvFixture {
	return &kvFixture{objects: map[string]json.RawMessage{}, versions: map[string]uint64{}}
}

func (k *kvFixture) setUnavailable(unavailable bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.unavailable = unavailable
}

func (k *kvFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != "synthetic-test-token" {
		http.Error(w, "permission denied", http.StatusForbidden)
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.unavailable {
		http.Error(w, "synthetic storage outage", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	const dataPrefix = "/v1/secret/data/"
	const metaPrefix = "/v1/secret/metadata/"
	switch {
	case strings.HasPrefix(r.URL.Path, dataPrefix) && r.Method == http.MethodPost:
		var payload struct {
			Options struct {
				CAS *uint64 `json:"cas"`
			} `json:"options"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload.Data) == 0 || payload.Options.CAS == nil {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, dataPrefix)
		if *payload.Options.CAS != k.versions[key] {
			http.Error(w, "check-and-set conflict", http.StatusBadRequest)
			return
		}
		k.objects[key] = append(json.RawMessage(nil), payload.Data...)
		k.versions[key]++
		_, _ = fmt.Fprintf(w, `{"data":{"version":%d}}`, k.versions[key])
	case strings.HasPrefix(r.URL.Path, dataPrefix) && r.Method == http.MethodGet:
		key := strings.TrimPrefix(r.URL.Path, dataPrefix)
		value, ok := k.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"errors":[]}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"data":{"data":%s,"metadata":{"version":%d,"deletion_time":"","destroyed":false}}}`, value, k.versions[key])
	case strings.HasPrefix(r.URL.Path, metaPrefix) && (r.Method == "LIST" || (r.Method == http.MethodGet && r.URL.Query().Get("list") == "true")):
		prefix := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, metaPrefix), "/") + "/"
		var keys []string
		for key := range k.objects {
			if strings.HasPrefix(key, prefix) {
				keys = append(keys, strings.TrimPrefix(key, prefix))
			}
		}
		if len(keys) == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"errors":[]}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": keys}})
	default:
		http.Error(w, "unexpected KV operation", http.StatusNotFound)
	}
}
