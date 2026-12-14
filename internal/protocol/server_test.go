package protocol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/kmipclient"
	"github.com/ovh/kmip-go/payloads"
)

// memStore is intentionally test-only. It is not a storage backend.
type memStore struct {
	queried atomic.Value
	mu      sync.Mutex
	values  map[string]map[string][]byte
	names   map[string]map[string]string
	failure error
}

func (s *memStore) ObserveQuery(owner, fingerprint string) {
	s.queried.Store([2]string{owner, fingerprint})
}

func newMemStore() *memStore {
	return &memStore{values: map[string]map[string][]byte{}, names: map[string]map[string]string{}}
}
func (s *memStore) Put(_ context.Context, owner, id, name string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return s.failure
	}
	if s.values[owner] == nil {
		s.values[owner] = map[string][]byte{}
		s.names[owner] = map[string]string{}
	}
	if _, exists := s.values[owner][id]; exists {
		return fs.ErrExist
	}
	s.values[owner][id] = append([]byte(nil), data...)
	s.names[owner][id] = name
	return nil
}
func (s *memStore) Get(_ context.Context, owner, id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return nil, s.failure
	}
	v, ok := s.values[owner][id]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), v...), nil
}
func (s *memStore) Locate(_ context.Context, owner, name string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return nil, s.failure
	}
	var ids []string
	for id, n := range s.names[owner] {
		if name == "" || n == name {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (s *memStore) Update(_ context.Context, owner, id string, before, after []byte, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return s.failure
	}
	current, ok := s.values[owner][id]
	if !ok {
		return fs.ErrNotExist
	}
	if !bytes.Equal(current, before) {
		return errors.New("synthetic compare-and-swap conflict")
	}
	s.values[owner][id] = append([]byte(nil), after...)
	s.names[owner][id] = name
	return nil
}

func makeCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if usage == x509.ExtKeyUsageServerAuth {
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func setup(t *testing.T) (string, *x509.CertPool, tls.Certificate, tls.Certificate, *memStore) {
	t.Helper()
	ca, caKey := makeCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert := issue(t, ca, caKey, 2, x509.ExtKeyUsageServerAuth)
	a := issue(t, ca, caKey, 3, x509.ExtKeyUsageClientAuth)
	b := issue(t, ca, caKey, 4, x509.ExtKeyUsageClientAuth)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ln, &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, store)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	return ln.Addr().String(), pool, a, b, store
}

func dial(t *testing.T, addr string, ca *x509.CertPool, cert tls.Certificate) *kmipclient.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := kmipclient.DialContext(ctx, addr, kmipclient.WithTlsConfig(&tls.Config{RootCAs: ca, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), kmipclient.EnforceVersion(kmip.V1_4))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestTwoClientsRegisterLocateGetIsolation(t *testing.T) {
	addr, ca, certA, certB, _ := setup(t)
	a := dial(t, addr, ca, certA)
	b := dial(t, addr, ca, certB)
	ra, err := a.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic-secret-a")).WithName("test-volume").Exec()
	if err != nil {
		t.Fatal(err)
	}
	rb, err := b.Register().Secret(kmip.SecretDataTypeSeed, []byte("synthetic-secret-b")).WithName("test-volume").Exec()
	if err != nil {
		t.Fatal(err)
	}
	if ra.UniqueIdentifier == rb.UniqueIdentifier || len(ra.UniqueIdentifier) != 36 {
		t.Fatalf("invalid IDs: %q %q", ra.UniqueIdentifier, rb.UniqueIdentifier)
	}
	got, err := a.Get(ra.UniqueIdentifier).Exec()
	if err != nil {
		t.Fatal(err)
	}
	bytes, err := got.Secret()
	if err != nil || string(bytes) != "synthetic-secret-a" {
		t.Fatalf("own object: %q %v", bytes, err)
	}
	if _, err = a.Get(rb.UniqueIdentifier).Exec(); err == nil {
		t.Fatal("A read B's secret")
	}
	if _, err = b.Get(ra.UniqueIdentifier).Exec(); err == nil {
		t.Fatal("B read A's secret")
	}
	for _, tc := range []struct {
		client *kmipclient.Client
		want   string
	}{{a, ra.UniqueIdentifier}, {b, rb.UniqueIdentifier}} {
		found, err := tc.client.Locate().WithName("test-volume").Exec()
		if err != nil {
			t.Fatal(err)
		}
		if len(found.UniqueIdentifier) != 1 || found.UniqueIdentifier[0] != tc.want {
			t.Fatalf("locate owner: %v", found.UniqueIdentifier)
		}
	}
	missing, err := a.Locate().WithName("does-not-exist").Exec()
	if err != nil || len(missing.UniqueIdentifier) != 0 {
		t.Fatalf("locate nonexistent: %+v %v", missing, err)
	}
}

func TestUnsupportedRequestsAndStorageErrorsFailClosed(t *testing.T) {
	addr, ca, cert, _, store := setup(t)
	c := dial(t, addr, ca, cert)
	if _, err := c.Register().Secret(kmip.SecretDataTypePassword, []byte("test")).WithAttribute(kmip.AttributeNameSensitive, true).Exec(); err == nil {
		t.Fatal("unsupported policy attribute accepted")
	}
	r, err := c.Register().Secret(kmip.SecretDataTypePassword, []byte("test")).WithName("x").Exec()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Request(context.Background(), &payloads.GetRequestPayload{UniqueIdentifier: r.UniqueIdentifier, KeyFormatType: kmip.KeyFormatTypePKCS_8}); err == nil {
		t.Fatal("unsupported format accepted")
	}
	if _, err = c.Locate().WithAttribute(kmip.AttributeNameSensitive, true).Exec(); err == nil {
		t.Fatal("unsupported locate filter accepted")
	}
	store.mu.Lock()
	store.failure = &testError{}
	store.mu.Unlock()
	_, err = c.Get(r.UniqueIdentifier).Exec()
	if err == nil || strings.Contains(err.Error(), "synthetic-private-diagnostic") {
		t.Fatalf("storage detail disclosed: %v", err)
	}
}

func TestLocatePaginationAndOpaqueSecretRoundTrip(t *testing.T) {
	addr, ca, cert, _, _ := setup(t)
	c := dial(t, addr, ca, cert)
	for _, name := range []string{"first", "second", "third"} {
		value := []byte("synthetic-" + name)
		obj := &kmip.SecretData{
			SecretDataType: kmip.SecretDataTypeSeed,
			KeyBlock: kmip.KeyBlock{
				KeyFormatType: kmip.KeyFormatTypeOpaque,
				KeyValue: &kmip.KeyValue{Plain: &kmip.PlainKeyValue{
					KeyMaterial: kmip.KeyMaterial{Bytes: &value},
				}},
			},
		}
		r, err := c.Register().Object(obj).WithName(name).Exec()
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Get(r.UniqueIdentifier).Exec()
		if err != nil {
			t.Fatal(err)
		}
		secret, ok := got.Object.(*kmip.SecretData)
		if !ok || secret.KeyBlock.KeyFormatType != kmip.KeyFormatTypeOpaque || secret.SecretDataType != kmip.SecretDataTypeSeed {
			t.Fatalf("secret metadata changed: %#v", got.Object)
		}
		actual, err := secret.Data()
		if err != nil || string(actual) != string(value) {
			t.Fatalf("secret contents changed: %q, %v", actual, err)
		}
	}
	first, err := c.Locate().WithMaxItems(2).Exec()
	if err != nil || len(first.UniqueIdentifier) != 2 || first.LocatedItems == nil || *first.LocatedItems != 3 {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	second, err := c.Locate().WithMaxItems(2).WithOffset(2).Exec()
	if err != nil || len(second.UniqueIdentifier) != 1 || second.LocatedItems == nil || *second.LocatedItems != 3 {
		t.Fatalf("second page: %+v, %v", second, err)
	}
	if first.UniqueIdentifier[0] == second.UniqueIdentifier[0] || first.UniqueIdentifier[1] == second.UniqueIdentifier[0] {
		t.Fatal("pagination repeated an object")
	}
}

func attributeValue(attrs []kmip.Attribute, name kmip.AttributeName) any {
	for _, a := range attrs {
		if a.AttributeName == name {
			return a.AttributeValue
		}
	}
	return nil
}

func TestSyntheticDSMLifecycle(t *testing.T) {
	addr, ca, certA, certB, _ := setup(t)
	a, b := dial(t, addr, ca, certA), dial(t, addr, ca, certB)
	before, err := a.Locate().WithName("initial-name").Exec()
	if err != nil || len(before.UniqueIdentifier) != 0 {
		t.Fatalf("initial locate: %+v %v", before, err)
	}
	reg, err := a.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic-volume-secret")).WithName("initial-name").WithAttribute(kmip.AttributeNameOperationPolicyName, "default").Exec()
	if err != nil {
		t.Fatalf("register with default policy: %v", err)
	}
	id := reg.UniqueIdentifier
	attrs, err := a.GetAttributes(id, kmip.AttributeNameState, kmip.AttributeNameObjectType, kmip.AttributeNameName).Exec()
	if err != nil {
		t.Fatal(err)
	}
	if attributeValue(attrs.Attribute, kmip.AttributeNameState) != kmip.StatePreActive || attributeValue(attrs.Attribute, kmip.AttributeNameObjectType) != kmip.ObjectTypeSecretData {
		t.Fatalf("incorrect initial attributes: %+v", attrs.Attribute)
	}
	if _, err = b.Activate(id).Exec(); err == nil {
		t.Fatal("another NAS activated this object")
	}
	if _, err = a.Activate(id).Exec(); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if _, err = a.Activate(id).Exec(); err == nil {
		t.Fatal("duplicate activation succeeded")
	}
	if _, err = b.ModifyAttribute(id, kmip.AttributeNameName, kmip.Name{NameValue: "stolen", NameType: kmip.NameTypeUninterpretedTextString}).Exec(); err == nil {
		t.Fatal("another NAS renamed this object")
	}
	if _, err = a.ModifyAttribute(id, kmip.AttributeNameName, kmip.Name{NameValue: "volume-uuid", NameType: kmip.NameTypeUninterpretedTextString}).Exec(); err != nil {
		t.Fatalf("rename: %v", err)
	}
	attrs, err = a.GetAttributes(id, kmip.AttributeNameState, kmip.AttributeNameName, kmip.AttributeNameActivationDate).Exec()
	if err != nil {
		t.Fatal(err)
	}
	name, ok := attributeValue(attrs.Attribute, kmip.AttributeNameName).(kmip.Name)
	if !ok || name.NameValue != "volume-uuid" || attributeValue(attrs.Attribute, kmip.AttributeNameState) != kmip.StateActive {
		t.Fatalf("incorrect final attributes: %+v", attrs.Attribute)
	}
	if _, ok := attributeValue(attrs.Attribute, kmip.AttributeNameActivationDate).(time.Time); !ok {
		t.Fatalf("missing activation date: %+v", attrs.Attribute)
	}
	for _, check := range []struct {
		name  string
		count int
	}{{"initial-name", 0}, {"volume-uuid", 1}} {
		found, err := a.Locate().WithName(check.name).Exec()
		if err != nil || len(found.UniqueIdentifier) != check.count {
			t.Fatalf("locate %q: %+v %v", check.name, found, err)
		}
	}
	got, err := a.Get(id).Exec()
	if err != nil {
		t.Fatal(err)
	}
	value, err := got.Secret()
	if err != nil || string(value) != "synthetic-volume-secret" {
		t.Fatalf("wrong secret: %q %v", value, err)
	}
	if _, err = a.Register().Secret(kmip.SecretDataTypePassword, []byte("test")).WithAttribute(kmip.AttributeNameOperationPolicyName, "other-policy").Exec(); err == nil {
		t.Fatal("unsupported operation policy accepted")
	}
	if _, err = a.ModifyAttribute(id, kmip.AttributeNameState, kmip.StatePreActive).Exec(); err == nil {
		t.Fatal("unsupported state modification accepted")
	}
	if _, err = a.ModifyAttribute(id, kmip.AttributeNameName, kmip.Name{NameValue: "bad", NameType: kmip.NameTypeUninterpretedTextString}).WithIndex(1).Exec(); err == nil {
		t.Fatal("unknown attribute index accepted")
	}
}

func TestSyntheticDSMBatchPlaceholder(t *testing.T) {
	addr, ca, cert, _, _ := setup(t)
	c := dial(t, addr, ca, cert)
	reg, err := c.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic")).WithName("initial").WithAttribute(kmip.AttributeNameOperationPolicyName, "default").Build()
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Batch(context.Background(), reg,
		&payloads.ActivateRequestPayload{},
		&payloads.ModifyAttributeRequestPayload{Attribute: kmip.Attribute{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "renamed", NameType: kmip.NameTypeUninterpretedTextString}}},
		&payloads.GetAttributesRequestPayload{AttributeName: []kmip.AttributeName{kmip.AttributeNameState, kmip.AttributeNameName}},
	)
	if err != nil {
		t.Fatal(err)
	}
	items, err := result.Unwrap()
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	attrs, ok := items[3].(*payloads.GetAttributesResponsePayload)
	if !ok || attributeValue(attrs.Attribute, kmip.AttributeNameState) != kmip.StateActive {
		t.Fatalf("bad result: %+v", items[3])
	}
}

type updateBarrierStore struct {
	*memStore
	calls atomic.Int32
	ready chan struct{}
}

func (s *updateBarrierStore) Update(ctx context.Context, owner, id string, before, after []byte, name string) error {
	if s.calls.Add(1) == 2 {
		close(s.ready)
	}
	select {
	case <-s.ready:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * time.Second):
		return errors.New("synthetic barrier timed out")
	}
	return s.memStore.Update(ctx, owner, id, before, after, name)
}

func TestConcurrentActivationUsesCAS(t *testing.T) {
	ca, caKey := makeCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert := issue(t, ca, caKey, 40, x509.ExtKeyUsageServerAuth)
	clientCert := issue(t, ca, caKey, 41, x509.ExtKeyUsageClientAuth)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	store := &updateBarrierStore{memStore: newMemStore(), ready: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- Serve(ln, &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, store)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	a, b := dial(t, ln.Addr().String(), pool, clientCert), dial(t, ln.Addr().String(), pool, clientCert)
	reg, err := a.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic")).WithName("concurrent").Exec()
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	go func() { _, err := a.Activate(reg.UniqueIdentifier).Exec(); results <- err }()
	go func() { _, err := b.Activate(reg.UniqueIdentifier).Exec(); results <- err }()
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("expected one successful CAS, got %v and %v", first, second)
	}
	attrs, err := a.GetAttributes(reg.UniqueIdentifier, kmip.AttributeNameState).Exec()
	if err != nil || attributeValue(attrs.Attribute, kmip.AttributeNameState) != kmip.StateActive {
		t.Fatalf("incorrect state after concurrent activate: %+v, %v", attrs, err)
	}
}

func TestLegacyEnvelopeNotMutatedWithoutState(t *testing.T) {
	addr, ca, cert, _, store := setup(t)
	c := dial(t, addr, ca, cert)
	const id = "00000000-0000-4000-8000-000000000001"
	const record = `{"version":1,"secret_data_type":1,"key_format_type":1,"value":"dGVzdA=="}`
	if err := store.Put(context.Background(), certFingerprint(cert), id, "legacy-name", []byte(record)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(id).Exec(); err != nil {
		t.Fatalf("existing K0 data not readable: %v", err)
	}
	if _, err := c.Activate(id).Exec(); err == nil {
		t.Fatal("legacy state was guessed")
	}
	if _, err := c.GetAttributes(id, kmip.AttributeNameState).Exec(); err == nil {
		t.Fatal("legacy state was fabricated")
	}
	if _, err := c.ModifyAttribute(id, kmip.AttributeNameName, kmip.Name{NameValue: "other", NameType: kmip.NameTypeUninterpretedTextString}).Exec(); err == nil {
		t.Fatal("legacy name was overwritten")
	}
	after, err := store.Get(context.Background(), certFingerprint(cert), id)
	if err != nil || string(after) != record {
		t.Fatalf("legacy record changed: %q %v", after, err)
	}
}

type testError struct{}

func (*testError) Error() string { return "synthetic-private-diagnostic" }

func TestRequiresMutualTLS(t *testing.T) {
	addr, ca, _, _, _ := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, err := kmipclient.DialContext(ctx, addr, kmipclient.WithTlsConfig(&tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12}), kmipclient.EnforceVersion(kmip.V1_4))
	if err == nil {
		defer client.Close()
		_, err = client.Get("not-used").ExecContext(ctx)
	}
	if err == nil {
		t.Fatal("client without certificate was accepted")
	}
	foreignCA, foreignKey := makeCA(t)
	untrusted := issue(t, foreignCA, foreignKey, 10, x509.ExtKeyUsageClientAuth)
	client, err = kmipclient.DialContext(ctx, addr, kmipclient.WithTlsConfig(&tls.Config{RootCAs: ca, Certificates: []tls.Certificate{untrusted}, MinVersion: tls.VersionTLS12}), kmipclient.EnforceVersion(kmip.V1_4))
	if err == nil {
		defer client.Close()
		_, err = client.Get("not-used").ExecContext(ctx)
	}
	if err == nil {
		t.Fatal("untrusted client certificate was accepted")
	}
}

func TestDSMQuery(t *testing.T) {
	addr, ca, cert, _, store := setup(t)
	c, err := kmipclient.DialContext(context.Background(), addr, kmipclient.WithTlsConfig(&tls.Config{
		RootCAs: ca, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	}), kmipclient.EnforceVersion(kmip.V1_2))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q, err := c.Query().Operations().Objects().ServerInformation().ApplicationNamespaces().ExtensionList().ExtensionMap().Exec()
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(cert.Certificate[0])
	if store.queried.Load() != [2]string{hex.EncodeToString(want[:]), hex.EncodeToString(want[:])} {
		t.Fatal("query not attributed to the authenticated NAS")
	}
	if len(q.Operations) != 8 || len(q.ObjectType) != 1 || q.ObjectType[0] != kmip.ObjectTypeSecretData || q.VendorIdentification == "" {
		t.Fatalf("unexpected capabilities: %+v", q)
	}
	only, err := c.Query().Objects().Exec()
	if err != nil || len(only.Operations) != 0 || only.VendorIdentification != "" || len(only.ObjectType) != 1 {
		t.Fatalf("unrequested capabilities: %+v %v", only, err)
	}
}

func TestVersionNegotiation(t *testing.T) {
	addr, ca, cert, _, _ := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, err := kmipclient.DialContext(ctx, addr, kmipclient.WithTlsConfig(&tls.Config{
		RootCAs: ca, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	}))
	if err != nil {
		t.Fatalf("version negotiation: %v", err)
	}
	defer client.Close()
	if client.Version() != kmip.V1_4 {
		t.Fatalf("negotiated %v", client.Version())
	}
}

func TestRejectsInsecureServerTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := Serve(ln, &tls.Config{}, newMemStore()); err == nil {
		t.Fatal("insecure server config accepted")
	}
}

func certFingerprint(cert tls.Certificate) string {
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// TestAuthorizedRotationRevocationLiveConnection covers stable ownership across
// certificate renewal, admission, revocation on an existing TLS connection and
// the isolation of an unrelated client. It uses no real credentials or stores.
func TestAuthorizedRotationRevocationLiveConnection(t *testing.T) {
	ca, caKey := makeCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert := issue(t, ca, caKey, 20, x509.ExtKeyUsageServerAuth)
	oldCert := issue(t, ca, caKey, 21, x509.ExtKeyUsageClientAuth)
	newCert := issue(t, ca, caKey, 22, x509.ExtKeyUsageClientAuth)
	otherCert := issue(t, ca, caKey, 23, x509.ExtKeyUsageClientAuth)
	unknownCert := issue(t, ca, caKey, 24, x509.ExtKeyUsageClientAuth)
	ownerA, ownerB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	var mu sync.RWMutex
	var resolverPanics atomic.Bool
	owners := map[string]string{certFingerprint(oldCert): ownerA, certFingerprint(newCert): ownerA, certFingerprint(otherCert): ownerB}
	resolve := func(fingerprint string) (string, error) {
		if resolverPanics.Load() {
			panic("synthetic confidential resolver panic")
		}
		mu.RLock()
		defer mu.RUnlock()
		if owner, ok := owners[fingerprint]; ok {
			return owner, nil
		}
		return "", errors.New("synthetic confidential resolver error")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- ServeAuthorized(ln, &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, newMemStore(), resolve)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	addr := ln.Addr().String()
	oldClient := dial(t, addr, pool, oldCert)
	otherClient := dial(t, addr, pool, otherCert)
	a, err := oldClient.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic-owner-a")).WithName("a-volume").Exec()
	if err != nil {
		t.Fatal(err)
	}
	b, err := otherClient.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic-owner-b")).WithName("b-volume").Exec()
	if err != nil {
		t.Fatal(err)
	}
	newClient := dial(t, addr, pool, newCert)
	got, err := newClient.Get(a.UniqueIdentifier).Exec()
	if err != nil {
		t.Fatalf("new certificate cannot access stable owner's secret: %v", err)
	}
	value, err := got.Secret()
	if err != nil || string(value) != "synthetic-owner-a" {
		t.Fatalf("wrong rotated secret: %q, %v", value, err)
	}
	if _, err = newClient.Get(b.UniqueIdentifier).Exec(); err == nil {
		t.Fatal("renewed client read another owner's secret")
	}

	// oldClient stays open. Revocation must be reevaluated for each next item.
	mu.Lock()
	delete(owners, certFingerprint(oldCert))
	mu.Unlock()
	if _, err = oldClient.Get(a.UniqueIdentifier).Exec(); err == nil || !strings.Contains(err.Error(), "PermissionDenied") {
		t.Fatalf("old certificate still has access on its existing connection: %v", err)
	} else if strings.Contains(err.Error(), "synthetic confidential resolver error") {
		t.Fatalf("resolver error disclosed: %v", err)
	}
	if _, err = oldClient.Locate().Exec(); err == nil {
		t.Fatal("revoked certificate can locate")
	}
	if _, err = oldClient.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic")).Exec(); err == nil {
		t.Fatal("revoked certificate can register")
	}
	if _, err = oldClient.Request(context.Background(), &payloads.DiscoverVersionsRequestPayload{}); err == nil {
		t.Fatal("revoked certificate can discover versions")
	}
	if _, err = newClient.Get(a.UniqueIdentifier).Exec(); err != nil {
		t.Fatalf("renewal was revoked together with old certificate: %v", err)
	}
	if _, err = otherClient.Get(b.UniqueIdentifier).Exec(); err != nil {
		t.Fatalf("revocation affected another NAS: %v", err)
	}
	mu.Lock()
	owners[certFingerprint(newCert)] = strings.Repeat("A", 64)
	mu.Unlock()
	if _, err = newClient.Get(a.UniqueIdentifier).Exec(); err == nil || !strings.Contains(err.Error(), "PermissionDenied") {
		t.Fatalf("malformed resolver owner was accepted: %v", err)
	}
	mu.Lock()
	owners[certFingerprint(newCert)] = ownerA
	mu.Unlock()
	resolverPanics.Store(true)
	_, err = newClient.Get(a.UniqueIdentifier).Exec()
	resolverPanics.Store(false)
	if err == nil || strings.Contains(err.Error(), "synthetic confidential resolver panic") {
		t.Fatalf("resolver panic not safely denied: %v", err)
	}
	if _, err = newClient.Get(a.UniqueIdentifier).Exec(); err != nil {
		t.Fatalf("server did not recover after resolver failure: %v", err)
	}

	// A CA-signed certificate with no explicit binding must not be admitted.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	unknown, err := kmipclient.DialContext(ctx, addr, kmipclient.WithTlsConfig(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{unknownCert}, MinVersion: tls.VersionTLS12}), kmipclient.EnforceVersion(kmip.V1_4))
	if err == nil {
		defer unknown.Close()
		_, err = unknown.Get(a.UniqueIdentifier).ExecContext(ctx)
	}
	if err == nil {
		t.Fatal("unknown CA-signed client was admitted")
	}
}

func TestAuthorizationRecheckedBetweenBatchItems(t *testing.T) {
	ca, caKey := makeCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert := issue(t, ca, caKey, 30, x509.ExtKeyUsageServerAuth)
	clientCert := issue(t, ca, caKey, 31, x509.ExtKeyUsageClientAuth)
	var enforce atomic.Bool
	var checked atomic.Int32
	resolve := func(string) (string, error) {
		if enforce.Load() && checked.Add(1) > 1 {
			return "", errors.New("revoked")
		}
		return strings.Repeat("c", 64), nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- ServeAuthorized(ln, &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, newMemStore(), resolve)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	c := dial(t, ln.Addr().String(), pool, clientCert)
	r, err := c.Register().Secret(kmip.SecretDataTypePassword, []byte("synthetic")).Exec()
	if err != nil {
		t.Fatal(err)
	}
	enforce.Store(true)
	result, err := c.Batch(context.Background(), &payloads.GetRequestPayload{UniqueIdentifier: r.UniqueIdentifier}, &payloads.GetRequestPayload{UniqueIdentifier: r.UniqueIdentifier})
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 2 || result[0].ResultStatus != kmip.ResultStatusSuccess || result[1].ResultReason != kmip.ResultReasonPermissionDenied {
		t.Fatalf("revocation between batch items not enforced: %+v", result)
	}
}

func TestInvalidResolverOutputFailsClosed(t *testing.T) {
	for _, value := range []string{"", strings.Repeat("A", 64), strings.Repeat("g", 64), strings.Repeat("0", 63)} {
		if validOwnerID(value) {
			t.Fatalf("accepted invalid owner ID %q", value)
		}
	}
	if !validOwnerID(strings.Repeat("0a", 32)) {
		t.Fatal("rejected valid owner ID")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err = ServeAuthorized(ln, &tls.Config{}, newMemStore(), nil); err == nil {
		t.Fatal("nil resolver accepted")
	}
}
