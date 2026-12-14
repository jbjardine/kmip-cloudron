package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func normalizeHost(host string) (string, error) {
	if host == "" || strings.TrimSpace(host) != host {
		return "", errors.New("invalid hostname")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) == 0 || len(host) > 253 {
		return "", errors.New("invalid hostname")
	}
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) {
			return "", errors.New("invalid hostname")
		}
	}
	return host, nil
}

func validateName(name string) error {
	if !utf8.ValidString(name) || len(name) > 512 || (name != "" && strings.TrimSpace(name) == "") {
		return errors.New("pki: invalid device name")
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return errors.New("pki: invalid device name")
		}
	}
	return nil
}

func onePEM(value, kind string) (*pem.Block, error) {
	data := bytes.TrimSpace([]byte(value))
	if !bytes.HasPrefix(data, []byte("-----BEGIN "+kind+"-----")) {
		return nil, errors.New("invalid PEM")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid PEM")
	}
	return block, nil
}

func parseCSR(value string) (*x509.CertificateRequest, error) {
	if len(value) > 64*1024 {
		return nil, errors.New("pki: CSR is too large")
	}
	block, err := onePEM(value, "CERTIFICATE REQUEST")
	if err != nil {
		return nil, errors.New("pki: invalid certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("pki: invalid certificate request signature")
	}
	if err = validatePublicKey(csr.PublicKey); err != nil {
		return nil, err
	}
	return csr, nil
}

func validatePublicKey(key any) error {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < 2048 || k.E < 3 || k.E%2 == 0 {
			return errors.New("pki: RSA client key must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil || k.X == nil || k.Y == nil {
			return errors.New("pki: invalid EC public key")
		}
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() && k.Curve != elliptic.P521() {
			return errors.New("pki: unsupported EC curve")
		}
		if !k.Curve.IsOnCurve(k.X, k.Y) {
			return errors.New("pki: invalid EC public key")
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return errors.New("pki: invalid Ed25519 public key")
		}
	default:
		return errors.New("pki: unsupported client public key")
	}
	return nil
}

func randomID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("pki: random identity: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func serial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		s, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if s.Sign() > 0 {
			return s, nil
		}
	}
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func privatePEM(key any) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func parseCA(certPEM, keyPEM string) (*x509.Certificate, crypto.Signer, error) {
	cb, err := onePEM(certPEM, "CERTIFICATE")
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kb, err := onePEM(keyPEM, "PRIVATE KEY")
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("invalid CA signer")
	}
	certPub, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	keyPub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(certPub, keyPub) {
		return nil, nil, errors.New("CA key mismatch")
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.CheckSignatureFrom(cert) != nil {
		return nil, nil, errors.New("invalid CA")
	}
	return cert, signer, nil
}

func initialState(hostname string) (*diskState, error) {
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caSerial, err := serial()
	if err != nil {
		return nil, err
	}
	ca := &x509.Certificate{SerialNumber: caSerial, Subject: pkix.Name{CommonName: "KMIP Cloudron private CA"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLen: 0, MaxPathLenZero: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	caPrivate, err := privatePEM(caKey)
	if err != nil {
		return nil, err
	}
	caPublic := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	serverCert, serverPrivate, err := newServerCertificate(hostname, caPublic, caPrivate)
	if err != nil {
		return nil, err
	}
	s := &diskState{Version: version, Hostname: hostname, CACert: caPublic, CAKey: caPrivate, ServerCert: serverCert, ServerKey: serverPrivate, Devices: map[string]*diskDevice{}, Events: []Event{}}
	if err := validateState(s); err != nil {
		return nil, err
	}
	return s, nil
}

// Reissue only the public server identity. The CA and NAS identities survive a
// restore, so client trust and stored key ownership are not silently replaced.
func newServerCertificate(hostname, caCert, caKey string) (string, string, error) {
	return serverCertificateAt(hostname, caCert, caKey, time.Now().UTC())
}

func serverCertificateAt(hostname, caCert, caKey string, now time.Time) (string, string, error) {
	host, err := normalizeHost(hostname)
	if err != nil || host != hostname {
		return "", "", errors.New("pki: invalid server hostname")
	}
	ca, signer, err := parseCA(caCert, caKey)
	if err != nil {
		return "", "", ErrIncomplete
	}
	if now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return "", "", errors.New("pki: CA is not currently valid")
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serverSerial, err := serial()
	if err != nil {
		return "", "", err
	}
	expires := now.AddDate(1, 0, 0)
	if ca.NotAfter.Before(expires) {
		expires = ca.NotAfter
	}
	server := &x509.Certificate{SerialNumber: serverSerial, Subject: pkix.Name{CommonName: hostname}, NotBefore: now.Add(-5 * time.Minute), NotAfter: expires, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(hostname); ip != nil {
		server.IPAddresses = []net.IP{ip}
	} else {
		server.DNSNames = []string{hostname}
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, server, ca, serverKey.Public(), signer)
	if err != nil {
		return "", "", err
	}
	serverPrivate, err := privatePEM(serverKey)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})), serverPrivate, nil
}

func publicKeyFingerprint(public any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func certFingerprint(der []byte) string { s := sha256.Sum256(der); return hex.EncodeToString(s[:]) }

func signClient(state *diskState, id string, csr *x509.CertificateRequest, pubHash string) (credential, error) {
	ca, signer, err := parseCA(state.CACert, state.CAKey)
	if err != nil {
		return credential{}, ErrIncomplete
	}
	now := time.Now().UTC()
	if now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return credential{}, errors.New("pki: CA is not currently valid")
	}
	expires := now.AddDate(1, 0, 0)
	if ca.NotAfter.Before(expires) {
		expires = ca.NotAfter
	}
	serialNumber, err := serial()
	if err != nil {
		return credential{}, err
	}
	// Do not copy CSR extensions. The certificate is valid only for client auth.
	template := &x509.Certificate{SerialNumber: serialNumber, Subject: pkix.Name{CommonName: id}, NotBefore: now.Add(-5 * time.Minute), NotAfter: expires, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	// DSM reads the client's DNS SAN before sending its first KMIP message.
	// Use a registry-derived, non-routable label, never a name from the CSR.
	template.DNSNames = []string{"nas-" + id[:32] + ".kmip.invalid"}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, csr.PublicKey, signer)
	if err != nil {
		return credential{}, err
	}
	return credential{Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Fingerprint: certFingerprint(der), PublicKey: pubHash, Expires: timestamp(expires)}, nil
}

func credentialValid(c credential, now time.Time) bool {
	b, err := onePEM(c.Cert, "CERTIFICATE")
	if err != nil {
		return false
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	return err == nil && !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
}

func validateState(s *diskState) error {
	if s == nil || s.Version != version || s.Devices == nil || s.Hostname == "" {
		return ErrIncomplete
	}
	normalized, err := normalizeHost(s.Hostname)
	if err != nil || normalized != s.Hostname {
		return ErrIncomplete
	}
	ca, _, err := parseCA(s.CACert, s.CAKey)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair([]byte(s.ServerCert), []byte(s.ServerKey))
	if err != nil || len(pair.Certificate) != 1 {
		return ErrIncomplete
	}
	server, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || server.CheckSignatureFrom(ca) != nil || server.VerifyHostname(s.Hostname) != nil || server.IsCA {
		return ErrIncomplete
	}
	serverUsage := false
	for _, u := range server.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth {
			serverUsage = true
		}
	}
	if !serverUsage {
		return ErrIncomplete
	}
	seenCert := map[string]string{}
	seenPublic := map[string]string{}
	for id, d := range s.Devices {
		if !hexID.MatchString(id) || d == nil || d.Name == "" || validateName(d.Name) != nil {
			return ErrIncomplete
		}
		creds := append([]credential{d.Active}, d.Retired...)
		if d.Pending != nil {
			creds = append(creds, *d.Pending)
		}
		for _, c := range creds {
			block, err := onePEM(c.Cert, "CERTIFICATE")
			if err != nil {
				return ErrIncomplete
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil || cert.CheckSignatureFrom(ca) != nil || cert.IsCA || cert.Subject.CommonName != id || certFingerprint(block.Bytes) != c.Fingerprint || timestamp(cert.NotAfter) != c.Expires {
				return ErrIncomplete
			}
			clientOnly := len(cert.ExtKeyUsage) == 1 && cert.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth
			pub, err := publicKeyFingerprint(cert.PublicKey)
			if err != nil || !clientOnly || pub != c.PublicKey {
				return ErrIncomplete
			}
			if _, ok := seenCert[c.Fingerprint]; ok {
				return ErrIncomplete
			}
			seenCert[c.Fingerprint] = id
			if other, ok := seenPublic[c.PublicKey]; ok && other != id {
				return ErrIncomplete
			}
			seenPublic[c.PublicKey] = id
		}
	}
	return nil
}
