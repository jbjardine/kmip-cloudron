package integration

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestBrowserGeneratedCSR exercises the real browser script using Node's
// WebCrypto. The generated synthetic key remains in memory and is never
// written to a file or included in test output.
func TestBrowserGeneratedCSR(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to exercise the browser WebCrypto script")
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not find integration test directory")
	}
	scriptPath := filepath.Join(filepath.Dir(file), "..", "internal", "keygen", "keygen.js")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	const run = `
const fs = require('node:fs');
const vm = require('node:vm');
globalThis.window = globalThis;
vm.runInThisContext(fs.readFileSync(process.argv[1], 'utf8'), { filename: 'keygen.js' });
(async () => {
  for (const invalid of ['', '   ', 'x'.repeat(65)]) {
    let rejected = false;
    try { await window.generateKMIP(invalid); } catch { rejected = true; }
    if (!rejected) throw new Error('invalid NAS name was accepted');
  }
  const generated = await window.generateKMIP(' NAS é-test ');
  process.stdout.write(JSON.stringify(generated));
})().catch(() => { process.stderr.write('browser key generation failed'); process.exitCode = 1; });
`
	cmd := exec.CommandContext(ctx, node, "-e", run, scriptPath)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("execute browser key generation in Node: %v", err)
	}
	var result struct {
		Key string `json:"key"`
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatal("browser key generation did not return valid JSON")
	}
	csrBlock, csrRest := pem.Decode([]byte(result.CSR))
	if csrBlock == nil || csrBlock.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(csrRest)) != 0 {
		t.Fatal("browser key generation returned an invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		t.Fatalf("parse generated CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("generated CSR signature is invalid: %v", err)
	}
	if csr.Subject.CommonName != "NAS é-test" {
		t.Fatal("generated CSR did not preserve the trimmed UTF-8 NAS name")
	}
	if csr.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Fatalf("unexpected CSR signature algorithm: %v", csr.SignatureAlgorithm)
	}
	privateBlock, keyRest := pem.Decode([]byte(result.Key))
	if privateBlock == nil || privateBlock.Type != "PRIVATE KEY" || len(bytes.TrimSpace(keyRest)) != 0 {
		t.Fatal("browser key generation returned an invalid PKCS#8 private key PEM")
	}
	privateKey, err := x509.ParsePKCS8PrivateKey(privateBlock.Bytes)
	if err != nil {
		t.Fatalf("parse generated PKCS#8 key: %v", err)
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		t.Fatal("generated private key is not a signer")
	}
	rsaKey, ok := privateKey.(*rsa.PrivateKey)
	if !ok || rsaKey.N.BitLen() != 3072 || rsaKey.E != 65537 {
		t.Fatal("generated key does not meet the prototype's RSA parameters")
	}
	if err := rsaKey.Validate(); err != nil {
		t.Fatalf("generated RSA private key is invalid: %v", err)
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatalf("encode generated public key: %v", err)
	}
	csrPublic, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		t.Fatalf("encode CSR public key: %v", err)
	}
	if !bytes.Equal(keyPublic, csrPublic) {
		t.Fatal("CSR public key does not match the generated private key")
	}
}
