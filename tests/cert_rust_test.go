package tests

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/v2/hutils"
)

func TestCertRustBridgeEquivalence(t *testing.T) {
	pair, err := hutils.GenerateCertificatePair()
	if err != nil {
		t.Fatalf("GenerateCertificatePair failed: %v", err)
	}

	// Must load cleanly with Go's crypto/tls.
	if _, err := tls.X509KeyPair(pair.Certificate, pair.PrivateKey); err != nil {
		t.Fatalf("tls.X509KeyPair rejected Rust-generated pair: %v", err)
	}

	block, _ := pem.Decode(pair.Certificate)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("expected CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("x509.ParseCertificate failed: %v", err)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("self-signature check failed: %v", err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		t.Fatalf("expected valid CA certificate")
	}
	if cert.Subject.CommonName != "127.0.0.1" {
		t.Fatalf("unexpected CommonName: %q", cert.Subject.CommonName)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != "Hiddify, Inc." {
		t.Fatalf("unexpected Organization: %v", cert.Subject.Organization)
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); !ok || pub.N.BitLen() != 2048 {
		t.Fatalf("expected 2048-bit RSA public key")
	}
	if !hutils.CertificateHasLoopbackSAN(pair.Certificate) {
		t.Fatalf("expected CertificateHasLoopbackSAN=true for generated cert")
	}
	if hutils.CertificateHasLoopbackSAN(pair.PrivateKey) {
		t.Fatalf("expected CertificateHasLoopbackSAN=false for private key PEM")
	}
	if hutils.CertificateHasLoopbackSAN([]byte("not-a-cert")) {
		t.Fatalf("expected CertificateHasLoopbackSAN=false for garbage")
	}

	// Verify Go-generated non-loopback cert returns false.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"example.com"},
		IPAddresses:  []net.IP{net.ParseIP("8.8.8.8")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	nonLoopbackPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if hutils.CertificateHasLoopbackSAN(nonLoopbackPEM) {
		t.Fatalf("expected CertificateHasLoopbackSAN=false for non-loopback cert")
	}

	// Verify GenerateCertificateFile permissions and skipIfExist.
	prevWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(prevWd) })

	certPath := filepath.Join("data", "cert", "server.crt")
	keyPath := filepath.Join("data", "cert", "server.key")
	if err := hutils.GenerateCertificateFile(certPath, keyPath, true, false); err != nil {
		t.Fatalf("GenerateCertificateFile failed: %v", err)
	}
	firstCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certPath: %v", err)
	}
	if !hutils.CertificateHasLoopbackSAN(firstCert) {
		t.Fatalf("expected written cert to have loopback SAN")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("stat keyPath: %v", err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("expected key mode 0600, got %o", mode)
		}
	}
	if err := hutils.GenerateCertificateFile(certPath, keyPath, true, true); err != nil {
		t.Fatalf("GenerateCertificateFile(skipIfExist=true) failed: %v", err)
	}
	secondCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certPath again: %v", err)
	}
	if string(firstCert) != string(secondCert) {
		t.Fatalf("skipIfExist=true overwrote existing certificate")
	}
}
