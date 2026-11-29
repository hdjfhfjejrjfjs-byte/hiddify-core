package hutils

import (
	"os"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

// CertificatePair holds the certificate and private key
type CertificatePair struct {
	Certificate []byte
	PrivateKey  []byte
}

// GenerateCertificatePair generates a self-signed certificate and private key
// trusted for local gRPC (127.0.0.1 / localhost) via Rust (`hiddify-service-ctl::cert`).
func GenerateCertificatePair() (*CertificatePair, error) {
	certPEM, keyPEM, err := rustbridge.GenerateCertificatePair()
	if err != nil {
		return nil, err
	}
	return &CertificatePair{
		Certificate: certPEM,
		PrivateKey:  keyPEM,
	}, nil
}

// CertificateHasLoopbackSAN reports whether the PEM certificate can be used for 127.0.0.1 / localhost.
func CertificateHasLoopbackSAN(certPEM []byte) bool {
	return rustbridge.CertificateHasLoopbackSAN(certPEM)
}

func GenerateCertificateFile(certPath, keyPath string, isServer bool, skipIfExist bool) error {
	_ = isServer
	wd, _ := os.Getwd()
	return rustbridge.GenerateCertificateFile(wd, certPath, keyPath, skipIfExist)
}
