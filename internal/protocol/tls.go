package protocol

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

const (
	caCertFile     = "ca.crt"
	caKeyFile      = "ca.key"
	serverCertFile = "server.crt"
	serverKeyFile  = "server.key"
	clientCertFile = "client.crt"
	clientKeyFile  = "client.key"

	// certValidityYears is how long auto-generated certificates are valid.
	certValidityYears = 10

	// defaultServerName is the name in the generated server certificate and
	// the one clients expect unless server_name overrides it.
	defaultServerName = "lmd-ng-dbs"
)

// loadKeyPairAndCA loads a certificate pair and the CA pool; role names the
// pair in error messages.
func loadKeyPairAndCA(certFile, keyFile, caFile, role string) (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("failed to load %s certificate: %w", role, err)
	}

	caCert, err := os.ReadFile(caFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		return tls.Certificate{}, nil, fmt.Errorf("failed to parse CA certificate from %s", caFile)
	}

	return cert, caPool, nil
}

// NewServerTLSConfig creates a TLS configuration for the DBS server with
// mutual TLS (mTLS). The server verifies client certificates against the CA.
func NewServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, caPool, err := loadKeyPairAndCA(certFile, keyFile, caFile, "server")
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// NewClientTLSConfig creates a TLS configuration for DBS clients (RTP, scan,
// update) with mutual TLS. The client presents its certificate to the server
// and verifies the server certificate against the CA.
func NewClientTLSConfig(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	cert, caPool, err := loadKeyPairAndCA(certFile, keyFile, caFile, "client")
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   cmp.Or(serverName, defaultServerName),
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// EnsureCerts generates any missing CA, server and client certificates. It is
// idempotent and runs on every command, so TLS is ready on first use. An
// existing CA is always kept: replacing it would make running processes reject
// the certificates they are still using.
//
// With auto_cert disabled it only validates the user-provided files.
func EnsureCerts(cfg *config.Config) error {
	tlsCfg := &cfg.Server.TLS

	if !tlsCfg.AutoCert {
		return validateCustomCerts(tlsCfg)
	}

	certsDir := tlsCfg.CertsDir
	if certsDir == "" {
		certsDir = filepath.Join(cfg.App.BasePath, "certs")
		tlsCfg.CertsDir = certsDir
	}

	if err := os.MkdirAll(certsDir, 0700); err != nil {
		return fmt.Errorf("failed to create certs directory %s: %w", certsDir, err)
	}

	setDefaultCertPaths(tlsCfg, certsDir)

	if !certFilesMissing(certsDir) {
		log.Debug("TLS certificates already exist, skipping generation", "certs_dir", certsDir)
		return tightenKeyPermissions(certsDir)
	}

	// Two processes starting together on a fresh install would otherwise each
	// generate a CA and leave a mix of files signed by different ones.
	unlock, err := lockCertsDir(certsDir)
	if err != nil {
		return err
	}
	defer unlock()

	log.Info("Generating missing TLS certificates", "certs_dir", certsDir)

	caCert, caKey, err := loadOrCreateCA(certsDir)
	if err != nil {
		return err
	}

	for _, leaf := range []struct {
		certFile, keyFile, commonName string
		isServer                      bool
	}{
		{serverCertFile, serverKeyFile, defaultServerName, true},
		{clientCertFile, clientKeyFile, "lmd-ng-client", false},
	} {
		certPath := filepath.Join(certsDir, leaf.certFile)
		keyPath := filepath.Join(certsDir, leaf.keyFile)

		if fileExists(certPath) && fileExists(keyPath) {
			continue
		}

		certPEM, keyPEM, err := generateSignedCert(caCert, caKey, leaf.commonName, leaf.isServer)
		if err != nil {
			return fmt.Errorf("failed to generate %s certificate: %w", leaf.commonName, err)
		}

		if err := writeCertFiles(certPath, certPEM, keyPath, keyPEM); err != nil {
			return fmt.Errorf("failed to write %s certificate files: %w", leaf.commonName, err)
		}
	}

	log.Info("TLS certificates generated successfully", "certs_dir", certsDir)

	return tightenKeyPermissions(certsDir)
}

func certFilesMissing(certsDir string) bool {
	for _, f := range []string{caCertFile, caKeyFile, serverCertFile, serverKeyFile, clientCertFile, clientKeyFile} {
		if !fileExists(filepath.Join(certsDir, f)) {
			return true
		}
	}

	return false
}

// tightenKeyPermissions restricts private keys that an older version or an
// operator left readable.
func tightenKeyPermissions(certsDir string) error {
	for _, f := range []string{caKeyFile, serverKeyFile, clientKeyFile} {
		path := filepath.Join(certsDir, f)

		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() == 0o600 {
			continue
		}

		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("failed to restrict permissions on %s: %w", path, err)
		}
	}

	return nil
}

// loadOrCreateCA returns the existing CA, or generates and stores one when
// neither file exists. A half-present or unreadable CA is an error: guessing
// would silently invalidate every certificate it signed.
func loadOrCreateCA(certsDir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPath := filepath.Join(certsDir, caCertFile)
	keyPath := filepath.Join(certsDir, caKeyFile)

	hasCert, hasKey := fileExists(certPath), fileExists(keyPath)

	if hasCert != hasKey {
		return nil, nil, fmt.Errorf("incomplete CA in %s (need both %s and %s); remove the certs directory to regenerate everything", certsDir, caCertFile, caKeyFile)
	}

	if hasCert {
		return loadCA(certPath, keyPath)
	}

	certPEM, keyPEM, privKey, err := generateCA()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate CA: %w", err)
	}

	if err := writeCertFiles(certPath, certPEM, keyPath, keyPEM); err != nil {
		return nil, nil, fmt.Errorf("failed to write CA files: %w", err)
	}

	block, _ := pem.Decode(certPEM)
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse generated CA certificate: %w", err)
	}

	return caCert, privKey, nil
}

func loadCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	hint := "remove the certs directory to regenerate everything"

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("CA certificate %s is not valid PEM; %s", certPath, hint)
	}

	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("CA certificate %s is invalid: %w; %s", certPath, err, hint)
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read CA key: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("CA key %s is not valid PEM; %s", keyPath, hint)
	}

	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("CA key %s is invalid: %w; %s", keyPath, err, hint)
	}

	return caCert, caKey, nil
}

// lockCertsDir takes an exclusive lock by creating a directory, which is
// atomic on every platform. A lock older than a minute is from a crashed
// process and is taken over.
func lockCertsDir(certsDir string) (unlock func(), err error) {
	lock := filepath.Join(certsDir, ".generate.lock")

	for deadline := time.Now().Add(15 * time.Second); ; {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			return func() { os.Remove(lock) }, nil
		}

		if !os.IsExist(err) {
			return nil, fmt.Errorf("failed to lock certs directory: %w", err)
		}

		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > time.Minute {
			os.Remove(lock)
			continue
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for another process to finish generating certificates in %s", certsDir)
		}

		time.Sleep(100 * time.Millisecond)
	}
}

// ServerCertPaths returns the resolved server cert, key, and CA file paths.
func ServerCertPaths(cfg *config.Config) (certFile, keyFile, caFile string) {
	tlsCfg := &cfg.Server.TLS
	certsDir := tlsCfg.CertsDir

	certFile = tlsCfg.CertFile
	if certFile == "" {
		certFile = filepath.Join(certsDir, serverCertFile)
	}

	keyFile = tlsCfg.KeyFile
	if keyFile == "" {
		keyFile = filepath.Join(certsDir, serverKeyFile)
	}

	caFile = tlsCfg.CAFile
	if caFile == "" {
		caFile = filepath.Join(certsDir, caCertFile)
	}

	return certFile, keyFile, caFile
}

// ClientCertPaths returns the resolved client cert, key, and CA file paths.
func ClientCertPaths(cfg *config.Config) (certFile, keyFile, caFile string) {
	tlsCfg := &cfg.Server.TLS
	certsDir := tlsCfg.CertsDir

	certFile = cmp.Or(tlsCfg.ClientCertFile, filepath.Join(certsDir, clientCertFile))
	keyFile = cmp.Or(tlsCfg.ClientKeyFile, filepath.Join(certsDir, clientKeyFile))
	caFile = cmp.Or(tlsCfg.CAFile, filepath.Join(certsDir, caCertFile))

	return certFile, keyFile, caFile
}

// generateCA creates a self-signed CA certificate and private key.
func generateCA() (certPEM, keyPEM []byte, privKey *ecdsa.PrivateKey, err error) {
	privKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate CA private key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"LMD-NG By Dimas Restu H"},
			CommonName:   "LMD-NG Internal CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(certValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create CA certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to marshal CA private key: %w", err)
	}

	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM, privKey, nil
}

// generateSignedCert creates a certificate signed by the given CA.
// If isServer is true, the certificate includes server-side extensions and SANs.
func generateSignedCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string, isServer bool) (certPEM, keyPEM []byte, err error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"LMD-NG"},
			CommonName:   commonName,
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().AddDate(certValidityYears, 0, 0),
	}

	if isServer {
		template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		// Add SANs for localhost connections (both Unix socket and TCP)
		template.DNSNames = []string{"localhost", commonName}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &privKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM, nil
}

// writeCertFiles writes a certificate and key PEM. Each file is written to a
// temp file and renamed, so a reader never sees a partial file, and the key is
// created 0600 from the start (WriteFile would keep a looser existing mode).
func writeCertFiles(certPath string, certPEM []byte, keyPath string, keyPEM []byte) error {
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("failed to write cert file %s: %w", certPath, err)
	}

	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("failed to write key file %s: %w", keyPath, err)
	}

	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}

	tmpPath := tmp.Name()

	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if err := cmp.Or(werr, cerr); err != nil {
		os.Remove(tmpPath)
		return err
	}

	if err := os.Chmod(tmpPath, perm); err != nil {
		os.Remove(tmpPath)
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return err
	}

	return nil
}

// validateCustomCerts checks that every user-provided certificate file is set
// and exists. Clients need their own certificate and key, so those are
// required as well, not only the server's.
func validateCustomCerts(tlsCfg *config.TLSConfig) error {
	files := []struct{ name, path string }{
		{"cert_file", tlsCfg.CertFile},
		{"key_file", tlsCfg.KeyFile},
		{"ca_file", tlsCfg.CAFile},
		{"client_cert_file", tlsCfg.ClientCertFile},
		{"client_key_file", tlsCfg.ClientKeyFile},
	}

	for _, f := range files {
		if f.path == "" {
			return fmt.Errorf("auto_cert is disabled but %s is empty; provide cert_file, key_file, ca_file, client_cert_file and client_key_file, or enable auto_cert", f.name)
		}

		if !fileExists(f.path) {
			return fmt.Errorf("TLS %s not found: %s", f.name, f.path)
		}
	}

	return nil
}

// setDefaultCertPaths populates empty TLS config paths with the auto-generated defaults.
func setDefaultCertPaths(tlsCfg *config.TLSConfig, certsDir string) {
	if tlsCfg.CertFile == "" {
		tlsCfg.CertFile = filepath.Join(certsDir, serverCertFile)
	}

	if tlsCfg.KeyFile == "" {
		tlsCfg.KeyFile = filepath.Join(certsDir, serverKeyFile)
	}

	if tlsCfg.CAFile == "" {
		tlsCfg.CAFile = filepath.Join(certsDir, caCertFile)
	}
}

// fileExists returns true if the given path exists and is a regular file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}

	return !info.IsDir()
}
