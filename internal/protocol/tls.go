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
	"regexp"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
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
// With auto_cert disabled it only validates the user-provided files. A host that
// uses a remote database server never generates anything: its CA is the server's.
func EnsureCerts(cfg *config.Config) error {
	tlsCfg := &cfg.Server.TLS

	if cfg.Server.Remote() {
		return validateRemoteCerts(cfg)
	}

	if !tlsCfg.AutoCert {
		return validateCustomCerts(tlsCfg)
	}

	certsDir := certsDirOf(cfg)

	if err := os.MkdirAll(certsDir, 0700); err != nil {
		return fmt.Errorf("failed to create certs directory %s: %w", certsDir, err)
	}

	// Best effort: a user who does not own the folder cannot change its ACL and
	// still has to be able to run read-only commands.
	if err := util.RestrictDir(certsDir); err != nil {
		log.Warn("Could not restrict the certificates folder to administrators", "certs_dir", certsDir, "error", err)
	}

	if !certFilesMissing(certsDir) {
		log.Debug("TLS certificates already exist, skipping generation", "certs_dir", certsDir)
		return tightenKeyPermissions(certsDir)
	}

	// Two processes starting together on a fresh install would otherwise each
	// generate a CA and leave a mix of files signed by different ones.
	unlock, err := util.Lock(filepath.Join(certsDir, ".generate.lck"), 15*time.Second)
	if err != nil {
		return fmt.Errorf("failed to wait for another process generating certificates in %s: %w", certsDir, err)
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

// ServerCertPaths returns the resolved server cert, key, and CA file paths.
func ServerCertPaths(cfg *config.Config) (certFile, keyFile, caFile string) {
	tlsCfg := &cfg.Server.TLS
	certsDir := tlsCfg.CertsDir

	certFile = cmp.Or(tlsCfg.CertFile, filepath.Join(certsDir, serverCertFile))
	keyFile = cmp.Or(tlsCfg.KeyFile, filepath.Join(certsDir, serverKeyFile))
	caFile = cmp.Or(tlsCfg.CAFile, filepath.Join(certsDir, caCertFile))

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

// ClientCertDER returns this host's own client certificate in DER form, so a
// server can tell its host's commands from other clients that hold a certificate.
func ClientCertDER(cfg *config.Config) ([]byte, error) {
	certFile, _, _ := ClientCertPaths(cfg)

	cert, err := parseCertFile(certFile)
	if err != nil {
		return nil, err
	}

	return cert.Raw, nil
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
		MaxPathLenZero:        true, // signs leaf certificates only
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

// writeCertFiles writes a certificate and key PEM. Each file is replaced
// atomically, so a reader never sees a half-written one.
func writeCertFiles(certPath string, certPEM []byte, keyPath string, keyPEM []byte) error {
	if err := util.WriteFileAtomic(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("failed to write cert file %s: %w", certPath, err)
	}

	if err := util.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("failed to write key file %s: %w", keyPath, err)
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

// fileExists returns true if the given path exists and is a regular file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}

	return !info.IsDir()
}

// certsDirOf is the certificates folder, with the default filled in when the
// config leaves it unset.
func certsDirOf(cfg *config.Config) string {
	if cfg.Server.TLS.CertsDir == "" {
		cfg.Server.TLS.CertsDir = filepath.Join(cfg.App.BasePath, "certs")
	}

	return cfg.Server.TLS.CertsDir
}

// clientName is what 'cert issue' accepts: it ends up in a certificate and a folder name.
var clientName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// validateRemoteCerts checks that the files issued by the remote server's
// 'lmd-ng cert issue' are in place.
func validateRemoteCerts(cfg *config.Config) error {
	certsDir := certsDirOf(cfg)
	certFile, keyFile, caFile := ClientCertPaths(cfg)

	for _, f := range []string{caFile, certFile, keyFile} {
		if !fileExists(f) {
			return fmt.Errorf("this host uses the database server at %s, but %s is missing; "+
				"run 'lmd-ng cert issue <name>' on the database server and copy ca.crt, client.crt and client.key into %s",
				cfg.Server.RemoteAddress, f, certsDir)
		}
	}

	return nil
}

// IssueClientCert writes ca.crt, client.crt and client.key for one remote client
// into outDir and returns their paths. The client certificate is signed by the
// server's own CA, which is the only thing the server trusts. It is recorded in
// the certs folder, so RevokeClientCert can cut the client off by name.
func IssueClientCert(cfg *config.Config, name, outDir string, force bool) ([]string, error) {
	tlsCfg := &cfg.Server.TLS

	switch {
	case cfg.Server.Remote():
		return nil, ErrRemoteHost

	case !tlsCfg.AutoCert:
		return nil, fmt.Errorf("auto_cert is disabled, so the CA is yours: sign the client certificate with it")

	case !clientName.MatchString(name):
		return nil, fmt.Errorf("%q is not a usable name: use letters, digits, '.', '_' and '-', starting with a letter or digit, at most 64 characters", name)
	}

	certsDir := certsDirOf(cfg)
	caPath := filepath.Join(certsDir, caCertFile)

	caCert, caKey, err := loadCA(caPath, filepath.Join(certsDir, caKeyFile))
	if err != nil {
		return nil, err
	}

	files := []string{
		filepath.Join(outDir, caCertFile),
		filepath.Join(outDir, clientCertFile),
		filepath.Join(outDir, clientKeyFile),
	}

	if !force {
		for _, f := range files {
			if _, err := os.Lstat(f); err == nil {
				return nil, fmt.Errorf("%s already exists; use --force to replace it", f)
			}
		}
	}

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create %s: %w", outDir, err)
	}

	if err := util.RestrictDir(outDir); err != nil {
		log.Warn("Could not restrict the folder to administrators", "dir", outDir, "error", err)
	}

	certPEM, keyPEM, err := generateSignedCert(caCert, caKey, name, false)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the certificate for %s: %w", name, err)
	}

	block, _ := pem.Decode(certPEM)

	issued, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read back the new certificate: %w", err)
	}

	err = updateRecords(cfg, func(recs []ClientRecord) ([]ClientRecord, error) {
		return append(recs, ClientRecord{Name: name, Serial: serialOf(issued), Issued: issued.NotBefore, Expires: issued.NotAfter}), nil
	})
	if err != nil {
		return nil, err
	}

	if err := writeCertFiles(files[1], certPEM, files[2], keyPEM); err != nil {
		return nil, err
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	if err := util.WriteFileAtomic(files[0], caPEM, 0o644); err != nil {
		return nil, fmt.Errorf("failed to write %s: %w", files[0], err)
	}

	return files, nil
}
