package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/monislabs/coordinator/internal/protocol"
)

const (
	// LeafCertValidity is set to 800 days so auto-generated leaf certificates always
	// satisfy Apple SecPolicyCreateSSL's <= 825-day maximum leaf lifetime on macOS & iOS.
	LeafCertValidity = 800 * 24 * time.Hour

	// MaxAppleTLSLeafLifetime is the hard upper bound enforced by Apple SecTrust for SSL leaves.
	MaxAppleTLSLeafLifetime = 825 * 24 * time.Hour

	// LeafAutoRenewThreshold triggers automatic leaf re-issuance on startup when < 30 days remain.
	LeafAutoRenewThreshold = 30 * 24 * time.Hour
)

// PKIPaths holds the filesystem paths of a state directory's self-signed P-256 PKI files.
type PKIPaths struct {
	CAPEM    string
	CADER    string
	CAKeyPEM string
	CertPEM  string
	KeyPEM   string
}

// DefaultPKIPaths returns the standard PKI file paths inside stateDir.
func DefaultPKIPaths(stateDir string) PKIPaths {
	return PKIPaths{
		CAPEM:    filepath.Join(stateDir, "ca.pem"),
		CADER:    filepath.Join(stateDir, "ca.der"),
		CAKeyPEM: filepath.Join(stateDir, "ca-key.pem"),
		CertPEM:  filepath.Join(stateDir, "tls-cert.pem"),
		KeyPEM:   filepath.Join(stateDir, "tls-key.pem"),
	}
}

// EnsureSelfSignedPKI ensures a valid ECDSA P-256 Root CA (10-year validity) and an
// 800-day Server Leaf Certificate for rawHost exist in stateDir. Existing valid Root CA
// keys are preserved across re-runs so enrolled devices retain pinned CA trust.
func EnsureSelfSignedPKI(stateDir string, rawHost string, now time.Time) (PKIPaths, string, bool, error) {
	if strings.TrimSpace(stateDir) == "" {
		return PKIPaths{}, "", false, errors.New("empty state directory")
	}
	normalizedHost, err := protocol.ValidateSelfHostHostOrAddress(rawHost)
	if err != nil {
		return PKIPaths{}, "", false, fmt.Errorf("invalid TLS host %q: %w", rawHost, err)
	}
	if now.IsZero() {
		now = time.Now()
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return PKIPaths{}, "", false, fmt.Errorf("cannot create state directory %s: %w", stateDir, err)
	}
	paths := DefaultPKIPaths(stateDir)

	caCert, caKey, caDER, err := loadOrCreateRootCA(paths, now)
	if err != nil {
		return PKIPaths{}, "", false, err
	}
	pinnedB64 := base64.StdEncoding.EncodeToString(caDER)

	needsLeaf := true
	if leaf, loadErr := loadValidKeyPairLeaf(paths.CertPEM, paths.KeyPEM); loadErr == nil {
		if !now.Before(leaf.NotBefore) &&
			leaf.NotAfter.Sub(now) >= LeafAutoRenewThreshold &&
			leaf.NotAfter.Sub(leaf.NotBefore) <= MaxAppleTLSLeafLifetime &&
			leaf.VerifyHostname(normalizedHost) == nil &&
			verifyLeafSignedByCA(leaf, caCert, normalizedHost, now) == nil {
			needsLeaf = false
		}
	}

	if needsLeaf {
		if err := issueServerLeafCert(paths, caCert, caKey, normalizedHost, now); err != nil {
			return PKIPaths{}, "", false, err
		}
	}

	if err := ValidateTLSFilesForHost(paths.CertPEM, paths.KeyPEM, normalizedHost, pinnedB64, now); err != nil {
		return PKIPaths{}, "", false, err
	}
	return paths, pinnedB64, needsLeaf, nil
}

// MaybeAutoRenewLeafCert checks if certFile/keyFile has < 30 days of remaining validity
// (or mismatches expectedHost) and, when ca.pem + ca-key.pem exist alongside certFile,
// atomically re-issues a fresh 800-day leaf certificate under the same Root CA.
func MaybeAutoRenewLeafCert(certFile, keyFile, expectedHost string, now time.Time) (bool, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" || strings.TrimSpace(expectedHost) == "" {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	dir := filepath.Dir(certFile)
	if filepath.Dir(keyFile) != dir {
		return false, nil
	}
	caPEMPath := filepath.Join(dir, "ca.pem")
	caKeyPath := filepath.Join(dir, "ca-key.pem")
	if !fileExists(caPEMPath) || !fileExists(caKeyPath) {
		return false, nil
	}

	normalizedHost, err := protocol.ValidateSelfHostHostOrAddress(expectedHost)
	if err != nil {
		return false, err
	}
	caCert, caKey, _, err := loadExistingRootCA(caPEMPath, caKeyPath, now)
	if err != nil {
		return false, nil
	}

	if leaf, loadErr := loadValidKeyPairLeaf(certFile, keyFile); loadErr == nil {
		if !now.Before(leaf.NotBefore) &&
			leaf.NotAfter.Sub(now) >= LeafAutoRenewThreshold &&
			leaf.NotAfter.Sub(leaf.NotBefore) <= MaxAppleTLSLeafLifetime &&
			leaf.VerifyHostname(normalizedHost) == nil &&
			verifyLeafSignedByCA(leaf, caCert, normalizedHost, now) == nil {
			return false, nil
		}
	}

	paths := PKIPaths{
		CAPEM:    caPEMPath,
		CADER:    filepath.Join(dir, "ca.der"),
		CAKeyPEM: caKeyPath,
		CertPEM:  certFile,
		KeyPEM:   keyFile,
	}
	if err := issueServerLeafCert(paths, caCert, caKey, normalizedHost, now); err != nil {
		return false, err
	}
	return true, nil
}

// LoadPinnedCAFromFile reads a PEM or raw DER CA certificate file and returns its
// validated standard base64 DER encoding for PublicServiceProfile.PinnedCADER.
func LoadPinnedCAFromFile(path string) (string, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return "", err
	}
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		if block.Type != "CERTIFICATE" {
			return "", errors.New("expected CERTIFICATE PEM block in pinned CA file")
		}
		der = block.Bytes
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	if _, _, err := protocol.ValidatePinnedCADER(b64); err != nil {
		return "", err
	}
	return b64, nil
}

// ValidateTLSFilesForHost validates that certFile and keyFile form a valid TLS keypair
// whose leaf certificate is currently valid, matches expectedHost SAN, satisfies Apple's
// <= 825-day leaf rule when using pinned_ca_der, and chains to pinnedCADER when set.
func ValidateTLSFilesForHost(certFile, keyFile, expectedHost, pinnedCADER string, now time.Time) error {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return errors.New("both TLS certificate and private key files are required")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("cannot load TLS key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return errors.New("TLS certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("cannot parse leaf X.509 certificate: %w", err)
	}
	if now.IsZero() {
		now = time.Now()
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("TLS leaf certificate is outside validity window (%s .. %s)",
			leaf.NotBefore.UTC().Format(time.RFC3339),
			leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	normalized := ""
	if expectedHost != "" {
		normalized = protocol.NormalizeHost(expectedHost)
		if err := leaf.VerifyHostname(normalized); err != nil {
			return fmt.Errorf("TLS leaf certificate does not match expected host %q: %w", normalized, err)
		}
	}
	if pinnedCADER != "" {
		if leaf.IsCA {
			return errors.New("TLS leaf certificate must have IsCA=false when using pinned_ca_der")
		}
		if leaf.NotAfter.Sub(leaf.NotBefore) > MaxAppleTLSLeafLifetime {
			return errors.New("TLS leaf certificate validity exceeds Apple SecTrust 825-day maximum")
		}
		_, caCert, err := protocol.ValidatePinnedCADER(pinnedCADER)
		if err != nil {
			return err
		}
		if err := verifyLeafSignedByCA(leaf, caCert, normalized, now); err != nil {
			return fmt.Errorf("TLS leaf certificate is not signed by configured pinned_ca_der: %w", err)
		}
	}
	return nil
}

func verifyLeafSignedByCA(leaf, caCert *x509.Certificate, normalizedHost string, now time.Time) error {
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	opts := x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		DNSName:     normalizedHost,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err := leaf.Verify(opts)
	return err
}

func loadValidKeyPairLeaf(certFile, keyFile string) (*x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("invalid TLS keypair")
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

func loadExistingRootCA(caPEMPath, caKeyPath string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	caPEMBytes, err := os.ReadFile(caPEMPath)
	if err != nil {
		return nil, nil, nil, err
	}
	caKeyBytes, err := os.ReadFile(caKeyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	certBlock, _ := pem.Decode(caPEMBytes)
	keyBlock, _ := pem.Decode(caKeyBytes)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || keyBlock == nil {
		return nil, nil, nil, errors.New("malformed CA PEM")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil || !caCert.IsCA {
		return nil, nil, nil, errors.New("invalid CA certificate")
	}
	if now.Before(caCert.NotBefore) || caCert.NotAfter.Sub(now) < LeafAutoRenewThreshold {
		return nil, nil, nil, errors.New("CA certificate expired or near expiry")
	}
	caKey, err := parseECPrivateKeyBlock(keyBlock)
	if err != nil {
		return nil, nil, nil, err
	}
	pub, ok := caCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&caKey.PublicKey) {
		return nil, nil, nil, errors.New("CA certificate does not match CA private key")
	}
	return caCert, caKey, certBlock.Bytes, nil
}

func parseECPrivateKeyBlock(block *pem.Block) (*ecdsa.PrivateKey, error) {
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("expected ECDSA private key")
	}
	return ecKey, nil
}

func loadOrCreateRootCA(paths PKIPaths, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if fileExists(paths.CAPEM) && fileExists(paths.CAKeyPEM) {
		caCert, caKey, caDER, err := loadExistingRootCA(paths.CAPEM, paths.CAKeyPEM, now)
		if err == nil {
			if !fileExists(paths.CADER) {
				_ = WriteBytesAtomic(paths.CADER, caDER, 0o644)
			}
			return caCert, caKey, caDER, nil
		}
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	ski, err := subjectKeyID(&caKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Monis Self-Hosted Root CA",
			Organization: []string{"Monis Self-Hosted"},
		},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := WriteBytesAtomic(paths.CAKeyPEM, caKeyPEM, 0o600); err != nil {
		return nil, nil, nil, err
	}
	if err := WriteBytesAtomic(paths.CADER, caDER, 0o644); err != nil {
		return nil, nil, nil, err
	}
	if err := WriteBytesAtomic(paths.CAPEM, caPEM, 0o644); err != nil {
		return nil, nil, nil, err
	}
	return caCert, caKey, caDER, nil
}

func issueServerLeafCert(
	paths PKIPaths,
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	normalizedHost string,
	now time.Time,
) error {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	ski, err := subjectKeyID(&leafKey.PublicKey)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: normalizedHost,
		},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().Add(LeafCertValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        caCert.SubjectKeyId,
	}
	if addr, parseErr := netip.ParseAddr(normalizedHost); parseErr == nil {
		unmapped := addr.Unmap()
		tmpl.IPAddresses = []net.IP{net.IP(unmapped.AsSlice())}
	} else {
		tmpl.DNSNames = []string{normalizedHost}
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return err
	}

	var chainPEM []byte
	chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})...)
	chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})...)
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})

	if err := WriteBytesAtomic(paths.KeyPEM, leafKeyPEM, 0o600); err != nil {
		return err
	}
	return WriteBytesAtomic(paths.CertPEM, chainPEM, 0o644)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	s, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if s.Sign() <= 0 {
		s = big.NewInt(1)
	}
	return s, nil
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
