package config_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/monislabs/coordinator/internal/config"
	"github.com/monislabs/coordinator/internal/protocol"
)

func TestSelfSignedPKIGenerationAppleLeafLimitAndAutoRenewal(t *testing.T) {
	now := time.Now().UTC()

	// 1. Bare IPv4 host -> IP SAN + 800-day leaf + 10-year Root CA.
	dirIP := t.TempDir()
	paths, pinnedB64, renewed, err := config.EnsureSelfSignedPKI(dirIP, "203.0.114.10", now)
	if err != nil {
		t.Fatalf("EnsureSelfSignedPKI(IP) failed: %v", err)
	}
	if !renewed || pinnedB64 == "" {
		t.Fatal("expected initial PKI generation with non-empty pinned_ca_der")
	}
	if len(pinnedB64) >= 2048 {
		t.Fatalf("pinned_ca_der base64 length %d exceeds StrictProfileJSON 2048-char limit", len(pinnedB64))
	}

	keyInfo, err := os.Stat(paths.KeyPEM)
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected tls-key.pem mode 0600, got %v", keyInfo)
	}
	caKeyInfo, err := os.Stat(paths.CAKeyPEM)
	if err != nil || caKeyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected ca-key.pem mode 0600, got %v", caKeyInfo)
	}

	pair, err := tls.LoadX509KeyPair(paths.CertPEM, paths.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if lifetime > config.MaxAppleTLSLeafLifetime {
		t.Fatalf("leaf lifetime %v exceeds Apple 825-day maximum", lifetime)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "203.0.114.10" {
		t.Fatalf("expected IP SAN 203.0.114.10, got %v", leaf.IPAddresses)
	}

	// Re-running EnsureSelfSignedPKI preserves the exact same Root CA and valid leaf.
	_, pinnedB64Second, renewedSecond, err := config.EnsureSelfSignedPKI(dirIP, "203.0.114.10", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if pinnedB64Second != pinnedB64 || renewedSecond {
		t.Fatalf("expected Root CA and valid leaf to be reused (renewed=%v)", renewedSecond)
	}

	// Fast-forward clock to 780 days (< 30 days remaining on 800-day leaf) -> MaybeAutoRenewLeafCert renews leaf under SAME Root CA!
	futureNow := now.Add(780 * 24 * time.Hour)
	autoRenewed, err := config.MaybeAutoRenewLeafCert(paths.CertPEM, paths.KeyPEM, "203.0.114.10", futureNow)
	if err != nil || !autoRenewed {
		t.Fatalf("expected MaybeAutoRenewLeafCert to renew expiring leaf, renewed=%v err=%v", autoRenewed, err)
	}
	if err := config.ValidateTLSFilesForHost(paths.CertPEM, paths.KeyPEM, "203.0.114.10", pinnedB64, futureNow); err != nil {
		t.Fatalf("renewed leaf failed validation against original pinned CA: %v", err)
	}

	// 2. DNS domain host -> DNS SAN.
	dirDNS := t.TempDir()
	dnsPaths, dnsPinned, _, err := config.EnsureSelfSignedPKI(dirDNS, "coord.example.com", now)
	if err != nil {
		t.Fatalf("EnsureSelfSignedPKI(DNS) failed: %v", err)
	}
	if err := config.ValidateTLSFilesForHost(dnsPaths.CertPEM, dnsPaths.KeyPEM, "coord.example.com", dnsPinned, now); err != nil {
		t.Fatalf("DNS leaf validation failed: %v", err)
	}

	// 3. Leaf cert > 825 days must be rejected when pinned_ca_der is present.
	badDir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	longLeafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "203.0.114.10"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(900 * 24 * time.Hour), // > 825 days!
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("203.0.114.10")},
	}
	longLeafDER, _ := x509.CreateCertificate(rand.Reader, longLeafTmpl, caCert, &leafKey.PublicKey, caKey)
	longKeyDER, _ := x509.MarshalECPrivateKey(leafKey)
	badCertPath := filepath.Join(badDir, "cert.pem")
	badKeyPath := filepath.Join(badDir, "key.pem")
	_ = os.WriteFile(badCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: longLeafDER}), 0o644)
	_ = os.WriteFile(badKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: longKeyDER}), 0o600)

	if err := config.ValidateTLSFilesForHost(badCertPath, badKeyPath, "203.0.114.10", base64.StdEncoding.EncodeToString(caDER), now); err == nil {
		t.Fatal("expected >825-day leaf certificate to be rejected for Apple SecTrust compatibility")
	}
}

func TestAtomicConfigPersistenceAndLockPreservation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	cfg.Deployment = &config.DeploymentConfig{
		DeploymentID:      "monis-selfhost",
		Kind:              protocol.DeploymentKindSelfHosted,
		DisplayName:       "Monis Self-Hosted",
		CoordinatorURL:    "wss://203.0.114.10:8443/v1/ws",
		AllowedRelayHosts: []string{},
	}
	if err := config.WriteConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := config.VerifyConfigPersistenceAccess(cfgPath); err != nil {
		t.Fatal(err)
	}
	firstLock, err := os.Stat(cfgPath + ".lock")
	if err != nil {
		t.Fatalf("expected persistent lock file: %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Errorf("GenerateKey: %v", err)
				return
			}
			role := protocol.ClientRole
			if idx == 0 {
				role = protocol.HostRole
			}
			if _, err := config.UpdateConfigFileAtomic(cfgPath, func(c *config.Config) error {
				_, addErr := c.AddAllowedDevice(pub, role)
				return addErr
			}); err != nil {
				t.Errorf("UpdateConfigFileAtomic(%d): %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	loaded, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Devices) != workers {
		t.Fatalf("expected %d devices after concurrent atomic updates, got %d", workers, len(loaded.Devices))
	}
	secondLock, err := os.Stat(cfgPath + ".lock")
	if err != nil || !os.SameFile(firstLock, secondLock) {
		t.Fatal("expected advisory lock inode to remain stable across concurrent updates")
	}
}

func TestDetectPublicIPv4Fallback(t *testing.T) {
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()

	privSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("10.0.0.5\n"))
	}))
	defer privSrv.Close()

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.114.25\n"))
	}))
	defer goodSrv.Close()

	ip, err := config.DetectPublicIPv4(context.Background(), []string{badSrv.URL, privSrv.URL, goodSrv.URL})
	if err != nil || ip != "203.0.114.25" {
		t.Fatalf("expected fallback public IP 203.0.114.25, got ip=%q err=%v", ip, err)
	}
}
