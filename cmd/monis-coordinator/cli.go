package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/monislabs/coordinator/internal/auth"
	"github.com/monislabs/coordinator/internal/config"
	"github.com/monislabs/coordinator/internal/protocol"
	"github.com/monislabs/coordinator/internal/server"
	"github.com/monislabs/coordinator/internal/stun"
)

var (
	version = "1.0.0"
	commit  = "dev"
)

// ipDetectFunc is overridable in unit tests so quickstart never requires live internet in CI.
var ipDetectFunc = config.DetectPublicIPv4

func runCLI(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	sub := args[0]
	rest := args[1:]
	if strings.HasPrefix(sub, "-") {
		if sub == "-h" || sub == "--help" {
			printUsage(stdout)
			return 0
		}
		if sub == "-v" || sub == "--version" {
			fmt.Fprintf(stdout, "monis-coordinator %s (%s, %s)\n", version, commit, runtime.Version())
			return 0
		}
		rest = args
		sub = "serve"
	}

	var err error
	switch sub {
	case "help":
		printUsage(stdout)
		return 0
	case "version":
		fmt.Fprintf(stdout, "monis-coordinator %s (%s, %s)\n", version, commit, runtime.Version())
		return 0
	case "serve":
		err = runServe(rest, stdout, stderr, getenv)
	case "quickstart":
		err = runQuickstart(rest, stdout, stderr, getenv)
	case "invite":
		err = runInvite(rest, stdout, stderr, getenv)
	case "allowlist":
		err = runAllowlist(rest, stdout, stderr, getenv)
	case "validate":
		err = runValidate(rest, stdout, stderr, getenv)
	case "export-profile":
		err = runExportProfile(rest, stdout, stderr, getenv)
	case "healthcheck":
		err = runHealthcheck(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `monis-coordinator — Zero-media-relay P2P signaling & STUN coordinator for Monis

Usage:
  monis-coordinator <command> [flags]

Commands:
  quickstart      Initialize TLS PKI + config.json and print ready-to-paste connection codes
  serve           Run the TLS 1.2/1.3 WebSocket coordinator and UDP RFC 5389 STUN responder
  invite          Mint, list, or revoke single-use device enrollment invitations
  allowlist       List, add, or remove hybrid ML-DSA-65 + Ed25519 devices in the closed allowlist
  validate        Validate configuration, persistence lock, and TLS certificate chain
  export-profile  Export the public ConnectionServiceProfile JSON (no secrets)
  healthcheck     Probe /healthz (used by container healthchecks)
  version         Print version and Go runtime information

Run "monis-coordinator <command> --help" for command-specific flags.
`)
}

func envOrDefault(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOrDefault(getenv func(string) string, key string, fallback int) int {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return fallback
}

func resolvePaths(stateDir, explicitConfig, explicitCert, explicitKey string) (cfgPath, certPath, keyPath string) {
	cleanState := strings.TrimSpace(stateDir)
	if cleanState == "" {
		cleanState = config.DefaultStateDir
	}
	cfgPath = strings.TrimSpace(explicitConfig)
	if cfgPath == "" {
		cfgPath = filepath.Join(cleanState, "config.json")
	}
	pki := config.DefaultPKIPaths(cleanState)
	certPath = strings.TrimSpace(explicitCert)
	if certPath == "" {
		certPath = pki.CertPEM
	}
	keyPath = strings.TrimSpace(explicitKey)
	if keyPath == "" {
		keyPath = pki.KeyPEM
	}
	return cfgPath, certPath, keyPath
}

type quickstartOutput struct {
	CoordinatorURL         string `json:"coordinator_url"`
	STUNEndpoint           string `json:"stun_endpoint"`
	DeploymentID           string `json:"deployment_id"`
	DisplayName            string `json:"display_name"`
	ProfileDigest          string `json:"profile_digest"`
	PinnedTLS              bool   `json:"pinned_tls"`
	ConfigPath             string `json:"config_path"`
	ExpiresAt              uint64 `json:"expires_at"`
	MacConnectionCode      string `json:"mac_connection_code"`
	ClientConnectionCode   string `json:"client_connection_code"`
	PreservedEnrolledCount int    `json:"preserved_enrolled_devices"`
}

func runQuickstart(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("quickstart", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory (mode 0700)")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "explicit config.json path (defaults to <state-dir>/config.json)")
	hostFlag := fs.String("host", envOrDefault(getenv, "MONIS_HOST", ""), "public IPv4, IPv6, or DNS domain (auto-detected if omitted)")
	portFlag := fs.Int("port", envIntOrDefault(getenv, "MONIS_PORT", config.DefaultWSSPort), "public TCP port for WSS signaling")
	stunPortFlag := fs.Int("stun-port", envIntOrDefault(getenv, "MONIS_STUN_PORT", config.DefaultSTUNPort), "public UDP port for RFC 5389 STUN")
	deploymentID := fs.String("deployment-id", envOrDefault(getenv, "MONIS_DEPLOYMENT_ID", config.DefaultDeploymentID), "deployment_id (3..64 chars)")
	audience := fs.String("audience", envOrDefault(getenv, "MONIS_AUDIENCE", config.DefaultAudience), "challenge-response audience")
	displayName := fs.String("display-name", envOrDefault(getenv, "MONIS_DISPLAY_NAME", config.DefaultDisplayName), "server display name shown in Monis apps")
	tlsCert := fs.String("tls-cert", envOrDefault(getenv, "MONIS_TLS_CERT", ""), "optional custom TLS certificate PEM (e.g. Let's Encrypt fullchain.pem)")
	tlsKey := fs.String("tls-key", envOrDefault(getenv, "MONIS_TLS_KEY", ""), "optional custom TLS private key PEM")
	pinnedCA := fs.String("pinned-ca", envOrDefault(getenv, "MONIS_PINNED_CA", ""), "optional custom CA certificate PEM/DER to pin when using --tls-cert/--tls-key")
	ttl := fs.Duration("ttl", protocol.DefaultInvitationTTL, "lifetime of initial connection codes (<= 10m)")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *portFlag < 1 || *portFlag > 65535 {
		return errors.New("--port must be between 1 and 65535")
	}
	if *stunPortFlag < 0 || *stunPortFlag > 65535 {
		return errors.New("--stun-port must be between 0 and 65535")
	}
	if *stunPortFlag != 0 && *stunPortFlag == *portFlag {
		return errors.New("--stun-port must be distinct from --port")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("provide both --tls-cert and --tls-key when supplying a custom certificate")
	}
	if *ttl <= 0 || *ttl > protocol.MaxInvitationLifetime {
		return fmt.Errorf("--ttl must be > 0s and <= %s", protocol.MaxInvitationLifetime)
	}

	rawHost := strings.TrimSpace(*hostFlag)
	if rawHost == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		detected, err := ipDetectFunc(ctx, nil)
		cancel()
		if err != nil {
			return err
		}
		rawHost = detected
	}
	normalizedHost, err := protocol.ValidateSelfHostHostOrAddress(rawHost)
	if err != nil {
		return fmt.Errorf("invalid --host %q: %w", rawHost, err)
	}

	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return fmt.Errorf("cannot create state directory %s: %w", *stateDir, err)
	}

	now := time.Now().UTC()
	cfgPath, certPath, keyPath := resolvePaths(*stateDir, *configFlag, *tlsCert, *tlsKey)

	var pinnedCADER string
	if *tlsCert != "" {
		if strings.TrimSpace(*pinnedCA) != "" {
			pinnedCADER, err = config.LoadPinnedCAFromFile(*pinnedCA)
			if err != nil {
				return fmt.Errorf("invalid --pinned-ca: %w", err)
			}
		}
		if err := config.ValidateTLSFilesForHost(certPath, keyPath, normalizedHost, pinnedCADER, now); err != nil {
			return err
		}
	} else {
		var pki config.PKIPaths
		pki, pinnedCADER, _, err = config.EnsureSelfSignedPKI(*stateDir, normalizedHost, now)
		if err != nil {
			return err
		}
		certPath = pki.CertPEM
		keyPath = pki.KeyPEM
	}

	formattedHost := protocol.URLHost(normalizedHost)
	coordURL := fmt.Sprintf("wss://%s:%d/v1/ws", formattedHost, *portFlag)
	if *portFlag == 443 {
		coordURL = fmt.Sprintf("wss://%s/v1/ws", formattedHost)
	}

	var (
		macBundle      protocol.ServerInvitationBundle
		clientBundle   protocol.ServerInvitationBundle
		profileDigest  string
		preservedCount int
	)

	if err := config.WithConfigFileLock(cfgPath, func() error {
		cfg := config.DefaultConfig()
		if existing, loadErr := config.LoadConfigFile(cfgPath); loadErr == nil {
			cfg = existing
			preservedCount = len(existing.Devices)
		}
		cfg.Audience = strings.TrimSpace(*audience)
		var existingOrigins, existingRelays []string
		if cfg.Deployment != nil {
			existingOrigins = cfg.Deployment.AllowedOrigins
			existingRelays = cfg.Deployment.AllowedRelayHosts
		}
		if existingRelays == nil {
			existingRelays = []string{}
		}
		cfg.Deployment = &config.DeploymentConfig{
			DeploymentID:      strings.TrimSpace(*deploymentID),
			Kind:              protocol.DeploymentKindSelfHosted,
			DisplayName:       strings.TrimSpace(*displayName),
			CoordinatorURL:    coordURL,
			AllowedOrigins:    existingOrigins,
			AllowedRelayHosts: existingRelays,
			PinnedCADER:       pinnedCADER,
		}
		if err := cfg.PruneMismatchedEnrollmentInvitations(); err != nil {
			return err
		}
		cfg.PruneExpiredEnrollmentInvitations(now)

		var issueErr error
		macBundle, _, issueErr = cfg.IssueBundleInvitation(protocol.HostRole, *ttl, now)
		if issueErr != nil {
			return issueErr
		}
		clientBundle, _, issueErr = cfg.IssueBundleInvitation(protocol.ClientRole, *ttl, now)
		if issueErr != nil {
			return issueErr
		}
		profileDigest = macBundle.EnrollmentInvitation.ProfileDigest

		return config.WriteConfigAtomic(cfgPath, cfg)
	}); err != nil {
		return err
	}

	if err := config.VerifyConfigPersistenceAccess(cfgPath); err != nil {
		return err
	}
	loadedCfg, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		return err
	}
	listenCheck := fmt.Sprintf("0.0.0.0:%d", *portFlag)
	stunCheck := ""
	if *stunPortFlag > 0 {
		stunCheck = fmt.Sprintf("0.0.0.0:%d", *stunPortFlag)
	}
	if err := config.ValidateStartup(loadedCfg, listenCheck, stunCheck, certPath, keyPath, false, now); err != nil {
		return err
	}

	macLine, err := macBundle.MarshalSingleLine()
	if err != nil {
		return err
	}
	clientLine, err := clientBundle.MarshalSingleLine()
	if err != nil {
		return err
	}

	stunEndpoint := "disabled"
	if *stunPortFlag > 0 {
		stunEndpoint = fmt.Sprintf("%s:%d/udp", formattedHost, *stunPortFlag)
	}
	outData := quickstartOutput{
		CoordinatorURL:         macBundle.ServiceProfile.CoordinatorURL,
		STUNEndpoint:           stunEndpoint,
		DeploymentID:           macBundle.ServiceProfile.DeploymentID,
		DisplayName:            macBundle.ServiceProfile.DisplayName,
		ProfileDigest:          profileDigest,
		PinnedTLS:              pinnedCADER != "",
		ConfigPath:             cfgPath,
		ExpiresAt:              macBundle.EnrollmentInvitation.ExpiresAt,
		MacConnectionCode:      macLine,
		ClientConnectionCode:   clientLine,
		PreservedEnrolledCount: preservedCount,
	}

	if *jsonOut {
		enc, err := json.MarshalIndent(outData, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(enc))
		return nil
	}

	tlsDesc := "Public CA TLS (--tls-cert)"
	if outData.PinnedTLS {
		tlsDesc = "Auto-generated P-256 Root CA + 800-day Server Leaf (pinned in connection code)"
	}
	expTime := time.Unix(int64(outData.ExpiresAt), 0).UTC().Format("2006-01-02 15:04:05 UTC")

	fmt.Fprintf(stdout, "================================================================================\n")
	fmt.Fprintf(stdout, "  Monis Self-Hosted Coordinator Ready\n")
	fmt.Fprintf(stdout, "================================================================================\n")
	fmt.Fprintf(stdout, "  Coordinator WSS : %s\n", outData.CoordinatorURL)
	fmt.Fprintf(stdout, "  STUN Binding    : %s\n", outData.STUNEndpoint)
	fmt.Fprintf(stdout, "  Deployment ID   : %s\n", outData.DeploymentID)
	fmt.Fprintf(stdout, "  Profile Digest  : %s\n", outData.ProfileDigest)
	fmt.Fprintf(stdout, "  TLS Mode        : %s\n", tlsDesc)
	fmt.Fprintf(stdout, "  State Config    : %s (enrolled devices: %d)\n", outData.ConfigPath, outData.PreservedEnrolledCount)
	fmt.Fprintf(stdout, "  Code Expiry     : %s\n", expTime)
	fmt.Fprintf(stdout, "--------------------------------------------------------------------------------\n\n")
	fmt.Fprintf(stdout, "[Mac Connection Code] (Paste in Monis on Mac -> Settings -> Connection Service -> Self-Hosted):\n")
	fmt.Fprintf(stdout, "%s\n\n", outData.MacConnectionCode)
	fmt.Fprintf(stdout, "[iPhone / iPad Connection Code] (Optional — scanning your Mac's Nebula Code also enrolls automatically):\n")
	fmt.Fprintf(stdout, "%s\n\n", outData.ClientConnectionCode)
	fmt.Fprintf(stdout, "--------------------------------------------------------------------------------\n")
	fmt.Fprintf(stdout, "  Firewall Ports  : Allow %d/tcp (WSS) and %d/udp (STUN) inbound\n", *portFlag, *stunPortFlag)
	fmt.Fprintf(stdout, "  Mint New Codes  : monis-coordinator invite --state-dir %s --role host\n", *stateDir)
	fmt.Fprintf(stdout, "================================================================================\n")
	return nil
}

type reloadableCertStore struct {
	mu           sync.Mutex
	certPath     string
	keyPath      string
	expectedHost string
	lastCheck    time.Time
	certModTime  time.Time
	keyModTime   time.Time
	pair         *tls.Certificate
}

func newReloadableCertStore(certPath, keyPath, expectedHost string) (*reloadableCertStore, error) {
	store := &reloadableCertStore{
		certPath:     certPath,
		keyPath:      keyPath,
		expectedHost: expectedHost,
	}
	if _, err := store.getCertificate(nil); err != nil {
		return nil, err
	}
	return store, nil
}

func (r *reloadableCertStore) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if r.pair != nil && now.Sub(r.lastCheck) < 30*time.Second {
		return r.pair, nil
	}
	r.lastCheck = now

	if r.expectedHost != "" {
		_, _ = config.MaybeAutoRenewLeafCert(r.certPath, r.keyPath, r.expectedHost, now)
	}
	cInfo, err1 := os.Stat(r.certPath)
	kInfo, err2 := os.Stat(r.keyPath)
	if err1 == nil && err2 == nil && r.pair != nil &&
		cInfo.ModTime().Equal(r.certModTime) && kInfo.ModTime().Equal(r.keyModTime) {
		return r.pair, nil
	}
	loaded, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		if r.pair != nil {
			return r.pair, nil
		}
		return nil, err
	}
	r.pair = &loaded
	if err1 == nil {
		r.certModTime = cInfo.ModTime()
	}
	if err2 == nil {
		r.keyModTime = kInfo.ModTime()
	}
	return r.pair, nil
}

func runServe(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	defaultListen := fmt.Sprintf("0.0.0.0:%d", envIntOrDefault(getenv, "MONIS_PORT", config.DefaultWSSPort))
	defaultSTUN := fmt.Sprintf("0.0.0.0:%d", envIntOrDefault(getenv, "MONIS_STUN_PORT", config.DefaultSTUNPort))

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path (defaults to <state-dir>/config.json)")
	listenAddr := fs.String("listen", envOrDefault(getenv, "MONIS_LISTEN", defaultListen), "TCP bind address for WSS coordinator")
	stunAddr := fs.String("stun-listen", envOrDefault(getenv, "MONIS_STUN_LISTEN", defaultSTUN), "UDP bind address for RFC 5389 STUN (empty to disable)")
	disableSTUN := fs.Bool("disable-stun", false, "disable the built-in UDP RFC 5389 STUN responder")
	tlsCert := fs.String("tls-cert", envOrDefault(getenv, "MONIS_TLS_CERT", ""), "TLS certificate PEM (defaults to <state-dir>/tls-cert.pem)")
	tlsKey := fs.String("tls-key", envOrDefault(getenv, "MONIS_TLS_KEY", ""), "TLS private key PEM (defaults to <state-dir>/tls-key.pem)")
	pingInterval := fs.Duration("ping-interval", 20*time.Second, "WebSocket ping interval")
	insecureLoopback := fs.Bool("insecure-loopback", false, "test-only: allow plaintext WS on 127.0.0.1 / ::1")

	if err := fs.Parse(args); err != nil {
		return err
	}

	effectiveSTUN := strings.TrimSpace(*stunAddr)
	if *disableSTUN {
		effectiveSTUN = ""
	}
	if *insecureLoopback {
		if *pingInterval < 100*time.Millisecond || *pingInterval > 60*time.Second {
			return errors.New("--ping-interval must be between 100ms and 60s")
		}
	} else {
		if *pingInterval < 5*time.Second || *pingInterval > 60*time.Second {
			return errors.New("--ping-interval must be between 5s and 60s")
		}
	}

	cfgPath, certPath, keyPath := resolvePaths(*stateDir, *configFlag, *tlsCert, *tlsKey)
	cfg, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		return fmt.Errorf("cannot load config %s: %w (run 'monis-coordinator quickstart' to initialize)", cfgPath, err)
	}

	expectedHost := ""
	if cfg.Deployment != nil {
		if parsed, parseErr := protocol.ValidateCoordinatorEndpointURL(cfg.Deployment.CoordinatorURL); parseErr == nil {
			expectedHost = parsed.NormalizedHost
		}
	}

	now := time.Now()
	if !*insecureLoopback && expectedHost != "" {
		if renewed, renewErr := config.MaybeAutoRenewLeafCert(certPath, keyPath, expectedHost, now); renewErr == nil && renewed {
			log.Printf("auto-renewed TLS leaf certificate at %s for %s", certPath, expectedHost)
		}
	}

	if err := config.ValidateStartup(cfg, *listenAddr, effectiveSTUN, certPath, keyPath, *insecureLoopback, now); err != nil {
		return err
	}

	srv, err := server.New(cfg, server.Options{
		AllowInsecureLoopback: *insecureLoopback,
		PingInterval:          *pingInterval,
		ConfigPath:            cfgPath,
	})
	if err != nil {
		return err
	}

	var tlsCfg *tls.Config
	if !*insecureLoopback {
		certStore, certErr := newReloadableCertStore(certPath, keyPath, expectedHost)
		if certErr != nil {
			return certErr
		}
		tlsCfg = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: certStore.getCertificate,
		}
	}

	httpServer := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 * 1024,
		TLSConfig:         tlsCfg,
	}

	listener, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return err
	}
	var stunSrv *stun.Responder
	if effectiveSTUN != "" {
		stunSrv, err = stun.Listen(effectiveSTUN)
		if err != nil {
			_ = listener.Close()
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go srv.Run(ctx)
	if stunSrv != nil {
		go stunSrv.Serve(ctx)
	}

	done := make(chan error, 1)
	go func() {
		if !*insecureLoopback {
			done <- httpServer.ServeTLS(listener, "", "")
		} else {
			done <- httpServer.Serve(listener)
		}
	}()

	stunBound := "disabled"
	if stunSrv != nil {
		stunBound = stunSrv.Addr().String()
	}
	log.Printf("monis-coordinator %s listening on %s (stun=%s, allowed_devices=%d)", version, listener.Addr(), stunBound, len(cfg.Devices))
	if len(cfg.Devices) == 0 && !cfg.HasActiveEnrollmentInvitation(now) {
		log.Printf("notice: allowlist is empty and no active invitations exist; run 'monis-coordinator invite --role host' to enroll a Mac")
	}
	_ = stdout

	select {
	case serveErr := <-done:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("listener stopped: %v", serveErr)
		}
	case <-ctx.Done():
	}

	if stunSrv != nil {
		_ = stunSrv.Close()
		stunStats, _ := json.Marshal(stunSrv.Snapshot())
		log.Printf("aggregate STUN counters: %s", stunStats)
	}
	srv.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	stats, _ := json.Marshal(srv.Snapshot())
	log.Printf("aggregate coordinator counters: %s", stats)
	return nil
}

func runInvite(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "create":
			return runInviteCreate(args[1:], stdout, stderr, getenv)
		case "list":
			return runInviteList(args[1:], stdout, stderr, getenv)
		case "revoke":
			return runInviteRevoke(args[1:], stdout, stderr, getenv)
		case "help":
			fmt.Fprintln(stdout, "Usage: monis-coordinator invite [create|list|revoke] [flags]")
			return nil
		default:
			return fmt.Errorf("unknown invite subcommand %q (expected create, list, or revoke)", args[0])
		}
	}
	return runInviteCreate(args, stdout, stderr, getenv)
}

func runInviteCreate(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	roleRaw := fs.String("role", "host", "intended device role: host (Mac) or client (iPhone/iPad)")
	ttl := fs.Duration("ttl", protocol.DefaultInvitationTTL, "invitation lifetime (<= 10m)")
	bundle := fs.Bool("bundle", true, "emit compound server invitation bundle (service_profile + enrollment_invitation)")
	rawEnrollment := fs.Bool("raw-enrollment", false, "emit only the 7-key ServiceEnrollmentInvitation JSON object")
	outPath := fs.String("out", "", "optional 0600 file path to write invitation JSON (defaults to stdout)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	role, err := auth.ParseRole(*roleRaw)
	if err != nil {
		return err
	}
	if *ttl <= 0 || *ttl > protocol.MaxInvitationLifetime {
		return fmt.Errorf("--ttl must be > 0s and <= %s", protocol.MaxInvitationLifetime)
	}
	emitRaw := *rawEnrollment || !*bundle

	cfgPath, _, _ := resolvePaths(*stateDir, *configFlag, "", "")
	cleanOut := strings.TrimSpace(*outPath)
	if cleanOut != "" && filepath.Clean(cleanOut) == filepath.Clean(cfgPath) {
		return errors.New("--out must not overwrite config.json")
	}

	var (
		singleLine string
		record     auth.EnrollmentInvitationRecord
	)
	wroteFile := false
	_, err = config.UpdateConfigFileAtomic(cfgPath, func(cfg *config.Config) error {
		now := time.Now().UTC()
		if emitRaw {
			wire, rec, issueErr := cfg.IssueEnrollmentInvitation(role, *ttl, now)
			if issueErr != nil {
				return issueErr
			}
			encoded, mErr := json.Marshal(wire)
			if mErr != nil {
				return mErr
			}
			singleLine = string(encoded)
			record = rec
		} else {
			bnd, rec, issueErr := cfg.IssueBundleInvitation(role, *ttl, now)
			if issueErr != nil {
				return issueErr
			}
			line, mErr := bnd.MarshalSingleLine()
			if mErr != nil {
				return mErr
			}
			singleLine = line
			record = rec
		}
		if cleanOut != "" {
			if wErr := config.WriteBytesAtomic(cleanOut, []byte(singleLine+"\n"), 0o600); wErr != nil {
				return wErr
			}
			wroteFile = true
		}
		return nil
	})
	if err != nil {
		if wroteFile {
			_ = os.Remove(cleanOut)
		}
		return err
	}

	if cleanOut != "" {
		fmt.Fprintf(stdout, "issued invitation_id=%s role=%s deployment_id=%s profile_digest=%s expires_at=%d out=%s\n",
			record.IDHex(), auth.FormatRole(record.IntendedRole), record.DeploymentID, record.ProfileDigest, record.ExpiresAt, cleanOut)
		return nil
	}
	fmt.Fprintf(stderr, "issued %s invitation %s (expires %s)\n",
		auth.FormatRole(record.IntendedRole),
		record.IDHex(),
		time.Unix(int64(record.ExpiresAt), 0).UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintln(stdout, singleLine)
	return nil
}

func runInviteList(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("invite list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	jsonOut := fs.Bool("json", false, "output JSON array")

	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgPath, _, _ := resolvePaths(*stateDir, *configFlag, "", "")
	cfg, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		return err
	}
	nowUnix := uint64(time.Now().Unix())
	type item struct {
		InvitationID       string `json:"invitation_id"`
		DeploymentID       string `json:"deployment_id"`
		ProfileDigest      string `json:"profile_digest"`
		CanonicalOrigin    string `json:"canonical_origin"`
		Role               uint64 `json:"role"`
		RoleName           string `json:"role_name"`
		ExpiresAt          uint64 `json:"expires_at"`
		Status             string `json:"status"`
		ConsumedAt         uint64 `json:"consumed_at,omitempty"`
		ConsumedByDeviceID string `json:"consumed_by_device_id,omitempty"`
	}
	items := make([]item, 0, len(cfg.EnrollmentInvitations))
	for _, inv := range cfg.EnrollmentInvitations {
		status := "active"
		if inv.ConsumedAt > 0 {
			status = "consumed"
		} else if inv.ExpiresAt <= nowUnix {
			status = "expired"
		}
		items = append(items, item{
			InvitationID:       inv.IDHex(),
			DeploymentID:       inv.DeploymentID,
			ProfileDigest:      inv.ProfileDigest,
			CanonicalOrigin:    inv.CanonicalOrigin,
			Role:               inv.IntendedRole,
			RoleName:           auth.FormatRole(inv.IntendedRole),
			ExpiresAt:          inv.ExpiresAt,
			Status:             status,
			ConsumedAt:         inv.ConsumedAt,
			ConsumedByDeviceID: inv.ConsumedByDeviceID,
		})
	}
	if *jsonOut {
		b, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(b))
		return nil
	}
	fmt.Fprintf(stdout, "enrollment_invitations=%d\n", len(items))
	for _, it := range items {
		fmt.Fprintf(stdout, "%s  role=%s (%d)  status=%s  expires_at=%d  consumed_by=%s\n",
			it.InvitationID, it.RoleName, it.Role, it.Status, it.ExpiresAt, it.ConsumedByDeviceID)
	}
	return nil
}

func runInviteRevoke(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("invite revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	invitationID := fs.String("invitation-id", "", "16-byte invitation_id (32-char hex or base64)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*invitationID) == "" {
		return errors.New("--invitation-id is required")
	}
	cfgPath, _, _ := resolvePaths(*stateDir, *configFlag, "", "")
	var removed auth.EnrollmentInvitationRecord
	_, err := config.UpdateConfigFileAtomic(cfgPath, func(cfg *config.Config) error {
		var revErr error
		removed, revErr = cfg.RevokeEnrollmentInvitation(*invitationID)
		return revErr
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked invitation_id=%s role=%s\n", removed.IDHex(), auth.FormatRole(removed.IntendedRole))
	return nil
}

func runAllowlist(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	switch sub {
	case "list":
		return runAllowlistList(rest, stdout, stderr, getenv)
	case "add":
		return runAllowlistAdd(rest, stdout, stderr, getenv)
	case "remove", "rm":
		return runAllowlistRemove(rest, stdout, stderr, getenv)
	case "help":
		fmt.Fprintln(stdout, "Usage: monis-coordinator allowlist [list|add|remove] [flags]")
		return nil
	default:
		return fmt.Errorf("unknown allowlist subcommand %q (expected list, add, or remove)", sub)
	}
}

func runAllowlistList(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("allowlist list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	jsonOut := fs.Bool("json", false, "output JSON array")

	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgPath, _, _ := resolvePaths(*stateDir, *configFlag, "", "")
	cfg, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		return err
	}
	type item struct {
		DeviceID     string `json:"device_id"`
		Role         uint64 `json:"role"`
		RoleName     string `json:"role_name"`
		PublicKey    string `json:"public_key"`
		PQCPublicKey string `json:"pqc_public_key,omitempty"`
		PQC          string `json:"pqc"`
	}
	items := make([]item, 0, len(cfg.Devices))
	for _, d := range cfg.Devices {
		pqcStatus := "unpinned"
		pqcB64 := ""
		if len(d.PQCPublicKey) == protocol.MLDSA65PublicKeySize {
			pqcStatus = "ML-DSA-65"
			pqcB64 = base64.StdEncoding.EncodeToString(d.PQCPublicKey)
		}
		items = append(items, item{
			DeviceID:     d.ID(),
			Role:         d.Role,
			RoleName:     auth.FormatRole(d.Role),
			PublicKey:    base64.StdEncoding.EncodeToString(d.PublicKey),
			PQCPublicKey: pqcB64,
			PQC:          pqcStatus,
		})
	}
	if *jsonOut {
		b, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(b))
		return nil
	}
	fmt.Fprintf(stdout, "allowed_devices=%d\n", len(items))
	for _, it := range items {
		fmt.Fprintf(stdout, "%s  role=%s (%d)  pqc=%s  public_key=%s\n", it.DeviceID, it.RoleName, it.Role, it.PQC, it.PublicKey)
	}
	return nil
}

func runAllowlistAdd(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("allowlist add", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	pubKeyRaw := fs.String("public-key", "", "32-byte Ed25519 public key (standard base64 or 64-char hex)")
	pqcPubKeyRaw := fs.String("pqc-public-key", "", "optional 1952-byte ML-DSA-65 public key (standard base64 or hex)")
	roleRaw := fs.String("role", "", "device role: host (1) or client (2)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	pubKey, err := auth.ParsePublicKey(*pubKeyRaw)
	if err != nil {
		return err
	}
	pqcPubKey, err := auth.ParsePQCPublicKey(*pqcPubKeyRaw)
	if err != nil {
		return err
	}
	role, err := auth.ParseRole(*roleRaw)
	if err != nil {
		return err
	}
	cfgPath, _, _ := resolvePaths(*stateDir, *configFlag, "", "")
	var deviceID string
	cfg, err := config.UpdateConfigFileAtomic(cfgPath, func(c *config.Config) error {
		var addErr error
		deviceID, addErr = c.AddAllowedDeviceWithPQC(pubKey, pqcPubKey, role)
		return addErr
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "added device_id=%s role=%s total_devices=%d\n", deviceID, auth.FormatRole(role), len(cfg.Devices))
	return nil
}

func runAllowlistRemove(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("allowlist remove", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	deviceID := fs.String("device-id", "", "64-character hex device_id to remove")
	pubKeyRaw := fs.String("public-key", "", "or 32-byte public key (base64 or hex) to remove")

	if err := fs.Parse(args); err != nil {
		return err
	}
	selector := strings.TrimSpace(*deviceID)
	if selector == "" {
		selector = strings.TrimSpace(*pubKeyRaw)
	}
	if selector == "" {
		return errors.New("specify --device-id or --public-key")
	}
	cfgPath, _, _ := resolvePaths(*stateDir, *configFlag, "", "")
	var removed auth.Device
	cfg, err := config.UpdateConfigFileAtomic(cfgPath, func(c *config.Config) error {
		var remErr error
		removed, remErr = c.RemoveAllowedDevice(selector)
		return remErr
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "removed device_id=%s role=%s remaining_devices=%d\n", removed.ID(), auth.FormatRole(removed.Role), len(cfg.Devices))
	return nil
}

func runValidate(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	defaultListen := fmt.Sprintf("0.0.0.0:%d", envIntOrDefault(getenv, "MONIS_PORT", config.DefaultWSSPort))
	defaultSTUN := fmt.Sprintf("0.0.0.0:%d", envIntOrDefault(getenv, "MONIS_STUN_PORT", config.DefaultSTUNPort))

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	listenAddr := fs.String("listen", envOrDefault(getenv, "MONIS_LISTEN", defaultListen), "WSS TCP bind address")
	stunAddr := fs.String("stun-listen", envOrDefault(getenv, "MONIS_STUN_LISTEN", defaultSTUN), "STUN UDP bind address")
	tlsCert := fs.String("tls-cert", envOrDefault(getenv, "MONIS_TLS_CERT", ""), "TLS certificate PEM")
	tlsKey := fs.String("tls-key", envOrDefault(getenv, "MONIS_TLS_KEY", ""), "TLS private key PEM")

	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgPath, certPath, keyPath := resolvePaths(*stateDir, *configFlag, *tlsCert, *tlsKey)
	cfg, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		return err
	}
	if err := config.VerifyConfigPersistenceAccess(cfgPath); err != nil {
		return err
	}
	if err := config.ValidateStartup(cfg, *listenAddr, *stunAddr, certPath, keyPath, false, time.Now()); err != nil {
		return err
	}
	profile, _, err := cfg.ExportPublicProfile()
	if err != nil {
		return err
	}
	digest, err := profile.ProfileDigest()
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "configuration and TLS valid (deployment_id=%s, profile_digest=%s, allowed_devices=%d)\n",
		profile.DeploymentID, digest, len(cfg.Devices))
	return nil
}

func runExportProfile(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("export-profile", flag.ContinueOnError)
	fs.SetOutput(stderr)

	stateDir := fs.String("state-dir", envOrDefault(getenv, "MONIS_STATE_DIR", config.DefaultStateDir), "persistent state directory")
	configFlag := fs.String("config", envOrDefault(getenv, "MONIS_CONFIG", ""), "config.json path")
	outPath := fs.String("out", "", "optional output file path (defaults to stdout)")
	compact := fs.Bool("compact", false, "output compact single-line JSON")
	printDigest := fs.Bool("print-digest", false, "print profile SHA-256 digest to stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	cfgPath, _, _ := resolvePaths(*stateDir, *configFlag, "", "")
	cfg, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		return err
	}
	profile, encoded, err := cfg.ExportPublicProfile()
	if err != nil {
		return err
	}
	if *compact {
		raw, mErr := json.Marshal(profile)
		if mErr != nil {
			return mErr
		}
		encoded = append(raw, '\n')
	}
	digest, err := profile.ProfileDigest()
	if err != nil {
		return err
	}
	if *printDigest {
		fmt.Fprintf(stderr, "profile_digest=%s\n", digest)
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := config.WriteBytesAtomic(*outPath, encoded, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "exported public profile to %s (deployment_id=%s, profile_digest=%s)\n", *outPath, profile.DeploymentID, digest)
		return nil
	}
	_, err = stdout.Write(encoded)
	return err
}

func runHealthcheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)

	targetURL := fs.String("url", "https://127.0.0.1:8443/healthz", "healthz endpoint URL")
	insecureTLS := fs.Bool("insecure-tls", true, "skip X.509 hostname check for local loopback health probe")
	timeout := fs.Duration("timeout", 3*time.Second, "probe timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: *insecureTLS,
			},
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Get(*targetURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Status != "ok" {
		return fmt.Errorf("unexpected healthz response: %s", strings.TrimSpace(string(body)))
	}
	fmt.Fprintln(stdout, "ok")
	return nil
}
