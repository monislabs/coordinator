package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/monislabs/coordinator/internal/auth"
)

func openRegularReadOnly(path string) (*os.File, error) {
	f, err := os.Open(strings.TrimSpace(path))
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("expected regular file: %s", path)
	}
	return f, nil
}

// WithConfigFileLock serializes cross-process and concurrent updates to configPath
// using an exclusive POSIX advisory file lock (<configPath>.lock).
func WithConfigFileLock(configPath string, fn func() error) error {
	cleaned := strings.TrimSpace(configPath)
	if cleaned == "" {
		return errors.New("empty config path")
	}
	lockPath := cleaned + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("cannot open config lock %s: %w", lockPath, err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("cannot acquire config lock %s: %w", lockPath, err)
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

// VerifyConfigPersistenceAccess verifies before startup that configPath resides in a
// writable directory where advisory locking (<configPath>.lock) and atomic rename can
// succeed. The .lock inode is intentionally preserved on disk across calls.
func VerifyConfigPersistenceAccess(configPath string) error {
	cleaned := strings.TrimSpace(configPath)
	if cleaned == "" {
		return errors.New("empty config path")
	}
	info, err := os.Stat(cleaned)
	if err != nil {
		return fmt.Errorf("config persistence precheck failed for %s: %w", cleaned, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("config persistence precheck requires regular file: %s", cleaned)
	}
	return WithConfigFileLock(cleaned, func() error {
		dir := filepath.Dir(cleaned)
		base := filepath.Base(cleaned)
		probe, err := os.CreateTemp(dir, "."+base+".probe-*")
		if err != nil {
			return fmt.Errorf("config directory %s is not writable for atomic updates: %w", dir, err)
		}
		probeName := probe.Name()
		_ = probe.Close()
		if err := os.Remove(probeName); err != nil {
			return fmt.Errorf("cannot remove config persistence probe %s: %w", probeName, err)
		}
		return nil
	})
}

// UpdateConfigFileAtomic acquires the advisory file lock, loads the latest config from
// disk, runs mutate, validates the resulting config, and atomically writes it back.
func UpdateConfigFileAtomic(configPath string, mutate func(*Config) error) (Config, error) {
	var updated Config
	err := WithConfigFileLock(configPath, func() error {
		cfg, err := LoadConfigFile(configPath)
		if err != nil {
			return err
		}
		if err := mutate(&cfg); err != nil {
			return err
		}
		if err := WriteConfigAtomic(configPath, cfg); err != nil {
			return err
		}
		updated = cfg
		return nil
	})
	return updated, err
}

// WriteConfigAtomic validates cfg, verifies strict JSON round-trip, and writes atomically
// via a 0600 temporary file in the target directory followed by fsync and rename.
func WriteConfigAtomic(path string, cfg Config) error {
	if cfg.Devices == nil {
		cfg.Devices = []auth.Device{}
	}
	if cfg.Deployment != nil && cfg.Deployment.AllowedRelayHosts == nil {
		cfg.Deployment.AllowedRelayHosts = []string{}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := roundTripValidateConfig(encoded); err != nil {
		return fmt.Errorf("internal round-trip validation failed: %w", err)
	}
	return WriteBytesAtomic(path, encoded, 0o600)
}

// WriteBytesAtomic writes data to path atomically via a temporary file in the same
// directory with perm permissions, fsyncing before rename.
func WriteBytesAtomic(path string, data []byte, perm os.FileMode) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("empty output path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		_ = tmp.Close()
		if !success {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	success = true
	return nil
}
