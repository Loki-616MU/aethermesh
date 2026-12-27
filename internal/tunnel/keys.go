package tunnel

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// GenerateKey returns a new Curve25519 key pair in WireGuard's base64 form.
func GenerateKey() (private, public string, err error) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", "", fmt.Errorf("tunnel: generate key: %w", err)
	}
	return k.String(), k.PublicKey().String(), nil
}

// PublicKey derives the public key belonging to a base64 private key.
func PublicKey(private string) (string, error) {
	k, err := parseKey(private)
	if err != nil {
		return "", fmt.Errorf("tunnel: private key: %w", err)
	}
	return k.PublicKey().String(), nil
}

// LoadOrCreateKey reads the private key at path, creating one readable only by
// its owner if the file does not exist. A present but unreadable or corrupt
// file is an error: replacing it would silently change the site's identity.
func LoadOrCreateKey(path string) (private string, err error) {
	b, err := os.ReadFile(path)
	if err == nil {
		private = strings.TrimSpace(string(b))
		if _, err := parseKey(private); err != nil {
			return "", fmt.Errorf("tunnel: key file %s: %w", path, err)
		}
		return private, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("tunnel: read key: %w", err)
	}
	private, _, err = GenerateKey()
	if err != nil {
		return "", err
	}
	if err := writeKey(path, private); err != nil {
		return "", fmt.Errorf("tunnel: write key: %w", err)
	}
	return private, nil
}

func writeKey(path, private string) (err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// CreateTemp opens the file 0600; restrictFile adds the Windows equivalent.
	f, err := os.CreateTemp(filepath.Dir(path), ".key-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err = restrictFile(f.Name()); err != nil {
		return err
	}
	if _, err = f.WriteString(private + "\n"); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func parseKey(s string) (wgtypes.Key, error) {
	k, err := wgtypes.ParseKey(strings.TrimSpace(s))
	if err != nil {
		return k, errors.New("not a 32-byte base64 WireGuard key") // never echo key material
	}
	if k == (wgtypes.Key{}) {
		return k, errors.New("key is all zero")
	}
	return k, nil
}
