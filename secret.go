package sensor

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

// Keep site identities stable across restarts and API key rotations. The
// per-installation root stays local even when several sites share a reporter.
func installationSecret() (string, error) {
	config, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(config, "aof-embed")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("expected a private aof-embed directory")
	}
	path := filepath.Join(dir, "sensor.key")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		var raw [32]byte
		rand.Read(raw[:])
		value := hex.EncodeToString(raw[:])
		_, writeErr := file.WriteString(value)
		closeErr := file.Close()
		if writeErr != nil {
			return "", writeErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		return value, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err = os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 64 {
		return "", errors.New("expected a private 64-character sensor.key")
	}
	value, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if raw, err := hex.DecodeString(string(value)); err != nil || len(raw) != 32 {
		return "", errors.New("invalid sensor.key")
	}
	return string(value), nil
}
