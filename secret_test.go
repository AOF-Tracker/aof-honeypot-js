package sensor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallationSecret(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	first, err := installationSecret()
	if err != nil || len(first) != 64 {
		t.Fatal("secret initialization failed", err)
	}
	again, err := installationSecret()
	if err != nil || first != again {
		t.Fatal("secret did not survive restart")
	}
	config, _ := os.UserConfigDir()
	file := filepath.Join(config, "aof-embed", "sensor.key")
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := installationSecret(); err == nil {
		t.Fatal("accepted public key file")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installationSecret(); err == nil {
		t.Fatal("silently replaced damaged secret")
	}
}
