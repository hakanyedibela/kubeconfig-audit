//go:build !windows

package kubeconfig

import (
	"os"
	"testing"
)

func TestExposureFromModeBits(t *testing.T) {
	for mode, want := range map[os.FileMode]string{
		0o600: "",
		0o400: "",
		0o640: "mode is 0640; group or others can access it",
		0o604: "mode is 0604; group or others can access it",
		0o666: "mode is 0666; group or others can access it",
	} {
		got, err := exposure("unused", mode)
		if err != nil || got != want {
			t.Errorf("exposure(%04o) = %q, %v; want %q", mode, got, err, want)
		}
	}
}

func TestLoadRecordsExposureOfEveryFile(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"token", "client.key"} {
		writeFile(t, dir, name, "x")
		if err := os.Chmod(dir+"/"+name, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := writeFile(t, dir, "config", "users:\n- name: u\n  user:\n    tokenFile: token\n    client-key: client.key\n")
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	u := cfg.Users[0].User
	for name, got := range map[string]Exposure{"config": cfg.Exposure, "token": u.TokenFileExposure, "key": u.ClientKeyExposure} {
		if got.Who == "" || got.Err != nil {
			t.Errorf("%s: exposure = %+v, want a description", name, got)
		}
	}
}
