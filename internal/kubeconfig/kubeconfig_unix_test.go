//go:build unix

package kubeconfig

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReferencedFIFODoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "ca.pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, dir, "config", "clusters:\n- name: k\n  cluster:\n    certificate-authority: ca.pem\n")

	done := make(chan *Config, 1)
	go func() {
		cfg, err := Load(p)
		if err != nil {
			t.Errorf("Load: %v", err)
		}
		done <- cfg
	}()
	select {
	case cfg := <-done:
		if cfg != nil && cfg.Clusters[0].Cluster.CAErr == nil {
			t.Fatal("expected CAErr for a FIFO")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Load blocked on a FIFO")
	}
}

func TestTokenFileFIFODoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "token"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, dir, "config", "users:\n- name: u\n  user:\n    tokenFile: token\n")

	done := make(chan *Config, 1)
	go func() {
		cfg, err := Load(p)
		if err != nil {
			t.Errorf("Load: %v", err)
		}
		done <- cfg
	}()
	select {
	case cfg := <-done:
		if cfg != nil && cfg.Users[0].User.TokenFileErr == nil {
			t.Fatal("expected TokenFileErr for a FIFO")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Load blocked on a FIFO")
	}
}
