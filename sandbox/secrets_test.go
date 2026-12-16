package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDirSecretStoreResolvesFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "jpn-key"), []byte("KEYDATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := DirSecretStore{Dir: dir}
	src, ok := s.Resolve("jpn-key")
	if !ok || filepath.Base(src) != "jpn-key" {
		t.Fatalf("expected to resolve jpn-key, got %q ok=%v", src, ok)
	}
}

func TestDirSecretStoreUnknownRefFails(t *testing.T) {
	s := DirSecretStore{Dir: t.TempDir()}
	if _, ok := s.Resolve("does-not-exist"); ok {
		t.Fatal("unknown ref must not resolve")
	}
}

func TestDirSecretStoreRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	// a secret sitting OUTSIDE dir must never be reachable via a traversal ref
	outside := filepath.Join(dir, "..", "outside-secret")
	_ = os.WriteFile(outside, []byte("x"), 0o600)
	s := DirSecretStore{Dir: dir}
	if _, ok := s.Resolve("../outside-secret"); ok {
		t.Fatal("traversal ref must not resolve outside the store dir")
	}
	if _, ok := s.Resolve(""); ok {
		t.Fatal("empty ref must not resolve")
	}
}

func TestDirSecretStoreRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	_ = os.Mkdir(filepath.Join(dir, "adir"), 0o700)
	s := DirSecretStore{Dir: dir}
	if _, ok := s.Resolve("adir"); ok {
		t.Fatal("a directory must not resolve as a secret")
	}
}
