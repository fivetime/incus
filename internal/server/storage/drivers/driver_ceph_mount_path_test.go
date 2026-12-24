package drivers

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveEmptyMountPath(t *testing.T) {
	root := t.TempDir()

	empty := filepath.Join(root, "empty")
	err := os.Mkdir(empty, 0o100)
	if err != nil {
		t.Fatal(err)
	}

	err = removeEmptyMountPath(empty)
	if err != nil {
		t.Fatalf("Empty mount path was not removed: %v", err)
	}

	_, err = os.Lstat(empty)
	if !os.IsNotExist(err) {
		t.Fatalf("Empty mount path still exists: %v", err)
	}

	err = removeEmptyMountPath(empty)
	if err != nil {
		t.Fatalf("Missing mount path is not an error: %v", err)
	}
}

func TestRemoveEmptyMountPathKeepsContent(t *testing.T) {
	root := t.TempDir()

	used := filepath.Join(root, "used")
	err := os.Mkdir(used, 0o700)
	if err != nil {
		t.Fatal(err)
	}

	kept := filepath.Join(used, "rootfs")
	err = os.Mkdir(kept, 0o700)
	if err != nil {
		t.Fatal(err)
	}

	err = removeEmptyMountPath(used)
	if err == nil {
		t.Fatal("A mount path with content was reported as removed")
	}

	_, err = os.Lstat(kept)
	if err != nil {
		t.Fatalf("Content of a kept mount path is gone: %v", err)
	}
}

func TestRemoveEmptyMountPathKeepsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	err := os.WriteFile(path, []byte("x"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	err = removeEmptyMountPath(path)
	if err == nil {
		t.Fatal("A regular file was reported as removed")
	}

	_, err = os.Lstat(path)
	if err != nil {
		t.Fatalf("A regular file was removed: %v", err)
	}
}
