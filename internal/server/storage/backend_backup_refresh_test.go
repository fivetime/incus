//go:build linux && cgo && !agent

package storage

import (
	"testing"
)

func TestInstanceBackupFileRefreshMounts(t *testing.T) {
	for driverName, want := range map[string]bool{
		"cephext": false,
		"ceph":    true,
		"dir":     true,
		"zfs":     true,
	} {
		if instanceBackupFileRefreshMounts(driverName) != want {
			t.Errorf("driver %q: got %v, want %v", driverName, !want, want)
		}
	}
}
