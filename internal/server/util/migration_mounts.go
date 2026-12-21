package util

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lxc/incus/v7/shared/api"
)

// migrationMountOptions are the per-mount attributes that the kernel locks
// inside a user namespace. A bind mount restored by CRIU keeps the attributes
// it had on the source, so a target whose parent mount differs refuses it.
var migrationMountOptions = []string{"ro", "nosuid", "nodev", "noexec", "nodiratime"}

// MigrationMountPaths returns the daemon paths that instances bind mount from.
func MigrationMountPaths(varDir string) []string {
	return []string{
		"/dev",
		"/dev/mqueue",
		"/dev/pts",
		"/dev/shm",
		"/proc",
		"/sys",
		"/sys/fs/cgroup",
		varDir,
		filepath.Join(varDir, "devices"),
		filepath.Join(varDir, "guestapi"),
		filepath.Join(varDir, "shmounts"),
		"/var/lib/incus-lxcfs",
		"/var/lib/lxcfs",
	}
}

// MigrationMounts describes the mount that holds each existing path, as seen
// in the daemon's mount namespace.
func MigrationMounts(paths []string) (map[string]api.ServerMigrationMount, error) {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}

	defer func() { _ = file.Close() }()

	resolved := map[string]string{}
	for _, name := range paths {
		actual, err := filepath.EvalSymlinks(name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}

			return nil, err
		}

		resolved[name] = actual
	}

	return parseMigrationMounts(file, resolved)
}

type migrationMountEntry struct {
	mountpoint string
	mount      api.ServerMigrationMount
}

func parseMigrationMounts(reader io.Reader, resolved map[string]string) (map[string]api.ServerMigrationMount, error) {
	entries := []migrationMountEntry{}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		entry, err := parseMigrationMountLine(scanner.Text())
		if err != nil {
			return nil, err
		}

		entries = append(entries, entry)
	}

	err := scanner.Err()
	if err != nil {
		return nil, err
	}

	mounts := map[string]api.ServerMigrationMount{}
	for name, actual := range resolved {
		// A later entry is mounted over an earlier one, so the last
		// entry with the longest mount point is the visible mount.
		var found *migrationMountEntry
		for i := range entries {
			entry := &entries[i]
			if !pathIsUnder(actual, entry.mountpoint) {
				continue
			}

			if found == nil || len(entry.mountpoint) >= len(found.mountpoint) {
				found = entry
			}
		}

		if found == nil {
			return nil, fmt.Errorf("No mount holds %q", name)
		}

		mounts[name] = found.mount
	}

	return mounts, nil
}

func pathIsUnder(name string, mountpoint string) bool {
	if mountpoint == "/" || name == mountpoint {
		return true
	}

	return strings.HasPrefix(name, mountpoint+"/")
}

// parseMigrationMountLine reads one mountinfo line:
// ID parent major:minor root mountpoint options [optional...] - fstype source superoptions.
func parseMigrationMountLine(line string) (migrationMountEntry, error) {
	fields := strings.Fields(line)
	separator := slices.Index(fields, "-")
	if len(fields) < 7 || separator < 6 || len(fields) < separator+2 {
		return migrationMountEntry{}, errors.New("Invalid mountinfo entry")
	}

	// The kernel escapes space, tab, newline and backslash in mount points.
	mountpoint := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[4])

	options := []string{}
	atime := "strictatime"
	for _, option := range strings.Split(fields[5], ",") {
		switch {
		case option == "relatime" || option == "noatime":
			atime = option
		case slices.Contains(migrationMountOptions, option):
			options = append(options, option)
		}
	}

	options = append(options, atime)
	slices.Sort(options)

	shared := false
	slave := false
	unbindable := false
	for _, field := range fields[6:separator] {
		switch {
		case strings.HasPrefix(field, "shared:"):
			shared = true
		case strings.HasPrefix(field, "master:"):
			slave = true
		case field == "unbindable":
			unbindable = true
		}
	}

	propagation := "private"
	switch {
	case unbindable:
		propagation = "unbindable"
	case shared && slave:
		propagation = "shared,slave"
	case slave:
		propagation = "slave"
	case shared:
		propagation = "shared"
	}

	return migrationMountEntry{
		mountpoint: path.Clean(mountpoint),
		mount: api.ServerMigrationMount{
			Mountpoint:  path.Clean(mountpoint),
			FSType:      fields[separator+1],
			Options:     options,
			Propagation: propagation,
		},
	}, nil
}
