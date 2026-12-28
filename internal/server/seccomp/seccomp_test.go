//go:build linux && cgo

package seccomp

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// configInstance is an Instance with only a configuration.
type configInstance struct {
	Instance
	config map[string]string
}

func (c configInstance) ExpandedConfig() map[string]string {
	return c.config
}

func TestMountSyscallLXCFS(t *testing.T) {
	lxcfs := filepath.Join(t.TempDir(), "proc")
	err := os.Mkdir(lxcfs, 0o755)
	if err != nil {
		t.Fatal(err)
	}

	oldDirs := lxcfsProcDirs
	lxcfsProcDirs = []string{filepath.Join(t.TempDir(), "missing"), lxcfs}
	t.Cleanup(func() { lxcfsProcDirs = oldDirs })

	srv := &Server{}
	on := configInstance{config: map[string]string{"security.syscalls.intercept.mount": "true", "security.syscalls.intercept.mount.lxcfs": "true"}}
	off := configInstance{config: map[string]string{"security.syscalls.intercept.mount": "true"}}

	cases := []struct {
		name   string
		inst   Instance
		args   MountArgs
		dir    string
		wanted bool
	}{
		{"option off", off, MountArgs{fstype: "proc"}, "", false},
		{"other file system", on, MountArgs{fstype: "sysfs"}, "", false},
		{"bind mount", on, MountArgs{fstype: "proc", flags: unix.MS_BIND}, "", false},
		{"remount", on, MountArgs{fstype: "proc", flags: unix.MS_REMOUNT}, "", false},
		{"move", on, MountArgs{fstype: "proc", flags: unix.MS_MOVE}, "", false},
		{"no LXCFS", on, MountArgs{fstype: "proc", flags: unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC}, "", true},
	}

	for _, tc := range cases {
		dir, wanted := srv.mountSyscallLXCFS(tc.inst, &tc.args)
		if dir != tc.dir || wanted != tc.wanted {
			t.Fatal(fmt.Errorf("%s: got (%q, %v), want (%q, %v)", tc.name, dir, wanted, tc.dir, tc.wanted))
		}
	}

	// Once LXCFS is there, the first directory holding meminfo is used.
	err = os.WriteFile(filepath.Join(lxcfs, "meminfo"), nil, 0o644)
	if err != nil {
		t.Fatal(err)
	}

	dir, wanted := srv.mountSyscallLXCFS(on, &MountArgs{fstype: "proc"})
	if dir != lxcfs || !wanted {
		t.Fatal(fmt.Errorf("got (%q, %v), want (%q, true)", dir, wanted, lxcfs))
	}
}

func TestMountFlagsToOpts(t *testing.T) {
	opts := mountFlagsToOpts(knownFlags)
	if opts != "ro,nosuid,nodev,noexec,sync,remount,mand,noatime,nodiratime,bind,strictatime,lazytime" {
		t.Fatal(fmt.Errorf("Mount options parsing failed with invalid option string: %s", opts))
	}

	opts = mountFlagsToOpts(knownFlagsRecursive)
	if opts != "ro,nosuid,nodev,noexec,sync,remount,mand,noatime,nodiratime,rbind,strictatime,lazytime" {
		t.Fatal(fmt.Errorf("Mount options parsing failed with invalid option string: %s", opts))
	}
}

func TestStripMountOption(t *testing.T) {
	cases := map[string]string{
		"":                                  "",
		"ro,noatime":                        "ro,noatime",
		"host_authorized_resize":            "",
		"ro,host_authorized_resize,noatime": "ro,noatime",
		"host_authorized_resize=1,ro":       "ro",
		"ro,,host_authorized_resize=yes,":   "ro",
		"nohost_authorized_resize,ro":       "nohost_authorized_resize,ro",
		"host_authorized_resizex,ro":        "host_authorized_resizex,ro",
	}

	for in, want := range cases {
		got := stripMountOption(in, fuseblkHostAuthorizedResize)
		if got != want {
			t.Fatal(fmt.Errorf("stripMountOption(%q) = %q, want %q", in, got, want))
		}
	}
}

func TestFuseblkRemountAllowed(t *testing.T) {
	cases := []struct {
		flags int
		want  bool
	}{
		// A plain remount, with or without flags mount(8) adds on its own.
		{unix.MS_REMOUNT, true},
		{unix.MS_REMOUNT | unix.MS_SYNCHRONOUS | unix.MS_NOATIME, true},
		{unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_SILENT, true},

		// Not a remount.
		{0, false},
		{unix.MS_SYNCHRONOUS, false},

		// Bind and move remounts are the kernel's; FUSE refuses mandatory locking.
		{unix.MS_REMOUNT | unix.MS_BIND, false},
		{unix.MS_REMOUNT | unix.MS_MOVE, false},
		{unix.MS_REMOUNT | unix.MS_MANDLOCK, false},

		// The kernel ignores propagation flags on a remount; so does the host side.
		{unix.MS_REMOUNT | unix.MS_PRIVATE, true},
		{unix.MS_REMOUNT | unix.MS_SLAVE, true},
	}

	for _, tc := range cases {
		got := fuseblkRemountAllowed(tc.flags)
		if got != tc.want {
			t.Fatal(fmt.Errorf("fuseblkRemountAllowed(%#x) = %v, want %v", tc.flags, got, tc.want))
		}
	}
}

func TestMountFuseblkOpts(t *testing.T) {
	cases := []struct {
		name       string
		guest      string
		configured string
		resize     bool
		want       string
	}{
		// Nothing configured, interception off: the guest's options as they are.
		{"guest only", "ro,noatime", "", false, "ro,noatime"},

		// Configured helper options are appended.
		{"configured appended", "ro", "kernel,noexcl", false, "ro,kernel,noexcl"},

		// With the interception on, Incus adds host_authorized_resize itself.
		{"resize added", "ro", "kernel,noexcl", true, "ro,kernel,noexcl,host_authorized_resize"},

		// Neither the guest nor the configuration may add it on their own.
		{"resize stripped", "ro,host_authorized_resize", "kernel,host_authorized_resize=1,noexcl", false, "ro,kernel,noexcl"},

		// And with the interception on it appears exactly once.
		{"resize once", "host_authorized_resize", "host_authorized_resize", true, "host_authorized_resize"},
	}

	for _, c := range cases {
		got := mountFuseblkOpts(c.guest, c.configured, c.resize)
		if got != c.want {
			t.Fatal(fmt.Errorf("%s: mountFuseblkOpts(%q, %q, %v) = %q, want %q", c.name, c.guest, c.configured, c.resize, got, c.want))
		}
	}
}

// notifyRule returns the value and mask of a one-argument SCMP_CMP_MASKED_EQ seccomp rule.
func notifyRule(t *testing.T, rule string) (uint64, uint64) {
	t.Helper()

	fields := strings.Split(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(rule), "mount notify ["), "]"), ",")
	if len(fields) != 4 || fields[0] != "3" || fields[2] != "SCMP_CMP_MASKED_EQ" {
		t.Fatal(fmt.Errorf("unexpected mount rule %q", rule))
	}

	value, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	mask, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	return value, mask
}

func TestSeccompNotifyMountRemountRule(t *testing.T) {
	value, mask := notifyRule(t, seccompNotifyMountRemount)
	mountValue, mountMask := notifyRule(t, seccompNotifyMount)

	// The remount rule matches the flags the mount rule excludes, with MS_REMOUNT set.
	if value != unix.MS_REMOUNT || mountValue != 0 || mask != mountMask {
		t.Fatal(fmt.Errorf("remount rule [%d, %#x] doesn't mirror the mount rule [%d, %#x]", value, mask, mountValue, mountMask))
	}

	// A remount with any of these is a different operation and stays with the kernel. The mask
	// is the mount rule's: MS_PRIVATE and MS_SLAVE aren't in it, and the kernel ignores both on
	// a remount, as Incus does (see TestFuseblkRemountAllowed).
	for _, flag := range []uint64{unix.MS_REMOUNT, unix.MS_BIND, unix.MS_MOVE, unix.MS_SHARED, unix.MS_UNBINDABLE} {
		if mask&flag == 0 {
			t.Fatal(fmt.Errorf("flag %#x isn't in the remount rule's mask", flag))
		}
	}

	// The flags a remount may carry must not stop the notification.
	for _, flag := range []uint64{unix.MS_RDONLY, unix.MS_SYNCHRONOUS, unix.MS_DIRSYNC, unix.MS_LAZYTIME, unix.MS_NOATIME, unix.MS_NODIRATIME, unix.MS_RELATIME, unix.MS_STRICTATIME, unix.MS_NODEV, unix.MS_NOSUID, unix.MS_NOEXEC, unix.MS_MANDLOCK, unix.MS_SILENT, unix.MS_REC} {
		if mask&flag != 0 {
			t.Fatal(fmt.Errorf("flag %#x in the remount rule's mask would hide a remount", flag))
		}
	}
}

func TestMountSyscallSource(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// A file that exists in the root, and one that only exists outside of it.
	inside := filepath.Join(root, "disk")
	outside := filepath.Join(t.TempDir(), "host-disk")
	for _, path := range []string{inside, outside} {
		err = os.WriteFile(path, nil, 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	dotDot := strings.Repeat("../", strings.Count(root, "/")) + outside
	for name, target := range map[string]string{"link": "/disk", "absolute": outside, "relative": dotDot} {
		err = os.Symlink(target, filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, source := range []string{"/disk", "disk", "/../disk", "/link"} {
		f, err := mountSyscallSource(root, source)
		if err != nil {
			t.Fatalf("Failed to open source %q: %v", source, err)
		}

		path, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
		_ = f.Close()
		if err != nil || path != inside {
			t.Fatalf("Source %q resolved to %q: %v", source, path, err)
		}
	}

	for _, source := range []string{outside, dotDot, "/absolute", "/relative", "/missing"} {
		f, err := mountSyscallSource(root, source)
		if err == nil {
			_ = f.Close()
			t.Fatalf("Source %q was found outside of the root", source)
		}
	}
}
