package util

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lxc/incus/v7/shared/api"
)

const migrationMountinfo = `22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
23 22 0:5 / /dev rw,nosuid,relatime shared:2 - devtmpfs udev rw,size=61214264k,mode=755
24 23 0:24 / /dev/pts rw,nosuid,noexec,relatime shared:3 master:9 - devpts devpts rw,gid=5,mode=620
25 23 0:25 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw,inode64
26 23 0:19 / /dev/mqueue rw,nosuid,nodev,noexec,relatime master:7 - mqueue mqueue rw
27 22 7:0 / /var/lib/incus rw,nosuid,nodev,noatime,nodiratime shared:46 - ext4 /dev/loop0 rw
28 27 0:60 / /var/lib/incus/guestapi rw,relatime shared:271 - tmpfs tmpfs rw,size=100k,mode=755
29 27 0:61 / /var/lib/incus/guestapi ro,relatime unbindable - tmpfs tmpfs rw,size=100k,mode=755
30 22 0:62 / /mnt/with\040space rw,relatime - tmpfs tmpfs rw
`

func parseMounts(t *testing.T, paths map[string]string) map[string]api.ServerMigrationMount {
	t.Helper()

	mounts, err := parseMigrationMounts(strings.NewReader(migrationMountinfo), paths)
	require.NoError(t, err)

	return mounts
}

func TestMigrationMountsReportLockedAttributes(t *testing.T) {
	mounts := parseMounts(t, map[string]string{
		"/dev":        "/dev",
		"/dev/shm":    "/dev/shm",
		"/dev/pts":    "/dev/pts",
		"/dev/mqueue": "/dev/mqueue",
	})

	assert.Equal(t, api.ServerMigrationMount{
		Mountpoint:  "/dev",
		FSType:      "devtmpfs",
		Options:     []string{"nosuid", "relatime"},
		Propagation: "shared",
	}, mounts["/dev"])

	// No access time option means the kernel default, strictatime.
	assert.Equal(t, []string{"nodev", "nosuid", "strictatime"}, mounts["/dev/shm"].Options)
	assert.Equal(t, "shared,slave", mounts["/dev/pts"].Propagation)
	assert.Equal(t, "slave", mounts["/dev/mqueue"].Propagation)
}

func TestMigrationMountsLeaveOutSuperblockOptions(t *testing.T) {
	mounts := parseMounts(t, map[string]string{"/dev": "/dev"})

	for _, option := range mounts["/dev"].Options {
		assert.NotContains(t, option, "size=")
		assert.NotContains(t, option, "mode=")
	}
}

func TestMigrationMountsUseTheHoldingMount(t *testing.T) {
	mounts := parseMounts(t, map[string]string{
		"/var/lib/incus/devices":  "/var/lib/incus/devices",
		"/var/lib/incus/guestapi": "/var/lib/incus/guestapi",
		"/proc":                   "/proc",
		"/devious":                "/devious",
	})

	// A directory without a mount of its own reports its parent's mount.
	assert.Equal(t, "/var/lib/incus", mounts["/var/lib/incus/devices"].Mountpoint)
	assert.Equal(t, []string{"noatime", "nodev", "nodiratime", "nosuid"}, mounts["/var/lib/incus/devices"].Options)

	// The last mount on a mount point is the visible one.
	assert.Equal(t, []string{"relatime", "ro"}, mounts["/var/lib/incus/guestapi"].Options)
	assert.Equal(t, "unbindable", mounts["/var/lib/incus/guestapi"].Propagation)

	assert.Equal(t, "/", mounts["/proc"].Mountpoint)

	// A path is not under a mount point that is only a string prefix of it.
	assert.Equal(t, "/", mounts["/devious"].Mountpoint)
}

func TestMigrationMountsFollowTheResolvedPath(t *testing.T) {
	mounts := parseMounts(t, map[string]string{
		"/var/lib/lxcfs": "/var/lib/incus/guestapi",
		"/mnt/spaced":    "/mnt/with space/sub",
	})

	assert.Equal(t, "/var/lib/incus/guestapi", mounts["/var/lib/lxcfs"].Mountpoint)
	assert.Equal(t, "/mnt/with space", mounts["/mnt/spaced"].Mountpoint)
}

func TestMigrationMountsRefuseAnInvalidTable(t *testing.T) {
	for _, table := range []string{
		"22 1 8:2 / / rw,relatime\n",
		"22 1 8:2 / / rw,relatime shared:1 ext4 /dev/sda2 rw\n",
		"22 1 8:2 / / rw,relatime shared:1 -\n",
	} {
		_, err := parseMigrationMounts(strings.NewReader(table), map[string]string{"/": "/"})
		assert.Error(t, err, table)
	}

	_, err := parseMigrationMounts(strings.NewReader(""), map[string]string{"/dev": "/dev"})
	assert.Error(t, err)
}
