//go:build linux

package util

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/lxc/incus/v7/shared/api"
)

const checkpointMountinfo = `30 1 252:0 / / rw,relatime - ext4 /dev/rbd0 rw
31 30 0:22 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
32 30 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw
33 30 0:50 / /srv rw,relatime - fuse.tenant tenant rw
`

type fakeProc struct {
	t    *testing.T
	root string
}

func (p fakeProc) process(pid int, command string, children string) {
	p.t.Helper()
	base := filepath.Join(p.root, fmt.Sprint(pid))
	for _, name := range []string{"fd", "fdinfo", fmt.Sprintf("task/%d", pid)} {
		require.NoError(p.t, os.MkdirAll(filepath.Join(base, name), 0o700))
	}

	p.write(filepath.Join(base, "comm"), command+"\n")
	p.write(filepath.Join(base, "mountinfo"), checkpointMountinfo)
	p.write(filepath.Join(base, "task", fmt.Sprint(pid), "children"), children)
}

func (p fakeProc) write(name string, content string) {
	p.t.Helper()
	require.NoError(p.t, os.MkdirAll(filepath.Dir(name), 0o700))
	require.NoError(p.t, os.WriteFile(name, []byte(content), 0o600))
}

func (p fakeProc) open(pid int, fd int, target string, flags string, mount int) {
	p.t.Helper()
	base := filepath.Join(p.root, fmt.Sprint(pid))
	require.NoError(p.t, os.Symlink(target, filepath.Join(base, "fd", fmt.Sprint(fd))))
	p.write(filepath.Join(base, "fdinfo", fmt.Sprint(fd)), fmt.Sprintf("pos:\t0\nflags:\t%s\nmnt_id:\t%d\nino:\t1\n", flags, mount))
}

func (p fakeProc) blockers(pid int) []api.InstanceCheckpointBlocker {
	p.t.Helper()
	found, err := checkpointBlockers(context.Background(), p.root, pid)
	require.NoError(p.t, err)

	return found
}

func TestCheckpointBlockersReportWritablePSI(t *testing.T) {
	proc := fakeProc{t: t, root: t.TempDir()}
	proc.process(100, "systemd", "101 ")
	proc.process(101, "monitor", "")
	proc.open(100, 31, "/sys/fs/cgroup/init.scope/memory.pressure", "02100002", 32)
	proc.open(101, 4, "/proc/pressure/io", "0100001", 31)

	require.Equal(t, []api.InstanceCheckpointBlocker{
		{Type: "writable-psi", PID: 100, Command: "systemd", FD: 31, Path: "/sys/fs/cgroup/init.scope/memory.pressure"},
		{Type: "writable-psi", PID: 101, Command: "monitor", FD: 4, Path: "/proc/pressure/io"},
	}, proc.blockers(100))
}

func TestCheckpointBlockersFollowChildrenOfEveryThread(t *testing.T) {
	proc := fakeProc{t: t, root: t.TempDir()}
	proc.process(100, "init", "")
	proc.write(filepath.Join(proc.root, "100", "task", "105", "children"), "106 ")
	proc.process(106, "worker", "")
	proc.open(106, 3, "/sys/fs/cgroup/a.service/cpu.pressure", "0100002", 32)

	found := proc.blockers(100)
	require.Len(t, found, 1)
	require.Equal(t, int64(106), found[0].PID)
}

func TestCheckpointBlockersIgnoreWhatCRIUAccepts(t *testing.T) {
	proc := fakeProc{t: t, root: t.TempDir()}
	proc.process(100, "init", "")
	// Read-only statistics and O_PATH handles hold no trigger.
	proc.open(100, 3, "/proc/pressure/memory", "0100000", 31)
	proc.open(100, 4, "/sys/fs/cgroup/memory.pressure", "012000002", 32)
	// Other files of the same file systems, and look-alikes elsewhere.
	proc.open(100, 5, "/sys/fs/cgroup/memory.max", "0100002", 32)
	proc.open(100, 6, "/root/memory.pressure", "0100002", 30)
	proc.open(100, 7, "/srv/pressure/memory", "0100002", 33)
	proc.open(100, 8, "/proc/sys/memory", "0100002", 31)
	proc.open(100, 9, "socket:[1234]", "02", 9)
	// A process of another container is not part of this tree.
	proc.process(200, "init", "")
	proc.open(200, 3, "/proc/pressure/memory", "0100002", 31)

	require.Equal(t, []api.InstanceCheckpointBlocker{}, proc.blockers(100))
}

func TestCheckpointBlockersSkipProcessesThatExit(t *testing.T) {
	proc := fakeProc{t: t, root: t.TempDir()}
	proc.process(100, "init", "101 102 ")
	proc.process(102, "monitor", "")
	proc.open(102, 3, "/proc/pressure/cpu", "0100002", 31)
	// The descriptor was closed after the directory was read.
	require.NoError(t, os.Symlink("/proc/pressure/cpu", filepath.Join(proc.root, "102", "fd", "4")))

	found := proc.blockers(100)
	require.Len(t, found, 1)
	require.Equal(t, int64(3), found[0].FD)
}

func TestCheckpointBlockersAreBounded(t *testing.T) {
	proc := fakeProc{t: t, root: t.TempDir()}
	proc.process(100, "init", "")
	for fd := range maxCheckpointBlockers + 5 {
		proc.open(100, fd, "/proc/pressure/cpu", "0100002", 31)
	}

	require.Len(t, proc.blockers(100), maxCheckpointBlockers)
}

func TestCheckpointBlockersFailWithoutTheInitProcess(t *testing.T) {
	_, err := checkpointBlockers(context.Background(), t.TempDir(), 100)
	require.Error(t, err)
}

func TestCheckpointBlockersStopWithTheRequest(t *testing.T) {
	proc := fakeProc{t: t, root: t.TempDir()}
	proc.process(100, "init", "")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := checkpointBlockers(ctx, proc.root, 100)
	require.ErrorIs(t, err, context.Canceled)
}
