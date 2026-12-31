//go:build linux

package util

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/lxc/incus/v7/shared/api"
)

// CheckpointBlockerWritablePSI is a descriptor that may hold a PSI trigger.
// The kernel cannot export the trigger, so CRIU refuses the descriptor.
const CheckpointBlockerWritablePSI = "writable-psi"

// maxCheckpointBlockers bounds the answer. One blocker is enough to know that
// a checkpoint fails; a few more tell who holds them.
const maxCheckpointBlockers = 32

// CheckpointBlockers returns what the process tree below pid holds that CRIU
// cannot checkpoint. It only looks, so a process may still open such a file
// afterwards. It does not resolve bind mounts of a single file, nor find
// descriptors queued in a socket: CRIU makes the final decision.
func CheckpointBlockers(ctx context.Context, pid int) ([]api.InstanceCheckpointBlocker, error) {
	return checkpointBlockers(ctx, "/proc", pid)
}

func checkpointBlockers(ctx context.Context, procPath string, initPID int) ([]api.InstanceCheckpointBlocker, error) {
	blockers := []api.InstanceCheckpointBlocker{}

	_, err := os.Stat(filepath.Join(procPath, strconv.Itoa(initPID)))
	if err != nil {
		return nil, err
	}

	// The list grows while it is read, until the whole tree was visited.
	pids := []int{initPID}
	seen := map[int]bool{initPID: true}
	for i := 0; i < len(pids); i++ {
		found, err := writablePSI(ctx, procPath, pids[i], maxCheckpointBlockers-len(blockers))
		if err != nil {
			return nil, err
		}

		blockers = append(blockers, found...)
		if len(blockers) >= maxCheckpointBlockers {
			break
		}

		for _, child := range processChildren(procPath, pids[i]) {
			if !seen[child] {
				seen[child] = true
				pids = append(pids, child)
			}
		}
	}

	return blockers, nil
}

// processChildren returns the children of every thread of a process. A process
// that exited has none.
func processChildren(procPath string, pid int) []int {
	children := []int{}

	tasks := filepath.Join(procPath, strconv.Itoa(pid), "task")
	threads, _ := os.ReadDir(tasks)
	for _, thread := range threads {
		content, err := os.ReadFile(filepath.Join(tasks, thread.Name(), "children"))
		if err != nil {
			continue
		}

		for _, field := range strings.Fields(string(content)) {
			child, err := strconv.Atoi(field)
			if err == nil {
				children = append(children, child)
			}
		}
	}

	return children
}

func writablePSI(ctx context.Context, procPath string, pid int, limit int) ([]api.InstanceCheckpointBlocker, error) {
	base := filepath.Join(procPath, strconv.Itoa(pid))
	blockers := []api.InstanceCheckpointBlocker{}

	directory, err := os.Open(filepath.Join(base, "fd"))
	if err != nil {
		// The process exited.
		return blockers, ctx.Err()
	}

	defer func() { _ = directory.Close() }()

	var filesystems map[string]string
	for {
		// A guest may hold very many descriptors, so read them in parts.
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		names, readErr := directory.Readdirnames(1024)
		for _, name := range names {
			// The link and the file are never opened: they belong to
			// the guest, which may serve them from its own FUSE.
			target, err := os.Readlink(filepath.Join(base, "fd", name))
			if err != nil || !isPressurePath(target) {
				continue
			}

			mountID, writable := descriptorMount(filepath.Join(base, "fdinfo", name))
			if !writable {
				continue
			}

			if filesystems == nil {
				filesystems = mountFilesystems(filepath.Join(base, "mountinfo"))
			}

			fsType := filesystems[mountID]
			inProc := strings.HasSuffix(filepath.Dir(target), "/pressure")
			if (inProc && fsType != "proc") || (!inProc && fsType != "cgroup2") {
				continue
			}

			fd, err := strconv.ParseInt(name, 10, 64)
			if err != nil {
				continue
			}

			command, _ := os.ReadFile(filepath.Join(base, "comm"))
			blockers = append(blockers, api.InstanceCheckpointBlocker{
				Type:    CheckpointBlockerWritablePSI,
				PID:     int64(pid),
				Command: strings.TrimSpace(string(command)),
				FD:      fd,
				Path:    target,
			})

			if len(blockers) >= limit {
				return blockers, nil
			}
		}

		if readErr != nil || len(names) == 0 {
			// Either every descriptor was read or the process exited.
			return blockers, nil
		}
	}
}

// isPressurePath matches the PSI files of a cgroup and of /proc by name.
func isPressurePath(target string) bool {
	name := filepath.Base(target)
	resources := []string{"cpu", "io", "irq", "memory"}

	resource, found := strings.CutSuffix(name, ".pressure")
	if found {
		return slices.Contains(resources, resource)
	}

	return slices.Contains(resources, name) && strings.HasSuffix(filepath.Dir(target), "/pressure")
}

// descriptorMount returns the mount of a descriptor and whether it can write.
func descriptorMount(fdinfo string) (string, bool) {
	content, err := os.ReadFile(fdinfo)
	if err != nil {
		return "", false
	}

	mountID := ""
	writable := false
	for _, line := range strings.Split(string(content), "\n") {
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch key {
		case "mnt_id":
			mountID = value
		case "flags":
			flags, err := strconv.ParseUint(value, 8, 64)
			if err != nil {
				return "", false
			}

			mode := flags & unix.O_ACCMODE
			writable = flags&unix.O_PATH == 0 && (mode == unix.O_WRONLY || mode == unix.O_RDWR)
		}
	}

	return mountID, writable
}

// mountFilesystems returns the file system type of each mount by mount ID.
func mountFilesystems(mountinfo string) map[string]string {
	filesystems := map[string]string{}

	file, err := os.Open(mountinfo)
	if err != nil {
		return filesystems
	}

	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		separator := slices.Index(fields, "-")
		if separator > 0 && len(fields) > separator+1 {
			filesystems[fields[0]] = fields[separator+1]
		}
	}

	return filesystems
}
