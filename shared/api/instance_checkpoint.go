package api

// InstanceCheckpointBlocker is a piece of kernel state held by a process of a
// running container that CRIU cannot checkpoint.
//
// swagger:model
//
// API extension: instance_checkpoint_blockers.
type InstanceCheckpointBlocker struct {
	// What cannot be checkpointed
	// Example: writable-psi
	Type string `json:"type" yaml:"type"`

	// Process ID, as seen by the server
	// Example: 13380
	PID int64 `json:"pid" yaml:"pid"`

	// Command name of the process
	// Example: systemd
	Command string `json:"command" yaml:"command"`

	// File descriptor
	// Example: 31
	FD int64 `json:"fd" yaml:"fd"`

	// Path of the file, as seen by the process
	// Example: /sys/fs/cgroup/init.scope/memory.pressure
	Path string `json:"path" yaml:"path"`
}
