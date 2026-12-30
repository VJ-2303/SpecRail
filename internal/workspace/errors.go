package workspace

import "errors"

var (
	// ErrLockHeld indicates another process already holds the repository flock.
	ErrLockHeld = errors.New("workspace lock already held")
	// ErrDirtyCheckout indicates the repository working tree has uncommitted changes.
	ErrDirtyCheckout = errors.New("checkout has uncommitted changes")
	// ErrPathEscape indicates a path attempted to escape the anchored root directory.
	ErrPathEscape = errors.New("path escapes workspace root")
	// ErrSymlinkEncountered indicates a symlink was encountered where symlinks are forbidden.
	ErrSymlinkEncountered = errors.New("symlink encountered")
	// ErrOpenat2Unsupported indicates the running kernel does not support openat2(2).
	ErrOpenat2Unsupported = errors.New("openat2 syscall unsupported")
	// ErrInvalidPath indicates a relative path failed lexical safety validation.
	ErrInvalidPath = errors.New("invalid relative path")
	// ErrOracleOverwrite indicates an oracle test path would overwrite a tracked file or .git path.
	ErrOracleOverwrite = errors.New("oracle test path would overwrite tracked or .git file")
	// ErrNotFound indicates the target file or directory does not exist.
	ErrNotFound = errors.New("file not found")
	// ErrIsDir indicates a directory was encountered where a regular file was expected.
	ErrIsDir = errors.New("path is a directory")
	// ErrOutputTooLarge indicates a read exceeded its configured byte bound.
	ErrOutputTooLarge = errors.New("file exceeds maximum byte limit")
	// ErrInvalidArchive indicates a git archive tar stream contained a forbidden entry or exceeded limits.
	ErrInvalidArchive = errors.New("invalid git archive entry")
	// ErrGitCommand indicates a git subprocess invocation failed.
	ErrGitCommand = errors.New("git command failed")
)
