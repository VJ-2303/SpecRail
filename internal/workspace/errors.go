package workspace

import "errors"

var (
	ErrLockHeld           = errors.New("workspace lock already held")
	ErrDirtyCheckout      = errors.New("checkout has uncommitted changes")
	ErrPathEscape         = errors.New("path escapes workspace root")
	ErrSymlinkEncountered = errors.New("symlink encountered")
	ErrOpenat2Unsupported = errors.New("openat2 syscall unsupported")
	ErrInvalidPath        = errors.New("invalid relative path")
	ErrOracleOverwrite    = errors.New("oracle test path would overwrite tracked or .git file")
	ErrNotFound           = errors.New("file not found")
	ErrIsDir              = errors.New("path is a directory")
	ErrNotRegular         = errors.New("file is not a regular file")
	ErrOutputTooLarge     = errors.New("file exceeds maximum byte limit")
	ErrGitCommand         = errors.New("git command failed")
)
