package workspace

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const resolveStrict = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS

// Root anchors all host filesystem operations to a single directory file descriptor
// using openat2(2) with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS.
type Root struct {
	mu     sync.RWMutex
	fd     int
	dir    string
	closed bool
}

// FileInfo describes a file or directory inspected via openat2 + fstat.
type FileInfo struct {
	Size      int64
	Mode      os.FileMode
	ModTime   time.Time
	IsDir     bool
	IsRegular bool
}

// ReadLinesResult holds the bounded content and metadata returned by ReadLines.
type ReadLinesResult struct {
	Content    string
	LineEnding LineEnding
	EOFNewline bool
	TotalLines int
	StartLine  int
	EndLine    int
	Truncated  bool
}

// OpenRoot opens dir as an O_PATH | O_DIRECTORY | O_CLOEXEC anchor descriptor and
// verifies that openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) is supported.
func OpenRoot(dir string) (*Root, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty root directory", ErrInvalidPath)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve root directory %q: %w", dir, err)
	}
	fd, err := unix.Open(absDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open root directory %q: %w", absDir, mapErrno(err))
	}
	if err := probeOpenat2FD(fd); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("openat2 probe on %q: %w", absDir, err)
	}
	return &Root{
		fd:  fd,
		dir: absDir,
	}, nil
}

// ProbeOpenat2 checks whether openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) works on dir.
// Fails closed with ErrOpenat2Unsupported on ENOSYS.
func ProbeOpenat2(dir string) error {
	r, err := OpenRoot(dir)
	if err != nil {
		return err
	}
	return r.Close()
}

func probeOpenat2FD(dirfd int) error {
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: resolveStrict,
	}
	fd, err := unix.Openat2(dirfd, ".", how)
	if err != nil {
		return mapErrno(err)
	}
	return unix.Close(fd)
}

// ValidateRelPath strictly validates a concrete relative path before openat2/git use.
// Rejects empty paths, NUL bytes, backslashes, absolute paths, leading '-' or '@',
// empty/'.'/'..' segments, trailing slashes, and wildcard chars ('*', '?', '[', ']').
func ValidateRelPath(rel string) error {
	if rel == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if strings.ContainsRune(rel, '\x00') {
		return fmt.Errorf("%w: NUL byte in %q", ErrInvalidPath, rel)
	}
	if strings.ContainsRune(rel, '\\') {
		return fmt.Errorf("%w: backslash in %q", ErrInvalidPath, rel)
	}
	if strings.HasPrefix(rel, "/") {
		return fmt.Errorf("%w: absolute path %q", ErrInvalidPath, rel)
	}
	if strings.HasPrefix(rel, "-") || strings.HasPrefix(rel, "@") {
		return fmt.Errorf("%w: forbidden leading character in %q", ErrInvalidPath, rel)
	}
	if strings.HasSuffix(rel, "/") {
		return fmt.Errorf("%w: trailing slash in %q", ErrInvalidPath, rel)
	}
	if strings.ContainsAny(rel, "*?[]") {
		return fmt.Errorf("%w: wildcard character in %q", ErrInvalidPath, rel)
	}

	parts := strings.Split(rel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: forbidden segment %q in %q", ErrInvalidPath, seg, rel)
		}
	}
	return nil
}

// FD returns the underlying anchor directory file descriptor, or -1 if closed.
func (r *Root) FD() int {
	if r == nil {
		return -1
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return -1
	}
	return r.fd
}

// Dir returns the absolute path of the anchored directory.
func (r *Root) Dir() string {
	if r == nil {
		return ""
	}
	return r.dir
}

// Close closes the anchor directory file descriptor idempotently.
func (r *Root) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	err := unix.Close(r.fd)
	r.fd = -1
	if err != nil {
		return fmt.Errorf("close root %q: %w", r.dir, err)
	}
	return nil
}

func (r *Root) acquireFD() (int, error) {
	if r == nil {
		return -1, fmt.Errorf("%w: nil root", ErrInvalidPath)
	}
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return -1, fmt.Errorf("root %q is closed", r.dir)
	}
	return r.fd, nil
}

func (r *Root) releaseFD() {
	r.mu.RUnlock()
}

// OpenRead opens a regular file strictly beneath root without following symlinks.
func (r *Root) OpenRead(rel string) (*os.File, error) {
	if err := ValidateRelPath(rel); err != nil {
		return nil, err
	}
	dirfd, err := r.acquireFD()
	if err != nil {
		return nil, err
	}
	defer r.releaseFD()

	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: resolveStrict,
	}
	fd, err := unix.Openat2(dirfd, rel, how)
	if err != nil {
		return nil, fmt.Errorf("openat2 %q: %w", rel, mapErrno(err))
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("fstat %q: %w", rel, mapErrno(err))
	}
	ftype := st.Mode & unix.S_IFMT
	if ftype == unix.S_IFDIR {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s", ErrIsDir, rel)
	}
	if ftype != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: non-regular file %s (mode %#o)", ErrInvalidPath, rel, ftype)
	}

	return os.NewFile(uintptr(fd), filepath.Join(r.dir, filepath.FromSlash(rel))), nil
}

// StatFile inspects a file or directory beneath root via openat2(O_PATH) + fstat.
func (r *Root) StatFile(rel string) (FileInfo, error) {
	if err := ValidateRelPath(rel); err != nil {
		return FileInfo{}, err
	}
	dirfd, err := r.acquireFD()
	if err != nil {
		return FileInfo{}, err
	}
	defer r.releaseFD()

	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: resolveStrict,
	}
	fd, err := unix.Openat2(dirfd, rel, how)
	if err != nil {
		return FileInfo{}, fmt.Errorf("stat %q: %w", rel, mapErrno(err))
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return FileInfo{}, fmt.Errorf("fstat %q: %w", rel, mapErrno(err))
	}
	return statToFileInfo(st), nil
}

func statToFileInfo(st unix.Stat_t) FileInfo {
	ftype := st.Mode & unix.S_IFMT
	mode := os.FileMode(st.Mode & 0o777)
	switch ftype {
	case unix.S_IFDIR:
		mode |= os.ModeDir
	case unix.S_IFLNK:
		mode |= os.ModeSymlink
	case unix.S_IFIFO:
		mode |= os.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= os.ModeSocket
	case unix.S_IFBLK:
		mode |= os.ModeDevice
	case unix.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	}
	return FileInfo{
		Size:      st.Size,
		Mode:      mode,
		ModTime:   time.Unix(st.Mtim.Sec, st.Mtim.Nsec),
		IsDir:     ftype == unix.S_IFDIR,
		IsRegular: ftype == unix.S_IFREG,
	}
}

// ReadFile reads at most maxBytes from rel beneath root.
// Returns ErrOutputTooLarge if the file exceeds maxBytes.
func (r *Root) ReadFile(rel string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, fmt.Errorf("%w: negative maxBytes %d", ErrInvalidPath, maxBytes)
	}
	f, err := r.OpenRead(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", rel, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrOutputTooLarge, rel, maxBytes)
	}
	return data, nil
}

// ReadLines streams rel via openat2, detects file-wide EOL and trailing newline,
// and returns the requested 1-indexed inclusive line range bounded by maxLines and maxBytes.
func (r *Root) ReadLines(rel string, startLine, endLine, maxLines int, maxBytes int64) (ReadLinesResult, error) {
	if startLine <= 0 {
		startLine = 1
	}
	if maxLines <= 0 {
		maxLines = 400
	}
	if maxBytes <= 0 {
		maxBytes = 24 * 1024
	}
	if endLine > 0 && endLine < startLine {
		return ReadLinesResult{}, fmt.Errorf("%w: endLine %d < startLine %d", ErrInvalidPath, endLine, startLine)
	}

	f, err := r.OpenRead(rel)
	if err != nil {
		return ReadLinesResult{}, err
	}
	defer func() { _ = f.Close() }()

	br := bufio.NewReaderSize(f, 32*1024)
	var (
		hasLF, hasCRLF bool
		lastByte       byte
		hasAnyByte     bool
		totalLines     int
		selectedBytes  int64
		actualEnd      int
		truncated      bool
		builder        strings.Builder
	)

	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			hasAnyByte = true
			totalLines++
			lastByte = line[len(line)-1]
			if lastByte == '\n' {
				if len(line) >= 2 && line[len(line)-2] == '\r' {
					hasCRLF = true
				} else {
					hasLF = true
				}
			}

			inRange := totalLines >= startLine && (endLine == 0 || totalLines <= endLine)
			if inRange && !truncated {
				linesCollected := totalLines - startLine + 1
				if linesCollected > maxLines {
					truncated = true
				} else if selectedBytes+int64(len(line)) > maxBytes {
					if selectedBytes == 0 {
						// Return a UTF-8-safe bounded prefix of the single oversized line.
						take := min(int64(len(line)), maxBytes)
						if take < int64(len(line)) {
							for take > 0 && !utf8.RuneStart(line[take]) {
								take--
							}
							if take == 0 && len(line) > 0 {
								take = min(int64(len(line)), maxBytes)
							}
						}
						builder.Write(line[:take])
						selectedBytes += take
						actualEnd = totalLines
					}
					truncated = true
				} else {
					builder.Write(line)
					selectedBytes += int64(len(line))
					actualEnd = totalLines
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return ReadLinesResult{}, fmt.Errorf("read lines %q: %w", rel, readErr)
		}
	}

	eol := LineEndingNone
	switch {
	case hasLF && hasCRLF:
		eol = LineEndingMixed
	case hasCRLF:
		eol = LineEndingCRLF
	case hasLF:
		eol = LineEndingLF
	}

	if totalLines == 0 || startLine > totalLines {
		actualEnd = 0
	}

	return ReadLinesResult{
		Content:    builder.String(),
		LineEnding: eol,
		EOFNewline: hasAnyByte && lastByte == '\n',
		TotalLines: totalLines,
		StartLine:  startLine,
		EndLine:    actualEnd,
		Truncated:  truncated,
	}, nil
}

// MkdirAll creates rel and all missing parent directories beneath root without
// traversing symlinks.
func (r *Root) MkdirAll(rel string, perm os.FileMode) error {
	if err := ValidateRelPath(rel); err != nil {
		return err
	}
	dirfd, err := r.acquireFD()
	if err != nil {
		return err
	}
	defer r.releaseFD()

	curFD, err := walkCreateDirs(dirfd, strings.Split(rel, "/"), perm)
	if err != nil {
		return fmt.Errorf("mkdir %q: %w", rel, err)
	}
	return unix.Close(curFD)
}

func walkCreateDirs(dirfd int, parts []string, perm os.FileMode) (int, error) {
	curFD, err := unix.FcntlInt(uintptr(dirfd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("dup root fd: %w", err)
	}
	for _, seg := range parts {
		nextFD, err := openOrCreateDir(curFD, seg, perm)
		if err != nil {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("segment %q: %w", seg, err)
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}
	return curFD, nil
}

func openOrCreateDir(parentFD int, name string, perm os.FileMode) (int, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: resolveStrict,
	}
	fd, err := unix.Openat2(parentFD, name, how)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return -1, mapErrno(err)
	}
	if mkErr := unix.Mkdirat(parentFD, name, uint32(perm.Perm())); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
		return -1, mapErrno(mkErr)
	}
	// Re-open with strict openat2 so a racing symlink at name is rejected.
	fd, err = unix.Openat2(parentFD, name, how)
	if err != nil {
		return -1, mapErrno(err)
	}
	return fd, nil
}

func (r *Root) ensureParentFD(dirfd int, rel string, dirPerm os.FileMode) (parentFD int, baseName string, err error) {
	dirPart := path.Dir(rel)
	baseName = path.Base(rel)
	if dirPart == "." {
		curFD, err := unix.FcntlInt(uintptr(dirfd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return -1, "", fmt.Errorf("dup root fd: %w", err)
		}
		return curFD, baseName, nil
	}
	curFD, err := walkCreateDirs(dirfd, strings.Split(dirPart, "/"), dirPerm)
	if err != nil {
		return -1, "", err
	}
	return curFD, baseName, nil
}

func (r *Root) openExistingParentFD(dirfd int, rel string) (parentFD int, baseName string, err error) {
	dirPart := path.Dir(rel)
	baseName = path.Base(rel)
	if dirPart == "." {
		curFD, err := unix.FcntlInt(uintptr(dirfd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return -1, "", fmt.Errorf("dup root fd: %w", err)
		}
		return curFD, baseName, nil
	}
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: resolveStrict,
	}
	fd, err := unix.Openat2(dirfd, dirPart, how)
	if err != nil {
		return -1, "", mapErrno(err)
	}
	return fd, baseName, nil
}

// WriteFileAtomic ensures parent directories safely, writes data to a unique temp file
// via openat2(O_CREAT|O_EXCL), fsyncs the temp file, atomically renames it into place,
// and fsyncs the parent directory. Refuses symlink targets and directories.
func (r *Root) WriteFileAtomic(rel string, data []byte, perm os.FileMode) error {
	if err := ValidateRelPath(rel); err != nil {
		return err
	}
	dirfd, err := r.acquireFD()
	if err != nil {
		return err
	}
	defer r.releaseFD()

	parentFD, baseName, err := r.ensureParentFD(dirfd, rel, 0o755)
	if err != nil {
		return fmt.Errorf("ensure parent for %q: %w", rel, err)
	}
	defer func() { _ = unix.Close(parentFD) }()

	if err := rejectSymlinkOrDir(parentFD, baseName); err != nil {
		return fmt.Errorf("validate target %q: %w", rel, err)
	}

	tmpName, tmpFD, err := openTempFile(parentFD, perm)
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", rel, err)
	}

	renamed := false
	defer func() {
		if tmpFD >= 0 {
			_ = unix.Close(tmpFD)
		}
		if !renamed {
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	if err := writeAllFD(tmpFD, data); err != nil {
		return fmt.Errorf("write temp file for %q: %w", rel, err)
	}
	closeErr := finalizeTempFile(parentFD, tmpFD, tmpName, baseName, rel, perm)
	tmpFD = -1
	if closeErr != nil {
		return closeErr
	}
	renamed = true
	return nil
}

func openTempFile(parentFD int, perm os.FileMode) (string, int, error) {
	tmpName, err := randomTempName()
	if err != nil {
		return "", -1, err
	}
	how := &unix.OpenHow{
		Flags:   unix.O_CREAT | unix.O_EXCL | unix.O_WRONLY | unix.O_CLOEXEC,
		Mode:    uint64(perm.Perm()),
		Resolve: resolveStrict,
	}
	tmpFD, err := unix.Openat2(parentFD, tmpName, how)
	if err != nil {
		return "", -1, mapErrno(err)
	}
	return tmpName, tmpFD, nil
}

// finalizeTempFile always closes tmpFD before returning.
func finalizeTempFile(parentFD, tmpFD int, tmpName, baseName, rel string, perm os.FileMode) error {
	if err := unix.Fchmod(tmpFD, uint32(perm.Perm())); err != nil {
		_ = unix.Close(tmpFD)
		return fmt.Errorf("fchmod temp file for %q: %w", rel, mapErrno(err))
	}
	if err := unix.Fsync(tmpFD); err != nil {
		_ = unix.Close(tmpFD)
		return fmt.Errorf("fsync temp file for %q: %w", rel, mapErrno(err))
	}
	if err := unix.Close(tmpFD); err != nil {
		return fmt.Errorf("close temp file for %q: %w", rel, mapErrno(err))
	}
	if err := unix.Renameat(parentFD, tmpName, parentFD, baseName); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", rel, mapErrno(err))
	}
	if err := fsyncDirFD(parentFD); err != nil {
		return fmt.Errorf("fsync parent directory for %q: %w", rel, err)
	}
	return nil
}

// RemoveFile unlinks a regular file beneath root without following symlinks.
// Directories and symlinks are rejected.
func (r *Root) RemoveFile(rel string) error {
	if err := ValidateRelPath(rel); err != nil {
		return err
	}
	dirfd, err := r.acquireFD()
	if err != nil {
		return err
	}
	defer r.releaseFD()

	parentFD, baseName, err := r.openExistingParentFD(dirfd, rel)
	if err != nil {
		return fmt.Errorf("open parent for %q: %w", rel, err)
	}
	defer func() { _ = unix.Close(parentFD) }()

	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: resolveStrict,
	}
	targetFD, err := unix.Openat2(parentFD, baseName, how)
	if err != nil {
		return fmt.Errorf("stat target %q: %w", rel, mapErrno(err))
	}
	var st unix.Stat_t
	statErr := unix.Fstat(targetFD, &st)
	_ = unix.Close(targetFD)
	if statErr != nil {
		return fmt.Errorf("fstat target %q: %w", rel, mapErrno(statErr))
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return fmt.Errorf("%w: %s", ErrIsDir, rel)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %s", ErrSymlinkEncountered, rel)
	}

	if err := unix.Unlinkat(parentFD, baseName, 0); err != nil {
		return fmt.Errorf("unlink %q: %w", rel, mapErrno(err))
	}
	if err := fsyncDirFD(parentFD); err != nil {
		return fmt.Errorf("fsync parent for %q: %w", rel, err)
	}
	return nil
}

// fsyncDirFD re-opens an O_PATH directory descriptor with O_RDONLY | O_DIRECTORY via
// openat2 so fsync(2) works (Linux forbids fsync directly on O_PATH descriptors).
func fsyncDirFD(dirfd int) error {
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: resolveStrict,
	}
	syncFD, err := unix.Openat2(dirfd, ".", how)
	if err != nil {
		return mapErrno(err)
	}
	defer func() { _ = unix.Close(syncFD) }()
	if err := unix.Fsync(syncFD); err != nil {
		return mapErrno(err)
	}
	return nil
}

// CopyInto copies a regular file at rel from r into dstRoot at the same relative path
// using openat2 on both sides without following symlinks, preserving permission bits.
func (r *Root) CopyInto(dstRoot *Root, rel string) error {
	if dstRoot == nil {
		return fmt.Errorf("%w: nil destination root", ErrInvalidPath)
	}
	srcFile, err := r.OpenRead(rel)
	if err != nil {
		return err
	}
	defer func() { _ = srcFile.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(int(srcFile.Fd()), &st); err != nil {
		return fmt.Errorf("fstat source %q: %w", rel, mapErrno(err))
	}
	perm := os.FileMode(st.Mode & 0o777)

	dstDirFD, err := dstRoot.acquireFD()
	if err != nil {
		return err
	}
	defer dstRoot.releaseFD()

	parentFD, baseName, err := dstRoot.ensureParentFD(dstDirFD, rel, 0o755)
	if err != nil {
		return fmt.Errorf("ensure dst parent for %q: %w", rel, err)
	}
	defer func() { _ = unix.Close(parentFD) }()

	if err := rejectSymlinkOrDir(parentFD, baseName); err != nil {
		return fmt.Errorf("validate dst target %q: %w", rel, err)
	}

	tmpName, tmpFD, err := openTempFile(parentFD, perm)
	if err != nil {
		return fmt.Errorf("create dst temp file for %q: %w", rel, err)
	}
	tmpFile := os.NewFile(uintptr(tmpFD), tmpName)
	renamed := false
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if !renamed {
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	if _, err := io.Copy(tmpFile, srcFile); err != nil {
		return fmt.Errorf("copy %q: %w", rel, err)
	}
	if err := unix.Fchmod(int(tmpFile.Fd()), uint32(perm.Perm())); err != nil {
		return fmt.Errorf("fchmod dst %q: %w", rel, mapErrno(err))
	}
	if err := unix.Fsync(int(tmpFile.Fd())); err != nil {
		return fmt.Errorf("fsync dst %q: %w", rel, mapErrno(err))
	}
	closeErr := tmpFile.Close()
	tmpFile = nil
	if closeErr != nil {
		return fmt.Errorf("close dst %q: %w", rel, closeErr)
	}
	if err := unix.Renameat(parentFD, tmpName, parentFD, baseName); err != nil {
		return fmt.Errorf("rename dst %q: %w", rel, mapErrno(err))
	}
	renamed = true

	if err := fsyncDirFD(parentFD); err != nil {
		return fmt.Errorf("fsync dst parent directory for %q: %w", rel, err)
	}
	return nil
}

// ReadlinkRel reads a symlink target strictly beneath root via openat2 on the
// parent directory plus readlinkat on the leaf, never traversing the symlink.
func (r *Root) ReadlinkRel(rel string) (string, error) {
	if err := ValidateRelPath(rel); err != nil {
		return "", err
	}
	dirfd, err := r.acquireFD()
	if err != nil {
		return "", err
	}
	defer r.releaseFD()

	clean := path.Clean(rel)
	parentRel := path.Dir(clean)
	baseName := path.Base(clean)
	parentFD := dirfd
	closeParent := false
	if parentRel != "." {
		how := &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: resolveStrict,
		}
		pfd, err := unix.Openat2(dirfd, parentRel, how)
		if err != nil {
			return "", fmt.Errorf("openat2 parent %q: %w", parentRel, mapErrno(err))
		}
		parentFD = pfd
		closeParent = true
	}
	if closeParent {
		defer func() { _ = unix.Close(parentFD) }()
	}

	size := 256
	for size <= 4096 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(parentFD, baseName, buf)
		if err != nil {
			return "", fmt.Errorf("readlinkat %q: %w", rel, mapErrno(err))
		}
		if n < size {
			return string(buf[:n]), nil
		}
		size *= 2
	}
	return "", fmt.Errorf("%w: symlink target too long for %q", ErrInvalidPath, rel)
}

// CreateSymlinkRel creates a relative symlink strictly beneath root, refusing
// absolute targets, targets that escape root (even momentarily via ".."), and
// targets entering any .git directory.
func (r *Root) CreateSymlinkRel(rel, target string) error {
	if err := ValidateRelPath(rel); err != nil {
		return err
	}
	if !isSafeRelativeSymlinkTarget(rel, target) {
		return fmt.Errorf("%w: unsafe symlink target %q at %q", ErrPathEscape, target, rel)
	}
	dirfd, err := r.acquireFD()
	if err != nil {
		return err
	}
	defer r.releaseFD()

	parentFD, baseName, err := r.ensureParentFD(dirfd, rel, 0o755)
	if err != nil {
		return fmt.Errorf("ensure parent for symlink %q: %w", rel, err)
	}
	defer func() { _ = unix.Close(parentFD) }()

	if err := rejectSymlinkOrDir(parentFD, baseName); err != nil {
		return fmt.Errorf("validate symlink target %q: %w", rel, err)
	}
	if err := unix.Symlinkat(target, parentFD, baseName); err != nil {
		return fmt.Errorf("symlinkat %q -> %q: %w", rel, target, mapErrno(err))
	}
	if err := fsyncDirFD(parentFD); err != nil {
		return fmt.Errorf("fsync parent directory for symlink %q: %w", rel, err)
	}
	return nil
}

func isSafeRelativeSymlinkTarget(rel, target string) bool {
	if target == "" || strings.ContainsRune(target, 0) || strings.HasPrefix(target, "/") || strings.ContainsRune(target, '\\') {
		return false
	}
	cleanRel := path.Clean(rel)
	var cur []string
	if parent := path.Dir(cleanRel); parent != "." {
		cur = strings.Split(parent, "/")
	}
	for seg := range strings.SplitSeq(target, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(cur) == 0 {
				return false
			}
			cur = cur[:len(cur)-1]
		case ".git":
			return false
		default:
			cur = append(cur, seg)
		}
	}
	return len(cur) > 0
}

func rejectSymlinkOrDir(parentFD int, baseName string) error {
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: resolveStrict,
	}
	fd, err := unix.Openat2(parentFD, baseName, how)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return mapErrno(err)
	}
	var st unix.Stat_t
	statErr := unix.Fstat(fd, &st)
	_ = unix.Close(fd)
	if statErr != nil {
		return mapErrno(statErr)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return ErrIsDir
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return ErrSymlinkEncountered
	}
	return nil
}

func writeAllFD(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return mapErrno(err)
		}
		data = data[n:]
	}
	return nil
}

func randomTempName() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate temp filename: %w", err)
	}
	return ".rail-tmp-" + hex.EncodeToString(b[:]), nil
}

func mapErrno(err error) error {
	switch {
	case errors.Is(err, unix.ENOSYS):
		return fmt.Errorf("%w: %w", ErrOpenat2Unsupported, err)
	case errors.Is(err, unix.EXDEV):
		return fmt.Errorf("%w: %w", ErrPathEscape, err)
	case errors.Is(err, unix.ELOOP):
		return fmt.Errorf("%w: %w", ErrSymlinkEncountered, err)
	case errors.Is(err, unix.ENOENT):
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	case errors.Is(err, unix.EISDIR):
		return fmt.Errorf("%w: %w", ErrIsDir, err)
	default:
		return err
	}
}

func isNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}
