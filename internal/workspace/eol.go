package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	DeletedDigest = "<deleted>"
	DirDigest     = "<dir>"
)

// LineEnding describes a file's detected line-ending style.
type LineEnding string

const (
	LineEndingNone  LineEnding = "NONE"
	LineEndingLF    LineEnding = "LF"
	LineEndingCRLF  LineEnding = "CRLF"
	LineEndingMixed LineEnding = "MIXED"
)

// DetectEOL inspects raw file bytes and returns the dominant line-ending convention
// along with whether the file ends with a newline byte ('\n').
func DetectEOL(data []byte) (LineEnding, bool) {
	var hasLF, hasCRLF bool
	for i := range data {
		if data[i] != '\n' {
			continue
		}
		if i > 0 && data[i-1] == '\r' {
			hasCRLF = true
		} else {
			hasLF = true
		}
		if hasLF && hasCRLF {
			break
		}
	}
	eofNewline := len(data) > 0 && data[len(data)-1] == '\n'
	return classifyEOL(hasLF, hasCRLF), eofNewline
}

func classifyEOL(hasLF, hasCRLF bool) LineEnding {
	switch {
	case hasLF && hasCRLF:
		return LineEndingMixed
	case hasCRLF:
		return LineEndingCRLF
	case hasLF:
		return LineEndingLF
	default:
		return LineEndingNone
	}
}

// NormalizeLineEndings converts data to match target line endings while preserving
// mixed or line-ending-free inputs unchanged.
func NormalizeLineEndings(data []byte, target LineEnding) []byte {
	switch target {
	case LineEndingCRLF:
		// Collapse existing CRLF to LF first so we never produce CRCRLF.
		lf := strings.ReplaceAll(string(data), "\r\n", "\n")
		return []byte(strings.ReplaceAll(lf, "\n", "\r\n"))
	case LineEndingLF:
		return []byte(strings.ReplaceAll(string(data), "\r\n", "\n"))
	default:
		out := make([]byte, len(data))
		copy(out, data)
		return out
	}
}

// HashFiles computes SHA-256 hex digests for each relPath inside root via openat2.
// Missing files are recorded as DeletedDigest ("<deleted>").
func HashFiles(root *Root, relPaths []string) (map[string]string, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: nil root", ErrInvalidPath)
	}
	hashes := make(map[string]string, len(relPaths))
	for _, rel := range relPaths {
		if _, seen := hashes[rel]; seen {
			continue
		}
		data, err := root.ReadFile(rel, maxHashFileBytes)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				hashes[rel] = DeletedDigest
				continue
			}
			return nil, fmt.Errorf("hash %q: %w", rel, err)
		}
		sum := sha256.Sum256(data)
		hashes[rel] = hex.EncodeToString(sum[:])
	}
	return hashes, nil
}

// HashMonitoredFiles computes deterministic digests for drift and protection
// monitoring across arbitrary repositories without failing on legitimate tracked
// symlinks, git submodule directories, or files larger than maxHashFileBytes.
// Regular files are streamed directly through SHA-256 (identical hex digests to
// HashFiles), missing paths record DeletedDigest, symlinks record
// "symlink:<sha256(target)>" without traversal, and directories record DirDigest.
func HashMonitoredFiles(root *Root, relPaths []string) (map[string]string, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: nil root", ErrInvalidPath)
	}
	hashes := make(map[string]string, len(relPaths))
	for _, rel := range relPaths {
		if _, seen := hashes[rel]; seen {
			continue
		}
		f, err := root.OpenRead(rel)
		if err != nil {
			switch {
			case errors.Is(err, ErrNotFound):
				hashes[rel] = DeletedDigest
				continue
			case errors.Is(err, ErrSymlinkEncountered):
				target, lerr := root.ReadlinkRel(rel)
				if lerr != nil {
					return nil, fmt.Errorf("hash symlink %q: %w", rel, lerr)
				}
				sum := sha256.Sum256([]byte(target))
				hashes[rel] = "symlink:" + hex.EncodeToString(sum[:])
				continue
			case errors.Is(err, ErrIsDir):
				hashes[rel] = DirDigest
				continue
			default:
				return nil, fmt.Errorf("hash %q: %w", rel, err)
			}
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("hash %q: %w", rel, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close %q: %w", rel, closeErr)
		}
		hashes[rel] = hex.EncodeToString(h.Sum(nil))
	}
	return hashes, nil
}

const maxHashFileBytes = 64 << 20
