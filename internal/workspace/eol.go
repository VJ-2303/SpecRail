package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
)

// DeletedDigest is the sentinel digest recorded for files that do not exist.
const DeletedDigest = "<deleted>"

// DirDigest is the sentinel digest recorded for directory entries (e.g., git submodules).
const DirDigest = "<dir>"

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
	switch {
	case hasLF && hasCRLF:
		return LineEndingMixed, eofNewline
	case hasCRLF:
		return LineEndingCRLF, eofNewline
	case hasLF:
		return LineEndingLF, eofNewline
	default:
		return LineEndingNone, eofNewline
	}
}

// NormalizeLineEndings converts data to match target line endings while preserving
// mixed or line-ending-free inputs unchanged.
func NormalizeLineEndings(data []byte, target LineEnding) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	switch target {
	case LineEndingCRLF:
		// Collapse existing CRLF to LF first so we never produce CRCRLF.
		lf := strings.ReplaceAll(string(out), "\r\n", "\n")
		return []byte(strings.ReplaceAll(lf, "\n", "\r\n"))
	case LineEndingLF:
		return []byte(strings.ReplaceAll(string(out), "\r\n", "\n"))
	default:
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
			if isNotFound(err) {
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
			case isNotFound(err):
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

const maxHashFileBytes = 64 << 20 // 64 MiB safety cap per hashed file

type candidateDigestEntry struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

type canonicalCandidate struct {
	AssignmentHash string                 `json:"assignment_hash"`
	VerifyCmd      []string               `json:"verify_cmd"`
	Files          []candidateDigestEntry `json:"files"`
}

// ComputeCandidateHash returns the deterministic SHA-256 hex digest over
// assignmentHash, verifyCmd, and cleaned sorted (relPath, digest) pairs using
// RFC 8785 canonical JSON matching plan.ComputeCandidateHash.
func ComputeCandidateHash(assignmentHash string, verifyCmd []string, hashes map[string]string) string {
	cleaned := make(map[string]string, len(hashes))
	for p, d := range hashes {
		cleaned[path.Clean(p)] = d
	}
	paths := make([]string, 0, len(cleaned))
	for p := range cleaned {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	files := make([]candidateDigestEntry, len(paths))
	for i, p := range paths {
		files[i] = candidateDigestEntry{
			Path:   p,
			Digest: cleaned[p],
		}
	}

	cmdCopy := make([]string, len(verifyCmd))
	copy(cmdCopy, verifyCmd)

	payload, err := jsonv2.Marshal(canonicalCandidate{
		AssignmentHash: assignmentHash,
		VerifyCmd:      cmdCopy,
		Files:          files,
	})
	if err != nil {
		// Marshaling only strings and structs of strings cannot fail.
		panic(fmt.Sprintf("marshal canonical candidate: %v", err))
	}
	jv := jsontext.Value(payload)
	if err := jv.Canonicalize(); err != nil {
		panic(fmt.Sprintf("canonicalize candidate JSON: %v", err))
	}
	sum := sha256.Sum256(jv)
	return hex.EncodeToString(sum[:])
}
