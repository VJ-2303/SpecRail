package cli

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"rail/internal/redact"
)

// artifactWriter persists redacted JSONL events, attempt diffs/reports, and
// conversation transcripts under $XDG_STATE_HOME/rail/runs/<run_id>/.
type artifactWriter struct {
	mu       sync.Mutex
	runDir   string
	redactor *redact.Redactor
}

func newArtifactWriter(runsBaseDir, runID string, redactor *redact.Redactor) (*artifactWriter, error) {
	runDir := filepath.Join(runsBaseDir, runID)
	for _, sub := range []string{runDir, filepath.Join(runDir, "attempts"), filepath.Join(runDir, "archives")} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			return nil, fmt.Errorf("create artifact dir %q: %w", sub, err)
		}
	}
	return &artifactWriter{
		runDir:   runDir,
		redactor: redactor,
	}, nil
}

func (w *artifactWriter) appendEvent(event map[string]any) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	entry := make(map[string]any, len(event)+1)
	for k, v := range event {
		entry[k] = v
	}
	entry["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := jsonv2.Marshal(entry)
	if err != nil {
		return err
	}
	safe := append(w.redactor.RedactBytes(raw), '\n')

	p := filepath.Join(w.runDir, "events.jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(safe)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func (w *artifactWriter) writeAttemptFiles(stepIdx, revNum, attemptNum int, diffText string, report any) (diffPath, reportPath string, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	base := fmt.Sprintf("step-%d-rev-%d-att-%d", stepIdx, revNum, attemptNum)
	diffPath = filepath.Join(w.runDir, "attempts", base+".diff")
	reportPath = filepath.Join(w.runDir, "attempts", base+".json")

	redactedDiff := w.redactor.RedactString(diffText)
	if err := os.WriteFile(diffPath, []byte(redactedDiff), 0o600); err != nil {
		return "", "", err
	}
	rawReport, err := jsonv2.Marshal(report)
	if err != nil {
		return diffPath, "", err
	}
	safeReport := w.redactor.RedactBytes(rawReport)
	if err := writeFileAtomic(reportPath, append(safeReport, '\n'), 0o600); err != nil {
		return diffPath, "", err
	}
	return diffPath, reportPath, nil
}

func (w *artifactWriter) writeConversation(messages any) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	raw, err := jsonv2.Marshal(messages)
	if err != nil {
		return err
	}
	safe := w.redactor.RedactBytes(raw)
	p := filepath.Join(w.runDir, "conversation.json")
	return writeFileAtomic(p, append(safe, '\n'), 0o600)
}

func (w *artifactWriter) writeResetArchive(revNum int, diffText string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	p := filepath.Join(w.runDir, "archives", fmt.Sprintf("rev-%d-reset.diff", revNum))
	// Preserve any non-empty archive captured before an earlier crash/retry reset the worktree.
	if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
		return p, nil
	}
	redacted := w.redactor.RedactString(diffText)
	if err := writeFileAtomic(p, []byte(redacted), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rail-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
