package cli

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"

	"rail/internal/plan"
	"rail/internal/store"
	"rail/internal/verifier"
	"rail/internal/workspace"
)

var errCommitScopeViolation = errors.New("commit scope violation")

func (c *coordinator) commitStep2PC(
	ctx context.Context,
	runRow *store.Run,
	stepPK string,
	stepIdx int,
	step plan.Step,
	totalSteps int,
	wtRoot *workspace.Root,
	pe *plan.PolicyEngine,
	assignmentHash string,
	excludePaths map[string]bool,
	gate *verifier.GateResult,
) (string, error) {
	if len(step.RegressionCmd) > 0 && (gate == nil || !gate.RegressionRan) {
		return "", errors.New("refusing to commit: regression_cmd did not run")
	}

	oracleExpected := verifier.OracleDigests(step.OracleTests)
	if err := verifier.VerifyOracleIntegrity(wtRoot, pe.OraclePaths(), oracleExpected); err != nil {
		return "", fmt.Errorf("%w: %w", errCommitScopeViolation, err)
	}

	changed, err := workspace.ChangedPaths(ctx, wtRoot.Dir(), excludePaths)
	if err != nil {
		return "", fmt.Errorf("changed paths before 2PC commit: %w", err)
	}
	stagePaths := make([]string, 0, len(changed))
	sourceChanged := make([]string, 0, len(changed))
	for _, p := range changed {
		clean := path.Clean(p)
		if excludePaths[clean] {
			continue
		}
		if _, isOracle := oracleExpected[clean]; isOracle {
			stagePaths = append(stagePaths, clean)
			continue
		}
		if err := pe.AuthorizeWrite(clean); err != nil {
			return "", fmt.Errorf("%w: refusing to commit unauthorized path %s: %w", errCommitScopeViolation, clean, err)
		}
		stagePaths = append(stagePaths, clean)
		sourceChanged = append(sourceChanged, clean)
	}
	if len(sourceChanged) == 0 {
		return "", fmt.Errorf("%w: refusing to commit with no authorized source changes", errCommitScopeViolation)
	}
	slices.Sort(stagePaths)
	stagePaths = slices.Compact(stagePaths)

	// Re-verify candidate_hash using the exact same cacheCmd key format as verifier.RunGate.
	hashes, err := workspace.HashFiles(wtRoot, sourceChanged)
	if err != nil {
		return "", fmt.Errorf("re-hash before 2PC commit: %w", err)
	}
	cacheCmd := verifier.CandidateCacheCmd(step.VerifyCmd, step.RegressionCmd, "verify")
	candHash, err := plan.ComputeCandidateHash(assignmentHash, cacheCmd, hashes)
	if err != nil {
		return "", err
	}
	if gate != nil && gate.CandidateHash != "" && candHash != gate.CandidateHash {
		return "", fmt.Errorf("candidate_hash drift before commit (%s != %s)", candHash, gate.CandidateHash)
	}

	// Phase 1: write tree + persist pending_commit_json.
	expectedParent := runRow.CurrentCommit
	treeSHA, err := workspace.WriteTree2PC(ctx, wtRoot.Dir(), stagePaths)
	if err != nil {
		return "", fmt.Errorf("2PC write-tree: %w", err)
	}
	if err := c.db.SetPendingCommit(ctx, runRow.RunID, store.PendingCommit{
		ExpectedParentSHA: expectedParent,
		TreeSHA:           treeSHA,
		StepID:            step.ID,
		StepIndex:         stepIdx,
		CandidateHash:     candHash,
		ChangedPaths:      stagePaths,
	}); err != nil {
		return "", fmt.Errorf("2PC persist pending commit: %w", err)
	}

	// Phase 2: commit --no-verify + verify HEAD triplet + atomic DB finalize.
	msg := fmt.Sprintf("rail(%s): %s\n\nRun-ID: %s\nCandidate-Hash: %s\n", step.ID, step.Objective, runRow.RunID, candHash)
	commitSHA, err := workspace.Commit2PC(ctx, wtRoot.Dir(), msg)
	if err != nil {
		return "", fmt.Errorf("2PC commit: %w", err)
	}
	trip, err := workspace.InspectHeadTriplet(ctx, wtRoot.Dir())
	if err != nil {
		return "", fmt.Errorf("2PC inspect HEAD triplet: %w", err)
	}
	if trip.Head != commitSHA || trip.Tree != treeSHA || trip.Parent != expectedParent {
		return "", fmt.Errorf("2PC HEAD triplet mismatch: head=%s tree=%s parent=%s (want tree=%s parent=%s)",
			trip.Head, trip.Tree, trip.Parent, treeSHA, expectedParent)
	}

	runDone := stepIdx+1 >= totalSteps
	if err := c.db.CompleteStepCommit(ctx, runRow.RunID, stepPK, commitSHA, expectedParent, treeSHA, stepIdx+1, runDone); err != nil {
		return "", fmt.Errorf("2PC finalize DB: %w", err)
	}
	runRow.CurrentCommit = commitSHA
	runRow.ActiveStepIndex = stepIdx + 1
	if runDone {
		runRow.Status = store.RunStatusSucceeded
	}
	return commitSHA, nil
}
