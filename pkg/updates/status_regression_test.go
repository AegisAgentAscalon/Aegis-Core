package updates

import (
	"context"
	"errors"
	"testing"
)

func TestStatusPreservesCachedReleaseCheckedAt(t *testing.T) {
	ctx := context.Background()
	cfg, artifactPath, artifactHash := testUpdateFiles(t, "1.2.0")
	writeManifest(t, cfg.Source.ManifestPath, testManifest(cfg, "1.2.0", artifactPath, artifactHash))
	svc, err := NewRecordOnlyService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := svc.CheckForUpdates(ctx)
	if err != nil || checked.LatestRelease == nil || checked.LatestRelease.CheckedAt.IsZero() {
		t.Fatalf("check result = %+v, %v", checked, err)
	}
	opened, err := NewRecordOnlyService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	status, err := opened.GetStatus(ctx)
	if err != nil || status.LatestRelease == nil || !status.LatestRelease.CheckedAt.Equal(checked.LatestRelease.CheckedAt) {
		t.Fatalf("cached status = %+v, %v, want release checked at %s", status, err, checked.LatestRelease.CheckedAt)
	}
}

func TestStatusPropagatesCancellationDuringStagedValidation(t *testing.T) {
	svc, _ := stageInternalRecordOnlyUpdate(t, "1.2.0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const checkBudget = 1024
	probe := &cancelAfterChecks{Context: ctx, cancel: cancel, left: checkBudget}
	status, err := svc.GetStatus(probe)
	if err != nil || !status.Verified {
		t.Fatalf("staged status = %+v, %v", status, err)
	}

	// Count the same path through the status operation so cancellation lands in
	// staged validation after storage admission, regardless of platform checks.
	duringValidation := &cancelAfterChecks{Context: ctx, cancel: cancel, left: checkBudget - probe.left - 2}
	if status, err := svc.GetStatus(duringValidation); !errors.Is(err, ErrContextCanceled) {
		t.Fatalf("canceled status = %+v, %v, want %v", status, err, ErrContextCanceled)
	}
}

func TestConfigureLaneCancellationPreservesCurrentLane(t *testing.T) {
	ctx := context.Background()
	target, _ := stageInternalRecordOnlyUpdate(t, "1.2.0")
	cfg := target.cfg
	cfg.Source.SourceID = "original"
	svc, err := NewRecordOnlyService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CheckForUpdates(ctx); err != nil {
		t.Fatal(err)
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	const checkBudget = 1024
	probe := &cancelAfterChecks{Context: cancelCtx, cancel: cancel, left: checkBudget}
	next := LaneConfig{Source: target.cfg.Source}
	if status, err := svc.ConfigureLane(probe, next); err != nil || !status.Verified {
		t.Fatalf("target status = %+v, %v", status, err)
	}
	if _, err := svc.ConfigureSource(ctx, cfg.Source); err != nil {
		t.Fatal(err)
	}

	// Cancel at the last context check on the same successful switch path.
	canceledSwitch := &cancelAfterChecks{Context: cancelCtx, cancel: cancel, left: checkBudget - probe.left}
	if status, err := svc.ConfigureLane(canceledSwitch, next); !errors.Is(err, ErrContextCanceled) {
		t.Fatalf("canceled lane switch = %+v, %v, want %v", status, err, ErrContextCanceled)
	}
	if status, err := svc.GetStatus(ctx); err != nil || status.Source != sourceSummary(cfg.Source) || status.Verified {
		t.Fatalf("current status after cancellation = %+v, %v, want original lane", status, err)
	}
}

func TestDownloadRefreshesObsoleteCachedReleaseAfterReopen(t *testing.T) {
	ctx := context.Background()
	svc, _ := stageInternalRecordOnlyUpdate(t, "1.2.0")
	envelope, err := svc.GetLifecycleEnvelope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	handoff, err := svc.RecordPackageHandoff(ctx, PackageHandoffRequest{
		ExpectedRevision: envelope.Revision, IdempotencyKey: "initial-handoff", ConsumerID: "test-consumer",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := svc.cfg
	cfg.CurrentVersion = "1.2.0"
	opened, err := NewRecordOnlyService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := opened.DownloadUpdate(ctx, "1.2.0"); !errors.Is(err, ErrNoUpdateAvailable) {
		t.Fatalf("installed release download = %+v, %v, want %v", result, err, ErrNoUpdateAvailable)
	}
	_, artifactPath, artifactHash := testUpdateFiles(t, "1.3.0")
	writeManifest(t, cfg.Source.ManifestPath, testManifest(cfg, "1.3.0", artifactPath, artifactHash))
	if result, err := opened.DownloadUpdate(ctx, ""); err != nil || result.Version != "1.3.0" {
		t.Fatalf("latest download = %+v, %v, want 1.3.0", result, err)
	}
	preserved, err := opened.GetLifecycleEnvelope(ctx)
	if err != nil || preserved.LifecycleID != handoff.Envelope.LifecycleID || preserved.Revision != handoff.Envelope.Revision || preserved.Phase != LifecyclePhaseHandoffRecorded {
		t.Fatalf("preserved lifecycle = %+v, %v, want recorded handoff %+v", preserved, err, handoff.Envelope)
	}
	cfg.CurrentVersion = "1.3.0"
	upgraded, err := NewRecordOnlyService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := upgraded.DownloadUpdate(ctx, ""); !errors.Is(err, ErrNoUpdateAvailable) {
		t.Fatalf("latest download after upgrade = %+v, %v, want %v", result, err, ErrNoUpdateAvailable)
	}
}
