package traefikoidc

import (
	"context"
	"testing"
	"time"
)

// After StopAllTasks (plugin Close) the started flag stays set, so StartMonitoring must detect the
// stopped task and resume.
func TestStartMonitoring_ResumesAfterTeardown(t *testing.T) {
	ResetGlobalMemoryMonitor()
	defer ResetGlobalMemoryMonitor()

	mm := GetGlobalMemoryMonitor()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mm.StartMonitoring(ctx, time.Second)
	if !GetResourceManager().IsTaskRunning("memory-monitor") {
		t.Fatal("precondition: memory monitoring should be running after first StartMonitoring")
	}

	// Stop the task as plugin Close does.
	if err := GetResourceManager().StopBackgroundTask("memory-monitor"); err != nil {
		t.Fatalf("stop background task: %v", err)
	}
	if GetResourceManager().IsTaskRunning("memory-monitor") {
		t.Fatal("precondition: task should be stopped after teardown")
	}

	// A recreated instance resumes monitoring.
	mm.StartMonitoring(ctx, time.Second)
	if !GetResourceManager().IsTaskRunning("memory-monitor") {
		t.Fatal("memory monitoring must resume after teardown + recreate; globalMonitoringStarted was left set")
	}
}
