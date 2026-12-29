package traefikoidc

import (
	"context"
	"testing"
	"time"
)

// StopMonitoring must stop the "memory-monitor" task in the ResourceManager, where
// CreateSingletonTask stores it, and clear globalMonitoringStarted.
func TestR178_StopMonitoringActuallyStopsGlobalTask(t *testing.T) {
	ResetGlobalMemoryMonitor()
	ResetGlobalTaskRegistry()
	defer ResetGlobalMemoryMonitor()
	defer ResetGlobalTaskRegistry()

	mm := GetGlobalMemoryMonitor()
	mm.StartMonitoring(context.Background(), 50*time.Millisecond)

	if !GetResourceManager().IsTaskRunning("memory-monitor") {
		t.Fatal("precondition: memory monitoring should be running after StartMonitoring")
	}
	if !mm.IsMonitoringActive() {
		t.Fatal("precondition: IsMonitoringActive should be true after StartMonitoring")
	}

	mm.StopMonitoring()

	if mm.IsMonitoringActive() {
		t.Fatal("StopMonitoring must clear the global started flag (previously it never stopped the task)")
	}
	if GetResourceManager().IsTaskRunning("memory-monitor") {
		t.Fatal("StopMonitoring must actually stop the singleton ticker goroutine")
	}
}
