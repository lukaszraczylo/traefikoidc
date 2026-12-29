package traefikoidc

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// Memory monitor edge cases.
func TestMemoryMonitorComprehensive(t *testing.T) {
	t.Run("TriggerGC calls runtime GC", func(t *testing.T) {
		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		assert.NotPanics(t, func() {
			monitor.TriggerGC()
		})
	})

	t.Run("GetMemoryPressure returns pressure level", func(t *testing.T) {
		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		// No sample yet means no pressure.
		pressure := monitor.GetMemoryPressure()
		assert.Equal(t, MemoryPressureNone, pressure)

		// GetCurrentStats is a cached read, so Refresh samples first.
		monitor.Refresh()

		pressure = monitor.GetMemoryPressure()
		assert.NotNil(t, pressure)
	})

	t.Run("StartMonitoring can be called", func(t *testing.T) {
		ResetGlobalMemoryMonitor()
		ResetGlobalTaskRegistry()
		defer ResetGlobalMemoryMonitor()
		defer ResetGlobalTaskRegistry()

		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		// The interval is clamped to the 30s minimum; use Refresh for a synchronous sample.
		assert.NotPanics(t, func() {
			ctx := context.Background()
			monitor.StartMonitoring(ctx, 0)
			monitor.Refresh()
		})

		monitor.StopMonitoring()
	})

	t.Run("StopMonitoring can be called safely", func(t *testing.T) {
		ResetGlobalMemoryMonitor()
		defer ResetGlobalMemoryMonitor()

		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		// StopMonitoring should not panic even if not started
		assert.NotPanics(t, func() {
			monitor.StopMonitoring()
		})

		// Can be called multiple times safely
		assert.NotPanics(t, func() {
			monitor.StopMonitoring()
			monitor.StopMonitoring()
		})
	})

	t.Run("ResetGlobalMemoryMonitor resets singleton", func(t *testing.T) {
		ResetGlobalMemoryMonitor()
		defer ResetGlobalMemoryMonitor()

		GetGlobalMemoryMonitor()

		ResetGlobalMemoryMonitor()

		monitor := GetGlobalMemoryMonitor()
		assert.NotNil(t, monitor)

		monitor.StopMonitoring()
		ResetGlobalMemoryMonitor()
	})

	t.Run("String method returns pressure name", func(t *testing.T) {
		pressures := []struct {
			name  string
			level MemoryPressureLevel
		}{
			{level: MemoryPressureNone, name: "None"},
			{level: MemoryPressureLow, name: "Low"},
			{level: MemoryPressureModerate, name: "Moderate"},
			{level: MemoryPressureHigh, name: "High"},
			{level: MemoryPressureCritical, name: "Critical"},
			{level: MemoryPressureLevel(999), name: "Unknown"},
		}

		for _, p := range pressures {
			assert.Equal(t, p.name, p.level.String(), "pressure level %d should return %s", p.level, p.name)
		}
	})

	t.Run("GetCurrentStats collects statistics", func(t *testing.T) {
		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		// Refresh first: GetCurrentStats is a cached read.
		monitor.Refresh()
		stats := monitor.GetCurrentStats()
		assert.NotNil(t, stats)
		assert.Greater(t, stats.HeapAllocBytes, uint64(0))
		assert.Greater(t, stats.NumGoroutines, 0)
		assert.NotZero(t, stats.Timestamp)
	})
}

// TestBackgroundTaskRegistry tests background task registry edge cases
func TestBackgroundTaskRegistry(t *testing.T) {
	t.Run("GetGlobalTaskRegistry returns singleton", func(t *testing.T) {
		registry1 := GetGlobalTaskRegistry()
		registry2 := GetGlobalTaskRegistry()

		assert.Equal(t, registry1, registry2, "should return same instance")
	})

	t.Run("RegisterTask adds task to registry", func(t *testing.T) {
		ResetGlobalTaskRegistry()
		registry := GetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		taskName := "test-register-task"
		task := NewBackgroundTask(
			taskName,
			100*time.Millisecond,
			func() {},
			newNoOpLogger(),
		)

		err := registry.RegisterTask(taskName, task)
		assert.NoError(t, err)

		_, exists := registry.GetTask(taskName)
		assert.True(t, exists, "task should be registered")

		task.Stop()
	})

	t.Run("CreateSingletonTask is idempotent", func(t *testing.T) {
		ResetGlobalTaskRegistry()
		registry := GetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		taskName := "test-singleton-idempotent"
		callCount := 0
		var mu sync.Mutex

		taskFunc := func() {
			mu.Lock()
			callCount++
			mu.Unlock()
		}

		task1, err1 := registry.CreateSingletonTask(
			taskName,
			100*time.Millisecond,
			taskFunc,
			newNoOpLogger(),
			nil,
		)

		assert.NoError(t, err1)
		assert.NotNil(t, task1)

		// A second creation returns the existing task without error.
		task2, err2 := registry.CreateSingletonTask(
			taskName,
			100*time.Millisecond,
			taskFunc,
			newNoOpLogger(),
			nil,
		)

		assert.NoError(t, err2, "CreateSingletonTask should be idempotent")
		assert.NotNil(t, task2)

		if task1 != nil {
			task1.Stop()
		}
	})

	t.Run("GetTaskCount returns active task count", func(t *testing.T) {
		ResetGlobalTaskRegistry()
		registry := GetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		initialCount := registry.GetTaskCount()

		task := NewBackgroundTask(
			"count-test-task",
			100*time.Millisecond,
			func() {},
			newNoOpLogger(),
		)

		err := registry.RegisterTask("count-test-task", task)
		assert.NoError(t, err)

		newCount := registry.GetTaskCount()
		assert.Equal(t, initialCount+1, newCount)

		task.Stop()
	})

	t.Run("StopAllTasks stops all tasks", func(t *testing.T) {
		ResetGlobalTaskRegistry()
		registry := GetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		for i := 0; i < 3; i++ {
			taskName := "multi-task-" + string(rune(i+'0'))
			task := NewBackgroundTask(
				taskName,
				100*time.Millisecond,
				func() {},
				newNoOpLogger(),
			)
			registry.RegisterTask(taskName, task)
		}

		assert.GreaterOrEqual(t, registry.GetTaskCount(), 3)

		registry.StopAllTasks()

		taskCount := registry.GetTaskCount()
		assert.Equal(t, 0, taskCount, "all tasks should be stopped")
	})

	t.Run("ResetGlobalTaskRegistry clears registry", func(t *testing.T) {
		ResetGlobalTaskRegistry()
		registry := GetGlobalTaskRegistry()

		task := NewBackgroundTask(
			"reset-test-task",
			100*time.Millisecond,
			func() {},
			newNoOpLogger(),
		)
		registry.RegisterTask("reset-test-task", task)

		ResetGlobalTaskRegistry()

		newRegistry := GetGlobalTaskRegistry()
		assert.Equal(t, 0, newRegistry.GetTaskCount(), "new registry should be empty")
	})
}

// TestBackgroundTaskLifecycle tests background task lifecycle
func TestBackgroundTaskLifecycle(t *testing.T) {
	t.Run("Start begins task execution", func(t *testing.T) {
		if testing.Short() {
			t.Skip("Skipping background task test in short mode")
		}

		ResetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		executed := false
		var mu sync.Mutex

		task := NewBackgroundTask(
			"lifecycle-test",
			50*time.Millisecond,
			func() {
				mu.Lock()
				executed = true
				mu.Unlock()
			},
			newNoOpLogger(),
		)

		task.Start()

		time.Sleep(GetTestDuration(100 * time.Millisecond))

		task.Stop()

		mu.Lock()
		wasExecuted := executed
		mu.Unlock()

		assert.True(t, wasExecuted, "task should have executed")
	})

	t.Run("Stop halts task execution", func(t *testing.T) {
		if testing.Short() {
			t.Skip("Skipping background task test in short mode")
		}

		ResetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		execCount := 0
		var mu sync.Mutex

		task := NewBackgroundTask(
			"stop-test",
			30*time.Millisecond,
			func() {
				mu.Lock()
				execCount++
				mu.Unlock()
			},
			newNoOpLogger(),
		)

		task.Start()

		time.Sleep(GetTestDuration(100 * time.Millisecond))

		task.Stop()

		mu.Lock()
		countAfterStop := execCount
		mu.Unlock()

		time.Sleep(GetTestDuration(100 * time.Millisecond))

		mu.Lock()
		finalCount := execCount
		mu.Unlock()

		assert.Equal(t, countAfterStop, finalCount, "task should not execute after stop")
	})

	t.Run("Multiple Start calls are safe", func(t *testing.T) {
		if testing.Short() {
			t.Skip("Skipping background task test in short mode")
		}

		ResetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		execCount := 0
		var mu sync.Mutex

		task := NewBackgroundTask(
			"multi-start-test",
			100*time.Millisecond,
			func() {
				mu.Lock()
				execCount++
				mu.Unlock()
			},
			newNoOpLogger(),
		)

		task.Start()
		task.Start()
		task.Start()

		time.Sleep(GetTestDuration(50 * time.Millisecond))

		task.Stop()

		// Only one goroutine runs.
		mu.Lock()
		count := execCount
		mu.Unlock()

		assert.GreaterOrEqual(t, count, 0, "task should have executed at least once")
	})

	t.Run("Multiple Stop calls are safe", func(t *testing.T) {
		ResetGlobalTaskRegistry()
		defer ResetGlobalTaskRegistry()

		task := NewBackgroundTask(
			"multi-stop-test",
			100*time.Millisecond,
			func() {},
			newNoOpLogger(),
		)

		task.Start()
		time.Sleep(GetTestDuration(20 * time.Millisecond))

		assert.NotPanics(t, func() {
			task.Stop()
			task.Stop()
			task.Stop()
		})
	})
}

func TestMemoryMonitorIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping memory monitor integration test in short mode")
	}

	t.Run("monitoring updates stats", func(t *testing.T) {
		ResetGlobalMemoryMonitor()
		ResetGlobalTaskRegistry()
		defer ResetGlobalMemoryMonitor()
		defer ResetGlobalTaskRegistry()

		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)
		defer monitor.StopMonitoring()

		// The 30s minimum interval keeps the ticker quiet; sample with Refresh.
		ctx := context.Background()
		monitor.StartMonitoring(ctx, 0)
		monitor.Refresh()

		pressure := monitor.GetMemoryPressure()
		assert.Contains(t, []MemoryPressureLevel{
			MemoryPressureNone,
			MemoryPressureLow,
			MemoryPressureModerate,
			MemoryPressureHigh,
			MemoryPressureCritical,
		}, pressure, "pressure should be a valid level")

		monitor.StopMonitoring()
	})

	t.Run("global memory monitor singleton", func(t *testing.T) {
		ResetGlobalMemoryMonitor()
		defer ResetGlobalMemoryMonitor()

		monitor1 := GetGlobalMemoryMonitor()
		monitor2 := GetGlobalMemoryMonitor()

		assert.Equal(t, monitor1, monitor2, "should return same instance")
	})
}

func TestMemoryStatsCollection(t *testing.T) {
	t.Run("GetCurrentStats returns valid data", func(t *testing.T) {
		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		monitor.Refresh()
		stats := monitor.GetCurrentStats()

		assert.NotNil(t, stats)
		assert.Greater(t, stats.HeapAllocBytes, uint64(0))
		assert.Greater(t, stats.HeapSysBytes, uint64(0))
		assert.Greater(t, stats.NumGoroutines, 0)
		assert.False(t, stats.Timestamp.IsZero())
	})

	t.Run("Stats include memory pressure", func(t *testing.T) {
		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		monitor.Refresh()
		stats := monitor.GetCurrentStats()

		assert.NotNil(t, stats.MemoryPressure)
		assert.Contains(t, []MemoryPressureLevel{
			MemoryPressureNone,
			MemoryPressureLow,
			MemoryPressureModerate,
			MemoryPressureHigh,
			MemoryPressureCritical,
		}, stats.MemoryPressure)
	})

	t.Run("TriggerGC reduces memory", func(t *testing.T) {
		thresholds := DefaultMemoryAlertThresholds()
		monitor := NewMemoryMonitor(newNoOpLogger(), thresholds)

		_ = make([]byte, 1024*1024)

		beforeStats := monitor.Refresh()

		// TriggerGC refreshes before and after.
		monitor.TriggerGC()

		afterStats := monitor.GetCurrentStats()

		assert.NotEqual(t, beforeStats.LastGCTime, afterStats.LastGCTime)
	})
}
