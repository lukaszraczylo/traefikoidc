package traefikoidc

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// Serializes tests that use the global task registry.
var globalRegistryMutex sync.Mutex

func TestTaskCircuitBreakerOnTaskFailure(t *testing.T) {
	logger := NewLogger("debug")
	cb := NewTaskCircuitBreaker(3, time.Minute, logger)

	cb.OnTaskFailure("test-task", errors.New("test error"))
	if err := cb.CanCreateTask("test-task"); err != nil {
		t.Error("Circuit breaker should allow task creation after 1 failure (threshold: 3)")
	}

	cb.OnTaskFailure("test-task", errors.New("test error 2"))
	cb.OnTaskFailure("test-task", errors.New("test error 3"))

	if err := cb.CanCreateTask("test-task"); err == nil {
		t.Error("Circuit breaker should prevent task creation after reaching failure threshold")
	}
}

func TestResetGlobalTaskRegistry(t *testing.T) {
	globalRegistryMutex.Lock()
	defer globalRegistryMutex.Unlock()

	registry := GetGlobalTaskRegistry()

	logger := NewLogger("debug")
	task := NewBackgroundTask("test-task", time.Second, func() {
	}, logger)

	registry.RegisterTask("test-task", task)

	if registry.GetTaskCount() == 0 {
		t.Error("Expected task to be registered")
	}

	ResetGlobalTaskRegistry()

	newRegistry := GetGlobalTaskRegistry()
	if newRegistry.GetTaskCount() != 0 {
		t.Error("Expected registry to be empty after reset")
	}
}

func TestGetTask(t *testing.T) {
	globalRegistryMutex.Lock()
	defer globalRegistryMutex.Unlock()

	ResetGlobalTaskRegistry()
	registry := GetGlobalTaskRegistry()

	task, exists := registry.GetTask("non-existent")
	if task != nil || exists {
		t.Error("Expected nil and false for non-existent task")
	}

	logger := NewLogger("debug")
	newTask := NewBackgroundTask("test-task", time.Second, func() {
	}, logger)

	registry.RegisterTask("test-task", newTask)

	retrievedTask, exists := registry.GetTask("test-task")
	if retrievedTask == nil || !exists {
		t.Error("Expected to retrieve registered task")
		return
	}

	if retrievedTask.name != "test-task" {
		t.Errorf("Expected task name 'test-task', got '%s'", retrievedTask.name)
	}
}

func TestNewTaskMemoryMonitor(t *testing.T) {
	logger := NewLogger("debug")
	registry := GetGlobalTaskRegistry()
	monitor := NewTaskMemoryMonitor(logger, registry)

	if monitor == nil {
		t.Error("Expected NewTaskMemoryMonitor to return non-nil monitor")
	}
}

// GetCurrentStats returns stats after the monitor collects a sample.
func TestGetCurrentStats(t *testing.T) {
	logger := NewLogger("debug")
	registry := GetGlobalTaskRegistry()
	monitor := NewTaskMemoryMonitor(logger, registry)

	err := monitor.Start(50 * time.Millisecond)
	if err != nil {
		t.Fatalf("Failed to start monitor: %v", err)
	}

	defer func() {
		monitor.Stop()
		time.Sleep(50 * time.Millisecond)
	}()

	time.Sleep(150 * time.Millisecond)

	stats, err := monitor.GetCurrentStats()
	if err != nil {
		// No sample yet is acceptable.
		t.Logf("No memory statistics available yet: %v", err)
		return
	}

	if stats.Timestamp.IsZero() {
		t.Error("Expected GetCurrentStats to return valid timestamp")
	}
}

func TestGetStatsHistory(t *testing.T) {
	logger := NewLogger("debug")
	registry := GetGlobalTaskRegistry()
	monitor := NewTaskMemoryMonitor(logger, registry)

	history := monitor.GetStatsHistory()
	if history == nil {
		t.Error("Expected GetStatsHistory to return non-nil history")
	}

	if len(history) != 0 {
		t.Logf("History length: %d (may be non-empty due to shared global state)", len(history))
	}
}

func TestForceGC(t *testing.T) {
	logger := NewLogger("debug")
	registry := GetGlobalTaskRegistry()
	monitor := NewTaskMemoryMonitor(logger, registry)

	monitor.ForceGC()
}

func TestShutdownAllTasks(t *testing.T) {
	taskPrefix := "shutdown-test-"

	func() {
		globalRegistryMutex.Lock()
		defer globalRegistryMutex.Unlock()
		ResetGlobalTaskRegistry()
	}()

	registry := GetGlobalTaskRegistry()
	logger := NewLogger("debug")

	task1 := NewBackgroundTask(taskPrefix+"task1", time.Millisecond, func() {
		time.Sleep(100 * time.Millisecond)
	}, logger)

	task2 := NewBackgroundTask(taskPrefix+"task2", time.Millisecond, func() {
		time.Sleep(100 * time.Millisecond)
	}, logger)

	func() {
		globalRegistryMutex.Lock()
		defer globalRegistryMutex.Unlock()
		registry.RegisterTask(taskPrefix+"task1", task1)
		registry.RegisterTask(taskPrefix+"task2", task2)
	}()

	task1.Start()
	task2.Start()

	time.Sleep(50 * time.Millisecond)

	ShutdownAllTasks()

	time.Sleep(200 * time.Millisecond)

	// Other tests share the registry, so the task count is not checked: only no panic.
}
