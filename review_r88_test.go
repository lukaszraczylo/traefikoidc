package traefikoidc

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TaskRegistry.StopAllTasks stops the singleton tasks held by ResourceManager, not only its own
// registry.
func TestR88StopAllTasksStopsResourceManagerOwnedTasks(t *testing.T) {
	rm := GetResourceManager()
	reg := GetGlobalTaskRegistry()

	// Snapshot running singletons to re-create them after the teardown.
	type restore struct {
		name     string
		interval time.Duration
		fn       func()
		logger   *Logger
		wg       *sync.WaitGroup
	}
	var toRestore []restore
	rm.tasksMu.RLock()
	for name, task := range rm.tasks {
		if atomic.LoadInt32(&task.started) == 1 && atomic.LoadInt32(&task.stopped) == 0 {
			toRestore = append(toRestore, restore{name, task.interval, task.taskFunc, task.logger, task.externalWG})
		}
	}
	rm.tasksMu.RUnlock()

	var wg sync.WaitGroup
	name := fmt.Sprintf("shutdown-probe-%d", time.Now().UnixNano())
	if _, err := reg.CreateSingletonTask(name, time.Hour, func() {}, newNoOpLogger(), &wg); err != nil {
		t.Fatalf("CreateSingletonTask: %v", err)
	}
	if !rm.IsTaskRunning(name) {
		t.Fatalf("expected singleton task %q to be running after CreateSingletonTask", name)
	}

	// The path Close takes for the last instance.
	reg.StopAllTasks()

	if rm.IsTaskRunning(name) {
		t.Fatalf("singleton task %q still running after StopAllTasks: global task teardown is a no-op (task lived in ResourceManager, registry iterated its own empty map)", name)
	}

	// Restore them for sibling tests with live instances.
	for _, r := range toRestore {
		if _, err := reg.CreateSingletonTask(r.name, r.interval, r.fn, r.logger, r.wg); err != nil {
			t.Errorf("restore task %q: %v", r.name, err)
		}
	}
}
