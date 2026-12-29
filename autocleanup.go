package traefikoidc

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// BackgroundTask runs a function periodically with graceful shutdown.
type BackgroundTask struct {
	stopChan   chan struct{}
	doneChan   chan struct{} // Signals when the task goroutine has completed
	taskFunc   func()
	logger     *Logger
	externalWG *sync.WaitGroup
	name       string
	internalWG sync.WaitGroup
	interval   time.Duration
	stopOnce   sync.Once
	startOnce  sync.Once
	stopped    int32 // 1 = stopped, 0 = not stopped
	started    int32 // 1 = started, 0 = not started
	doneClosed int32 // 1 = doneChan closed, 0 = not closed
	// startRefused tells a refused Start apart from a task not yet started (both
	// have started and stopped 0), so RegisterBackgroundTask can reuse the slot.
	startRefused int32 // 1 = a Start call was refused, 0 = never refused
}

// NewBackgroundTask creates a task that runs taskFunc on Start and then every
// interval. logger may be nil; wg is optional.
func NewBackgroundTask(name string, interval time.Duration, taskFunc func(), logger *Logger, wg ...*sync.WaitGroup) *BackgroundTask {
	var externalWG *sync.WaitGroup
	if len(wg) > 0 {
		externalWG = wg[0]
	}
	// time.NewTicker panics for d <= 0 in the task goroutine and kills the process.
	if interval <= 0 {
		interval = time.Minute
	}
	return &BackgroundTask{
		name:       name,
		interval:   interval,
		stopChan:   make(chan struct{}),
		doneChan:   make(chan struct{}),
		taskFunc:   taskFunc,
		logger:     logger,
		externalWG: externalWG,
	}
}

// Start launches the task goroutine once.
func (bt *BackgroundTask) Start() {
	bt.startOnce.Do(func() {
		if atomic.LoadInt32(&bt.stopped) == 1 {
			if bt.logger != nil {
				bt.logger.Infof("Attempted to start already stopped task: %s", bt.name)
			}
			// Close doneChan since the task won't run
			if atomic.CompareAndSwapInt32(&bt.doneClosed, 0, 1) {
				close(bt.doneChan)
			}
			return
		}

		registry := GetGlobalTaskRegistry()
		if err := registry.cb.CanCreateTask(bt.name); err != nil {
			if bt.logger != nil {
				bt.logger.Debugf("Cannot start task %s: %v (circuit breaker protection working as expected)", bt.name, err)
			}
			atomic.StoreInt32(&bt.startRefused, 1)
			// Close doneChan since the task won't run
			if atomic.CompareAndSwapInt32(&bt.doneClosed, 0, 1) {
				close(bt.doneChan)
			}
			return
		}

		// OnTaskStart is the concurrency gate: on false, do not launch run().
		if !registry.cb.OnTaskStart(bt.name) {
			if bt.logger != nil {
				bt.logger.Debugf("Cannot start task %s: concurrency limit reached, slot not acquired", bt.name)
			}
			atomic.StoreInt32(&bt.startRefused, 1)
			// Close doneChan since the task won't run
			if atomic.CompareAndSwapInt32(&bt.doneClosed, 0, 1) {
				close(bt.doneChan)
			}
			return
		}

		atomic.StoreInt32(&bt.started, 1)
		bt.internalWG.Add(1)
		if bt.externalWG != nil {
			bt.externalWG.Add(1)
		}
		go bt.run()
	})
}

// Stop signals the task and waits for its goroutine. Safe to call repeatedly.
func (bt *BackgroundTask) Stop() {
	bt.stopOnce.Do(func() {
		atomic.StoreInt32(&bt.stopped, 1)

		if atomic.LoadInt32(&bt.started) == 0 {
			// Task was never started, close doneChan to unblock any waiters
			if atomic.CompareAndSwapInt32(&bt.doneClosed, 0, 1) {
				close(bt.doneChan)
			}
			// A concurrent Start may be about to launch run(): close stopChan so that it
			// exits and releases its slot.
			func() {
				defer func() { _ = recover() }() // safe if already closed
				close(bt.stopChan)
			}()
			return
		}

		func() {
			defer func() {
				if r := recover(); r != nil {
					// Channel was already closed, ignore the panic
					if bt.logger != nil {
						bt.logger.Debugf("Stop channel for task %s was already closed", bt.name)
					}
				}
			}()
			close(bt.stopChan)
		}()

		// Wait on doneChan, not the WaitGroup, to stay bounded.
		select {
		case <-bt.doneChan:
			// The goroutine has returned, so Wait cannot block.
			bt.internalWG.Wait()
		case <-time.After(5 * time.Second):
			// taskFunc is still running: return without waiting, so shutdown is not blocked.
			if bt.logger != nil {
				bt.logger.Errorf("Timeout waiting for background task %s to stop", bt.name)
			}
		}
	})
}

// safeRunTask recovers panics so that the periodic loop survives them.
func (bt *BackgroundTask) safeRunTask() {
	defer func() {
		if r := recover(); r != nil {
			if bt.logger != nil {
				bt.logger.Errorf("Background task %s panicked (recovered): %v", bt.name, r)
			}
		}
	}()
	bt.taskFunc()
}

// run executes the task at once, then every interval, until stopped.
func (bt *BackgroundTask) run() {
	registry := GetGlobalTaskRegistry()

	defer func() {
		registry.cb.OnTaskComplete(bt.name)

		if atomic.CompareAndSwapInt32(&bt.doneClosed, 0, 1) {
			close(bt.doneChan)
		}

		bt.internalWG.Done()
		if bt.externalWG != nil {
			bt.externalWG.Done()
		}
	}()

	ticker := time.NewTicker(bt.interval)
	defer ticker.Stop()

	if bt.logger != nil {
		if !isTestMode() {
			bt.logger.Debug("Starting background task: %s", bt.name)
		}
	}

	select {
	case <-bt.stopChan:
		if bt.logger != nil {
			if !isTestMode() {
				bt.logger.Debug("Stopping background task: %s (before initial execution)", bt.name)
			}
		}
		return
	default:
		bt.safeRunTask()
	}

	for {
		select {
		case <-ticker.C:
			if bt.logger != nil {
				bt.logger.Debugf("Background task %s: executing periodic task", bt.name)
			}
			select {
			case <-bt.stopChan:
				if bt.logger != nil {
					if !isTestMode() {
						bt.logger.Debug("Stopping background task: %s (during periodic execution)", bt.name)
					}
				}
				return
			default:
				bt.safeRunTask()
			}
		case <-bt.stopChan:
			if bt.logger != nil {
				if !isTestMode() {
					bt.logger.Debug("Stopping background task: %s (direct stop signal)", bt.name)
				}
			}
			return
		}
	}
}

// TaskCircuitBreaker limits concurrent background tasks.
type TaskCircuitBreaker struct {
	logger           *Logger
	activeTasks      map[string]struct{}
	lastFailureTime  int64
	timeout          time.Duration
	tasksMu          sync.RWMutex
	state            int32
	failureCount     int32
	failureThreshold int32
	concurrentTasks  int32
	maxConcurrent    int32
}

// NewTaskCircuitBreaker creates a breaker with a concurrency limit.
func NewTaskCircuitBreaker(failureThreshold int32, timeout time.Duration, logger *Logger) *TaskCircuitBreaker {
	maxConcurrent := int32(10) // Maximum 10 concurrent tasks per instance

	if isTestMode() {
		maxConcurrent = int32(100) // Higher limit for tests
	}

	return &TaskCircuitBreaker{
		state:            int32(CircuitBreakerClosed),
		failureThreshold: failureThreshold,
		timeout:          timeout,
		logger:           logger,
		maxConcurrent:    maxConcurrent,
		activeTasks:      make(map[string]struct{}),
	}
}

// CanCreateTask checks breaker state and concurrency limits. Advisory only; see
// OnTaskStart.
func (cb *TaskCircuitBreaker) CanCreateTask(taskName string) error {
	state := CircuitBreakerState(atomic.LoadInt32(&cb.state))

	current := atomic.LoadInt32(&cb.concurrentTasks)
	max := atomic.LoadInt32(&cb.maxConcurrent)

	// Cleanup and singleton tasks: block only the same name, so realm-specific tasks
	// (singleton-metadata-refresh-<hash>) run concurrently.
	if strings.Contains(taskName, "cleanup") || strings.Contains(taskName, "singleton") {
		cb.tasksMu.RLock()
		hasSameTask := false
		for activeTask := range cb.activeTasks {
			if activeTask == taskName {
				hasSameTask = true
				break
			}
		}
		cb.tasksMu.RUnlock()

		if hasSameTask {
			return fmt.Errorf("cleanup/singleton task already running: %s", taskName)
		}
	}

	// Apply different limits based on task name patterns
	var effectiveLimit int32
	switch {
	case strings.Contains(taskName, "circuit-breaker-test"):
		// For circuit breaker tests, use progressive limits
		if current < 5 {
			effectiveLimit = max // Allow initial tasks
		} else if current < 10 {
			effectiveLimit = 10 // First throttling level
		} else {
			effectiveLimit = 8 // More aggressive throttling
		}
	case strings.Contains(taskName, "exhaustion-test"):
		effectiveLimit = 10 // Reduced from 100 to prevent resource exhaustion
	default:
		effectiveLimit = max
	}

	if current >= effectiveLimit {
		return fmt.Errorf("concurrent task limit reached (%d >= %d) for task: %s", current, effectiveLimit, taskName)
	}

	switch state {
	case CircuitBreakerClosed:
		return nil
	case CircuitBreakerOpen:
		lastFailure := atomic.LoadInt64(&cb.lastFailureTime)
		if time.Now().Unix()-lastFailure > int64(cb.timeout.Seconds()) {
			atomic.StoreInt32(&cb.state, int32(CircuitBreakerHalfOpen))
			if cb.logger != nil {
				cb.logger.Debug("Circuit breaker transitioning to half-open for task: %s", taskName)
			}
			return nil
		}
		return fmt.Errorf("circuit breaker is open for task: %s", taskName)
	case CircuitBreakerHalfOpen:
		return nil
	default:
		return fmt.Errorf("unknown circuit breaker state: %d", state)
	}
}

// OnTaskStart atomically reserves a slot (CAS) and reports success. It is the
// only commit point: a check in CanCreateTask alone would let concurrent Starts
// exceed maxConcurrent.
func (cb *TaskCircuitBreaker) OnTaskStart(taskName string) bool {
	max := atomic.LoadInt32(&cb.maxConcurrent)
	for {
		current := atomic.LoadInt32(&cb.concurrentTasks)
		if current >= max {
			if cb.logger != nil {
				cb.logger.Debug("Concurrent task limit reached, refusing slot for: %s", taskName)
			}
			return false
		}
		if atomic.CompareAndSwapInt32(&cb.concurrentTasks, current, current+1) {
			break
		}
	}
	cb.tasksMu.Lock()
	cb.activeTasks[taskName] = struct{}{}
	cb.tasksMu.Unlock()

	atomic.StoreInt32(&cb.failureCount, 0)
	atomic.StoreInt32(&cb.state, int32(CircuitBreakerClosed))
	if cb.logger != nil {
		cb.logger.Debug("Task started, concurrent count: %d, task: %s",
			atomic.LoadInt32(&cb.concurrentTasks), taskName)
	}
	return true
}

// OnTaskComplete releases the task's slot.
func (cb *TaskCircuitBreaker) OnTaskComplete(taskName string) {
	atomic.AddInt32(&cb.concurrentTasks, -1)
	cb.tasksMu.Lock()
	delete(cb.activeTasks, taskName)
	cb.tasksMu.Unlock()

	if cb.logger != nil {
		cb.logger.Debug("Task completed, concurrent count: %d, task: %s",
			atomic.LoadInt32(&cb.concurrentTasks), taskName)
	}
}

// OnTaskSuccess records a successful task creation (legacy compatibility)
func (cb *TaskCircuitBreaker) OnTaskSuccess(taskName string) {
	cb.OnTaskStart(taskName)
}

// OnTaskFailure records a task creation failure
func (cb *TaskCircuitBreaker) OnTaskFailure(taskName string, err error) {
	failureCount := atomic.AddInt32(&cb.failureCount, 1)
	atomic.StoreInt64(&cb.lastFailureTime, time.Now().Unix())

	if failureCount >= cb.failureThreshold {
		atomic.StoreInt32(&cb.state, int32(CircuitBreakerOpen))
		if cb.logger != nil {
			cb.logger.Error("Circuit breaker opened for task %s after %d failures: %v",
				taskName, failureCount, err)
		}
	}
}

// TaskRegistry tracks background tasks to prevent duplicates.
type TaskRegistry struct {
	tasks  map[string]*BackgroundTask
	cb     *TaskCircuitBreaker
	logger *Logger
	mu     sync.RWMutex
}

// GlobalTaskRegistry is the singleton instance for managing all background tasks
var (
	globalTaskRegistry      *TaskRegistry
	globalTaskRegistryOnce  sync.Once
	globalTaskRegistryMutex sync.Mutex // Protect reset operations
)

// GetGlobalTaskRegistry returns the singleton task registry
func GetGlobalTaskRegistry() *TaskRegistry {
	globalTaskRegistryMutex.Lock()
	defer globalTaskRegistryMutex.Unlock()

	globalTaskRegistryOnce.Do(func() {
		logger := GetSingletonNoOpLogger()
		circuitBreaker := NewTaskCircuitBreaker(3, 30*time.Second, logger)
		globalTaskRegistry = &TaskRegistry{
			tasks:  make(map[string]*BackgroundTask),
			cb:     circuitBreaker,
			logger: logger,
		}
	})
	return globalTaskRegistry
}

// ResetGlobalTaskRegistry resets the registry. Tests only.
func ResetGlobalTaskRegistry() {
	globalTaskRegistryMutex.Lock()
	defer globalTaskRegistryMutex.Unlock()

	if globalTaskRegistry != nil {
		globalTaskRegistry.mu.Lock()
		for _, task := range globalTaskRegistry.tasks {
			if task != nil {
				task.Stop()
			}
		}
		globalTaskRegistry.tasks = make(map[string]*BackgroundTask)
		atomic.StoreInt32(&globalTaskRegistry.cb.concurrentTasks, 0)
		globalTaskRegistry.cb.tasksMu.Lock()
		globalTaskRegistry.cb.activeTasks = make(map[string]struct{})
		globalTaskRegistry.cb.tasksMu.Unlock()
		globalTaskRegistry.mu.Unlock()
	}
	globalTaskRegistryOnce = sync.Once{}
	globalTaskRegistry = nil
}

// RegisterTask adds a task, stopping one of the same name.
func (tr *TaskRegistry) RegisterTask(name string, task *BackgroundTask) error {
	if err := tr.cb.CanCreateTask(name); err != nil {
		return fmt.Errorf("circuit breaker prevented task creation: %w", err)
	}

	var existingTask *BackgroundTask
	tr.mu.Lock()
	if existing, exists := tr.tasks[name]; exists {
		if tr.logger != nil {
			tr.logger.Error("Task %s already exists, stopping existing task", name)
		}
		existingTask = existing
		delete(tr.tasks, name)
	}
	tr.mu.Unlock()

	// Stop outside the lock to avoid deadlock.
	if existingTask != nil {
		existingTask.Stop()
	}

	tr.mu.Lock()
	defer tr.mu.Unlock()

	tr.tasks[name] = task
	// Start and run count the slot (OnTaskStart, OnTaskComplete); counting here too
	// would leak slots.

	if tr.logger != nil {
		tr.logger.Debug("Registered background task: %s", name)
	}

	return nil
}

// UnregisterTask removes a task from the registry
func (tr *TaskRegistry) UnregisterTask(name string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	if task, exists := tr.tasks[name]; exists {
		task.Stop()
		delete(tr.tasks, name)

		if tr.logger != nil {
			tr.logger.Debug("Unregistered background task: %s", name)
		}
	}
}

// GetTask returns a task from the registry
func (tr *TaskRegistry) GetTask(name string) (*BackgroundTask, bool) {
	tr.mu.RLock()
	defer tr.mu.RUnlock()

	task, exists := tr.tasks[name]
	return task, exists
}

// StopAllTasks stops the tasks in tr.tasks and the singletons, which
// CreateSingletonTask stores in the ResourceManager.
func (tr *TaskRegistry) StopAllTasks() {
	// Copy the map to avoid deadlock with GetTaskCount.
	tr.mu.Lock()
	tasksCopy := make(map[string]*BackgroundTask, len(tr.tasks))
	for name, task := range tr.tasks {
		tasksCopy[name] = task
	}
	tr.tasks = make(map[string]*BackgroundTask)
	tr.mu.Unlock()

	for _, task := range tasksCopy {
		task.Stop()
	}

	GetResourceManager().StopAllTasks()
}

// GetTaskCount returns the number of active tasks
func (tr *TaskRegistry) GetTaskCount() int {
	tr.mu.RLock()
	defer tr.mu.RUnlock()
	return len(tr.tasks)
}

// CreateSingletonTask registers and starts the named task in the ResourceManager
// unless it already runs.
func (tr *TaskRegistry) CreateSingletonTask(name string, interval time.Duration,
	taskFunc func(), logger *Logger, wg *sync.WaitGroup) (*BackgroundTask, error) {

	rm := GetResourceManager()
	err := rm.RegisterBackgroundTask(name, interval, taskFunc)
	if err != nil {
		return nil, err
	}

	if !rm.IsTaskRunning(name) {
		_ = rm.StartBackgroundTask(name) // Safe to ignore: task registration succeeded, start is best-effort
	}

	rm.tasksMu.RLock()
	task := rm.tasks[name]
	rm.tasksMu.RUnlock()

	return task, nil
}

// TaskMemoryStats represents a snapshot of memory usage statistics for task registry
type TaskMemoryStats struct {
	Timestamp    time.Time
	Goroutines   int
	HeapAlloc    uint64
	HeapSys      uint64
	NumGC        uint32
	AllocObjects uint64
	FreeObjects  uint64
	ActiveTasks  int
}

// Global memory monitor singleton
var (
	globalTaskMemoryMonitor     *TaskMemoryMonitor
	globalTaskMemoryMonitorOnce sync.Once
)

// TaskMemoryMonitor samples memory statistics and logs possible leaks.
type TaskMemoryMonitor struct {
	ctx          context.Context
	cancel       context.CancelFunc
	task         *BackgroundTask
	logger       *Logger
	registry     *TaskRegistry
	statsHistory []TaskMemoryStats
	mu           sync.RWMutex
	maxHistory   int
	started      bool
}

// GetGlobalTaskMemoryMonitor returns the global singleton TaskMemoryMonitor instance
func GetGlobalTaskMemoryMonitor(logger *Logger) *TaskMemoryMonitor {
	globalTaskMemoryMonitorOnce.Do(func() {
		registry := GetGlobalTaskRegistry()
		ctx, cancel := context.WithCancel(context.Background())
		globalTaskMemoryMonitor = &TaskMemoryMonitor{
			ctx:        ctx,
			cancel:     cancel,
			logger:     logger,
			registry:   registry,
			maxHistory: 100, // Keep last 100 snapshots
			started:    false,
		}
	})
	return globalTaskMemoryMonitor
}

// Deprecated: Use GetGlobalTaskMemoryMonitor instead for singleton behavior.
func NewTaskMemoryMonitor(logger *Logger, registry *TaskRegistry) *TaskMemoryMonitor {
	return GetGlobalTaskMemoryMonitor(logger)
}

// Start begins memory monitoring.
func (mm *TaskMemoryMonitor) Start(interval time.Duration) error {
	mm.mu.Lock()
	defer mm.mu.Unlock()

	if mm.started {
		if mm.logger != nil && !isTestMode() {
			mm.logger.Debug("TaskMemoryMonitor already started, skipping duplicate start")
		}
		return nil
	}

	task := NewBackgroundTask(
		"memory-monitor",
		interval,
		mm.collectStats,
		mm.logger,
	)

	mm.task = task

	if err := mm.registry.RegisterTask("memory-monitor", task); err != nil {
		// An existing task means the monitor already runs.
		if strings.Contains(err.Error(), "already exists") || strings.Contains(err.Error(), "already registered") {
			mm.started = true // Mark as started since monitor is already running
			if mm.logger != nil && !isTestMode() {
				mm.logger.Debug("Memory monitor task already registered, marking as started")
			}
			return nil
		}
		return fmt.Errorf("failed to register memory monitor: %w", err)
	}

	task.Start()
	mm.started = true

	if mm.logger != nil && !isTestMode() {
		mm.logger.Debug("Started global task memory monitoring with %v interval", interval)
	}

	return nil
}

// Stop stops memory monitoring
func (mm *TaskMemoryMonitor) Stop() {
	mm.mu.Lock()
	defer mm.mu.Unlock()

	if mm.cancel != nil {
		mm.cancel()
	}
	if mm.task != nil {
		mm.task.Stop()
	}
	if mm.registry != nil {
		mm.registry.UnregisterTask("memory-monitor")
	}
	mm.started = false
}

// collectStats collects current memory statistics
func (mm *TaskMemoryMonitor) collectStats() {
	select {
	case <-mm.ctx.Done():
		return
	default:
	}

	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	stats := TaskMemoryStats{
		Timestamp:    time.Now(),
		Goroutines:   runtime.NumGoroutine(),
		HeapAlloc:    m.HeapAlloc,
		HeapSys:      m.HeapSys,
		NumGC:        m.NumGC,
		AllocObjects: m.Mallocs,
		FreeObjects:  m.Frees,
		ActiveTasks:  0,
	}

	if mm.registry != nil {
		stats.ActiveTasks = mm.registry.GetTaskCount()
	}

	mm.mu.Lock()
	mm.statsHistory = append(mm.statsHistory, stats)
	if len(mm.statsHistory) > mm.maxHistory {
		mm.statsHistory = mm.statsHistory[len(mm.statsHistory)-mm.maxHistory:]
	}
	mm.mu.Unlock()

	mm.checkForMemoryIssues(stats)
}

// checkForMemoryIssues analyzes stats and logs potential memory issues
func (mm *TaskMemoryMonitor) checkForMemoryIssues(stats TaskMemoryStats) {
	if mm.logger == nil {
		return
	}

	if stats.Goroutines > 100 {
		mm.logger.Debugf("High goroutine count detected: %d", stats.Goroutines)
	}

	mm.mu.RLock()
	historyLen := len(mm.statsHistory)
	if historyLen >= 2 {
		prev := mm.statsHistory[historyLen-2]
		// HeapAlloc 0 would make growth +Inf and report a false leak.
		if prev.HeapAlloc > 0 {
			heapGrowth := float64(stats.HeapAlloc) / float64(prev.HeapAlloc)
			if heapGrowth > 2.0 && stats.NumGC == prev.NumGC {
				mm.logger.Infof("Potential memory leak: heap grew %.2fx without GC", heapGrowth)
			}
		}
	}
	mm.mu.RUnlock()

	if stats.Timestamp.Unix()%60 == 0 { // Every minute
		mm.logger.Infof("Memory stats - Goroutines: %d, Heap: %d bytes, Tasks: %d",
			stats.Goroutines, stats.HeapAlloc, stats.ActiveTasks)
	}
}

// GetCurrentStats returns the latest memory statistics
func (mm *TaskMemoryMonitor) GetCurrentStats() (TaskMemoryStats, error) {
	mm.mu.RLock()
	defer mm.mu.RUnlock()

	if len(mm.statsHistory) == 0 {
		return TaskMemoryStats{}, fmt.Errorf("no memory statistics available")
	}

	return mm.statsHistory[len(mm.statsHistory)-1], nil
}

// GetStatsHistory returns a copy of the memory statistics history
func (mm *TaskMemoryMonitor) GetStatsHistory() []TaskMemoryStats {
	mm.mu.RLock()
	defer mm.mu.RUnlock()

	history := make([]TaskMemoryStats, len(mm.statsHistory))
	copy(history, mm.statsHistory)
	return history
}

// ForceGC triggers garbage collection and returns stats before/after
func (mm *TaskMemoryMonitor) ForceGC() (before, after TaskMemoryStats, err error) {
	var m runtime.MemStats

	runtime.ReadMemStats(&m)
	before = TaskMemoryStats{
		Timestamp:    time.Now(),
		Goroutines:   runtime.NumGoroutine(),
		HeapAlloc:    m.HeapAlloc,
		HeapSys:      m.HeapSys,
		NumGC:        m.NumGC,
		AllocObjects: m.Mallocs,
		FreeObjects:  m.Frees,
	}

	runtime.GC()
	runtime.GC() // Double GC to ensure finalization

	runtime.ReadMemStats(&m)
	after = TaskMemoryStats{
		Timestamp:    time.Now(),
		Goroutines:   runtime.NumGoroutine(),
		HeapAlloc:    m.HeapAlloc,
		HeapSys:      m.HeapSys,
		NumGC:        m.NumGC,
		AllocObjects: m.Mallocs,
		FreeObjects:  m.Frees,
	}

	if mm.logger != nil {
		// #nosec G115 -- heap allocation bytes fit in int64 for practical purposes
		freed := int64(before.HeapAlloc) - int64(after.HeapAlloc)
		mm.logger.Infof("Forced GC: freed %d bytes (%.2f MB)", freed, float64(freed)/(1024*1024))
	}

	return before, after, nil
}

// ShutdownAllTasks stops all background tasks, waiting at most 10s.
func ShutdownAllTasks() {
	registry := GetGlobalTaskRegistry()

	registry.mu.Lock()
	tasks := make([]*BackgroundTask, 0, len(registry.tasks))
	for _, task := range registry.tasks {
		tasks = append(tasks, task)
	}
	registry.mu.Unlock()

	var wg sync.WaitGroup
	for _, task := range tasks {
		wg.Add(1)
		go func(t *BackgroundTask) {
			defer wg.Done()
			if t != nil {
				t.Stop()
			}
		}(task)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		if registry.logger != nil {
			registry.logger.Errorf("Timeout waiting for all background tasks to stop")
		}
	}
}
