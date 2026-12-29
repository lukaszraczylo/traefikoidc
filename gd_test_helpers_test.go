package traefikoidc

// Shared GracefulDegradation registry test helper.

// resetGdInstancesForTest empties the process-global gdInstances registry so earlier tests do not
// skew last-instance assertions.
func resetGdInstancesForTest() {
	gdInstances.Lock()
	gdInstances.set = make(map[*GracefulDegradation]struct{})
	gdInstances.Unlock()
}
