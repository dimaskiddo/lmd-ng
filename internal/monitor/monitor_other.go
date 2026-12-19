//go:build !darwin && !linux

package monitor

func newPlatformMonitor(m *Monitor) (monitorImpl, error) {
	return newFsnotifyMonitor(m)
}
