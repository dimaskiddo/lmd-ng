package service

import "testing"

func TestRTPWaitsForNoLocalDBSWhenTheServerIsRemote(t *testing.T) {
	if got := DependenciesFor(ComponentRTP, false); len(got) != 1 || got[0] != ComponentDBS {
		t.Errorf("local RTP depends on %v, want [dbs]", got)
	}

	if got := DependenciesFor(ComponentRTP, true); len(got) != 0 {
		t.Errorf("remote RTP depends on %v, want nothing", got)
	}

	if got := serviceDependencies(ComponentRTP, true); len(got) != 0 {
		t.Errorf("remote RTP unit has dependency lines %v", got)
	}
}
