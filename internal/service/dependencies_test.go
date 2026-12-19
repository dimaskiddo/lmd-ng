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

func TestRequiredServicesSkipsAServiceThatIsNotInstalled(t *testing.T) {
	if IsServiceInstalled(ComponentDBS) {
		t.Skip("lmd-ng-dbs is installed on this machine")
	}

	if got := RequiredServices(ComponentRTP, false); len(got) != 0 {
		t.Errorf("RTP requires %v with no DBS service installed, want nothing", got)
	}

	if got := serviceDependencies(ComponentRTP, false); len(got) != 0 {
		t.Errorf("RTP unit has dependency lines %v with no DBS service installed", got)
	}
}
