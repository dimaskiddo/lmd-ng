package status

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/dbs"
	"github.com/dimaskiddo/lmd-ng/internal/quarantine"
	"github.com/dimaskiddo/lmd-ng/internal/rtp"
	"github.com/dimaskiddo/lmd-ng/internal/service"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
	"github.com/dimaskiddo/lmd-ng/pkg/clamav"
	kservice "github.com/kardianos/service"
)

// NewEnv wires the report to the real system.
func NewEnv(cfg *config.Config) Env {
	env := Env{
		Cfg:      cfg,
		RTPState: func() (*rtp.State, error) { return rtp.ReadState(cfg) },
		Now:      time.Now,
		Service:  serviceState,
		Quarantined: func(ctx context.Context) (int, error) {
			entries, err := quarantine.NewQuarantineManager(&cfg.Quarantine).List(ctx)
			return len(entries), err
		},
		LastUpdate: func() time.Time { return updater.NewUpdater(cfg).LastUpdateTime() },
		CVDVersion: func(path string) (int, error) {
			hdr, err := clamav.ReadCVDHeader(path)
			if err != nil {
				return 0, err
			}

			return hdr.Version, nil
		},
		InotifyLimit: inotifyWatchLimit,
	}

	client, err := dbs.NewClient(cfg)
	if err != nil {
		env.DBSErr = err
	} else {
		env.DBS = client
	}

	return env
}

// serviceState reads the OS service state; without administrator rights an
// installed service can only be reported as such.
func serviceState(comp service.Component) ServiceState {
	if !service.IsServiceInstalled(comp) {
		return ServiceNotInstalled
	}

	st, err := service.StatusService(comp)
	if err != nil {
		return ServiceUnknown
	}

	switch *st {
	case kservice.StatusRunning:
		return ServiceRunning
	case kservice.StatusStopped:
		return ServiceStopped
	default:
		return ServiceUnknown
	}
}

func inotifyWatchLimit() (int, bool) {
	raw, err := os.ReadFile("/proc/sys/fs/inotify/max_user_watches")
	if err != nil {
		return 0, false
	}

	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))

	return n, err == nil
}
