package service

import (
	"context"
	"errors"
	"os"

	kservice "github.com/kardianos/service"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// runner adapts a component's blocking run function to kardianos/service's
// Start/Stop contract: Start must return promptly, and Stop must shut the
// component down.
type runner struct {
	run    func(ctx context.Context) error
	cancel context.CancelFunc
	done   chan error

	// exit ends the process when the component stops without being asked to,
	// so the service manager sees a failed service and applies its recovery
	// action. Without it the service would stay "Running" and protect nothing.
	// nil only reports the failure through Stop.
	exit func(code int)
}

func (r *runner) Start(kservice.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.done = make(chan error, 1)

	go func() {
		err := r.run(ctx)

		if r.exit != nil && ctx.Err() == nil {
			log.Error("LMD-NG component stopped on its own, exiting so the service manager restarts it", "error", err)
			r.exit(1)
		}

		r.done <- err
	}()

	return nil
}

func (r *runner) Stop(kservice.Service) error {
	r.cancel()

	if err := <-r.done; err != nil && !errors.Is(err, context.Canceled) {
		return err
	}

	return nil
}

// RunAsService runs run under the OS service manager and blocks until the
// manager stops it. Windows requires this: a process the SCM starts must
// connect to the service dispatcher, or the SCM kills it with error 1053.
func RunAsService(comp Component, run func(ctx context.Context) error) error {
	svc, err := kservice.New(&runner{run: run, exit: os.Exit}, &kservice.Config{Name: ServiceName(comp)})
	if err != nil {
		return err
	}

	return svc.Run()
}
