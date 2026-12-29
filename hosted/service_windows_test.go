package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type testService struct{}

func (testService) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop}
	timeout := time.After(40 * time.Second)
	for {
		select {
		case c := <-r:
			if c.Cmd == svc.Stop {
				s <- svc.Status{State: svc.StopPending}
				return false, 0
			}
		case <-timeout:
			return false, 0
		}
	}
}

// The temporary service runs the same test binary with a single selected test.
func TestServiceFixture(t *testing.T) {
	if len(os.Args) != 3 || os.Args[1] != "-test.run=^TestServiceFixture$" {
		t.Skip("SCM child only")
	}
	if yes, err := svc.IsWindowsService(); err != nil || !yes {
		t.Fatal("expected service session")
	}
	if err := svc.Run(os.Args[2], testService{}); err != nil {
		t.Fatal(err)
	}
}
func TestWindowsRecovery(t *testing.T) {
	if os.Getenv("FURCATE_TEST_SCM") != "1" {
		t.Skip("requires disposable Windows runner")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	unit := fmt.Sprintf("FurcateFixture%d", time.Now().UnixNano())
	fixture, err := m.CreateService(unit, exe, mgr.Config{StartType: mgr.StartManual}, "-test.run=^TestServiceFixture$", unit)
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	defer func() {
		fixture.Control(svc.Stop)
		if e := fixture.Delete(); e != nil {
			t.Error(e)
		}
	}()
	ctx, stop := context.WithTimeout(context.Background(), 35*time.Second)
	defer stop()
	h := service{Unit: unit}
	isRunning := func() bool { v, e := fixture.Query(); return e == nil && v.State == svc.Running }
	if got := recoverService(ctx, h, isRunning, manage); got != "ok" || !isRunning() {
		t.Fatal("start", got)
	}
	if manage(ctx, unit, "inactive") == nil {
		t.Fatal("running service reported stopped")
	}
	if err = manage(ctx, unit, "stop"); err != nil {
		t.Fatal(err)
	}
	if got := recoverService(ctx, h, func() bool { return false }, manage); got != "rolled_back" {
		t.Fatal("rollback", got)
	}
	if err = manage(ctx, unit, "inactive"); err != nil {
		t.Fatal(err)
	}
}
