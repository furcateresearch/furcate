package main

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// Request only the Service Control Manager rights needed for this operation.
func manage(ctx context.Context, unit, op string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	scm, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return e
	}
	defer windows.CloseServiceHandle(scm)
	name, e := windows.UTF16PtrFromString(unit)
	if e != nil {
		return e
	}
	var access uint32 = windows.SERVICE_QUERY_STATUS
	if op == "start" {
		access |= windows.SERVICE_START
	}
	if op == "stop" {
		access |= windows.SERVICE_STOP
	}
	s, e := windows.OpenService(scm, name, access)
	if e != nil {
		return e
	}
	defer windows.CloseServiceHandle(s)
	var status windows.SERVICE_STATUS
	if e = windows.QueryServiceStatus(s, &status); e != nil {
		return e
	}
	switch op {
	case "inactive":
		if status.CurrentState == uint32(svc.Stopped) {
			return nil
		}
	case "start":
		if status.CurrentState == uint32(svc.Stopped) {
			if e = windows.StartService(s, 0, nil); e != nil {
				return e
			}
			return waitService(ctx, s, svc.Running)
		}
	case "stop":
		if e = windows.ControlService(s, windows.SERVICE_CONTROL_STOP, &status); e != nil {
			return e
		}
		return waitService(ctx, s, svc.Stopped)
	}
	return errors.New("service state not eligible")
}

// SCM returns before the transition completes. Verify the resulting state
// within the caller's lease, including asynchronous stop during rollback.
func waitService(parent context.Context, s windows.Handle, want svc.State) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	var status windows.SERVICE_STATUS
	for {
		if err := windows.QueryServiceStatus(s, &status); err != nil {
			return err
		}
		state := svc.State(status.CurrentState)
		if state == want {
			return nil
		}
		// ControlService may return while the handler still reports Running.
		// Wait within the fixed transition deadline for it to acknowledge Stop.
		stopping := want == svc.Stopped && (state == svc.Running || state == svc.StopPending)
		starting := want == svc.Running && state == svc.StartPending
		if !starting && !stopping {
			return errors.New("unexpected service state")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}
