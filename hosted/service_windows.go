package main

import (
	"context"
	"errors"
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
			return windows.StartService(s, 0, nil)
		}
	case "stop":
		return windows.ControlService(s, windows.SERVICE_CONTROL_STOP, &status)
	}
	return errors.New("service state not eligible")
}
