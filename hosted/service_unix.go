//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func manage(ctx context.Context, unit, op string) error {
	if runtime.GOOS == "darwin" {
		name := "gui/" + strconv.Itoa(os.Getuid()) + "/" + unit
		switch op {
		case "inactive":
			out, e := exec.CommandContext(ctx, "/bin/launchctl", "print", name).Output()
			if e == nil && strings.Contains(string(out), "state = not running") {
				return nil
			}
		case "start":
			return exec.CommandContext(ctx, "/bin/launchctl", "kickstart", name).Run()
		case "stop":
			return exec.CommandContext(ctx, "/bin/launchctl", "kill", "SIGTERM", name).Run()
		}
	} else if strings.HasSuffix(unit, ".service") {
		switch op {
		case "inactive":
			v, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "--user", "show", unit, "-p", "ActiveState", "--value").Output()
			if e == nil && strings.TrimSpace(string(v)) == "inactive" {
				return nil
			}
		case "start", "stop":
			return exec.CommandContext(ctx, "/usr/bin/systemctl", "--user", op, unit).Run()
		}
	}
	return errors.New("service state not eligible")
}
