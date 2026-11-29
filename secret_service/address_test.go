package ss

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The session bus is reached only through a local unix socket, and never
// started: a network address is refused, and no bus means ErrNoSessionBus.
func TestSessionBusAddress(t *testing.T) {
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	for _, address := range []string{"tcp:host=example.com,port=1234", "unix:path=/run/bus;tcp:host=example.com,port=1", "unixexec:path=/bin/sh", "nonce-tcp:host=localhost,port=1"} {
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", address)
		if _, err := SessionBusAddress(); err == nil {
			t.Errorf("%q: got no error, want a refusal", address)
		}
	}

	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	if got, err := SessionBusAddress(); err != nil || got != "unix:path=/run/user/1000/bus" {
		t.Errorf("unix address: got %q, %v", got, err)
	}

	for _, unset := range []string{"", "autolaunch:"} {
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", unset)
		if _, err := SessionBusAddress(); !errors.Is(err, ErrNoSessionBus) {
			t.Errorf("%q with no bus socket: got %v, want ErrNoSessionBus", unset, err)
		}
	}

	bus := filepath.Join(runtimeDir, "bus")
	if err := os.WriteFile(bus, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	if got, err := SessionBusAddress(); err != nil || got != "unix:path="+bus {
		t.Errorf("runtime dir socket: got %q, %v", got, err)
	}
}
