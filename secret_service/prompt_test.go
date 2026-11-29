package ss

import (
	"errors"
	"runtime"
	"testing"

	dbus "github.com/godbus/dbus/v5"
)

const (
	fakePrompt     = dbus.ObjectPath("/prompt/1")
	fakeCollection = dbus.ObjectPath("/collection/c")
	fakeItem       = dbus.ObjectPath("/item/1")
)

// fakeSecretService answers every unlock, write and delete with a prompt,
// which the user then dismisses or accepts.
type fakeSecretService struct {
	conn      *dbus.Conn
	dismissed bool
}

func (f *fakeSecretService) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return []dbus.ObjectPath{}, fakePrompt, nil
}

func (f *fakeSecretService) CreateItem(properties map[string]dbus.Variant, secret Secret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return "/", fakePrompt, nil
}

func (f *fakeSecretService) Delete() (dbus.ObjectPath, *dbus.Error) {
	return fakePrompt, nil
}

func (f *fakeSecretService) Prompt(windowID string) *dbus.Error {
	result := dbus.MakeVariant([]dbus.ObjectPath{fakeCollection})
	if err := f.conn.Emit(fakePrompt, promptInterface+".Completed", f.dismissed, result); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

func connectTestBus(t *testing.T) *dbus.Conn {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the Secret Service is the Linux keychain")
	}
	conn, err := dbus.SessionBusPrivateNoAutoStartup()
	if err != nil {
		t.Skip("no session bus:", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.Auth(nil); err != nil {
		t.Fatal(err)
	}
	if err := conn.Hello(); err != nil {
		t.Fatal(err)
	}
	return conn
}

func fakeService(t *testing.T, dismissed bool) *SecretService {
	t.Helper()
	server := connectTestBus(t)
	fake := &fakeSecretService{conn: server, dismissed: dismissed}
	exports := map[dbus.ObjectPath]string{
		servicePath:    serviceInterface,
		fakeCollection: collectionInterface,
		fakeItem:       itemInterface,
		fakePrompt:     promptInterface,
	}
	for path, iface := range exports {
		if err := server.Export(fake, path, iface); err != nil {
			t.Fatal(err)
		}
	}
	return newSecretService(connectTestBus(t), server.Names()[0])
}

// A dismissed prompt fails the unlock, write or delete it was shown for, so a
// caller never takes a dismissed write as stored or a dismissed delete as done.
func TestDismissedPromptFails(t *testing.T) {
	svc := fakeService(t, true)
	if err := svc.Unlock(fakeCollection); !errors.Is(err, ErrPromptDismissed) {
		t.Errorf("Unlock: got %v, want ErrPromptDismissed", err)
	}
	collection := svc.Object(svc.dest, fakeCollection)
	if err := svc.CreateItem(collection, "label", map[string]string{"service": "s"}, NewSecret("/", "secret")); !errors.Is(err, ErrPromptDismissed) {
		t.Errorf("CreateItem: got %v, want ErrPromptDismissed", err)
	}
	if err := svc.Delete(fakeItem); !errors.Is(err, ErrPromptDismissed) {
		t.Errorf("Delete: got %v, want ErrPromptDismissed", err)
	}
}

func TestAcceptedPromptSucceeds(t *testing.T) {
	svc := fakeService(t, false)
	if err := svc.Unlock(fakeCollection); err != nil {
		t.Errorf("Unlock: %v", err)
	}
	collection := svc.Object(svc.dest, fakeCollection)
	if err := svc.CreateItem(collection, "label", map[string]string{"service": "s"}, NewSecret("/", "secret")); err != nil {
		t.Errorf("CreateItem: %v", err)
	}
	if err := svc.Delete(fakeItem); err != nil {
		t.Errorf("Delete: %v", err)
	}
}
