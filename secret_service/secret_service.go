package ss

import (
	"errors"
	"fmt"
	"unicode/utf8"

	dbus "github.com/godbus/dbus/v5"
)

const (
	serviceName          = "org.freedesktop.secrets"
	servicePath          = "/org/freedesktop/secrets"
	serviceInterface     = "org.freedesktop.Secret.Service"
	collectionInterface  = "org.freedesktop.Secret.Collection"
	collectionsInterface = "org.freedesktop.Secret.Service.Collections"
	itemInterface        = "org.freedesktop.Secret.Item"
	sessionInterface     = "org.freedesktop.Secret.Session"
	promptInterface      = "org.freedesktop.Secret.Prompt"

	loginCollectionAlias = "/org/freedesktop/secrets/aliases/default"
	collectionBasePath   = "/org/freedesktop/secrets/collection/"
)

// Secret defines a org.freedesk.Secret.Item secret struct.
type Secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string `dbus:"content_type"`
}

// NewSecret initializes a new Secret.
func NewSecret(session dbus.ObjectPath, secret string) Secret {
	value := []byte(secret)

	contentType := "application/octet-stream"
	if utf8.Valid(value) {
		contentType = "text/plain; charset=utf-8"
	}

	return Secret{
		Session:     session,
		Parameters:  []byte{},
		Value:       value,
		ContentType: contentType,
	}
}

// ErrPromptDismissed is returned when the user dismisses the prompt the
// Secret Service shows for an unlock, a write or a delete.
var ErrPromptDismissed = errors.New("the keyring's prompt was dismissed")

// SecretService is an interface for the Secret Service dbus API.
type SecretService struct {
	*dbus.Conn
	dest   string
	object dbus.BusObject
}

func newSecretService(conn *dbus.Conn, dest string) *SecretService {
	return &SecretService{Conn: conn, dest: dest, object: conn.Object(dest, servicePath)}
}

// NewSecretService inializes a new SecretService object.
func NewSecretService() (*SecretService, error) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return nil, err
	}

	return newSecretService(conn, serviceName), nil
}

// OpenSession opens a secret service session.
func (s *SecretService) OpenSession() (dbus.BusObject, error) {
	var disregard dbus.Variant
	var sessionPath dbus.ObjectPath
	err := s.object.Call(serviceInterface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&disregard, &sessionPath)
	if err != nil {
		return nil, err
	}

	return s.Object(s.dest, sessionPath), nil
}

// CheckCollectionPath accepts dbus path and returns nil if the path is found
// in the collection interface (and can be used).
func (s *SecretService) CheckCollectionPath(path dbus.ObjectPath) error {
	val, err := s.object.GetProperty(collectionsInterface)
	if err != nil {
		return err
	}
	paths := val.Value().([]dbus.ObjectPath)
	for _, p := range paths {
		if p == path {
			return nil
		}
	}
	return errors.New("path not found")
}

// GetLoginCollection decides and returns the dbus collection to be used for login.
func (s *SecretService) GetLoginCollection() dbus.BusObject {
	path := dbus.ObjectPath(collectionBasePath + "login")
	if err := s.CheckCollectionPath(path); err != nil {
		path = dbus.ObjectPath(loginCollectionAlias)
	}
	return s.Object(s.dest, path)
}

// Unlock unlocks a collection.
func (s *SecretService) Unlock(collection dbus.ObjectPath) error {
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	err := s.object.Call(serviceInterface+".Unlock", 0, []dbus.ObjectPath{collection}).Store(&unlocked, &prompt)
	if err != nil {
		return err
	}

	v, err := s.handlePrompt(prompt)
	if err != nil {
		return err
	}

	collections := v.Value()
	switch c := collections.(type) {
	case []dbus.ObjectPath:
		unlocked = append(unlocked, c...)
	}

	if len(unlocked) != 1 || (collection != loginCollectionAlias && unlocked[0] != collection) {
		return fmt.Errorf("failed to unlock correct collection '%v'", collection)
	}

	return nil
}

// Close closes a secret service dbus session.
func (s *SecretService) Close(session dbus.BusObject) error {
	return session.Call(sessionInterface+".Close", 0).Err
}

// CreateItem creates an item in a collection, with label, attributes and a
// related secret.
func (s *SecretService) CreateItem(collection dbus.BusObject, label string, attributes map[string]string, secret Secret) error {
	properties := map[string]dbus.Variant{
		itemInterface + ".Label":      dbus.MakeVariant(label),
		itemInterface + ".Attributes": dbus.MakeVariant(attributes),
	}

	var item, prompt dbus.ObjectPath
	err := collection.Call(collectionInterface+".CreateItem", 0,
		properties, secret, true).Store(&item, &prompt)
	if err != nil {
		return err
	}

	_, err = s.handlePrompt(prompt)
	return err
}

// handlePrompt shows the prompt the Secret Service asked for, if any, and
// waits for the user to answer it. It returns the prompt's result, or
// ErrPromptDismissed when the user dismissed it.
func (s *SecretService) handlePrompt(prompt dbus.ObjectPath) (dbus.Variant, error) {
	none := dbus.MakeVariant("")
	if prompt == dbus.ObjectPath("/") {
		return none, nil
	}
	match := []dbus.MatchOption{
		dbus.WithMatchObjectPath(prompt),
		dbus.WithMatchInterface(promptInterface),
		dbus.WithMatchMember("Completed"),
	}
	if err := s.AddMatchSignal(match...); err != nil {
		return none, err
	}
	defer func() { _ = s.RemoveMatchSignal(match...) }()

	signals := make(chan *dbus.Signal, 1)
	s.Signal(signals)
	defer s.RemoveSignal(signals)

	if err := s.Object(s.dest, prompt).Call(promptInterface+".Prompt", 0, "").Err; err != nil {
		return none, err
	}

	for signal := range signals {
		if signal.Path != prompt || signal.Name != promptInterface+".Completed" {
			continue
		}
		if len(signal.Body) != 2 {
			return none, fmt.Errorf("prompt %s completed with %d values, want 2", prompt, len(signal.Body))
		}
		dismissed, ok := signal.Body[0].(bool)
		result, ok2 := signal.Body[1].(dbus.Variant)
		if !ok || !ok2 {
			return none, fmt.Errorf("prompt %s completed with values of the wrong types", prompt)
		}
		if dismissed {
			return none, ErrPromptDismissed
		}
		return result, nil
	}
	return none, fmt.Errorf("the session bus closed while prompt %s was open", prompt)
}

// SearchItems returns a list of items matching the search object.
func (s *SecretService) SearchItems(collection dbus.BusObject, search interface{}) ([]dbus.ObjectPath, error) {
	var results []dbus.ObjectPath
	err := collection.Call(collectionInterface+".SearchItems", 0, search).Store(&results)
	if err != nil {
		return nil, err
	}

	return results, nil
}

// GetSecret gets secret from an item in a given session.
func (s *SecretService) GetSecret(itemPath dbus.ObjectPath, session dbus.ObjectPath) (*Secret, error) {
	var secret Secret
	err := s.Object(s.dest, itemPath).Call(itemInterface+".GetSecret", 0, session).Store(&secret)
	if err != nil {
		return nil, err
	}

	return &secret, nil
}

// Delete deletes an item from the collection.
func (s *SecretService) Delete(itemPath dbus.ObjectPath) error {
	var prompt dbus.ObjectPath
	err := s.Object(s.dest, itemPath).Call(itemInterface+".Delete", 0).Store(&prompt)
	if err != nil {
		return err
	}

	_, err = s.handlePrompt(prompt)
	return err
}
