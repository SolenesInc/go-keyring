package keyring

import (
	"errors"
	"strings"
)

// provider set in the init function by the relevant os file e.g.:
// keyring_unix.go
var provider Keyring = fallbackServiceProvider{}

var (
	// ErrNotFound is the expected error if the secret isn't found in the
	// keyring.
	ErrNotFound = errors.New("secret not found in keyring")
	// ErrSetDataTooBig is returned if `Set` was called with too much data.
	// On MacOS: The combination of service, username & password should not exceed ~3000 bytes
	// On Linux: There is no theoretical limit but performance suffers with big values (>100KiB)
	ErrSetDataTooBig = errors.New("data passed to Set was too big")
	// ErrInvalidName is returned if a service or user name is empty, starts
	// with '-', or holds a character other than A-Z, a-z, 0-9 and _ @ + = : . / -.
	// On macOS, Set writes the names into a "security -i" command line, which
	// security splits with its own parser, not a shell's, and these are the
	// characters it reads as plain text.
	ErrInvalidName = errors.New("service and user names must not be empty or start with '-', and may hold only A-Z, a-z, 0-9 and _ @ + = : . / -")
)

const nameSymbols = "_@+=:./-"

func validName(s string) bool {
	if s == "" || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte(nameSymbols, c) >= 0:
		default:
			return false
		}
	}
	return true
}

func checkNames(service, user string) error {
	if !validName(service) || !validName(user) {
		return ErrInvalidName
	}
	return nil
}

// Keyring provides a simple set/get interface for a keyring service.
type Keyring interface {
	// Set password in keyring for user.
	Set(service, user, password string) error
	// Get password from keyring given service and user name.
	Get(service, user string) (string, error)
	// Delete secret from keyring.
	Delete(service, user string) error
}

// Set password in keyring for user.
func Set(service, user, password string) error {
	if err := checkNames(service, user); err != nil {
		return err
	}
	return provider.Set(service, user, password)
}

// Get password from keyring given service and user name.
func Get(service, user string) (string, error) {
	if err := checkNames(service, user); err != nil {
		return "", err
	}
	return provider.Get(service, user)
}

// Delete secret from keyring.
func Delete(service, user string) error {
	if err := checkNames(service, user); err != nil {
		return err
	}
	return provider.Delete(service, user)
}
