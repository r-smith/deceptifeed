package web

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"sync"
	"time"
)

const (
	// authFileName is the name of the file that stores the password hash. It's
	// kept in the same folder as the configuration file.
	authFileName = "auth.json"

	// minPasswordLength is the fewest characters allowed in a password.
	minPasswordLength = 12

	// hashIterations sets how much work it takes to hash a password. Existing
	// passwords keep the value they were saved with.
	hashIterations = 600_000

	// sessionLength is how long a browser stays logged in.
	sessionLength = 7 * 24 * time.Hour

	// wrongPasswordDelay is how long to wait after a wrong password.
	wrongPasswordDelay = time.Second
)

// passwordHash is the saved form of a password. The password itself is never
// stored.
type passwordHash struct {
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Hash       []byte `json:"hash"`
}

// newPasswordHash hashes a password using PBKDF2 with a random salt.
func newPasswordHash(password string) (passwordHash, error) {
	salt := make([]byte, 16)
	rand.Read(salt)

	hash, err := pbkdf2.Key(sha256.New, password, salt, hashIterations, sha256.Size)
	if err != nil {
		return passwordHash{}, err
	}
	return passwordHash{Iterations: hashIterations, Salt: salt, Hash: hash}, nil
}

// matches reports whether the password is the one that was hashed.
func (p passwordHash) matches(password string) bool {
	hash, err := pbkdf2.Key(sha256.New, password, p.Salt, p.Iterations, sha256.Size)
	return err == nil && subtle.ConstantTimeCompare(hash, p.Hash) == 1
}

// auth manages the password and login sessions for the web UI.
type auth struct {
	path    string
	loadErr error // Set if the saved password couldn't be loaded.

	// checkMu allows only one password check at a time.
	checkMu sync.Mutex

	mu         sync.Mutex
	password   passwordHash
	needsSetup bool                 // True until the first password is set.
	sessions   map[string]time.Time // When each login session expires, by ID.
}

// newAuth loads the saved password from path. If there isn't one yet, the first
// password can be set using the setup page.
func newAuth(path string) *auth {
	a := &auth{path: path, sessions: make(map[string]time.Time)}

	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		a.needsSetup = true
		return a
	}
	if err != nil {
		a.loadErr = err
		return a
	}

	if err := json.Unmarshal(data, &a.password); err != nil {
		a.loadErr = fmt.Errorf("'%s' is damaged: %w", path, err)
	} else if len(a.password.Hash) == 0 {
		a.loadErr = fmt.Errorf("'%s' is damaged: no password found", path)
	}
	return a
}

// canSetup reports whether the first password still needs to be set.
func (a *auth) canSetup() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.needsSetup
}

// setup saves the first password. It only works once.
func (a *auth) setup(password string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.needsSetup {
		return errors.New("a password is already set")
	}
	if err := a.save(password); err != nil {
		return err
	}
	a.needsSetup = false
	return nil
}

// change replaces the password and ends all login sessions.
func (a *auth) change(password string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := a.save(password); err != nil {
		return err
	}
	clear(a.sessions)
	return nil
}

// save hashes a password and saves it. The caller must hold a.mu.
func (a *auth) save(password string) error {
	hash, err := newPasswordHash(password)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(hash, "", "  ")
	if err != nil {
		return err
	}

	// Write to a temporary file, then replace the original.
	tmpFile := a.path + ".tmp"
	defer os.Remove(tmpFile)
	if err := os.WriteFile(tmpFile, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmpFile, a.path); err != nil {
		return err
	}
	a.password = hash
	return nil
}

// checkPassword reports whether the password is correct. It checks one password
// at a time and pauses after a wrong one, to limit how fast they can be tried.
func (a *auth) checkPassword(password string) bool {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()

	a.mu.Lock()
	saved := a.password
	a.mu.Unlock()

	if !saved.matches(password) {
		time.Sleep(wrongPasswordDelay)
		return false
	}
	return true
}

// newSession starts a login session and returns its ID.
func (a *auth) newSession() string {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Remove expired sessions.
	now := time.Now()
	maps.DeleteFunc(a.sessions, func(_ string, expires time.Time) bool {
		return !now.Before(expires)
	})

	id := rand.Text()
	a.sessions[id] = now.Add(sessionLength)
	return id
}

// validSession reports whether a login session exists and hasn't expired.
func (a *auth) validSession(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Now().Before(a.sessions[id])
}

// endSession ends a login session.
func (a *auth) endSession(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, id)
}
