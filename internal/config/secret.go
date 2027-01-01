package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/r-smith/deceptifeed/internal/console"
)

const (
	// keyFileName is the file with the key for encrypting secrets. It's kept in
	// the same folder as the configuration file.
	keyFileName = "config.key"

	// keySize is the length of the key in bytes, for AES-256.
	keySize = 32
)

// Secret is a setting that's encrypted in the configuration file, such as a
// password.
type Secret struct {
	Value string `xml:",chardata"`

	// Encrypted is whether Value is still encrypted. After reading the
	// configuration file, it's only true if the value can't be decrypted.
	Encrypted bool `xml:"encrypted,attr,omitempty"`
}

// IsSet returns whether there's a value that can be used.
func (s Secret) IsSet() bool {
	return s.Value != "" && !s.Encrypted
}

// MarshalXML is a custom marshaler for the Secret struct. It leaves out blank
// values.
func (s Secret) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if s.Value == "" {
		return nil
	}
	type alias Secret
	return e.EncodeElement(alias(s), start)
}

// decryptSecrets decrypts the secrets after reading the configuration file.
// Secrets that can't be decrypted are left as they are.
func (c *Config) decryptSecrets() {
	for i := range c.Notifications {
		for _, secret := range c.Notifications[i].secrets() {
			if !secret.Encrypted {
				continue
			}
			aead, err := c.loadCipher()
			if err != nil {
				return
			}
			data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret.Value))
			if err != nil {
				continue
			}
			value, err := aead.Open(nil, nil, data, nil)
			if err != nil {
				continue
			}
			*secret = Secret{Value: string(value)}
		}
	}
}

// encryptSecrets returns a copy of the settings with the secrets encrypted. The
// key is created if it doesn't exist.
func (c *Config) encryptSecrets() (*Config, error) {
	encrypted := *c
	encrypted.Notifications = slices.Clone(c.Notifications)

	for i := range encrypted.Notifications {
		n := &encrypted.Notifications[i]
		n.Headers = slices.Clone(n.Headers)
		for _, secret := range n.secrets() {
			if !secret.IsSet() {
				continue
			}
			aead, err := c.loadCipher()
			if errors.Is(err, fs.ErrNotExist) {
				if err := c.createKey(); err != nil {
					return nil, err
				}
				aead, err = c.loadCipher()
			}
			if err != nil {
				return nil, err
			}
			data := aead.Seal(nil, nil, []byte(secret.Value), nil)
			*secret = Secret{Value: base64.StdEncoding.EncodeToString(data), Encrypted: true}
		}
	}
	return &encrypted, nil
}

// keyPath returns the path of the key file.
func (c *Config) keyPath() string {
	return filepath.Join(filepath.Dir(c.FilePath), keyFileName)
}

// createKey creates a random key and saves it to the key file.
func (c *Config) createKey() error {
	key := make([]byte, keySize)
	rand.Read(key)
	if err := os.WriteFile(c.keyPath(), []byte(base64.StdEncoding.EncodeToString(key)+"\n"), fileMode); err != nil {
		return err
	}
	console.Info(console.Cfg, "Encryption key saved to '%s'", c.keyPath())
	return nil
}

// loadCipher returns the cipher for encrypting and decrypting secrets, using
// the saved key.
func (c *Config) loadCipher() (cipher.AEAD, error) {
	data, err := os.ReadFile(c.keyPath())
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != keySize {
		return nil, fmt.Errorf("'%s' is damaged", c.keyPath())
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
