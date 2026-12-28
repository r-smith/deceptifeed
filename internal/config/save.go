package config

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"os"
)

// fileMode is the mode of the configuration file. Only the user running
// Deceptifeed can read it, since it can have tokens.
const fileMode = 0600

// Save writes the settings to the configuration file and returns a Config
// that's ready to use. The settings are validated first, and nothing is written
// if they're invalid. The first time a file is saved, the original is kept with
// a .bak extension.
//
// Save is meant for a Config returned by Read. A Config returned by Load
// includes defaults that would be written to the file.
func (c *Config) Save() (*Config, error) {
	ready, err := c.Ready()
	if err != nil {
		return nil, err
	}
	encrypted, err := c.encryptSecrets()
	if err != nil {
		return nil, err
	}
	data, err := encrypted.encode()
	if err != nil {
		return nil, err
	}

	if err := backup(c.FilePath); err != nil {
		return nil, err
	}

	// Write to a temporary file, then replace the original.
	tmpFile := c.FilePath + ".tmp"
	defer os.Remove(tmpFile)
	if err := os.WriteFile(tmpFile, data, fileMode); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpFile, c.FilePath); err != nil {
		return nil, err
	}
	return ready, nil
}

// Ready validates the settings and returns a copy that's ready to use. The
// original isn't changed.
func (c *Config) Ready() (*Config, error) {
	data, err := c.encode()
	if err != nil {
		return nil, err
	}
	ready := &Config{FilePath: c.FilePath}
	if err := xml.Unmarshal(data, ready); err != nil {
		return nil, err
	}
	if err := ready.Prepare(); err != nil {
		return nil, err
	}
	if err := ready.Init(); err != nil {
		return nil, err
	}
	return ready, nil
}

// encode returns the settings as XML.
func (c *Config) encode() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)

	encoder := xml.NewEncoder(&buf)
	encoder.Indent("", "  ")
	root := xml.StartElement{Name: xml.Name{Local: "config"}}
	if err := encoder.EncodeElement(c, root); err != nil {
		return nil, err
	}
	buf.WriteString("\n")

	// Keep line breaks and apostrophes readable.
	data := bytes.ReplaceAll(buf.Bytes(), []byte("&#xA;"), []byte("\n"))
	data = bytes.ReplaceAll(data, []byte("&#39;"), []byte("'"))
	return data, nil
}

// backup copies a file to the same name with a .bak extension. An existing
// backup is left alone.
func backup(path string) error {
	backupPath := path + ".bak"
	if _, err := os.Stat(backupPath); !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return os.WriteFile(backupPath, data, fileMode)
}
