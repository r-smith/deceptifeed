package config

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"os"
)

// Save writes the settings to the configuration file. The settings are
// validated first, and nothing is written if they're invalid. The first time a
// file is saved, the original is kept with a .bak extension.
//
// Save is meant for a Config returned by Read. A Config returned by Load
// includes defaults that would be written to the file.
func (c *Config) Save() error {
	data, err := c.encode()
	if err != nil {
		return err
	}

	// Validate a copy, since Prepare changes the settings.
	var check Config
	if err := xml.Unmarshal(data, &check); err != nil {
		return err
	}
	if err := check.Prepare(); err != nil {
		return err
	}

	info, err := os.Stat(c.FilePath)
	if err != nil {
		return err
	}
	if err := backup(c.FilePath, info.Mode()); err != nil {
		return err
	}

	// Write to a temporary file, then replace the original.
	tmpFile := c.FilePath + ".tmp"
	defer os.Remove(tmpFile)
	if err := os.WriteFile(tmpFile, data, info.Mode()); err != nil {
		return err
	}
	return os.Rename(tmpFile, c.FilePath)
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
func backup(path string, mode fs.FileMode) error {
	backupPath := path + ".bak"
	if _, err := os.Stat(backupPath); !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return os.WriteFile(backupPath, data, mode)
}
