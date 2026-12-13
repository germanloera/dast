// Package config layers DAST settings: embedded defaults, then the system
// file, then the user's file.
package config

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"

	"github.com/germanloera/dast/internal/fsx"
)

// SystemPath is the system-wide settings file.
const SystemPath = "/etc/dast/config.json"

//go:embed default.json
var defaults []byte

// Allowed values for the choice settings.
var (
	Interfaces = []string{"auto", "tui", "text"}
	LogLevels  = []string{"debug", "info", "warn", "error"}
)

// Config holds all settings.
type Config struct {
	Interface    string `json:"interface"`
	Color        bool   `json:"color"`
	ProbeTimeout int    `json:"probe_timeout_seconds"`
	LogLevel     string `json:"log_level"`
	Parallel     int    `json:"parallel_files"`
}

// Validate checks all values.
func (c Config) Validate() error {
	var errs []error
	if !slices.Contains(Interfaces, c.Interface) {
		errs = append(errs, fmt.Errorf("interface must be one of %v", Interfaces))
	}
	if !slices.Contains(LogLevels, c.LogLevel) {
		errs = append(errs, fmt.Errorf("log_level must be one of %v", LogLevels))
	}
	if c.ProbeTimeout < 1 || c.ProbeTimeout > 60 {
		errs = append(errs, errors.New("probe_timeout_seconds must be from 1 to 60"))
	}
	if c.Parallel < 1 || c.Parallel > 8 {
		errs = append(errs, errors.New("parallel_files must be from 1 to 8"))
	}
	return errors.Join(errs...)
}

// Encode returns the file form of c.
func (c Config) Encode() []byte {
	b, _ := json.MarshalIndent(c, "", "  ") // plain fields cannot fail
	return append(b, '\n')
}

// Default returns the embedded settings.
func Default() Config {
	var c Config
	if err := overlay(&c, defaults); err != nil {
		panic("embedded settings are invalid: " + err.Error())
	}
	return c
}

// Decode applies the settings in b on top of the defaults.
func Decode(b []byte) (Config, error) {
	c := Default()
	err := overlay(&c, b)
	return c, err
}

func overlay(c *Config, b []byte) error {
	next := *c
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&next); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected content after the settings object")
	}
	if err := next.Validate(); err != nil {
		return err
	}
	*c = next
	return nil
}

// Load merges the layers. A broken file is skipped and reported as a warning,
// so that DAST stays usable for repairing it. userPath may be empty.
func Load(f fsx.FS, userPath string) (Config, []string) {
	c := Default()
	var warnings []string
	for _, p := range []string{SystemPath, userPath} {
		if p == "" {
			continue
		}
		b, err := f.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = overlay(&c, b)
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ignored settings file %s: %v", p, err))
		}
	}
	return c, warnings
}
