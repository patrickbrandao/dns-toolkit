// Package monitorconf reads and writes the monitoring configuration file:
// sensors, their defaults, the notification destinations and the API. The command-line
// monitor and the graphical apps use the same format.
package monitorconf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"dnstoolkit/internal/monitorapi"
	"dnstoolkit/internal/notify"
	"dnstoolkit/internal/sensor"
)

// Config is the whole file.
type Config struct {
	sensor.Config
	Notify notify.Config `json:"notify"`
	// API is served by the command-line monitor only.
	API *monitorapi.Config `json:"api,omitempty"`
}

// Load reads path. Unknown fields are errors, so typos do not go unnoticed.
// Sensors are not validated; see sensor.Config.Normalize.
func Load(path string) (Config, error) {
	var c Config
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return c, fmt.Errorf("%s: unexpected data after the configuration", path)
	}
	return c, nil
}

// Save replaces path atomically, so a crash never leaves half a file. Only the
// owner can read it: webhook headers and the API token are secrets.
func (c Config) Save(path string) error {
	if c.Sensors == nil {
		c.Sensors = []sensor.Sensor{}
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".monitor-*.tmp") // created with mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
