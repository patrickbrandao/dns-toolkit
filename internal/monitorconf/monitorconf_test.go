package monitorconf

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"dnstoolkit/internal/monitorapi"
	"dnstoolkit/internal/notify"
	"dnstoolkit/internal/sensor"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "monitor.json")
	want := Config{
		Config: sensor.Config{Sensors: []sensor.Sensor{{Name: "ns1", Kind: sensor.Authoritative,
			Server: "192.0.2.1", Domains: []string{"example.test"}}}},
		Notify: notify.Config{Webhook: &notify.WebhookConfig{URL: "https://x.test/", Headers: map[string]string{"A": "b"}}},
		API:    &monitorapi.Config{Listen: ":8053", Token: "x"},
	}
	for i := 0; i < 2; i++ { // the second save replaces the file
		if err := want.Save(path); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if st, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode())
	}
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
		t.Errorf("temporary files left behind: %v", files)
	}
}

func TestLoadRejects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	for _, body := range []string{`{"sensorz":[]}`, `{"sensors":[]} x`, `{`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: unexpected error %v", body, err)
		}
	}
}

func TestExampleIsValid(t *testing.T) {
	c, err := Load("../../docs/examples/dnsmonitor.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
}
