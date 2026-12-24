package main

import (
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/test"

	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/monitorapi"
	"dnstoolkit/internal/sensor"
	"dnstoolkit/internal/version"
)

const token = "test-token-0123456789"

func sample() monitorapi.Status {
	at := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	ok := monitor.Result{Time: at, Sensor: "ns1", Target: "example.test", Record: "SOA", OK: true, LatencyMS: 12.3, Serial: 2026010201}
	bad := monitor.Result{Time: at, Sensor: "Resolver principal", Target: "www.example.test", Record: "A",
		Reason: "read udp 192.0.2.10:64972->192.0.2.53:53: read: connection refused"}
	return monitorapi.Status{Version: "1",
		Sensors: []monitor.SensorStatus{
			{Sensor: sensor.Sensor{Name: "Resolver principal", Kind: sensor.Recursive, Server: "192.0.2.53", Transport: "udp",
				Names: []string{"www.example.test"}, Interval: sensor.Duration(30 * time.Second), Timeout: sensor.Duration(2 * time.Second), Failures: 2},
				Health: monitor.HealthDown, Targets: []monitor.TargetStatus{{Target: "www.example.test", Health: monitor.HealthDown, Last: &bad}}},
			{Sensor: sensor.Sensor{Name: "ns1", Kind: sensor.Authoritative, Server: "ns1.example.test", Transport: "tcp",
				Domains: []string{"example.test"}, Interval: sensor.Duration(time.Minute), Timeout: sensor.Duration(2 * time.Second), Failures: 1},
				Health: monitor.HealthOK, Targets: []monitor.TargetStatus{{Target: "example.test", Health: monitor.HealthOK, Last: &ok}}},
		},
		Events: []monitor.Event{{Event: monitor.Failure, Result: bad, Failures: 2, DownSince: at}}}
}

// fakeMonitor serves sample. While broken it answers HTTP 503.
type fakeMonitor struct {
	*httptest.Server
	broken  atomic.Bool
	removed atomic.Bool // the first sensor is gone
}

func startMonitor(t *testing.T) *fakeMonitor {
	m := &fakeMonitor{}
	h := monitorapi.Handler(token, func() monitorapi.Status {
		st := sample()
		if m.removed.Load() {
			st.Sensors = st.Sensors[1:]
		}
		return st
	})
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.broken.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(m.Close)
	return m
}

// testUI returns an app whose background updates only run inside waitFor, on
// the test's own goroutine.
func testUI(t *testing.T, a fyne.App) (u *ui, waitFor func(what string, ok func() bool)) {
	t.Helper()
	u = newUI(a)
	queue := make(chan func(), 100)
	u.do = func(f func()) { queue <- f }
	u.window.Resize(fyne.NewSize(390, 780))
	u.window.Show()
	t.Cleanup(u.stop)
	return u, func(what string, ok func() bool) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for !ok() {
			select {
			case f := <-queue:
				f()
			case <-deadline:
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
}

// capture saves the window as an image when SCREENSHOTS names a folder.
func capture(t *testing.T, w fyne.Window, name string) {
	dir := os.Getenv("SCREENSHOTS")
	if dir == "" {
		return
	}
	f, err := os.Create(filepath.Join(dir, name+".png"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, w.Canvas().Capture()); err != nil {
		t.Fatal(err)
	}
}

func TestConnectBrowseAndForget(t *testing.T) {
	srv := startMonitor(t)
	a := test.NewTempApp(t)
	u, waitFor := testUI(t, a)
	if u.client != nil || u.window.Content() == u.main {
		t.Fatal("a new app must ask for the monitor")
	}

	f := u.showConnect()
	f.address.SetText("https://x/?y")
	test.Tap(f.connect)
	if !strings.Contains(f.message.Text, "inválido") {
		t.Errorf("message = %q", f.message.Text)
	}
	f.address.SetText(srv.URL)
	if !f.warning.Visible() {
		t.Error("no warning for plain HTTP")
	}
	f.token.SetText("wrong")
	test.Tap(f.connect)
	waitFor("the refusal", func() bool { return strings.Contains(f.message.Text, "recusou o token") })
	if a.Preferences().String(prefToken) != "" {
		t.Error("a refused token was saved")
	}
	capture(t, u.window, "m-connect")
	f.token.SetText(token)
	test.Tap(f.connect)
	waitFor("the sensors", func() bool { return u.window.Content() == u.main })
	if u.summary.Text != "2 sensores, 1 em falha" || !strings.HasPrefix(u.message.Text, "Atualizado") {
		t.Errorf("summary %q, message %q", u.summary.Text, u.message.Text)
	}
	capture(t, u.window, "m-list")

	u.sensors.Select(0)
	if !u.detail.Visible() || u.list.Visible() || u.title.Text != "Resolver principal" {
		t.Error("the detail page did not open")
	}
	capture(t, u.window, "m-detail")
	u.targets.Select(0)
	capture(t, u.window, "m-reason")
	u.window.Canvas().Overlays().Top().Hide()
	u.window.Canvas().OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	if u.detail.Visible() || !u.list.Visible() || u.window.Canvas().OnTypedKey() != nil {
		t.Error("the back button did not return to the list")
	}

	// A second launch goes straight to the sensors.
	again, waitAgain := testUI(t, a)
	again.start()
	waitAgain("the saved monitor", func() bool { return len(again.status.Sensors) == 2 })

	u.forget()
	if a.Preferences().String(prefToken) != "" || u.client != nil || len(u.status.Sensors) != 0 || u.window.Content() == u.main {
		t.Error("the monitor was not forgotten")
	}
}

func TestOldDataIsMarked(t *testing.T) {
	srv := startMonitor(t)
	a := test.NewTempApp(t)
	a.Preferences().SetString(prefAddress, srv.URL)
	a.Preferences().SetString(prefToken, token)
	u, waitFor := testUI(t, a)
	srv.broken.Store(true)
	u.start()
	waitFor("an error without data", func() bool { return strings.HasPrefix(u.message.Text, "Sem contato") })

	srv.broken.Store(false)
	u.start()
	waitFor("the data", func() bool { return len(u.status.Sensors) == 2 })
	srv.broken.Store(true)
	u.start()
	waitFor("the warning", func() bool { return strings.HasPrefix(u.message.Text, "Dados antigos") })
	if len(u.status.Sensors) != 2 {
		t.Error("the last known data disappeared")
	}
	capture(t, u.window, "m-old")

	u.openSensor("Resolver principal")
	srv.broken.Store(false)
	srv.removed.Store(true)
	u.start()
	waitFor("the removal", func() bool { return len(u.status.Sensors) == 1 })
	if u.detail.Visible() {
		t.Error("the detail page of a removed sensor stayed open")
	}
}

func TestStoppedPollingIsIgnored(t *testing.T) {
	srv := startMonitor(t)
	a := test.NewTempApp(t)
	a.Preferences().SetString(prefAddress, srv.URL)
	a.Preferences().SetString(prefToken, token)
	u, waitFor := testUI(t, a)
	delivered := 0
	do := u.do
	u.do = func(f func()) { do(func() { f(); delivered++ }) }
	u.start()
	u.stop()
	waitFor("the late answer", func() bool { return delivered == 1 })
	if !u.received.IsZero() {
		t.Error("an answer was shown after stop")
	}
}

func TestPackageMetadata(t *testing.T) {
	b, err := os.ReadFile("FyneApp.toml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`Version = "` + version.Version + `"`, `ID = "` + appID + `"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("FyneApp.toml lacks %s", want)
		}
	}
}
