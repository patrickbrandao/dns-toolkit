package main

import (
	"image/png"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"

	"dnstoolkit/apps/internal/statusui"
	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/sensor"
	"dnstoolkit/internal/version"
)

// testUI returns a window whose background updates only run when the test
// calls drain, on the test's own goroutine.
func testUI(t *testing.T) (u *ui, drain func()) {
	t.Helper()
	a := test.NewTempApp(t)
	u = newUI(a, testEngine(t))
	queue := make(chan func(), 1000)
	u.do = func(f func()) { queue <- f }
	u.window.Show()
	return u, func() {
		for {
			select {
			case f := <-queue:
				f()
			default:
				return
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

func TestRegisterEditAndRemoveSensor(t *testing.T) {
	_, host, port := startMock(t, 0)
	u, drain := testUI(t)
	u.engine.start()
	capture(t, u.window, "empty")
	if !u.hint.Visible() || u.detail.Visible() {
		t.Error("an empty window must show the hint")
	}

	f := u.showSensorForm("")
	test.Tap(f.saveButton)
	if !strings.Contains(f.message.Text, "nome") {
		t.Errorf("message = %q", f.message.Text)
	}
	test.Type(f.name, "resolver")
	test.Type(f.server, host)
	test.Type(f.port, strconv.Itoa(port))
	f.targets.SetText("example.test, www.example.test\nnope.example.test")
	test.Type(f.failures, "1")
	test.Tap(f.testButton)
	waitFor(t, "the test result", func() bool { drain(); return strings.Contains(f.message.Text, "NXDOMAIN") })
	capture(t, u.window, "form")
	test.Tap(f.saveButton)

	s, ok := u.engine.sensor("resolver")
	want := sensor.Sensor{Name: "resolver", Kind: sensor.Recursive, Server: host, Port: port, Transport: "udp",
		Names: []string{"example.test", "www.example.test", "nope.example.test"}, Failures: 1}
	if !ok || !reflect.DeepEqual(s, want) {
		t.Fatalf("saved %+v, want %+v", s, want)
	}
	waitFor(t, "the failure in the window", func() bool { drain(); return strings.Contains(u.summary.Text, "1 em falha") })
	capture(t, u.window, "sensors")

	f = u.showSensorForm("resolver")
	f.kind.SetSelected(statusui.Authoritative)
	f.targets.SetText("example.test")
	f.name.SetText("ns1")
	capture(t, u.window, "form-authoritative")
	test.Tap(f.saveButton)
	if s, ok = u.engine.sensor("ns1"); !ok || s.Kind != sensor.Authoritative || len(s.Names) != 0 || u.selected != "ns1" {
		t.Errorf("edited sensor = %+v, selected %q", s, u.selected)
	}

	u.confirmRemove().Confirm()
	if len(u.view.Sensors) != 0 || !u.hint.Visible() {
		t.Error("sensor not removed")
	}
}

func TestFormKeepsEverySensorField(t *testing.T) {
	u, _ := testUI(t)
	sec := func(d time.Duration) sensor.Duration { return sensor.Duration(d) }
	for _, s := range []sensor.Sensor{
		{Name: "doh", Kind: sensor.Recursive, Server: "dns.test", Port: 8443, Names: []string{"a.test"}, Record: "TXT",
			Expect: []string{"v=spf1 -all", "x"}, Transport: "doh", TLSServerName: "n.test", DoHURL: "https://dns.test/q",
			Insecure: true, MaxLatency: sec(300 * time.Millisecond), Interval: sec(time.Minute), Timeout: sec(3 * time.Second), Failures: 4},
		{Name: "v6", Kind: sensor.Authoritative, Server: "2001:db8::1", Domains: []string{"a.test", "b.test"}, Transport: "tcp"},
	} {
		if err := u.engine.saveSensor("", s); err != nil {
			t.Fatal(err)
		}
		f := u.showSensorForm(s.Name)
		if got, err := f.sensor(); err != nil || !reflect.DeepEqual(got, s) {
			t.Errorf("form changed the sensor (error %v)\n got %+v\nwant %+v", err, got, s)
		}
		if s.Name == "doh" {
			capture(t, u.window, "form-doh")
		}
		f.dialog.Hide()
	}
}

func TestFormRejects(t *testing.T) {
	u, _ := testUI(t)
	for name, change := range map[string]func(*sensorForm){
		"servidor":        func(f *sensorForm) { f.server.SetText(" ") },
		"porta":           func(f *sensorForm) { f.port.SetText("70000") },
		"nome de teste":   func(f *sensorForm) { f.targets.SetText(",\n") },
		"intervalo":       func(f *sensorForm) { f.interval.SetText("30") },
		"latência máxima": func(f *sensorForm) { f.maxLatency.SetText("-1s") },
		"falhas":          func(f *sensorForm) { f.failures.SetText("0") },
	} {
		f := u.showSensorForm("")
		f.name.SetText("x")
		f.server.SetText("192.0.2.1")
		f.targets.SetText("a.test")
		change(f)
		test.Tap(f.saveButton)
		if !strings.Contains(f.message.Text, name) || len(u.engine.config().Sensors) != 0 {
			t.Errorf("%s: message %q", name, f.message.Text)
		}
		f.dialog.Hide()
	}
}

func TestNotifyForm(t *testing.T) {
	u, _ := testUI(t)
	log := filepath.Join(t.TempDir(), "events.jsonl")
	f := u.showNotifyForm()
	f.jsonl.SetText(log)
	f.syslog.SetText("udp://192.0.2.1")
	f.facility.SetSelected("local3")
	f.webhook.SetText("https://alerts.test/x")
	f.headers.SetText("Authorization Bearer secret")
	test.Tap(f.saveButton)
	if f.message.Text == "" || strings.Contains(f.message.Text, "secret") {
		t.Errorf("message = %q", f.message.Text)
	}
	f.headers.SetText("Authorization: Bearer a:b\nX-Team: dns")
	f.desktop.SetChecked(false)
	capture(t, u.window, "notify")
	test.Tap(f.saveButton)

	n := u.engine.config().Notify
	if n.JSONL != log || n.Syslog == nil || n.Syslog.Facility != "local3" || n.Webhook == nil ||
		n.Webhook.Headers["Authorization"] != "Bearer a:b" || n.Webhook.Headers["X-Team"] != "dns" {
		t.Errorf("saved %+v", n)
	}
	if u.desktopNotifications() {
		t.Error("desktop notifications still on")
	}
	again := u.showNotifyForm()
	if got, err := again.config(); err != nil || !reflect.DeepEqual(got.Webhook, n.Webhook) || got.Syslog.Facility != "local3" {
		t.Errorf("form lost the destinations: %+v, %v", got, err)
	}
}

func TestDesktopNotification(t *testing.T) {
	u, drain := testUI(t)
	ev := monitor.Event{Event: monitor.Failure, Result: monitor.Result{Sensor: "ns1", Target: "a.test", Reason: "timeout"}}
	test.AssertNotificationSent(t, fyne.NewNotification("ns1", "a.test falhou: timeout"), func() {
		u.engine.event(ev)
		drain()
	})
	u.setDesktopNotifications(false)
	test.AssertNotificationSent(t, nil, func() {
		u.engine.event(ev)
		drain()
	})
}

func TestPackageVersion(t *testing.T) {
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
