package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"dnstoolkit/apps/internal/statusui"
	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/monitorapi"
)

// The preferences are in the app's private storage.
const (
	prefAddress = "address"
	prefToken   = "token"
)

// pollInterval is the time between updates while the app is in front.
const pollInterval = 15 * time.Second

// ui is the whole app. Its methods run on Fyne's main goroutine.
type ui struct {
	app    fyne.App
	window fyne.Window
	do     func(func()) // runs on the main goroutine; replaced in tests

	client *monitorapi.Client // nil until connected
	cancel context.CancelFunc // stops the polling in progress

	status   monitorapi.Status
	received time.Time // when status arrived; zero if never
	selected string    // sensor in the detail page, or empty

	summary, message        *widget.Label
	sensors, targets, event *widget.List
	list, detail            *fyne.Container
	title, info             *widget.Label
	backButton              *widget.Button
	main                    fyne.CanvasObject
}

func newUI(a fyne.App) *ui {
	u := &ui{app: a, window: a.NewWindow("DNS Monitor"), do: fyne.Do}
	u.main = u.build()
	p := a.Preferences()
	if c, err := monitorapi.NewClient(p.String(prefAddress), p.String(prefToken)); err == nil {
		u.client = c
		u.showMain()
	} else {
		u.showConnect()
	}
	return u
}

func (u *ui) showMain() {
	u.window.SetContent(u.main)
	u.main.Refresh() // the theme may have changed while it was hidden
}

func (u *ui) build() fyne.CanvasObject {
	u.summary = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	u.summary.SizeName = theme.SizeNameSubHeadingText
	u.summary.Truncation = fyne.TextTruncateEllipsis
	u.message = widget.NewLabel("")
	u.message.Wrapping = fyne.TextWrapWord
	refresh := widget.NewButtonWithIcon("", theme.ViewRefreshIcon(), u.start)
	settings := widget.NewButtonWithIcon("", theme.SettingsIcon(), func() { u.showConnect() })

	u.sensors = statusui.NewSensorList(func() []monitor.SensorStatus { return u.status.Sensors })
	u.sensors.OnSelected = func(i widget.ListItemID) {
		u.sensors.Unselect(i)
		u.openSensor(u.status.Sensors[i].Sensor.Name)
	}
	u.targets = statusui.NewTargetList(func() []monitor.TargetStatus {
		s, _ := u.current()
		return s.Targets
	})
	// Rows cut long reasons on a narrow screen: a tap shows them whole.
	u.targets.OnSelected = func(i widget.ListItemID) {
		u.targets.Unselect(i)
		s, _ := u.current()
		u.showText(s.Targets[i].Target, statusui.TargetText(s.Targets[i]))
	}
	u.event = statusui.NewEventList(func() []monitor.Event { return u.status.Events })
	u.event.OnSelected = func(i widget.ListItemID) {
		u.event.Unselect(i)
		ev := u.status.Events[i]
		u.showText(ev.Sensor, ev.Time.Local().Format("02/01/2006 15:04:05")+"\n"+statusui.EventText(ev))
	}

	u.title = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	u.title.Truncation = fyne.TextTruncateEllipsis
	u.info = widget.NewLabel("")
	u.info.Wrapping = fyne.TextWrapWord
	u.backButton = widget.NewButtonWithIcon("", theme.NavigateBackIcon(), u.closeSensor)
	u.list = container.NewStack(u.sensors)
	u.detail = container.NewBorder(
		container.NewVBox(container.NewBorder(nil, nil, u.backButton, nil, u.title), u.info, widget.NewSeparator()),
		nil, nil, nil, u.targets)
	u.detail.Hide()

	tabs := container.NewAppTabs(
		container.NewTabItemWithIcon("Sensores", theme.ListIcon(), container.NewStack(u.list, u.detail)),
		container.NewTabItemWithIcon("Eventos", theme.HistoryIcon(), u.event))
	tabs.SetTabLocation(container.TabLocationBottom)
	return container.NewBorder(
		container.NewVBox(
			container.NewBorder(nil, nil, nil, container.NewHBox(refresh, settings), u.summary),
			u.message, widget.NewSeparator()),
		nil, nil, nil, tabs)
}

// start updates now and then at every pollInterval. It may be called again at
// any time, which also makes it the refresh action.
func (u *ui) start() {
	u.stop()
	if u.client == nil {
		return
	}
	if u.received.IsZero() {
		u.summary.SetText("DNS Monitor")
		u.setMessage("Consultando…", widget.MediumImportance)
	}
	ctx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel
	client := u.client
	go func() {
		for {
			st, err := client.Status(ctx)
			u.do(func() {
				if ctx.Err() == nil { // not replaced meanwhile
					u.update(st, err)
				}
			})
			select {
			case <-ctx.Done():
				return
			case <-time.After(pollInterval):
			}
		}
	}()
}

func (u *ui) stop() {
	if u.cancel != nil {
		u.cancel()
		u.cancel = nil
	}
}

// update shows the outcome of a query. After an error the last known data stays
// on screen, clearly marked as old.
func (u *ui) update(st monitorapi.Status, err error) {
	if err != nil {
		text := errorText(err)
		if !u.received.IsZero() {
			text = fmt.Sprintf("Dados antigos, de %s. %s", u.received.Format("02/01 15:04:05"), text)
		}
		u.setMessage(text, widget.DangerImportance)
		return
	}
	u.status, u.received = st, time.Now()
	u.setMessage("Atualizado às "+u.received.Format("15:04:05"), widget.MediumImportance)
	u.refresh()
}

func (u *ui) refresh() {
	u.summary.SetText(statusui.Summary(u.status.Sensors))
	if s, ok := u.current(); ok {
		u.title.SetText(s.Sensor.Name)
		u.info.SetText(statusui.SensorText(s.Sensor))
	} else {
		u.closeSensor() // it may have been removed from the monitor
	}
	u.sensors.Refresh()
	u.targets.Refresh()
	u.event.Refresh()
}

func (u *ui) setMessage(text string, importance widget.Importance) {
	u.message.Importance = importance
	u.message.SetText(text)
}

func (u *ui) current() (monitor.SensorStatus, bool) {
	for _, s := range u.status.Sensors {
		if u.selected != "" && s.Sensor.Name == u.selected {
			return s, true
		}
	}
	return monitor.SensorStatus{}, false
}

func (u *ui) openSensor(name string) {
	u.selected = name
	u.refresh()
	u.list.Hide()
	u.detail.Show()
	u.detail.Refresh() // the theme may have changed while it was hidden
	// While there is no handler, Android's back button leaves the app.
	u.window.Canvas().SetOnTypedKey(func(ev *fyne.KeyEvent) {
		if ev.Name == mobile.KeyBack {
			u.closeSensor()
		}
	})
}

func (u *ui) closeSensor() {
	if u.selected == "" {
		return
	}
	u.selected = ""
	u.detail.Hide()
	u.list.Show()
	u.window.Canvas().SetOnTypedKey(nil)
}

func (u *ui) showText(title, text string) {
	l := widget.NewLabel(text)
	l.Wrapping = fyne.TextWrapWord
	d := dialog.NewCustom(title, "Fechar", l, u.window)
	d.Resize(fyne.NewSize(u.window.Canvas().Size().Width*0.9, 0))
	d.Show()
}

// connectForm asks for the monitor's address and token.
type connectForm struct {
	address, token        *widget.Entry
	warning, message      *widget.Label
	connect, cancel, drop *widget.Button
}

func (u *ui) showConnect() *connectForm {
	p := u.app.Preferences()
	f := &connectForm{address: widget.NewEntry(), token: widget.NewPasswordEntry(),
		warning: widget.NewLabel("Sem HTTPS, quem estiver na mesma rede pode ler o token."), message: widget.NewLabel("")}
	f.warning.Wrapping, f.message.Wrapping = fyne.TextWrapWord, fyne.TextWrapWord
	f.warning.Importance, f.message.Importance = widget.WarningImportance, widget.DangerImportance
	f.message.Hide()
	f.address.SetPlaceHolder("https://monitor.example.com:8053")
	f.address.OnChanged = func(text string) {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), "http://") {
			f.warning.Show()
		} else {
			f.warning.Hide()
		}
	}
	f.address.SetText(p.String(prefAddress))
	f.address.OnChanged(f.address.Text)
	f.token.SetText(p.String(prefToken))

	f.connect = widget.NewButton("Conectar", func() { u.connect(f) })
	f.connect.Importance = widget.HighImportance
	f.cancel = widget.NewButton("Cancelar", u.showMain)
	f.drop = widget.NewButton("Esquecer este monitor", func() { u.forget() })
	if u.client == nil {
		f.cancel.Hide()
		f.drop.Hide()
	}
	intro := widget.NewLabel("Informe o endereço e o token do dnsmonitor que roda no seu servidor.")
	intro.Wrapping = fyne.TextWrapWord
	title := widget.NewLabelWithStyle("Conectar ao monitor", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	title.SizeName = theme.SizeNameHeadingText
	u.window.SetContent(container.NewVScroll(container.NewPadded(container.NewVBox(title, intro,
		widget.NewLabel("Endereço"), f.address, f.warning,
		widget.NewLabel("Token"), f.token,
		f.message, f.connect, f.cancel, f.drop))))
	return f
}

// connect saves the settings only after the monitor accepts them.
func (u *ui) connect(f *connectForm) {
	fail := func(text string) {
		f.message.SetText(text)
		f.message.Show()
	}
	address, err := monitorapi.ParseURL(f.address.Text)
	if err != nil {
		fail("Endereço inválido. Use, por exemplo, https://monitor.example.com:8053")
		return
	}
	token := strings.TrimSpace(f.token.Text)
	if token == "" {
		fail("Informe o token.")
		return
	}
	client, err := monitorapi.NewClient(address, token)
	if err != nil {
		fail(err.Error())
		return
	}
	f.message.Hide()
	f.connect.Disable()
	f.connect.SetText("Conectando…")
	go func() {
		st, err := client.Status(context.Background())
		u.do(func() {
			f.connect.Enable()
			f.connect.SetText("Conectar")
			if err != nil {
				fail(errorText(err))
				return
			}
			p := u.app.Preferences()
			p.SetString(prefAddress, address)
			p.SetString(prefToken, token)
			u.stop()
			u.client = client
			u.closeSensor()
			u.update(st, nil)
			u.showMain()
			u.start()
		})
	}()
}

// forget erases the settings and the data of the monitor.
func (u *ui) forget() {
	u.stop()
	u.app.Preferences().RemoveValue(prefAddress)
	u.app.Preferences().RemoveValue(prefToken)
	u.client, u.status, u.received = nil, monitorapi.Status{}, time.Time{}
	u.refresh()
	u.showConnect()
}

func errorText(err error) string {
	var timeout interface{ Timeout() bool }
	switch {
	case errors.Is(err, monitorapi.ErrUnauthorized):
		return "O monitor recusou o token."
	case errors.Is(err, monitorapi.ErrNotMonitor):
		return "O endereço respondeu, mas não é a API de um dnsmonitor."
	case errors.As(err, &timeout) && timeout.Timeout():
		return "O monitor não respondeu a tempo."
	}
	return "Sem contato com o monitor: " + err.Error()
}
