package main

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/sensor"
)

const prefDesktopNotifications = "desktop-notifications"

// ui is the main window. All its methods run on Fyne's main goroutine.
type ui struct {
	app    fyne.App
	window fyne.Window
	engine *engine
	do     func(func()) // runs on the main goroutine; replaced in tests

	view     snapshot
	selected string // sensor name

	sensors, targets, events *widget.List
	summary, problem         *widget.Label
	title, info              *widget.Label
	editButton, removeButton *widget.Button
	detail, hint             *fyne.Container
}

func newUI(a fyne.App, e *engine) *ui {
	u := &ui{app: a, engine: e, do: fyne.Do, window: a.NewWindow("DNS Monitor")}

	// Many results may arrive between two frames; redraw once for all.
	var pending atomic.Bool
	e.onChange = func() {
		if pending.CompareAndSwap(false, true) {
			u.do(func() {
				pending.Store(false)
				u.refresh()
			})
		}
	}
	e.onEvent = func(ev monitor.Event) {
		u.do(func() {
			if u.desktopNotifications() {
				u.app.SendNotification(fyne.NewNotification(ev.Sensor, eventText(ev)))
			}
		})
	}

	u.sensors = widget.NewList(
		func() int { return len(u.view.Sensors) },
		func() fyne.CanvasObject { return newStatusRow() },
		func(i widget.ListItemID, o fyne.CanvasObject) {
			v := u.view.Sensors[i]
			o.(*statusRow).set(stateIcon(v.State), v.Sensor.Name, address(v.Sensor), v.State.String())
		})
	u.sensors.OnSelected = func(i widget.ListItemID) {
		if name := u.view.Sensors[i].Sensor.Name; name != u.selected {
			u.selected = name
			u.refresh()
		}
	}
	u.targets = widget.NewList(
		func() int { return len(u.current().Targets) },
		func() fyne.CanvasObject { return newStatusRow() },
		func(i widget.ListItemID, o fyne.CanvasObject) {
			t := u.current().Targets[i]
			when := ""
			if t.State != stateWaiting {
				when = t.Last.Time.Local().Format("15:04:05")
			}
			o.(*statusRow).set(stateIcon(t.State), t.Target, targetText(t), when)
		})
	u.targets.OnSelected = func(i widget.ListItemID) { u.targets.Unselect(i) }
	u.events = widget.NewList(
		func() int { return len(u.view.Events) },
		func() fyne.CanvasObject { return newStatusRow() },
		func(i widget.ListItemID, o fyne.CanvasObject) {
			ev := u.view.Events[i]
			icon := stateIcon(stateOK)
			if ev.Event == monitor.Failure {
				icon = stateIcon(stateDown)
			}
			o.(*statusRow).set(icon, ev.Sensor, eventText(ev), ev.Time.Local().Format("02/01 15:04:05"))
		})
	u.events.OnSelected = func(i widget.ListItemID) { u.events.Unselect(i) }

	u.summary, u.problem = widget.NewLabel(""), widget.NewLabel("")
	u.problem.Importance = widget.WarningImportance
	u.problem.Truncation = fyne.TextTruncateEllipsis
	u.title = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	u.title.SizeName = theme.SizeNameSubHeadingText
	u.title.Truncation = fyne.TextTruncateEllipsis
	u.info = widget.NewLabel("")
	u.info.Wrapping = fyne.TextWrapWord

	add := widget.NewButtonWithIcon("Novo sensor", theme.ContentAddIcon(), func() { u.showSensorForm("") })
	add.Importance = widget.HighImportance
	notifications := widget.NewButtonWithIcon("Avisos", theme.MailSendIcon(), func() { u.showNotifyForm() })
	u.editButton = widget.NewButtonWithIcon("Editar", theme.DocumentCreateIcon(), func() { u.showSensorForm(u.selected) })
	u.removeButton = widget.NewButtonWithIcon("Remover", theme.DeleteIcon(), func() { u.confirmRemove() })

	u.detail = container.NewBorder(
		container.NewVBox(
			container.NewBorder(nil, nil, nil, container.NewHBox(u.editButton, u.removeButton), u.title),
			u.info, widget.NewSeparator()),
		nil, nil, nil, u.targets)
	hint := widget.NewLabelWithStyle("Cadastre um servidor recursivo ou autoritativo\npara começar a monitorar.",
		fyne.TextAlignCenter, fyne.TextStyle{})
	u.hint = container.NewCenter(hint)

	split := container.NewHSplit(u.sensors, container.NewStack(u.hint, container.NewPadded(u.detail)))
	split.Offset = 0.36
	tabs := container.NewAppTabs(
		container.NewTabItemWithIcon("Sensores", theme.ListIcon(), split),
		container.NewTabItemWithIcon("Eventos", theme.HistoryIcon(), u.events))
	u.window.SetContent(container.NewBorder(
		container.NewVBox(container.NewHBox(add, notifications), widget.NewSeparator()),
		container.NewBorder(nil, nil, u.summary, nil, u.problem),
		nil, nil, tabs))
	u.window.Resize(fyne.NewSize(960, 620))
	u.refresh()
	return u
}

// current returns the selected sensor, or a zero value if there is none.
func (u *ui) current() sensorView {
	for _, v := range u.view.Sensors {
		if v.Sensor.Name == u.selected {
			return v
		}
	}
	return sensorView{}
}

// refresh redraws everything from the engine.
func (u *ui) refresh() {
	u.view = u.engine.snapshot()
	if u.current().Sensor.Name == "" { // removed, renamed or never chosen
		u.selected = ""
		if len(u.view.Sensors) > 0 {
			u.selected = u.view.Sensors[0].Sensor.Name
		}
	}
	u.sensors.Refresh()
	for i, v := range u.view.Sensors {
		if v.Sensor.Name == u.selected {
			u.sensors.Select(i)
		}
	}
	if u.selected == "" {
		u.sensors.UnselectAll()
		u.detail.Hide()
		u.hint.Show()
	} else {
		v := u.current()
		u.title.SetText(v.Sensor.Name)
		u.info.SetText(sensorText(v.Sensor))
		u.hint.Hide()
		u.detail.Show()
	}
	u.targets.Refresh()
	u.events.Refresh()
	u.summary.SetText(summaryText(u.view.Sensors))
	if u.view.Problem == "" {
		u.problem.SetText("")
	} else {
		u.problem.SetText("Erro ao enviar avisos: " + u.view.Problem)
	}
}

func (u *ui) confirmRemove() *dialog.ConfirmDialog {
	name := u.selected
	d := dialog.NewConfirm("Remover sensor", fmt.Sprintf("Remover %q e parar de monitorá-lo?", name), func(ok bool) {
		if !ok {
			return
		}
		if err := u.engine.removeSensor(name); err != nil {
			dialog.ShowError(err, u.window)
			return
		}
		u.refresh()
	}, u.window)
	d.SetConfirmText("Remover")
	d.SetConfirmImportance(widget.DangerImportance)
	d.SetDismissText("Cancelar")
	d.Show()
	return d
}

func (u *ui) desktopNotifications() bool {
	return u.app.Preferences().BoolWithFallback(prefDesktopNotifications, true)
}

func (u *ui) setDesktopNotifications(on bool) {
	u.app.Preferences().SetBool(prefDesktopNotifications, on)
}

func address(s sensor.Sensor) string {
	kind := kindRecursive
	if s.Kind == sensor.Authoritative {
		kind = kindAuthoritative
	}
	server := s.Server
	if s.Port != 0 {
		server = fmt.Sprintf("%s, porta %d", server, s.Port)
	}
	return fmt.Sprintf("%s · %s · %s", kind, server, transportName(s.Transport))
}

func transportName(id string) string {
	for i, t := range sensor.Transports {
		if t == id {
			return transportLabels[i]
		}
	}
	return id
}

func sensorText(s sensor.Sensor) string {
	text := address(s) + fmt.Sprintf("\nA cada %s, tempo limite de %s, avisa após %s",
		time.Duration(s.Interval), time.Duration(s.Timeout), plural(s.Failures, "falha seguida", "falhas seguidas"))
	if s.MaxLatency > 0 {
		text += fmt.Sprintf(", latência até %s", time.Duration(s.MaxLatency))
	}
	if len(s.Expect) > 0 {
		text += "\nEspera " + strings.Join(s.Expect, ", ")
	}
	return text
}

func targetText(t targetView) string {
	if t.State == stateWaiting {
		return "Aguardando a primeira consulta"
	}
	if !t.Last.OK {
		return fmt.Sprintf("%s: %s", t.State, t.Last.Reason)
	}
	text := fmt.Sprintf("%s em %s", t.Last.Record, latency(t.Last))
	if t.Last.Serial != 0 {
		text += fmt.Sprintf(", serial %d", t.Last.Serial)
	}
	return "OK: " + text
}

func latency(r monitor.Result) string { return fmt.Sprintf("%.1f ms", r.LatencyMS) }

func eventText(ev monitor.Event) string {
	if ev.Event == monitor.Recovery {
		down := time.Duration(ev.DownSeconds * float64(time.Second)).Round(time.Second)
		return fmt.Sprintf("%s voltou após %s", ev.Target, down)
	}
	return fmt.Sprintf("%s falhou: %s", ev.Target, ev.Reason)
}

func summaryText(sensors []sensorView) string {
	if len(sensors) == 0 {
		return "Nenhum sensor"
	}
	down := 0
	for _, v := range sensors {
		if v.State == stateDown {
			down++
		}
	}
	text := plural(len(sensors), "sensor", "sensores")
	if down > 0 {
		text += fmt.Sprintf(", %d em falha", down)
	}
	return text
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func stateIcon(s state) fyne.Resource {
	switch s {
	case stateOK:
		return theme.NewSuccessThemedResource(theme.ConfirmIcon())
	case stateFailing:
		return theme.NewWarningThemedResource(theme.WarningIcon())
	case stateDown:
		return theme.NewErrorThemedResource(theme.ErrorIcon())
	}
	return theme.NewDisabledResource(theme.HistoryIcon())
}

// statusRow is a list line: icon, title over detail, and a short text at right.
type statusRow struct {
	widget.BaseWidget
	icon                 *widget.Icon
	title, detail, right *widget.Label
	box                  *fyne.Container
}

func newStatusRow() *statusRow {
	r := &statusRow{icon: widget.NewIcon(nil), title: widget.NewLabel(""), detail: widget.NewLabel(""), right: widget.NewLabel("")}
	r.title.TextStyle.Bold = true
	r.title.Truncation = fyne.TextTruncateEllipsis
	r.detail.Truncation = fyne.TextTruncateEllipsis
	r.detail.SizeName = theme.SizeNameCaptionText
	r.box = container.NewBorder(nil, nil, r.icon, r.right, container.New(&tightVBox{}, r.title, r.detail))
	r.ExtendBaseWidget(r)
	return r
}

func (r *statusRow) set(icon fyne.Resource, title, detail, right string) {
	r.icon.SetResource(icon)
	r.title.SetText(title)
	r.detail.SetText(detail)
	if right != r.right.Text {
		r.right.SetText(right)
		r.box.Refresh() // the width reserved for it changed
	}
}

func (r *statusRow) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(r.box)
}

// tightVBox stacks labels without the theme's spacing between them.
type tightVBox struct{}

func (*tightVBox) MinSize(objects []fyne.CanvasObject) (size fyne.Size) {
	for _, o := range objects {
		m := o.MinSize()
		size = fyne.NewSize(max(size.Width, m.Width), size.Height+m.Height-theme.InnerPadding())
	}
	return size.AddWidthHeight(0, theme.InnerPadding())
}

func (*tightVBox) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	y := float32(0)
	for _, o := range objects {
		h := o.MinSize().Height
		o.Move(fyne.NewPos(0, y))
		o.Resize(fyne.NewSize(size.Width, h))
		y += h - theme.InnerPadding()
	}
}
