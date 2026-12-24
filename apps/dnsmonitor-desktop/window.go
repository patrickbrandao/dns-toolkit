package main

import (
	"fmt"
	"sync/atomic"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"dnstoolkit/apps/internal/statusui"
	"dnstoolkit/internal/monitor"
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
				u.app.SendNotification(fyne.NewNotification(ev.Sensor, statusui.EventText(ev)))
			}
		})
	}

	u.sensors = statusui.NewSensorList(func() []monitor.SensorStatus { return u.view.Sensors })
	u.sensors.OnSelected = func(i widget.ListItemID) {
		if name := u.view.Sensors[i].Sensor.Name; name != u.selected {
			u.selected = name
			u.refresh()
		}
	}
	u.targets = statusui.NewTargetList(func() []monitor.TargetStatus { return u.current().Targets })
	u.events = statusui.NewEventList(func() []monitor.Event { return u.view.Events })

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
func (u *ui) current() monitor.SensorStatus {
	for _, v := range u.view.Sensors {
		if v.Sensor.Name == u.selected {
			return v
		}
	}
	return monitor.SensorStatus{}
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
		u.info.SetText(statusui.SensorText(v.Sensor))
		u.hint.Hide()
		u.detail.Show()
	}
	u.targets.Refresh()
	u.events.Refresh()
	u.summary.SetText(statusui.Summary(u.view.Sensors))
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
