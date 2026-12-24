package statusui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"dnstoolkit/internal/monitor"
)

// NewSensorList lists what sensors returns. The caller handles selection.
func NewSensorList(sensors func() []monitor.SensorStatus) *widget.List {
	return widget.NewList(func() int { return len(sensors()) }, newRow,
		func(i widget.ListItemID, o fyne.CanvasObject) {
			s := sensors()[i]
			o.(*row).set(healthIcon(s.Health), s.Sensor.Name, Address(s.Sensor), HealthText(s.Health))
		})
}

// NewTargetList lists what targets returns.
func NewTargetList(targets func() []monitor.TargetStatus) *widget.List {
	l := widget.NewList(func() int { return len(targets()) }, newRow,
		func(i widget.ListItemID, o fyne.CanvasObject) {
			t := targets()[i]
			when := ""
			if t.Last != nil {
				when = t.Last.Time.Local().Format("15:04:05")
			}
			o.(*row).set(healthIcon(t.Health), t.Target, TargetText(t), when)
		})
	l.OnSelected = l.Unselect // only informs
	return l
}

// NewEventList lists what events returns.
func NewEventList(events func() []monitor.Event) *widget.List {
	l := widget.NewList(func() int { return len(events()) }, newRow,
		func(i widget.ListItemID, o fyne.CanvasObject) {
			ev := events()[i]
			icon := healthIcon(monitor.HealthOK)
			if ev.Event == monitor.Failure {
				icon = healthIcon(monitor.HealthDown)
			}
			o.(*row).set(icon, ev.Sensor, EventText(ev), ev.Time.Local().Format("02/01 15:04:05"))
		})
	l.OnSelected = l.Unselect
	return l
}

func healthIcon(h monitor.Health) fyne.Resource {
	switch h {
	case monitor.HealthOK:
		return theme.NewSuccessThemedResource(theme.ConfirmIcon())
	case monitor.HealthFailing:
		return theme.NewWarningThemedResource(theme.WarningIcon())
	case monitor.HealthDown:
		return theme.NewErrorThemedResource(theme.ErrorIcon())
	}
	return theme.NewDisabledResource(theme.HistoryIcon())
}

// row is a list line: icon, title over detail, and a short text at right.
type row struct {
	widget.BaseWidget
	icon                 *widget.Icon
	title, detail, right *widget.Label
	box                  *fyne.Container
}

func newRow() fyne.CanvasObject {
	r := &row{icon: widget.NewIcon(nil), title: widget.NewLabel(""), detail: widget.NewLabel(""), right: widget.NewLabel("")}
	r.title.TextStyle.Bold = true
	r.title.Truncation = fyne.TextTruncateEllipsis
	r.detail.Truncation = fyne.TextTruncateEllipsis
	r.detail.SizeName = theme.SizeNameCaptionText
	r.box = container.NewBorder(nil, nil, r.icon, r.right, container.New(&tightVBox{}, r.title, r.detail))
	r.ExtendBaseWidget(r)
	return r
}

func (r *row) set(icon fyne.Resource, title, detail, right string) {
	r.icon.SetResource(icon)
	r.title.SetText(title)
	r.detail.SetText(detail)
	if right != r.right.Text {
		r.right.SetText(right)
		r.box.Refresh() // the width reserved for it changed
	}
}

func (r *row) CreateRenderer() fyne.WidgetRenderer {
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
