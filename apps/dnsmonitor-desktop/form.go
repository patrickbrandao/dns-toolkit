package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/notify"
	"dnstoolkit/internal/sensor"
)

const (
	kindRecursive     = "Recursivo"
	kindAuthoritative = "Autoritativo"
)

var transportLabels = []string{"UDP", "TCP", "DoT", "DoH"} // same order as sensor.Transports

// sensorForm edits one sensor. The fields shown depend on kind and transport.
type sensorForm struct {
	oldName string // empty for a new sensor

	name, server, port, targets, record, expect *widget.Entry
	tlsName, dohURL                             *widget.Entry
	maxLatency, interval, timeout, failures     *widget.Entry
	kind                                        *widget.RadioGroup
	transport                                   *widget.Select
	insecure                                    *widget.Check
	message                                     *widget.Label
	cancelButton, testButton, saveButton        *widget.Button
	fields                                      *fyne.Container
	dialog                                      *dialog.CustomDialog
}

func entry(placeholder string) *widget.Entry {
	e := widget.NewEntry()
	e.SetPlaceHolder(placeholder)
	return e
}

// selection replaces widget.NewSelect, which logs an error on every use because
// its default text has no Portuguese translation.
func selection(options []string) *widget.Select {
	s := &widget.Select{Options: options, PlaceHolder: " "}
	s.ExtendBaseWidget(s)
	return s
}

func multiline(placeholder string, rows int) *widget.Entry {
	e := widget.NewMultiLineEntry()
	e.SetPlaceHolder(placeholder)
	e.SetMinRowsVisible(rows)
	return e
}

// showSensorForm opens the form for a new sensor (oldName empty) or an edit.
func (u *ui) showSensorForm(oldName string) *sensorForm {
	cfg := u.engine.config()
	failures := cfg.Failures
	if failures == 0 {
		failures = sensor.DefaultFailures
	}
	f := &sensorForm{
		oldName:    oldName,
		name:       entry("resolver principal"),
		server:     entry("192.0.2.53 ou ns1.example.com"),
		port:       entry("padrão do transporte"),
		targets:    multiline("example.com", 3),
		record:     entry("A"),
		expect:     multiline("um valor por linha; vazio aceita qualquer resposta", 2),
		tlsName:    entry("o próprio servidor"),
		dohURL:     entry("https://<servidor>/dns-query"),
		maxLatency: entry("sem limite"),
		interval:   entry(orDefault(cfg.Interval, sensor.DefaultInterval)),
		timeout:    entry(orDefault(cfg.Timeout, sensor.DefaultTimeout)),
		failures:   entry(strconv.Itoa(failures)),
		insecure:   widget.NewCheck("Aceitar qualquer certificado", nil),
		message:    widget.NewLabel(""),
		fields:     container.NewStack(),
	}
	f.message.Wrapping = fyne.TextWrapWord
	f.kind = widget.NewRadioGroup([]string{kindRecursive, kindAuthoritative}, nil)
	f.kind.Horizontal, f.kind.Required = true, true
	f.transport = selection(transportLabels)

	s, editing := u.engine.sensor(oldName)
	if !editing {
		s = sensor.Sensor{Kind: sensor.Recursive}
	}
	f.fill(s)
	f.layout()
	f.kind.OnChanged = func(string) { f.layout() }
	f.transport.OnChanged = func(string) { f.layout() }

	title := "Novo sensor"
	if editing {
		title = "Editar sensor"
	}
	f.cancelButton = widget.NewButton("Cancelar", func() { f.dialog.Hide() })
	f.testButton = widget.NewButton("Testar", func() { f.test(u) })
	f.saveButton = widget.NewButton("Salvar", func() { f.save(u) })
	f.saveButton.Importance = widget.HighImportance
	f.dialog = dialog.NewCustomWithoutButtons(title,
		withMessage(f.fields, f.message), u.window)
	f.dialog.SetButtons([]fyne.CanvasObject{f.cancelButton, f.testButton, f.saveButton})
	f.dialog.Resize(fyne.NewSize(620, 620))
	f.dialog.Show()
	return f
}

// withMessage puts message below the scrolling content.
func withMessage(content fyne.CanvasObject, message *widget.Label) *fyne.Container {
	return container.NewBorder(nil, message, nil, nil, container.NewVScroll(content))
}

func orDefault(d sensor.Duration, def time.Duration) string {
	if d != 0 {
		def = time.Duration(d)
	}
	return def.String()
}

func (f *sensorForm) fill(s sensor.Sensor) {
	duration := func(e *widget.Entry, d sensor.Duration) {
		if d != 0 {
			e.SetText(time.Duration(d).String())
		}
	}
	number := func(e *widget.Entry, n int) {
		if n != 0 {
			e.SetText(strconv.Itoa(n))
		}
	}
	f.name.SetText(s.Name)
	f.server.SetText(s.Server)
	number(f.port, s.Port)
	f.kind.SetSelected(kindRecursive)
	if s.Kind == sensor.Authoritative {
		f.kind.SetSelected(kindAuthoritative)
	}
	f.targets.SetText(strings.Join(s.Targets(), "\n"))
	f.record.SetText(s.Record)
	f.expect.SetText(strings.Join(s.Expect, "\n"))
	f.transport.SetSelectedIndex(0)
	for i, t := range sensor.Transports {
		if strings.EqualFold(t, s.Transport) {
			f.transport.SetSelectedIndex(i)
		}
	}
	f.tlsName.SetText(s.TLSServerName)
	f.dohURL.SetText(s.DoHURL)
	f.insecure.SetChecked(s.Insecure)
	duration(f.maxLatency, s.MaxLatency)
	duration(f.interval, s.Interval)
	duration(f.timeout, s.Timeout)
	number(f.failures, s.Failures)
}

func (f *sensorForm) authoritative() bool { return f.kind.Selected == kindAuthoritative }
func (f *sensorForm) transportID() string {
	return sensor.Transports[max(f.transport.SelectedIndex(), 0)]
}
func (f *sensorForm) encrypted() bool { return f.transportID() == "dot" || f.transportID() == "doh" }

func (f *sensorForm) layout() {
	item := func(label string, w fyne.CanvasObject, hint string) *widget.FormItem {
		it := widget.NewFormItem(label, w)
		it.HintText = hint
		return it
	}
	items := []*widget.FormItem{
		item("Nome", f.name, ""),
		item("Tipo", f.kind, ""),
		item("Servidor", f.server, ""),
		item("Transporte", f.transport, ""),
		item("Porta", f.port, ""),
	}
	if f.encrypted() {
		items = append(items, item("Nome no certificado", f.tlsName, ""))
		if f.transportID() == "doh" {
			items = append(items, item("URL DoH", f.dohURL, ""))
		}
		items = append(items, item("Certificado", f.insecure, ""))
	}
	if f.authoritative() {
		items = append(items, item("Domínios", f.targets, "Um por linha. O servidor deve responder o SOA com autoridade."))
	} else {
		items = append(items,
			item("Nomes de teste", f.targets, "Um por linha. Todos devem resolver."),
			item("Tipo de registro", f.record, ""),
			item("Valores esperados", f.expect, ""))
	}
	items = append(items,
		item("Latência máxima", f.maxLatency, "Resposta mais lenta conta como falha. Ex.: 300ms"),
		item("Intervalo", f.interval, "Ex.: 30s, 5m"),
		item("Tempo limite", f.timeout, ""),
		item("Falhas até avisar", f.failures, "Falhas seguidas"))
	f.fields.Objects = []fyne.CanvasObject{widget.NewForm(items...)}
	f.fields.Refresh()
}

// sensor reads the fields that are visible.
func (f *sensorForm) sensor() (sensor.Sensor, error) {
	s := sensor.Sensor{
		Name: strings.TrimSpace(f.name.Text), Kind: sensor.Recursive,
		Transport: f.transportID(),
	}
	if s.Name == "" {
		return s, errors.New("informe o nome do sensor")
	}
	if strings.TrimSpace(f.server.Text) == "" {
		return s, errors.New("informe o servidor")
	}
	port, err := integer("porta", f.port.Text, 65535)
	if err != nil {
		return s, err
	}
	if s.Server, s.Port, err = client.ParseServer(strings.TrimSpace(f.server.Text), port); err != nil {
		return s, fmt.Errorf("servidor inválido: %w", err)
	}
	targets := strings.FieldsFunc(f.targets.Text, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;", r) })
	if f.authoritative() {
		s.Kind, s.Domains = sensor.Authoritative, targets
		if len(targets) == 0 {
			return s, errors.New("informe ao menos um domínio")
		}
	} else {
		s.Names, s.Record = targets, strings.ToUpper(strings.TrimSpace(f.record.Text))
		if len(targets) == 0 {
			return s, errors.New("informe ao menos um nome de teste")
		}
		for _, line := range strings.Split(f.expect.Text, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				s.Expect = append(s.Expect, line)
			}
		}
	}
	if f.encrypted() {
		s.TLSServerName, s.Insecure = strings.TrimSpace(f.tlsName.Text), f.insecure.Checked
	}
	if s.Transport == "doh" {
		s.DoHURL = strings.TrimSpace(f.dohURL.Text)
	}
	for _, d := range []struct {
		label, text string
		to          *sensor.Duration
	}{
		{"latência máxima", f.maxLatency.Text, &s.MaxLatency},
		{"intervalo", f.interval.Text, &s.Interval},
		{"tempo limite", f.timeout.Text, &s.Timeout},
	} {
		text := strings.TrimSpace(d.text)
		if text == "" {
			continue
		}
		v, err := time.ParseDuration(text)
		if err != nil || v <= 0 {
			return s, fmt.Errorf("%s: use um número com unidade, como 300ms, 30s ou 5m", d.label)
		}
		*d.to = sensor.Duration(v)
	}
	s.Failures, err = integer("falhas até avisar", f.failures.Text, 1000)
	return s, err
}

// integer reads an optional number from 1 to limit; empty is 0.
func integer(label, text string, limit int) (int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > limit {
		return 0, fmt.Errorf("%s: use um número de 1 a %d", label, limit)
	}
	return n, nil
}

func (f *sensorForm) show(text string, importance widget.Importance) {
	f.message.Importance = importance
	f.message.SetText(text)
}

func (f *sensorForm) save(u *ui) {
	s, err := f.sensor()
	if err == nil {
		err = u.engine.saveSensor(f.oldName, s)
	}
	if err != nil {
		f.show(err.Error(), widget.DangerImportance)
		return
	}
	f.dialog.Hide()
	u.selected = s.Name
	u.refresh()
}

// test probes the sensor as typed, without saving it.
func (f *sensorForm) test(u *ui) {
	s, err := f.sensor()
	if err != nil {
		f.show(err.Error(), widget.DangerImportance)
		return
	}
	f.testButton.Disable()
	f.show("Testando…", widget.MediumImportance)
	go func() {
		results, err := u.engine.try(context.Background(), s)
		u.do(func() {
			f.testButton.Enable()
			if err != nil {
				f.show(err.Error(), widget.DangerImportance)
				return
			}
			text, ok := testText(results)
			if ok {
				f.show(text, widget.SuccessImportance)
			} else {
				f.show(text, widget.DangerImportance)
			}
		})
	}()
}

// testText summarizes a test: the failures, or the slowest answer.
func testText(results []monitor.Result) (text string, ok bool) {
	const maxLines = 3
	var failures []string
	var slowest monitor.Result
	for _, r := range results {
		if !r.OK {
			failures = append(failures, fmt.Sprintf("%s: %s", r.Target, r.Reason))
		} else if r.LatencyMS >= slowest.LatencyMS {
			slowest = r
		}
	}
	if len(failures) == 0 {
		return fmt.Sprintf("OK: %s, a mais lenta em %s", plural(len(results), "resposta", "respostas"), latency(slowest)), true
	}
	text = fmt.Sprintf("Falha em %d de %d:\n", len(failures), len(results))
	if n := len(failures) - maxLines; n > 0 {
		failures = append(failures[:maxLines], fmt.Sprintf("e mais %d", n))
	}
	return text + strings.Join(failures, "\n"), false
}

const defaultFacility = "daemon"

// notifyForm edits where events are sent.
type notifyForm struct {
	desktop                              *widget.Check
	jsonl, syslog, tag, webhook, headers *widget.Entry
	facility                             *widget.Select
	message                              *widget.Label
	saveButton                           *widget.Button
	dialog                               *dialog.CustomDialog
}

func (u *ui) showNotifyForm() *notifyForm {
	n := u.engine.config().Notify
	f := &notifyForm{
		desktop:  widget.NewCheck("Mostrar notificação do sistema", nil),
		jsonl:    entry("caminho completo do arquivo"),
		syslog:   entry("local, udp://host:514 ou tcp://host:514"),
		tag:      entry("nome do programa"),
		webhook:  entry("https://…"),
		headers:  multiline("Authorization: Bearer …", 2),
		facility: selection(notify.Facilities()),
		message:  widget.NewLabel(""),
	}
	f.message.Wrapping = fyne.TextWrapWord
	f.message.Importance = widget.DangerImportance
	f.desktop.SetChecked(u.desktopNotifications())
	f.jsonl.SetText(n.JSONL)
	f.facility.SetSelected(defaultFacility)
	if n.Syslog != nil {
		f.syslog.SetText(n.Syslog.Address)
		f.tag.SetText(n.Syslog.Tag)
		if n.Syslog.Facility != "" {
			f.facility.SetSelected(n.Syslog.Facility)
		}
	}
	if n.Webhook != nil {
		f.webhook.SetText(n.Webhook.URL)
		f.headers.SetText(formatHeaders(n.Webhook.Headers))
	}
	headers := widget.NewFormItem("Cabeçalhos", f.headers)
	headers.HintText = "Um por linha, no formato Nome: valor"
	form := widget.NewForm(
		widget.NewFormItem("Neste computador", f.desktop),
		widget.NewFormItem("Arquivo JSON Lines", f.jsonl),
		widget.NewFormItem("Syslog", f.syslog),
		widget.NewFormItem("Facility", f.facility),
		widget.NewFormItem("Tag", f.tag),
		widget.NewFormItem("Webhook", f.webhook),
		headers)
	cancel := widget.NewButton("Cancelar", func() { f.dialog.Hide() })
	f.saveButton = widget.NewButton("Salvar", func() { f.save(u) })
	f.saveButton.Importance = widget.HighImportance
	f.dialog = dialog.NewCustomWithoutButtons("Avisos",
		withMessage(form, f.message), u.window)
	f.dialog.SetButtons([]fyne.CanvasObject{cancel, f.saveButton})
	f.dialog.Resize(fyne.NewSize(620, 540))
	f.dialog.Show()
	return f
}

func (f *notifyForm) config() (notify.Config, error) {
	n := notify.Config{JSONL: strings.TrimSpace(f.jsonl.Text)}
	if address := strings.TrimSpace(f.syslog.Text); address != "" {
		n.Syslog = &notify.SyslogConfig{Address: address, Facility: f.facility.Selected, Tag: strings.TrimSpace(f.tag.Text)}
	}
	if url := strings.TrimSpace(f.webhook.Text); url != "" {
		headers, err := parseHeaders(f.headers.Text)
		if err != nil {
			return n, err
		}
		n.Webhook = &notify.WebhookConfig{URL: url, Headers: headers}
	}
	return n, nil
}

func (f *notifyForm) save(u *ui) {
	n, err := f.config()
	if err == nil {
		err = u.engine.setNotify(n)
	}
	if err != nil {
		f.message.SetText(err.Error())
		return
	}
	u.setDesktopNotifications(f.desktop.Checked)
	f.dialog.Hide()
	u.refresh()
}
