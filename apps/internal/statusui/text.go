// Package statusui shows the situation of sensors: the texts and widgets that
// the graphical programs have in common.
package statusui

import (
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/sensor"
)

const (
	Recursive     = "Recursivo"
	Authoritative = "Autoritativo"
)

// TransportLabels are in the order of sensor.Transports.
var TransportLabels = []string{"UDP", "TCP", "DoT", "DoH"}

// HealthText names h.
func HealthText(h monitor.Health) string {
	switch h {
	case monitor.HealthOK:
		return "OK"
	case monitor.HealthWaiting:
		return "Aguardando"
	case monitor.HealthFailing:
		return "Instável"
	case monitor.HealthDown:
		return "Falha"
	}
	return string(h) // from a newer monitor
}

// Address is a one-line description of what s queries.
func Address(s sensor.Sensor) string {
	kind := Recursive
	if s.Kind == sensor.Authoritative {
		kind = Authoritative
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
			return TransportLabels[i]
		}
	}
	return id
}

// SensorText describes a normalized sensor in a few lines.
func SensorText(s sensor.Sensor) string {
	text := Address(s) + fmt.Sprintf("\nA cada %s, tempo limite de %s, avisa após %s",
		time.Duration(s.Interval), time.Duration(s.Timeout), Plural(s.Failures, "falha seguida", "falhas seguidas"))
	if s.MaxLatency > 0 {
		text += fmt.Sprintf(", latência até %s", time.Duration(s.MaxLatency))
	}
	if len(s.Expect) > 0 {
		text += "\nEspera " + strings.Join(s.Expect, ", ")
	}
	return text
}

// TargetText describes the last result of a target.
func TargetText(t monitor.TargetStatus) string {
	if t.Last == nil {
		return "Aguardando a primeira consulta"
	}
	if !t.Last.OK {
		return fmt.Sprintf("%s: %s", HealthText(t.Health), t.Last.Reason)
	}
	text := fmt.Sprintf("OK: %s em %s", t.Last.Record, Latency(*t.Last))
	if t.Last.Serial != 0 {
		text += fmt.Sprintf(", serial %d", t.Last.Serial)
	}
	return text
}

// Latency formats the latency of r.
func Latency(r monitor.Result) string { return fmt.Sprintf("%.1f ms", r.LatencyMS) }

// EventText describes ev, without the sensor and the time.
func EventText(ev monitor.Event) string {
	if ev.Event == monitor.Recovery {
		down := time.Duration(ev.DownSeconds * float64(time.Second)).Round(time.Second)
		return fmt.Sprintf("%s voltou após %s", ev.Target, down)
	}
	return fmt.Sprintf("%s falhou: %s", ev.Target, ev.Reason)
}

// Summary counts sensors and those that are down.
func Summary(sensors []monitor.SensorStatus) string {
	if len(sensors) == 0 {
		return "Nenhum sensor"
	}
	down := 0
	for _, s := range sensors {
		if s.Health == monitor.HealthDown {
			down++
		}
	}
	text := Plural(len(sensors), "sensor", "sensores")
	if down > 0 {
		text += fmt.Sprintf(", %d em falha", down)
	}
	return text
}

// Plural writes n with the right noun.
func Plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
