//go:build !linux

package capture

import (
	"context"
	"errors"
)

// Live only works on Linux.
func Live(context.Context, string, []uint16, func(Event)) (Counters, error) {
	return Counters{}, errors.New("live capture works only on Linux; here, use: tcpdump -i any -U -w - port 53 | dns-capture -")
}
