package valkey

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fake is a server with just what the client uses. closeAfter ends each connection
// after so many commands.
func fake(t *testing.T, pass string, closeAfter int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	data := map[string]string{}
	serve := func(c net.Conn) {
		defer c.Close()
		r := bufio.NewReader(c)
		auth := pass == ""
		for n := 0; closeAfter == 0 || n < closeAfter; n++ {
			var count int
			if _, err := fmt.Fscanf(r, "*%d\r\n", &count); err != nil {
				return
			}
			args := make([]string, count)
			for i := range args {
				line, _ := r.ReadString('\n')
				size, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
				buf := make([]byte, size+2)
				_, _ = io.ReadFull(r, buf)
				args[i] = string(buf[:size])
			}
			mu.Lock()
			switch {
			case args[0] == "AUTH":
				if auth = args[len(args)-1] == pass; auth {
					fmt.Fprint(c, "+OK\r\n")
				} else {
					fmt.Fprint(c, "-WRONGPASS invalid\r\n")
				}
			case !auth:
				fmt.Fprint(c, "-NOAUTH Authentication required.\r\n")
			case args[0] == "GET":
				if v, ok := data[args[1]]; ok {
					fmt.Fprintf(c, "$%d\r\n%s\r\n", len(v), v)
				} else {
					fmt.Fprint(c, "$-1\r\n")
				}
			case args[0] == "SET" && args[3] == "PX":
				data[args[1]] = args[2]
				fmt.Fprint(c, "+OK\r\n")
			case args[0] == "PING", args[0] == "SELECT":
				fmt.Fprint(c, "+PONG\r\n")
			default:
				fmt.Fprint(c, "-ERR unknown\r\n")
			}
			mu.Unlock()
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().String()
}

func TestClient(t *testing.T) {
	ctx := context.Background()
	for name, closeAfter := range map[string]int{"kept": 0, "closed by the server": 3} {
		t.Run(name, func(t *testing.T) {
			c, err := New("valkey://:p%40ss@"+fake(t, "p@ss", closeAfter)+"/2", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if v, ok, err := c.Get(ctx, "a"); v != nil || ok || err != nil {
				t.Errorf("Get of nothing = %q, %v, %v", v, ok, err)
			}
			for i := 0; i < 10; i++ {
				want := fmt.Sprintf("line\r\n%d\x00", i)
				if err := c.Set(ctx, "a", []byte(want), time.Second); err != nil {
					t.Fatal(err)
				}
				if v, ok, err := c.Get(ctx, "a"); string(v) != want || !ok || err != nil {
					t.Fatalf("Get = %q, %v, %v", v, ok, err)
				}
			}
			if err := c.Set(ctx, "empty", nil, time.Second); err != nil {
				t.Error(err)
			}
			if _, ok, _ := c.Get(ctx, "empty"); !ok {
				t.Error("an empty value is not nothing")
			}
		})
	}
}

func TestFailures(t *testing.T) {
	ctx := context.Background()
	c, _ := New("valkey://user:wrong@"+fake(t, "right", 0), time.Second)
	if err := c.Ping(ctx); err == nil || strings.Contains(err.Error(), "wrong") || !strings.Contains(err.Error(), "WRONGPASS") {
		t.Errorf("wrong password: %v", err)
	}
	c, _ = New("valkey://127.0.0.1:1", time.Second)
	if err := c.Ping(ctx); err == nil || errors.Is(err, ErrBusy) {
		t.Errorf("no server: %v", err)
	}
	if err := c.Ping(ctx); !errors.Is(err, ErrBusy) {
		t.Errorf("right after: %v", err)
	}
	for _, bad := range []string{"", "http://x", "valkey://", "valkey://h/x", "unix://", "valkey://u:secret@h:port%zz"} {
		if _, err := New(bad, time.Second); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("New(%q): %v", bad, err)
		}
	}
}
