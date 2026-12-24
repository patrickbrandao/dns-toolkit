// Command dnsmonitor-desktop is the graphical DNS monitor for Windows, macOS
// and Linux: it registers sensors for recursive and authoritative servers,
// watches them and reports failures. It reads and writes the same
// configuration file as dnsmonitor.
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"

	"dnstoolkit/internal/version"
)

// appID names the preferences folder: changing it loses the user's settings.
const appID = "dnstoolkit.desktop"

//go:embed Icon.png
var iconPNG []byte

func main() {
	config := flag.String("config", "", "configuration file (default: in the user's configuration folder)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("dnsmonitor-desktop", version.Version)
		return
	}
	if flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "error: unexpected argument", flag.Arg(0))
		os.Exit(2)
	}

	a := app.NewWithID(appID)
	a.SetIcon(fyne.NewStaticResource("Icon.png", iconPNG))
	e, err := openEngine(*config)
	if err != nil {
		showFatal(a, err)
		return
	}
	u := newUI(a, e)
	u.window.SetMaster()
	setupTray(u)
	a.Lifecycle().SetOnStarted(e.start)
	u.window.ShowAndRun()
	e.close()
}

func openEngine(path string) (*engine, error) {
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "dns-toolkit", "monitor.json")
	}
	return newEngine(path)
}

// showFatal explains why the configuration could not be used and leaves the
// file untouched.
func showFatal(a fyne.App, err error) {
	w := a.NewWindow("DNS Monitor")
	text := widget.NewLabel("Não foi possível usar a configuração. O arquivo não foi alterado.\n\n" + err.Error())
	text.Wrapping = fyne.TextWrapWord
	w.SetContent(container.NewBorder(nil, widget.NewButton("Fechar", a.Quit), nil, nil, text))
	w.Resize(fyne.NewSize(560, 220))
	w.ShowAndRun()
}

// setupTray keeps the monitor running after the window is closed. Many Linux
// desktops have no tray, where a hidden window could not be opened again, so
// there closing asks to quit instead.
func setupTray(u *ui) {
	if d, ok := u.app.(desktop.App); ok {
		d.SetSystemTrayMenu(fyne.NewMenu("DNS Monitor", fyne.NewMenuItem("Mostrar janela", func() {
			u.window.Show()
			u.window.RequestFocus()
		})))
		if runtime.GOOS != "linux" {
			u.window.SetCloseIntercept(u.window.Hide)
			return
		}
	}
	u.window.SetCloseIntercept(func() {
		d := dialog.NewConfirm("Sair", "Sair e parar o monitoramento?", func(ok bool) {
			if ok {
				u.app.Quit()
			}
		}, u.window)
		d.SetConfirmText("Sair")
		d.SetDismissText("Cancelar")
		d.Show()
	})
}
