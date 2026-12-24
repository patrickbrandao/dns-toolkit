// Command dnsmonitor-mobile is the iOS and Android app. It shows the situation
// of the sensors of a dnsmonitor running on a server, through its status API:
// phones suspend apps in the background, so they cannot monitor by themselves.
package main

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
)

// appID identifies the app in the stores and in the phone: it cannot change
// after the first publication.
const appID = "dnstoolkit.mobile"

func main() {
	u := newUI(app.NewWithID(appID))
	life := u.app.Lifecycle()
	life.SetOnStarted(u.start)
	life.SetOnEnteredForeground(u.start)
	life.SetOnExitedForeground(u.stop)
	u.window.Resize(fyne.NewSize(390, 780)) // only when simulated on a computer
	u.window.ShowAndRun()
}
