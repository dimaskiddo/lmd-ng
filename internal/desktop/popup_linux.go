package desktop

import (
	"strings"

	"github.com/godbus/dbus/v5"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

var bodyMarkup = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// NewPopup returns a function that shows an alert through the desktop's
// notification service on the user's session bus. The bus is reached lazily and
// again after a failure, so the agent can start before the desktop is ready.
func NewPopup() func(Alert) {
	var conn *dbus.Conn

	return func(a Alert) {
		if conn == nil {
			c, err := dbus.ConnectSessionBus()
			if err != nil {
				log.Warn("No desktop session bus to show the alert on", "error", err)
				return
			}

			conn = c
		}

		urgency, timeout := byte(1), int32(-1)
		if a.Urgent {
			urgency, timeout = 2, 0
		}

		call := conn.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications").Call(
			"org.freedesktop.Notifications.Notify", 0,
			"LMD-NG", uint32(0), "dialog-warning", a.Title, bodyMarkup.Replace(a.Body),
			[]string{}, map[string]dbus.Variant{"urgency": dbus.MakeVariant(urgency)}, timeout)
		if call.Err != nil {
			log.Warn("The desktop did not accept the alert", "error", call.Err)
			conn.Close()

			conn = nil
		}
	}
}
