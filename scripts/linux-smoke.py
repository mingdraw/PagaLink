"""Run the packaged desktop on an isolated D-Bus session with a test tray host."""
import subprocess
import sys

import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

WATCHER = "org.kde.StatusNotifierWatcher"
PROPS = "org.freedesktop.DBus.Properties"


class Watcher(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(dbus.service.BusName(WATCHER, bus=bus, do_not_queue=True), "/StatusNotifierWatcher")
        self.registered = False

    @dbus.service.method(WATCHER, in_signature="s", out_signature="")
    def RegisterStatusNotifierItem(self, service):
        self.registered = bool(service)

    @dbus.service.method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, key):
        if interface == WATCHER and key == "IsStatusNotifierHostRegistered":
            return dbus.Boolean(True)
        raise dbus.exceptions.DBusException("Unknown property", name="org.freedesktop.DBus.Error.UnknownProperty")


def main():
    DBusGMainLoop(set_as_default=True)
    host = Watcher(dbus.SessionBus())
    loop = GLib.MainLoop()
    with subprocess.Popen(sys.argv[1:]) as command:
        def check():
            if command.poll() is None:
                return True
            loop.quit()
            return False

        GLib.timeout_add(100, check)
        loop.run()
        if command.returncode:
            raise SystemExit(command.returncode)
        if not host.registered:
            raise SystemExit("the application did not register its StatusNotifierItem")
        print("Verified D-Bus tray registration")


if __name__ == "__main__":
    main()
