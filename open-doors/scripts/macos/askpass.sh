#!/bin/sh
# SUDO_ASKPASS helper: native macOS password dialog. The password goes straight to sudo
# on stdout; Open Doors never sees or stores it. Cancel -> exit 1 -> sudo gives up.
exec /usr/bin/osascript \
  -e 'set msg to "Open Doors: nmap needs administrator rights to scan your own network." & return & return & "Enter your Mac password (it goes only to sudo):"' \
  -e 'text returned of (display dialog msg default answer "" with hidden answer with title "Open Doors" with icon caution buttons {"Cancel", "Scan"} default button "Scan" cancel button "Cancel" giving up after 120)'
