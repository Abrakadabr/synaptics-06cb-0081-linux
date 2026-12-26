#!/usr/bin/env bash
# /usr/lib/systemd/system-sleep/synaptics-bio-sleep
# Ensures Synaptics 06cb:0081 USB device is cleanly managed across system suspend/resume.

case "$1/$2" in
    pre/*)
        # Mark suspend in progress so auth helpers wait until post-resume usbreset completes
        mkdir -p /run/synaptics-bio 2>/dev/null || true
        chmod 0755 /run/synaptics-bio 2>/dev/null || true
        touch /run/synaptics-bio/suspending 2>/dev/null || true

        # Stop active biometric harness processes and synaptics-bio containers (across both
        # rootful and rootless Podman stores) without touching unrelated desktop Wine apps.
        pkill -x identify.exe 2>/dev/null || true
        pkill -x enroll.exe 2>/dev/null || true
        pkill -x synaptics-bio-harness.exe 2>/dev/null || true
        pkill -f 'podman run .*--name synaptics-bio-' 2>/dev/null || true
        ;;
    post/*)
        # On wake-up, ensure USB autosuspend remains disabled and cryptoprocessor is reset
        for p in /sys/bus/usb/devices/*; do
            if [ "$(cat "$p/idVendor" 2>/dev/null)" = "06cb" ] && [ "$(cat "$p/idProduct" 2>/dev/null)" = "0081" ]; then
                if [ -f "$p/power/control" ]; then
                    echo "on" > "$p/power/control"
                fi
            fi
        done
        if command -v usbreset >/dev/null 2>&1; then
            usbreset 06cb:0081 2>/dev/null || true
        elif [ -x /usr/bin/usbreset ]; then
            /usr/bin/usbreset 06cb:0081 2>/dev/null || true
        fi
        rm -f /run/synaptics-bio/suspending 2>/dev/null || true
        ;;
esac
