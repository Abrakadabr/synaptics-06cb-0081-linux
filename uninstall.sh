#!/usr/bin/env bash
# uninstall.sh
# System uninstaller for Synaptics 06cb:0081 Biometric Support

set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
    echo "Error: This uninstaller requires root privileges. Please run with sudo:" >&2
    echo "  sudo bash $0" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPT_DIR="/opt/synaptics-bio"

restore_pam_file() {
    local pam_file="$1"
    local created_marker="$2"
    local usr_fallback="${3:-}"
    local replace_whole="${4:-0}"

    if [ ! -f "${pam_file}" ]; then
        return
    fi

    if [ -f "${pam_file}.orig-bio" ]; then
        mv "${pam_file}.orig-bio" "${pam_file}"
        echo "Restored ${pam_file} from original backup."
    elif [ -f "${created_marker}" ]; then
        if [ -z "${usr_fallback}" ] || [ -f "${usr_fallback}" ]; then
            rm -f "${pam_file}"
            echo "Removed installer-created ${pam_file}."
        fi
    elif [ "${replace_whole}" -eq 1 ] && [ -n "${usr_fallback}" ] && [ -f "${usr_fallback}" ]; then
        cp -p "${usr_fallback}" "${pam_file}"
        echo "Restored ${pam_file} from ${usr_fallback}."
    else
        sed -i '/synaptics-bio-auth/d' "${pam_file}"
        echo "Removed synaptics-bio-auth rule from ${pam_file}."
    fi
}

echo "=========================================================="
echo "   Uninstalling Synaptics 06cb:0081 Biometric Support"
echo "=========================================================="

# 1. Restore PAM stacks (sudo, kde-fingerprint, polkit-1)
restore_pam_file "/etc/pam.d/sudo" "${OPT_DIR}/.created-pam-sudo" "/usr/lib/pam.d/sudo" 0
restore_pam_file "/etc/pam.d/kde-fingerprint" "${OPT_DIR}/.created-pam-kde-fp" "/usr/lib/pam.d/kde-fingerprint" 1
restore_pam_file "/etc/pam.d/polkit-1" "${OPT_DIR}/.created-pam-polkit" "" 0

# 2. Remove Udev Rule (scoped trigger for 06cb:0081 only)
if [ -f "/etc/udev/rules.d/70-synaptics-bio.rules" ]; then
    rm -f "/etc/udev/rules.d/70-synaptics-bio.rules"
    udevadm control --reload-rules 2>/dev/null || true
    udevadm trigger --action=change --subsystem-match=usb --attr-match=idVendor=06cb --attr-match=idProduct=0081 2>/dev/null || true
    echo "Removed /etc/udev/rules.d/70-synaptics-bio.rules."
fi

# 3. Stop systemd watcher and restore KDE lockscreen QML before removing CLI tools
systemctl disable --now synaptics-bio-lockscreen.path synaptics-bio-lockscreen.service 2>/dev/null || true
rm -f /etc/systemd/system/synaptics-bio-lockscreen.path
rm -f /etc/systemd/system/synaptics-bio-lockscreen.service
systemctl daemon-reload 2>/dev/null || true

LOCKSCREEN_QML="/usr/share/plasma/shells/org.kde.plasma.desktop/contents/lockscreen/LockScreenUi.qml"
if [ -f "${LOCKSCREEN_QML}" ]; then
    if [ -x /usr/local/bin/synaptics-bio-patch-lockscreen ]; then
        /usr/local/bin/synaptics-bio-patch-lockscreen --revert "${LOCKSCREEN_QML}" 2>/dev/null || true
    elif [ -f "${SCRIPT_DIR}/scripts/patch-lockscreen.py" ]; then
        python3 "${SCRIPT_DIR}/scripts/patch-lockscreen.py" --revert "${LOCKSCREEN_QML}" 2>/dev/null || true
    fi
    if [ -f "${LOCKSCREEN_QML}.orig-bio" ]; then
        mv "${LOCKSCREEN_QML}.orig-bio" "${LOCKSCREEN_QML}"
        echo "Restored ${LOCKSCREEN_QML} from backup."
    fi
fi

# 4. Remove CLI tools, sleep hooks, tmpfiles configuration, logs, and runtime state
rm -f /usr/local/bin/synaptics-bio-auth
rm -f /usr/local/bin/synaptics-bio-enroll
rm -f /usr/local/bin/synaptics-bio-delete
rm -f /usr/local/bin/synaptics-bio-patch-lockscreen
rm -f /etc/systemd/system-sleep/synaptics-bio-sleep
rm -f /usr/lib/systemd/system-sleep/synaptics-bio-sleep
rm -f /etc/tmpfiles.d/synaptics-bio.conf
rm -f /var/log/synaptics-bio-auth.log /var/log/synaptics-bio-enroll.log /var/log/synaptics-bio-delete.log
rm -rf /run/synaptics-bio
echo "Removed CLI tools, sleep hooks, systemd units, logs, and tmpfiles configuration."

# 5. Remove system and per-user isolated container storage directories
for sys_dir in /usr/share/synaptics-bio /var/lib/synaptics-bio; do
    if [ -d "${sys_dir}" ]; then
        rm -rf "${sys_dir}"
        echo "Removed ${sys_dir}."
    fi
done

while IFS=: read -r _ _ uid _ _ home_dir _; do
    if [ "${uid}" -ge 1000 ] 2>/dev/null && [ "${uid}" -ne 65534 ]; then
        user_store="${home_dir}/.local/share/synaptics-bio"
        if [ -d "${user_store}" ] && [ ! -L "${user_store}" ]; then
            rm -rf "${user_store}"
            echo "Removed ${user_store}."
        fi
        rm -rf "/run/user/${uid}/synaptics-bio-run" \
               "/run/user/${uid}/synaptics-bio-graph" \
               "/run/user/${uid}/synaptics-bio-staging" \
               "/run/user/${uid}/synaptics-bio-storage-${uid}.conf" \
               "/run/user/${uid}/synaptics-bio-auth.log" \
               "/run/user/${uid}/synaptics-bio.lock" \
               "/run/user/${uid}/synaptics-bio.meta" 2>/dev/null || true
    fi
done < <(getent passwd)

# 6. Clean /opt/synaptics-bio while backing up calibration and enrolled mappings
if [ -d "${OPT_DIR}" ]; then
    echo "Preserving enrolled database and calibration data in ${OPT_DIR}.backup..."
    mkdir -p "${OPT_DIR}.backup"
    cp -p "${OPT_DIR}"/CalibrationData.blob "${OPT_DIR}"/identities.json "${OPT_DIR}.backup/" 2>/dev/null || true
    rm -rf "${OPT_DIR}"
    echo "Removed ${OPT_DIR} (backup of keys saved in ${OPT_DIR}.backup)."
fi

echo "=========================================================="
echo "Uninstallation complete. System restored to default."
echo "=========================================================="
