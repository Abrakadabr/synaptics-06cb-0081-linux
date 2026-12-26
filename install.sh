#!/usr/bin/env bash
# install.sh
# System-wide installer for Synaptics 06cb:0081 Biometric Support on Linux (Fedora, Debian, Ubuntu, Arch)

set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
    echo "Error: This installer requires root privileges. Please run with sudo:" >&2
    echo "  sudo bash $0" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPT_DIR="/opt/synaptics-bio"
EXPECTED_ADAPTER_SHA256="3089ff398adb00841abf2f43982ce717a83c2c2f151c292fb110f3c231ccdfc3"

# Insert a PAM auth rule before the first matching system auth line and verify the edit succeeded.
insert_pam_auth_rule() {
    local pam_file="$1"
    local rule="$2"

    if [ ! -f "${pam_file}" ]; then
        return 1
    fi

    if grep -q "synaptics-bio-auth" "${pam_file}"; then
        return 0
    fi

    if [ ! -f "${pam_file}.orig-bio" ]; then
        cp -p "${pam_file}" "${pam_file}.orig-bio"
    fi

    if grep -qE '^[[:space:]]*auth[[:space:]]+(include|substack)[[:space:]]+system-auth' "${pam_file}"; then
        sed -i -E "0,/^[[:space:]]*auth[[:space:]]+(include|substack)[[:space:]]+system-auth/s||${rule}\n&|" "${pam_file}"
    elif grep -qE '^[[:space:]]*auth[[:space:]]+(include|substack)[[:space:]]+password-auth' "${pam_file}"; then
        sed -i -E "0,/^[[:space:]]*auth[[:space:]]+(include|substack)[[:space:]]+password-auth/s||${rule}\n&|" "${pam_file}"
    elif grep -qE '^[[:space:]]*@?include[[:space:]]+common-auth' "${pam_file}"; then
        sed -i -E "0,/^[[:space:]]*@?include[[:space:]]+common-auth/s||${rule}\n&|" "${pam_file}"
    elif grep -qE '^[[:space:]]*auth[[:space:]]+(include|substack)[[:space:]]+system-login' "${pam_file}"; then
        sed -i -E "0,/^[[:space:]]*auth[[:space:]]+(include|substack)[[:space:]]+system-login/s||${rule}\n&|" "${pam_file}"
    elif grep -qE '^[[:space:]]*auth[[:space:]]+' "${pam_file}"; then
        sed -i -E "0,/^[[:space:]]*auth[[:space:]]+/s||${rule}\n&|" "${pam_file}"
    else
        echo "Warning: Could not find an auth rule anchor in ${pam_file}; restoring backup." >&2
        mv "${pam_file}.orig-bio" "${pam_file}"
        return 1
    fi

    if ! grep -q "synaptics-bio-auth" "${pam_file}"; then
        echo "Warning: Failed to inject biometric rule into ${pam_file}; restoring backup." >&2
        mv "${pam_file}.orig-bio" "${pam_file}"
        return 1
    fi
    return 0
}

echo "=========================================================="
echo "   Synaptics 06cb:0081 Linux Biometric Driver Setup"
echo "=========================================================="

# 1. Hardware Detection
echo "[1/7] Detecting Synaptics 06cb:0081 USB sensor..."
if ! lsusb | grep -qi "06cb:0081"; then
    echo "Warning: Synaptics 06cb:0081 USB sensor was not found in 'lsusb'."
    echo "Continuing anyway in case the device is temporarily powered off..."
else
    echo "Found sensor: $(lsusb | grep -i '06cb:0081')"
fi

# 2. Prerequisites Check (install only missing packages)
echo "[2/7] Checking system dependencies..."
MISSING_PKGS=()
add_pkg_once() {
    local pkg="$1"
    local existing
    for existing in "${MISSING_PKGS[@]+"${MISSING_PKGS[@]}"}"; do
        if [ "${existing}" = "${pkg}" ]; then
            return
        fi
    done
    MISSING_PKGS+=("${pkg}")
}

if ! command -v podman >/dev/null 2>&1; then
    add_pkg_once "podman"
fi
if ! command -v python3 >/dev/null 2>&1; then
    if command -v pacman >/dev/null 2>&1; then
        add_pkg_once "python"
    else
        add_pkg_once "python3"
    fi
fi
if ! command -v lsusb >/dev/null 2>&1 || ! command -v usbreset >/dev/null 2>&1; then
    add_pkg_once "usbutils"
fi
if ! command -v zstd >/dev/null 2>&1; then
    add_pkg_once "zstd"
fi
if ! command -v fuse-overlayfs >/dev/null 2>&1; then
    add_pkg_once "fuse-overlayfs"
fi
if ! command -v innoextract >/dev/null 2>&1; then
    add_pkg_once "innoextract"
fi
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    add_pkg_once "curl"
fi

if [ ${#MISSING_PKGS[@]} -gt 0 ]; then
    echo "Missing required packages: ${MISSING_PKGS[*]}"
    if command -v dnf >/dev/null 2>&1; then
        dnf install -y "${MISSING_PKGS[@]}"
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y "${MISSING_PKGS[@]}"
    elif command -v pacman >/dev/null 2>&1; then
        pacman -S --needed --noconfirm "${MISSING_PKGS[@]}"
    else
        echo "Please install ${MISSING_PKGS[*]} using your distribution package manager." >&2
        exit 1
    fi
fi

# 3. Setup /opt/synaptics-bio
echo "[3/7] Setting up ${OPT_DIR}..."
mkdir -p "${OPT_DIR}"
rm -f "${OPT_DIR}/usb.txt" "${OPT_DIR}/synawudfbiousb.dll.lenovo_orig"

# Install canonical stripped enroll.exe, shared Python library, and synthesized identify.exe
cp -p "${SCRIPT_DIR}/src/enroll.exe" "${OPT_DIR}/enroll.exe"
cp -p "${SCRIPT_DIR}/lib/synaptics_bio_common.py" "${OPT_DIR}/synaptics_bio_common.py"
python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import synaptics_bio_common as b; b.patch_identify_binary(sys.argv[2], sys.argv[3])' \
    "${OPT_DIR}" "${OPT_DIR}/enroll.exe" "${OPT_DIR}/identify.exe"

if [ ! -f "${OPT_DIR}/identities.json" ]; then
    printf '{\n    "_metadata": {}\n}\n' > "${OPT_DIR}/identities.json"
fi

if [ ! -f "${OPT_DIR}/CalibrationData.blob" ] && [ -f "${SCRIPT_DIR}/CalibrationData.blob" ]; then
    cp -p "${SCRIPT_DIR}/CalibrationData.blob" "${OPT_DIR}/CalibrationData.blob"
fi

# 4. Driver Verification, Extraction, and Patching
echo "[4/7] Verifying proprietary driver DLLs..."
NEED_DRIVER_FETCH=0
if [ ! -f "${OPT_DIR}/synawudfbiousb.dll" ] || [ ! -f "${OPT_DIR}/synaAdvAdapter.dll" ]; then
    NEED_DRIVER_FETCH=1
else
    ACTUAL_ADAPTER="$(sha256sum "${OPT_DIR}/synaAdvAdapter.dll" | awk '{print $1}')"
    if [ "${ACTUAL_ADAPTER}" != "${EXPECTED_ADAPTER_SHA256}" ]; then
        echo "Existing synaAdvAdapter.dll checksum mismatch; re-fetching driver..."
        NEED_DRIVER_FETCH=1
    elif ! python3 "${SCRIPT_DIR}/scripts/patch-driver.py" "${OPT_DIR}/synawudfbiousb.dll"; then
        echo "Existing synawudfbiousb.dll is unrecognized; re-fetching driver..."
        NEED_DRIVER_FETCH=1
    fi
fi

if [ "${NEED_DRIVER_FETCH}" -eq 1 ]; then
    bash "${SCRIPT_DIR}/scripts/get-driver.sh" "${OPT_DIR}"
fi

# Secure administrative ownership and permissions
chown -R root:root "${OPT_DIR}"
chmod 755 "${OPT_DIR}"
chmod 644 "${OPT_DIR}/synaptics_bio_common.py" "${OPT_DIR}/identities.json"
if [ -f "${OPT_DIR}/CalibrationData.blob" ]; then
    chmod 644 "${OPT_DIR}/CalibrationData.blob"
fi
chmod 755 "${OPT_DIR}"/*.dll "${OPT_DIR}"/*.exe

# 5. Multi-User Static Image Store Setup (/usr/share/synaptics-bio/containers-storage)
echo "[5/7] Setting up shared static container storage in /usr/share/synaptics-bio/containers-storage..."
bash "${SCRIPT_DIR}/scripts/setup-system-image-store.sh"

# 6. Install Udev Rule, Lock Directory, Sleep Hook, Lockscreen Watcher, and CLI Tools
echo "[6/7] Installing Udev rules, sleep hooks, and CLI tools..."
install -o root -g root -m 644 "${SCRIPT_DIR}/udev/70-synaptics-bio.rules" /etc/udev/rules.d/70-synaptics-bio.rules
udevadm control --reload-rules 2>/dev/null || true
udevadm trigger --action=change --subsystem-match=usb --attr-match=idVendor=06cb --attr-match=idProduct=0081 2>/dev/null || true

install -o root -g root -m 755 "${SCRIPT_DIR}/bin/synaptics-bio-auth" /usr/local/bin/synaptics-bio-auth
install -o root -g root -m 755 "${SCRIPT_DIR}/bin/synaptics-bio-enroll" /usr/local/bin/synaptics-bio-enroll
install -o root -g root -m 755 "${SCRIPT_DIR}/bin/synaptics-bio-delete" /usr/local/bin/synaptics-bio-delete

# Install systemd tmpfiles configuration to ensure /run lock and runtime paths exist after reboot
mkdir -p /etc/tmpfiles.d
cat << 'EOF' > /etc/tmpfiles.d/synaptics-bio.conf
d /run/synaptics-bio 0755 root root -
f /run/synaptics-bio/lock 0666 root root -
f /run/synaptics-bio/meta 0666 root root -
EOF
chown root:root /etc/tmpfiles.d/synaptics-bio.conf
chmod 644 /etc/tmpfiles.d/synaptics-bio.conf
mkdir -p /run/synaptics-bio
chmod 0755 /run/synaptics-bio
for f in /run/synaptics-bio/lock /run/synaptics-bio/meta; do
    [ -L "$f" ] && rm -f "$f"
    touch "$f"
    chown root:root "$f"
    chmod 0666 "$f"
done

SLEEP_HOOK_DIR="/etc/systemd/system-sleep"
if [ ! -d "${SLEEP_HOOK_DIR}" ]; then
    SLEEP_HOOK_DIR="/usr/lib/systemd/system-sleep"
fi
if [ -d "${SLEEP_HOOK_DIR}" ]; then
    install -o root -g root -m 755 "${SCRIPT_DIR}/scripts/synaptics-bio-sleep.sh" "${SLEEP_HOOK_DIR}/synaptics-bio-sleep"
fi

install -o root -g root -m 755 "${SCRIPT_DIR}/scripts/patch-lockscreen.py" /usr/local/bin/synaptics-bio-patch-lockscreen
LOCKSCREEN_QML="/usr/share/plasma/shells/org.kde.plasma.desktop/contents/lockscreen/LockScreenUi.qml"
if [ -f "${LOCKSCREEN_QML}" ]; then
    /usr/local/bin/synaptics-bio-patch-lockscreen --apply --force "${LOCKSCREEN_QML}" || true
fi
if [ -d /etc/systemd/system ] && [ -d "${SCRIPT_DIR}/systemd" ]; then
    install -o root -g root -m 644 "${SCRIPT_DIR}/systemd/synaptics-bio-lockscreen.service" /etc/systemd/system/synaptics-bio-lockscreen.service
    install -o root -g root -m 644 "${SCRIPT_DIR}/systemd/synaptics-bio-lockscreen.path" /etc/systemd/system/synaptics-bio-lockscreen.path
    systemctl daemon-reload 2>/dev/null || true
    systemctl disable synaptics-bio-lockscreen.service 2>/dev/null || true
    systemctl enable --now synaptics-bio-lockscreen.path 2>/dev/null || true
fi

# 7. Configure PAM (sudo, KDE lock screen, Polkit)
echo "[7/7] Configuring PAM authentication stack..."
PAM_SUDO="/etc/pam.d/sudo"
if [ ! -f "${PAM_SUDO}" ] && [ -f "/usr/lib/pam.d/sudo" ]; then
    cp -p "/usr/lib/pam.d/sudo" "${PAM_SUDO}"
    touch "${OPT_DIR}/.created-pam-sudo"
fi
if [ -f "${PAM_SUDO}" ]; then
    if grep -q "synaptics-bio-auth" "${PAM_SUDO}"; then
        echo "${PAM_SUDO} is already configured."
    elif insert_pam_auth_rule "${PAM_SUDO}" "auth       sufficient   pam_exec.so quiet stdout /usr/local/bin/synaptics-bio-auth"; then
        if [ -f "${OPT_DIR}/.created-pam-sudo" ]; then
            rm -f "${PAM_SUDO}.orig-bio"
            echo "Configured ${PAM_SUDO} from /usr/lib/pam.d/sudo."
        else
            echo "Configured ${PAM_SUDO} (backup: ${PAM_SUDO}.orig-bio)."
        fi
    fi
fi

PAM_KDE_FP="/etc/pam.d/kde-fingerprint"
if [ ! -f "${PAM_KDE_FP}" ] && [ -f "/usr/lib/pam.d/kde-fingerprint" ]; then
    cp -p "/usr/lib/pam.d/kde-fingerprint" "${PAM_KDE_FP}"
    touch "${OPT_DIR}/.created-pam-kde-fp"
elif [ ! -f "${PAM_KDE_FP}" ] && [ -f "${LOCKSCREEN_QML}" ]; then
    # Synthesize kde-fingerprint when KDE Plasma is installed without a pre-existing kde-fingerprint PAM file
    BASE_KDE_PAM=""
    for cand in /etc/pam.d/kde /usr/lib/pam.d/kde; do
        if [ -f "${cand}" ]; then
            BASE_KDE_PAM="${cand}"
            break
        fi
    done
    touch "${OPT_DIR}/.created-pam-kde-fp"
    {
        echo "#%PAM-1.0"
        if [ -n "${BASE_KDE_PAM}" ]; then
            grep -vE '^[[:space:]]*(#%PAM|auth[[:space:]]+)' "${BASE_KDE_PAM}" || true
        fi
    } > "${PAM_KDE_FP}"
fi

if [ -f "${PAM_KDE_FP}" ]; then
    if [ ! -f "${OPT_DIR}/.created-pam-kde-fp" ] && [ ! -f "${PAM_KDE_FP}.orig-bio" ] && ! grep -q "synaptics-bio-auth" "${PAM_KDE_FP}"; then
        cp -p "${PAM_KDE_FP}" "${PAM_KDE_FP}.orig-bio"
    fi

    SRC_KDE_FP="${PAM_KDE_FP}.orig-bio"
    if [ ! -f "${SRC_KDE_FP}" ]; then
        if [ -f "/usr/lib/pam.d/kde-fingerprint" ] && [ -f "${OPT_DIR}/.created-pam-kde-fp" ]; then
            SRC_KDE_FP="/usr/lib/pam.d/kde-fingerprint"
        else
            SRC_KDE_FP="${PAM_KDE_FP}"
        fi
    fi
    {
        echo "#%PAM-1.0"
        echo "auth        required      pam_env.so"
        echo "auth        optional      pam_permit.so"
        echo "auth        sufficient    pam_exec.so quiet stdout /usr/local/bin/synaptics-bio-auth --lockscreen"
        echo "auth        required      pam_deny.so"
        grep -vE '^[[:space:]]*(#%PAM|auth[[:space:]]+)' "${SRC_KDE_FP}" || true
    } > "${PAM_KDE_FP}.tmp"
    mv "${PAM_KDE_FP}.tmp" "${PAM_KDE_FP}"
    chmod 644 "${PAM_KDE_FP}"
    echo "Configured ${PAM_KDE_FP}."
fi

PAM_POLKIT="/etc/pam.d/polkit-1"
if [ ! -f "${PAM_POLKIT}" ]; then
    if [ -f "/usr/lib/pam.d/polkit-1" ]; then
        cp -p "/usr/lib/pam.d/polkit-1" "${PAM_POLKIT}"
        touch "${OPT_DIR}/.created-pam-polkit"
        if insert_pam_auth_rule "${PAM_POLKIT}" "auth       sufficient   pam_exec.so quiet stdout /usr/local/bin/synaptics-bio-auth --compact"; then
            rm -f "${PAM_POLKIT}.orig-bio"
            echo "Configured ${PAM_POLKIT} from /usr/lib/pam.d/polkit-1 (KDE GUI authentication popups)."
        fi
    elif [ -f "/etc/pam.d/common-auth" ]; then
        cat << 'EOF' > "${PAM_POLKIT}"
#%PAM-1.0
auth       sufficient   pam_exec.so quiet stdout /usr/local/bin/synaptics-bio-auth --compact
@include common-auth
@include common-account
@include common-password
@include common-session-noninteractive
EOF
        chmod 644 "${PAM_POLKIT}"
        touch "${OPT_DIR}/.created-pam-polkit"
        echo "Configured ${PAM_POLKIT} (Debian/Ubuntu stack)."
    elif [ -f "/etc/pam.d/system-auth" ]; then
        cat << 'EOF' > "${PAM_POLKIT}"
#%PAM-1.0
auth       sufficient   pam_exec.so quiet stdout /usr/local/bin/synaptics-bio-auth --compact
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    include      system-auth
EOF
        chmod 644 "${PAM_POLKIT}"
        touch "${OPT_DIR}/.created-pam-polkit"
        echo "Configured ${PAM_POLKIT} (system-auth stack)."
    else
        echo "Warning: No existing ${PAM_POLKIT} or base PAM stack found; skipping Polkit PAM setup." >&2
    fi
elif ! grep -q "synaptics-bio-auth" "${PAM_POLKIT}"; then
    if insert_pam_auth_rule "${PAM_POLKIT}" "auth       sufficient   pam_exec.so quiet stdout /usr/local/bin/synaptics-bio-auth --compact"; then
        echo "Configured ${PAM_POLKIT} (backup: ${PAM_POLKIT}.orig-bio)."
    fi
else
    echo "${PAM_POLKIT} is already configured."
fi

echo ""
echo "=========================================================="
echo "Installation complete!"
echo ""
echo "Next Steps:"
echo "1. Enroll a finger for your user account:"
echo "   sudo synaptics-bio-enroll <username> [slot 1-10]"
echo ""
echo "2. Test authentication:"
echo "   sudo -k && sudo whoami"
echo "=========================================================="
