#!/usr/bin/env python3
"""
patch-lockscreen.py
Applies or reverts biometric responsiveness enhancements to KDE Plasma's LockScreenUi.qml.

All 10 upstream QML patch blocks are validated atomically so Plasma updates never
produce a silently half-patched lockscreen.
"""

import os
import shutil
import sys

DEFAULT_LOCKSCREEN_QML = "/usr/share/plasma/shells/org.kde.plasma.desktop/contents/lockscreen/LockScreenUi.qml"

# Declarative table of (name, old_block, new_block, verification_marker)
_QML_PATCHES = (
    (
        "handleMessage",
        """    function handleMessage(msg) {
        if (!msg) {
            return;
        }
        if (!root.notification) {
            root.notification += msg;
        } else if (root.notification.includes(msg)) {
            root.notificationRepeated();
        } else {
            root.notification += "\\n" + msg
        }
        lockScreenRoot.uiVisible = true
    }""",
        """    function handleMessage(msg) {
        if (!msg) {
            return;
        }
        const isFp = msg.startsWith("[Fingerprint") || msg.startsWith("Fingerprint");
        if (isFp && (msg.includes("Falling back") || msg.includes("Adjust finger or use password") || msg.includes("Scanned finger belongs to"))) {
            lockScreenRoot.biometricPaused = true;
        } else if (isFp) {
            lockScreenRoot.biometricPaused = false;
        }
        if (!root.notification || isFp) {
            root.notification = msg;
        } else if (root.notification.includes(msg)) {
            root.notificationRepeated();
        } else {
            root.notification += "\\n" + msg
        }
        lockScreenRoot.uiVisible = true;
        fadeoutTimer.restart();
    }""",
        'msg.includes("Scanned finger belongs to")',
    ),
    (
        "noninteractive signals",
        """        function onPromptForSecretChanged() {
            mainBlock.showPassword = false;
            mainBlock.mainPasswordBox.forceActiveFocus();
            if (lockScreenUi.showPrompt) {
                lockScreenUi.handleMessage(authenticator.promptForSecret);
            }
        }""",
        """        function onPromptForSecretChanged() {
            mainBlock.showPassword = false;
            mainBlock.mainPasswordBox.forceActiveFocus();
            if (lockScreenUi.showPrompt) {
                lockScreenUi.handleMessage(authenticator.promptForSecret);
            }
        }

        function onNoninteractiveInfo(kind, noninteractiveAuthenticator) {
            if (noninteractiveAuthenticator.infoMessage) {
                lockScreenUi.handleMessage(noninteractiveAuthenticator.infoMessage);
            }
        }

        function onNoninteractiveError(kind, noninteractiveAuthenticator) {
            if (noninteractiveAuthenticator.errorMessage) {
                lockScreenUi.handleMessage(noninteractiveAuthenticator.errorMessage);
            }
        }""",
        "onNoninteractiveInfo",
    ),
    (
        "suspend reset",
        """    Connections {
        target: sessionManagement
        function onAboutToSuspend() {
            root.clearPassword();
        }
    }""",
        """    Connections {
        target: sessionManagement
        function onAboutToSuspend() {
            root.clearPassword();
            root.notification = "";
            lockScreenRoot.biometricPaused = false;
            lockScreenRoot.uiVisible = true;
            fadeoutTimer.restart();
        }
    }""",
        "lockScreenRoot.biometricPaused = false;\n            lockScreenRoot.uiVisible = true;",
    ),
    (
        "biometricActive properties",
        """        property bool uiVisible: false
        property bool seenPositionChange: false
        property bool blockUI: containsMouse && (mainStack.depth > 1 || mainBlock.mainPasswordBox.text.length > 0 || Keyboards.KWinVirtualKeyboard.visible)""",
        """        property bool uiVisible: false
        property bool seenPositionChange: false
        property bool biometricPaused: false
        readonly property bool biometricActive: (root.notification.startsWith("[Fingerprint") || root.notification.startsWith("Fingerprint"))
            && !root.notification.includes("Falling back")
            && !root.notification.includes("Adjust finger or use password")
            && !root.notification.includes("Scanned finger belongs to")
        property bool blockUI: (containsMouse && (mainStack.depth > 1 || mainBlock.mainPasswordBox.text.length > 0 || Keyboards.KWinVirtualKeyboard.visible)) || biometricActive""",
        "readonly property bool biometricActive:",
    ),
    (
        "onUiVisibleChanged guard",
        """        onUiVisibleChanged: {
            if (uiVisible) {
                Window.window.requestActivate();
            }

            if (blockUI) {
                fadeoutTimer.running = false;
            } else if (uiVisible) {
                fadeoutTimer.restart();
            }
            authenticator.startAuthenticating();
        }""",
        """        onUiVisibleChanged: {
            biometricPaused = false;
            if (uiVisible) {
                Window.window.requestActivate();
                authenticator.startAuthenticating();
            }

            if (blockUI) {
                fadeoutTimer.running = false;
            } else if (uiVisible) {
                fadeoutTimer.restart();
            }
        }""",
        "onUiVisibleChanged: {\n            biometricPaused = false;",
    ),
    (
        "heartbeat pause",
        """        Timer { // heart beat keeping the backend active for as long as we are in visible state
            interval: 1000
            running: !authenticator.unlocked && parent.uiVisible
            repeat: true
            onTriggered: authenticator.startAuthenticating()
        }""",
        """        Timer { // heart beat keeping the backend active for as long as we are in visible state
            interval: 1000
            running: !authenticator.unlocked && parent.uiVisible && !parent.biometricPaused
            repeat: true
            onTriggered: authenticator.startAuthenticating()
        }""",
        "!parent.biometricPaused",
    ),
    (
        "active screen blockUI guard",
        """            onActiveChanged: {
                if(!active) {
                    lockScreenRoot.uiVisible = false;
                }
            }""",
        """            onActiveChanged: {
                if(!active && !lockScreenRoot.blockUI) {
                    lockScreenRoot.uiVisible = false;
                }
            }""",
        "if(!active && !lockScreenRoot.blockUI)",
    ),
    (
        "escape key reset",
        """        Keys.onEscapePressed: {
            // If the escape key is pressed, kscreenlocker will turn off the screen.
            // We do not want to show the password prompt in this case.
            if (uiVisible) {
                uiVisible = false;
                if (Keyboards.KWinVirtualKeyboard.visible) {
                    Keyboards.KWinVirtualKeyboard.active = false;
                }
                root.clearPassword();
            }
        }""",
        """        Keys.onEscapePressed: {
            // If the escape key is pressed, kscreenlocker will turn off the screen.
            // We do not want to show the password prompt in this case.
            if (uiVisible) {
                uiVisible = false;
                if (Keyboards.KWinVirtualKeyboard.visible) {
                    Keyboards.KWinVirtualKeyboard.active = false;
                }
                root.clearPassword();
                root.notification = "";
                biometricPaused = false;
            }
        }""",
        'root.clearPassword();\n                root.notification = "";\n                biometricPaused = false;',
    ),
    (
        "fadeout and notification timers",
        """        Timer {
            id: fadeoutTimer
            interval: 10000
            onTriggered: {
                if (!lockScreenRoot.blockUI) {
                    mainBlock.mainPasswordBox.showPassword = false;
                    lockScreenRoot.uiVisible = false;
                }
            }
        }
        Timer {
            id: notificationRemoveTimer
            interval: 3000
            onTriggered: root.notification = ""
        }""",
        """        Timer {
            id: fadeoutTimer
            interval: 15000
            onTriggered: {
                if (!lockScreenRoot.blockUI) {
                    mainBlock.mainPasswordBox.showPassword = false;
                    lockScreenRoot.uiVisible = false;
                    root.notification = "";
                }
            }
        }
        Timer {
            id: notificationRemoveTimer
            interval: 3000
            onTriggered: {
                if (!lockScreenRoot.biometricActive) {
                    root.notification = "";
                } else if (root.notification.includes("\\n")) {
                    root.notification = root.notification.split("\\n")[0];
                }
            }
        }""",
        "interval: 15000",
    ),
    (
        "initial component auth start",
        "        Component.onCompleted: launchAnimation.start();",
        """        Component.onCompleted: {
            launchAnimation.start();
            authenticator.startAuthenticating();
        }""",
        "launchAnimation.start();\n            authenticator.startAuthenticating();",
    ),
)


def _is_fully_patched(text):
    return all(marker in text for _, _, _, marker in _QML_PATCHES)


def apply_patch(qml_path, force=False):
    if not os.path.isfile(qml_path):
        print(f"Error: '{qml_path}' not found.", file=sys.stderr)
        return False

    with open(qml_path, "r", encoding="utf-8") as f:
        live_content = f.read()

    backup_path = qml_path + ".orig-bio"

    if _is_fully_patched(live_content) and not force:
        print(f"'{qml_path}' is already patched.")
        return True

    # Refresh backup when the live file is unpatched (fresh install or overwritten by package update)
    if "biometricActive" not in live_content or not os.path.isfile(backup_path):
        shutil.copy2(qml_path, backup_path)
        print(f"Updated upstream backup at '{backup_path}'.")

    with open(backup_path, "r", encoding="utf-8") as f:
        content = f.read()

    missing_blocks = []
    for name, old_block, new_block, marker in _QML_PATCHES:
        if old_block in content:
            content = content.replace(old_block, new_block, 1)
        if marker not in content:
            missing_blocks.append(name)

    if missing_blocks:
        print(
            f"Error: Failed to match expected QML blocks ({', '.join(missing_blocks)}) in '{qml_path}'.",
            file=sys.stderr,
        )
        return False

    orig_mode = os.stat(qml_path).st_mode
    tmp_path = f"{qml_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(tmp_path, orig_mode)
    os.replace(tmp_path, qml_path)
    print(f"Successfully applied biometric enhancements to '{qml_path}'.")
    return True


def revert_patch(qml_path):
    backup_path = qml_path + ".orig-bio"
    if not os.path.isfile(backup_path):
        print(f"No backup file found at '{backup_path}'. Cannot revert.", file=sys.stderr)
        return False

    shutil.copy2(backup_path, qml_path)
    os.remove(backup_path)
    print(f"Successfully restored '{qml_path}' from backup.")
    return True


def main():
    args = [a for a in sys.argv[1:] if a != "--force"]
    force = "--force" in sys.argv[1:]

    if len(args) < 1 or args[0] not in ("--apply", "--revert"):
        print("Usage: patch-lockscreen.py <--apply|--revert> [--force] [path/to/LockScreenUi.qml]")
        sys.exit(1)

    action = args[0]
    qml_path = args[1] if len(args) > 1 else DEFAULT_LOCKSCREEN_QML
    success = apply_patch(qml_path, force=force) if action == "--apply" else revert_patch(qml_path)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
