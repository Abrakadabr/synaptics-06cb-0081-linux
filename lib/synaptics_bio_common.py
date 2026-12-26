#!/usr/bin/env python3
"""
Shared runtime, container orchestration, binary patching, and policy utilities
for Synaptics 06cb:0081 Linux biometric tools (synaptics-bio-{auth,enroll,delete}).
"""

import atexit
import fcntl
import glob
import json
import os
import pwd
import re
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import time

OPT_DIR_DEFAULT = "/opt/synaptics-bio"
RUN_BIO_DIR = "/run/synaptics-bio"
STATIC_STORE_DIR = "/usr/share/synaptics-bio/containers-storage"
CANONICAL_IMAGE = "localhost/wine:validity"
USB_VID = "06cb"
USB_PID = "0081"
USB_VID_PID = f"{USB_VID}:{USB_PID}"
MINGW_WINEPATH = "/usr/lib/gcc/x86_64-w64-mingw32/10-win32;/usr/x86_64-w64-mingw32/lib"
CONTAINER_HARNESS_PATH = "/opt/synaptics-bio-harness.exe"

IDENTITY_LABEL_RE = re.compile(r"^[a-zA-Z0-9_\-\.@]{1,32}$")
MAX_WINBIO_RID = 0x7FFFFFFF

# Expected original bytes in src/enroll.exe indexed by Virtual Memory Address (VMA).
# Resolving via the PE .text section header allows identical patching across both
# stripped (~117 KB) and unstripped (~1.06 MB) builds of enroll.exe.
_PE_IMAGE_BASE = 0x400000
_IDENTIFY_EXPECTED_VMA = {
    0x40489E: bytes.fromhex("b9b80b0000488b058e9c0100ffd0"),
    0x4048B8: bytes.fromhex("e802d8ffff"),
    0x4048E1: bytes.fromhex("b910270000488b054b9c0100ffd0"),
}
_ENROLL_EXPECTED_VMA = {
    0x401E13: bytes.fromhex("ed040000"),
    0x401E3A: bytes.fromhex("f6000000"),
    0x401E47: bytes.fromhex("0800000048ba556e69636f726e00"),
    0x4048AA: bytes.fromhex("ffd0"),
    0x4048BD: bytes.fromhex("9090"),
}
_DELETE_EXPECTED_VMA = {
    0x402E23: bytes.fromhex("ed040000"),
    0x402E4A: bytes.fromhex("f6000000"),
    0x4048AA: bytes.fromhex("ffd0"),
    0x4048B8: bytes.fromhex("e802d8ffff"),
    0x4048BD: bytes.fromhex("9090"),
}


def truncate_utf8_label(text, max_bytes=7):
    """Truncate text to at most max_bytes of valid UTF-8 without splitting a codepoint."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def resolve_opt_dir(script_file):
    """Locate /opt/synaptics-bio or fall back to a repo-local opt/ or src/ directory."""
    if os.path.isdir(OPT_DIR_DEFAULT):
        return OPT_DIR_DEFAULT
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(script_file)))
    repo_opt = os.path.join(repo_root, "opt")
    if os.path.isdir(repo_opt):
        return repo_opt
    return None


def load_identities(opt_dir):
    """Load identities.json safely, returning an empty dict on missing or malformed input."""
    cfg_file = os.path.join(opt_dir, "identities.json")
    if not os.path.exists(cfg_file):
        return {}
    try:
        with open(cfg_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def resolve_target_user(explicit_user=None, allow_root=False, use_pam_env=False):
    """
    Resolve target username consistently across CLI and PAM tools.
    Raises ValueError with an actionable message if missing or if 'root' is disallowed.
    """
    if explicit_user == "root" and not allow_root:
        raise ValueError(
            "Direct hardware enrollment/deletion for 'root' is not supported. "
            "Enroll a regular Linux user and authorize them under \"root\" in /opt/synaptics-bio/identities.json."
        )

    target_user = explicit_user
    if not target_user and use_pam_env:
        target_user = os.environ.get("PAM_USER")
    if not target_user:
        target_user = os.environ.get("SUDO_USER")
    if not target_user:
        target_user = os.environ.get("USER")
    if not target_user:
        try:
            target_user = pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            target_user = None

    if not target_user or (target_user == "root" and not allow_root):
        raise ValueError("Target user could not be determined. Please specify a username explicitly.")

    return target_user


def lookup_user_account(target_user, allow_numeric_uid=False):
    """Resolve target_user (or numeric UID when allowed) to (username, uid)."""
    try:
        info = pwd.getpwnam(target_user)
        return info.pw_name, info.pw_uid
    except KeyError:
        if allow_numeric_uid and target_user.isdigit():
            uid = int(target_user)
            try:
                return pwd.getpwuid(uid).pw_name, uid
            except KeyError:
                return target_user, uid
        raise ValueError(f"User '{target_user}' does not exist on this system.")


def ensure_isolated_storage_conf(uid, home_dir, static_store=STATIC_STORE_DIR, runtime_base=None):
    """
    Generate a private CONTAINERS_STORAGE_CONF referencing the read-only shared image store
    so synaptics-bio never mutates /etc/containers/storage.conf.d or user Podman databases.
    Returns the path to storage.conf, or None if no initialized static store is present.
    """
    if not static_store or not os.path.isdir(os.path.join(static_store, "overlay-images")):
        return None

    try:
        if runtime_base is not None:
            conf_dir = runtime_base
            graph_root = os.path.join(runtime_base, "graph")
            run_root = os.path.join(runtime_base, "run")
            os.makedirs(conf_dir, mode=0o700, exist_ok=True)
        elif uid == 0:
            os.makedirs(RUN_BIO_DIR, mode=0o755, exist_ok=True)
            conf_dir = RUN_BIO_DIR
            run_root = os.path.join(RUN_BIO_DIR, "containers-run")
            if os.path.isdir("/var/lib") and os.access("/var/lib", os.W_OK):
                graph_root = "/var/lib/synaptics-bio/containers-storage"
            else:
                graph_root = os.path.join(RUN_BIO_DIR, "containers-graph")
        else:
            user_run = f"/run/user/{uid}"
            if (
                not os.path.isdir(user_run)
                or os.path.islink(user_run)
                or os.stat(user_run).st_uid != uid
            ):
                return None
            conf_dir = user_run
            run_root = os.path.join(user_run, "synaptics-bio-run")
            local_share = os.path.join(home_dir, ".local", "share")
            if os.path.isdir(home_dir) and os.access(home_dir, os.W_OK):
                graph_root = os.path.join(local_share, "synaptics-bio", "containers-storage")
            else:
                graph_root = os.path.join(user_run, "synaptics-bio-graph")

        os.makedirs(graph_root, mode=0o700, exist_ok=True)
        os.makedirs(run_root, mode=0o700, exist_ok=True)

        # Rootless user namespaces cannot mount root-owned lowerdirs in additionalimagestores
        # via native kernel overlayfs (unmapped host UID 0 fails symlink/xattr creation),
        # so fuse-overlayfs is configured specifically for non-root callers while root uses
        # fast native kernel overlayfs directly.
        overlay_section = ""
        if uid != 0:
            fuse_bin = shutil.which("fuse-overlayfs") or "/usr/bin/fuse-overlayfs"
            if os.path.isfile(fuse_bin):
                overlay_section = f'\n[storage.options.overlay]\nmount_program = "{fuse_bin}"\n'

        desired = (
            '[storage]\n'
            'driver = "overlay"\n'
            f'graphroot = "{graph_root}"\n'
            f'runroot = "{run_root}"\n\n'
            '[storage.options]\n'
            'additionalimagestores = [\n'
            f'    "{static_store}"\n'
            ']\n'
            f'{overlay_section}'
        )

        conf_path = os.path.join(conf_dir, f"synaptics-bio-storage-{uid}.conf")
        if os.path.isfile(conf_path) and not os.path.islink(conf_path):
            try:
                with open(conf_path, "r", encoding="utf-8") as f_cur:
                    if f_cur.read() == desired:
                        return conf_path
            except OSError:
                pass

        tmp_conf = f"{conf_path}.tmp.{os.getpid()}"
        fd = os.open(tmp_conf, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f_out:
                f_out.write(desired)
            os.replace(tmp_conf, conf_path)
        except Exception:
            try:
                os.unlink(tmp_conf)
            except OSError:
                pass
            return None
        return conf_path
    except Exception:
        return None


def get_clean_env(uid=None):
    """Return a sanitized environment dict for isolated Podman & Wine execution."""
    if uid is None:
        uid = os.geteuid()
    clean_env = os.environ.copy()
    for var in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_ID", "XDG_DATA_DIRS"):
        clean_env.pop(var, None)
    try:
        clean_env["HOME"] = "/root" if uid == 0 else pwd.getpwuid(uid).pw_dir
    except Exception:
        clean_env["HOME"] = "/root" if uid == 0 else os.path.expanduser("~")
    clean_env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    storage_conf = ensure_isolated_storage_conf(uid, clean_env["HOME"])
    if storage_conf:
        clean_env["CONTAINERS_STORAGE_CONF"] = storage_conf
    else:
        clean_env.pop("CONTAINERS_STORAGE_CONF", None)
    return clean_env


def resolve_log_path(tool_name, uid=None):
    """Resolve an appropriate secure log path for root or unprivileged session tools."""
    if uid is None:
        uid = os.geteuid()
    if uid == 0:
        log_file = f"/var/log/synaptics-bio-{tool_name}.log"
        if not os.access(os.path.dirname(log_file), os.W_OK, effective_ids=True):
            log_file = os.path.join(RUN_BIO_DIR, f"{tool_name}.log")
        return log_file
    user_run = f"/run/user/{uid}"
    if os.path.isdir(user_run) and os.access(user_run, os.W_OK, effective_ids=True):
        return os.path.join(user_run, f"synaptics-bio-{tool_name}.log")
    return None


def secure_append_log(log_file, msg):
    """Append a single message to log_file using O_NOFOLLOW and mode 0600."""
    if not log_file:
        return
    try:
        fd = os.open(log_file, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", errors="replace") as f:
            f.write(msg)
    except Exception:
        pass


class SessionLogger:
    """
    Single-descriptor session logger with O_NOFOLLOW creation, 0600 permissions,
    and automatic size-based rotation (eliminating per-line open/close syscalls).
    """

    def __init__(self, log_file, max_bytes=1024 * 1024, keep_lines=1000):
        self.log_file = log_file
        self._fh = None
        if not log_file:
            return
        try:
            if (
                os.path.exists(log_file)
                and not os.path.islink(log_file)
                and os.path.getsize(log_file) > max_bytes
            ):
                rfd = os.open(log_file, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(rfd, "r", encoding="utf-8", errors="replace") as f_prev:
                    prev_lines = f_prev.readlines()
                wfd = os.open(log_file, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(wfd, "w", encoding="utf-8") as f_rot:
                    f_rot.writelines(prev_lines[-keep_lines:])
        except Exception:
            pass

        try:
            fd = os.open(log_file, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o600)
            self._fh = os.fdopen(fd, "a", encoding="utf-8", errors="replace", buffering=1)
        except Exception:
            self._fh = None

    def write(self, msg):
        if self._fh is not None:
            try:
                self._fh.write(msg)
            except Exception:
                pass

    def close(self):
        if self._fh is not None:
            try:
                self._fh.close()
            except Exception:
                pass
            self._fh = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


def get_lock_paths():
    """
    Returns (lock_path, meta_path) inside a root-owned 0755 runtime directory
    with pre-created 0666 lock/meta regular files so unprivileged desktop sessions
    cannot unlink, symlink, or forge root control flags.
    """
    lock_f = os.path.join(RUN_BIO_DIR, "lock")
    meta_f = os.path.join(RUN_BIO_DIR, "meta")
    uid = os.geteuid()

    if uid == 0:
        try:
            os.makedirs(RUN_BIO_DIR, mode=0o755, exist_ok=True)
            os.chmod(RUN_BIO_DIR, 0o755)
            for p in (lock_f, meta_f):
                if os.path.islink(p):
                    os.unlink(p)
                fd_num = os.open(p, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o666)
                try:
                    os.fchmod(fd_num, 0o666)
                    os.fchown(fd_num, 0, 0)
                finally:
                    os.close(fd_num)
            return lock_f, meta_f
        except Exception:
            pass
    else:
        try:
            if (
                os.path.isdir(RUN_BIO_DIR)
                and not os.path.islink(lock_f)
                and not os.path.islink(meta_f)
                and os.path.isfile(lock_f)
                and os.path.isfile(meta_f)
                and os.access(lock_f, os.W_OK)
                and os.access(meta_f, os.W_OK)
            ):
                return lock_f, meta_f
        except Exception:
            pass

    user_run = f"/run/user/{uid}"
    if os.path.isdir(user_run) and os.access(user_run, os.W_OK):
        return os.path.join(user_run, "synaptics-bio.lock"), os.path.join(user_run, "synaptics-bio.meta")

    return lock_f, meta_f


def is_screen_locked(uid=None):
    """Check if the desktop session is currently locked via kscreenlocker or loginctl."""
    if uid is None:
        uid = os.geteuid()
    try:
        cmd = ["pgrep", "-u", str(uid), "-x", "kscreenlocker_g"] if uid != 0 else ["pgrep", "-x", "kscreenlocker_g"]
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            return True
    except Exception:
        pass

    try:
        cmd = ["loginctl", "show-user", str(uid), "-p", "Display", "--value"]
        display_session = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
        if display_session:
            cmd = ["loginctl", "show-session", display_session, "-p", "LockedHint", "--value"]
            locked = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
            if locked == "yes":
                return True
    except Exception:
        pass

    return False


def get_proc_ppid(pid):
    """Safely parse PPID from /proc/<pid>/stat even when comm contains spaces or parentheses."""
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as f:
            stat_content = f.read()
        rparen = stat_content.rfind(")")
        if rparen == -1:
            return None
        fields = stat_content[rparen + 2 :].split()
        return int(fields[1])
    except Exception:
        return None


def get_proc_euid(pid, proc_root="/proc"):
    """Read effective UID of pid from kernel-owned /proc/<pid>/status."""
    try:
        with open(os.path.join(proc_root, str(pid), "status"), "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3:
                        return int(parts[2])
    except Exception:
        pass
    return None


def _extract_auth_script_arg(args):
    """Return the invoked script argument from /proc/<pid>/cmdline argv, skipping python interpreter flags."""
    if not args:
        return None
    prog = os.path.basename(args[0])
    if prog.startswith("python"):
        for candidate in args[1:4]:
            if not candidate.startswith("-"):
                return candidate
        return None
    return args[0]


def is_lockscreen_auth_process(pid, expected_uid=None, proc_root="/proc"):
    """
    Verify via kernel-owned /proc/<pid>/cmdline and /proc/<pid>/status that pid is
    genuinely synaptics-bio-auth running in --lockscreen mode.
    Fails closed if UID cannot be determined or does not match expected_uid.
    """
    try:
        actual_uid = get_proc_euid(pid, proc_root=proc_root)
        if actual_uid is None:
            return False
        if expected_uid is not None:
            if not isinstance(expected_uid, int) or actual_uid != expected_uid:
                return False
        with open(os.path.join(proc_root, str(pid), "cmdline"), "rb") as f:
            args = [a.decode("utf-8", errors="ignore") for a in f.read().split(b"\x00") if a]
        script_arg = _extract_auth_script_arg(args)
        if not script_arg:
            return False
        is_auth_bin = (
            script_arg == "/usr/local/bin/synaptics-bio-auth"
            or os.path.basename(script_arg) == "synaptics-bio-auth"
        )
        return is_auth_bin and "--lockscreen" in args[1:]
    except Exception:
        return False


def _send_process_signal(pid, sig, pidfd=None):
    if pidfd is not None and hasattr(signal, "pidfd_send_signal"):
        signal.pidfd_send_signal(pidfd, sig)
    else:
        os.kill(pid, sig)


def _is_process_alive(pid, pidfd=None):
    try:
        _send_process_signal(pid, 0, pidfd=pidfd)
    except OSError:
        return False
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as f:
            stat_content = f.read()
        rparen = stat_content.rfind(")")
        if rparen != -1:
            state = stat_content[rparen + 2 :].split()[0]
            if state in ("Z", "X"):
                return False
    except OSError:
        return False
    return True


def _can_create_lock_file(path):
    uid = os.geteuid()
    return uid == 0 or path.startswith(f"/run/user/{uid}/")


def acquire_hardware_lock(mode="interactive", timeout=3.5, lock_paths=None):
    """
    Acquires an exclusive flock on the hardware lockfile to prevent concurrent
    hardware access collisions between multiple PAM / CLI callers.
    Preempts orphaned lockscreen processes when interactive calls (sudo/polkit/CLI) arrive
    or when the session has been unlocked.
    """
    lock_path, meta_path = lock_paths if lock_paths is not None else get_lock_paths()
    can_create = lock_paths is not None
    start_t = time.monotonic()
    post_preempt_retry = False

    while True:
        fd = None
        try:
            flags = os.O_RDWR | os.O_NOFOLLOW
            if can_create or _can_create_lock_file(lock_path):
                flags |= os.O_CREAT
            fd_num = os.open(lock_path, flags, 0o666)
            fd = os.fdopen(fd_num, "r+")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                mflags = os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW
                if can_create or _can_create_lock_file(meta_path):
                    mflags |= os.O_CREAT
                mfd = os.open(meta_path, mflags, 0o666)
                with os.fdopen(mfd, "w", encoding="utf-8") as fm:
                    json.dump({"pid": os.getpid(), "uid": os.geteuid(), "mode": mode, "time": time.time()}, fm)
            except Exception:
                pass
            return fd
        except (BlockingIOError, OSError):
            if fd is not None:
                try:
                    fd.close()
                except Exception:
                    pass

        if post_preempt_retry and (time.monotonic() - start_t >= timeout):
            return None
        post_preempt_retry = False

        holder_pid = None
        holder_mode = None
        try:
            mfd = os.open(meta_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(mfd, "r", encoding="utf-8") as fm:
                raw_meta = fm.read().strip()
            if raw_meta:
                meta = json.loads(raw_meta)
                holder_pid = meta.get("pid")
                holder_mode = meta.get("mode")
        except Exception:
            pass

        holder_alive = False
        pidfd = None
        if isinstance(holder_pid, int) and holder_pid > 1 and holder_pid != os.getpid():
            if hasattr(os, "pidfd_open"):
                try:
                    pidfd = os.pidfd_open(holder_pid, 0)
                except OSError:
                    pidfd = None
            holder_alive = _is_process_alive(holder_pid, pidfd=pidfd)

        try:
            if not holder_alive:
                time.sleep(0.1)
            else:
                actual_holder_uid = get_proc_euid(holder_pid)
                should_preempt = False
                if holder_mode == "lockscreen" and is_lockscreen_auth_process(holder_pid, actual_holder_uid):
                    if mode != "lockscreen":
                        should_preempt = True
                    elif get_proc_ppid(holder_pid) == 1 or not is_screen_locked(actual_holder_uid):
                        should_preempt = True

                if should_preempt:
                    try:
                        _send_process_signal(holder_pid, signal.SIGTERM, pidfd=pidfd)
                    except OSError:
                        pass

                    for _ in range(20):
                        if not _is_process_alive(holder_pid, pidfd=pidfd):
                            break
                        time.sleep(0.1)
                    else:
                        if pidfd is not None or is_lockscreen_auth_process(holder_pid, actual_holder_uid):
                            try:
                                _send_process_signal(holder_pid, signal.SIGKILL, pidfd=pidfd)
                            except OSError:
                                pass
                        if actual_holder_uid == os.geteuid():
                            clean_env = get_clean_env(os.geteuid())
                            subprocess.run(
                                ["podman", "rm", "-f", f"synaptics-bio-auth-{holder_pid}"],
                                env=clean_env,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=2,
                            )
                        if isinstance(actual_holder_uid, int):
                            kill_stale_sensor_procs(actual_holder_uid)
                    post_preempt_retry = True
                    time.sleep(0.05)
                    continue
                elif mode == "lockscreen":
                    return None
        finally:
            if pidfd is not None:
                try:
                    os.close(pidfd)
                except OSError:
                    pass

        if time.monotonic() - start_t >= timeout:
            return None
        time.sleep(0.1)


def release_hardware_lock(lock_fd, lock_paths=None):
    if lock_fd:
        try:
            _, meta_path = lock_paths if lock_paths is not None else get_lock_paths()
            try:
                mfd = os.open(meta_path, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(mfd, "r", encoding="utf-8") as fm:
                    raw_meta = fm.read().strip()
                if raw_meta and json.loads(raw_meta).get("pid") == os.getpid():
                    tfd = os.open(meta_path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
                    os.close(tfd)
            except Exception:
                pass
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            lock_fd.close()
        except Exception:
            pass


def ensure_calibration_permissions(opt_dir):
    """
    Ensure runtime-generated CalibrationData.blob and *.uint property files in opt_dir
    have 0644 permissions (refusing symlinks) so unprivileged lockscreen sessions can
    read them even when created under a restrictive root umask (e.g. 0027/0077).
    """
    if not opt_dir or not os.path.isdir(opt_dir):
        return
    candidates = [os.path.join(opt_dir, "CalibrationData.blob")]
    candidates.extend(glob.glob(os.path.join(opt_dir, "*.uint")))
    for path in candidates:
        try:
            if not os.path.exists(path) or os.path.islink(path):
                continue
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fchmod(fd, 0o644)
            finally:
                os.close(fd)
        except OSError:
            pass


def _find_sensor_sysfs_dirs(sysfs_glob="/sys/bus/usb/devices/*"):
    """Yield sysfs device directories matching Synaptics 06cb:0081."""
    for p in sorted(glob.glob(sysfs_glob)):
        try:
            with open(os.path.join(p, "idVendor"), encoding="utf-8") as fv, open(
                os.path.join(p, "idProduct"), encoding="utf-8"
            ) as fp:
                if fv.read().strip().lower() == USB_VID and fp.read().strip().lower() == USB_PID:
                    yield p
        except (OSError, IOError):
            continue


def ensure_usb_powered(sysfs_glob="/sys/bus/usb/devices/*"):
    """Dynamically discover the 06cb:0081 USB device in sysfs and disable autosuspend."""
    for p in _find_sensor_sysfs_dirs(sysfs_glob):
        try:
            ctrl = os.path.join(p, "power", "control")
            if os.path.exists(ctrl):
                with open(ctrl, "w", encoding="utf-8") as fc:
                    fc.write("on\n")
            return
        except (OSError, IOError):
            continue


def get_usb_dev_path(sysfs_glob="/sys/bus/usb/devices/*"):
    """Locate the /dev/bus/usb/BBB/DDD node for 06cb:0081 directly via sysfs."""
    for p in _find_sensor_sysfs_dirs(sysfs_glob):
        try:
            with open(os.path.join(p, "busnum"), encoding="utf-8") as fb, open(
                os.path.join(p, "devnum"), encoding="utf-8"
            ) as fd:
                bus = int(fb.read().strip())
                dev = int(fd.read().strip())
                return f"/dev/bus/usb/{bus:03d}/{dev:03d}"
        except (OSError, IOError, ValueError):
            continue
    return None


def kill_stale_sensor_procs(uid, include_enroll=False):
    """Terminate any orphaned Wine harness executables owned by uid."""
    names = ("identify.exe", "enroll.exe", "synaptics-bio-harness.exe") if include_enroll else ("identify.exe", "synaptics-bio-harness.exe")
    for exe_name in names:
        try:
            subprocess.run(
                ["pkill", "-u", str(uid), "-x", exe_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass


def reset_usb_sensor(wait_ready=True, timeout=2.5, settle_delay=0.35):
    """
    Reset 06cb:0081 via usbreset and poll sysfs for device node re-enumeration
    rather than sleeping a fixed 1.5s unconditionally. Returns resolved dev_path or None.
    """
    ensure_usb_powered()
    try:
        subprocess.run(
            ["usbreset", USB_VID_PID],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
    except Exception:
        pass

    if not wait_ready:
        return None

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        dev_path = get_usb_dev_path()
        if dev_path and os.path.exists(dev_path):
            if settle_delay > 0:
                time.sleep(settle_delay)
            dev_path = get_usb_dev_path()
            if dev_path and os.path.exists(dev_path):
                return dev_path
        time.sleep(0.1)
    return get_usb_dev_path()


def create_runtime_exe_path(prefix, target_uid, pid=None):
    """
    Return a private root/user-owned path outside /opt/synaptics-bio for temporary
    patched harness binaries so /opt/synaptics-bio never needs container write access.
    """
    if pid is None:
        pid = os.getpid()
    uid = os.geteuid()
    if uid == 0:
        base_dir = os.path.join(RUN_BIO_DIR, "staging")
    else:
        user_run = f"/run/user/{uid}"
        base_dir = os.path.join(user_run, "synaptics-bio-staging") if os.path.isdir(user_run) else None

    if base_dir:
        try:
            if os.path.islink(base_dir):
                os.unlink(base_dir)
            os.makedirs(base_dir, mode=0o700, exist_ok=True)
            os.chmod(base_dir, 0o700)
            return os.path.join(base_dir, f"{prefix}-{target_uid}-{pid}.exe")
        except OSError:
            pass

    fallback_dir = tempfile.mkdtemp(prefix="synaptics-bio-")
    return os.path.join(fallback_dir, f"{prefix}-{target_uid}-{pid}.exe")


def build_container_mounts(opt_dir, uid=None, extra_ro_binds=None):
    """
    Build container volume mounts protecting binaries, DLLs, and identities.json read-only.
    Non-root callers or runs where CalibrationData.blob already exists always mount
    opt_dir completely read-only.
    """
    if uid is None:
        uid = os.geteuid()
    cal_blob = os.path.join(opt_dir, "CalibrationData.blob")
    if uid != 0 or os.path.isfile(cal_blob):
        mounts = ["-v", f"{opt_dir}:{opt_dir}:ro"]
    else:
        mounts = ["-v", f"{opt_dir}:{opt_dir}"]
        ro_files = (
            "identities.json",
            "identify.exe",
            "enroll.exe",
            "synawudfbiousb.dll",
            "synaAdvAdapter.dll",
            "synaptics_bio_common.py",
        )
        for fname in ro_files:
            fpath = os.path.join(opt_dir, fname)
            if os.path.isfile(fpath):
                mounts.extend(["-v", f"{fpath}:{fpath}:ro"])

    if extra_ro_binds:
        for host_path, container_path in extra_ro_binds:
            mounts.extend(["-v", f"{host_path}:{container_path}:ro"])
    return mounts


def build_podman_wine_cmd(
    container_name,
    dev_path,
    opt_dir,
    exe_in_container,
    uid=None,
    winedebug="fixme-all,err-all",
    extra_ro_binds=None,
    image=CANONICAL_IMAGE,
):
    """
    Construct the hardened, rootless/rootful-compatible Podman command line for
    running a Wine UMDF harness binary against the 06cb:0081 USB sensor.
    Note: uunicorn/wine's WinUsb_Initialize requires USB_SCRIPT to be non-empty;
    pointing it to /dev/null avoids tmpfs trace file allocation.
    """
    mounts = build_container_mounts(opt_dir, uid=uid, extra_ro_binds=extra_ro_binds)
    entry_script = (
        "mkdir -p /tmp/.wine/drive_c && "
        f"printf '{USB_VID_PID}\\n' > /tmp/.wine/drive_c/usb.txt && "
        'exec wine64 "$1"'
    )
    return (
        [
            "podman",
            "run",
            "--pull=never",
            "--rm",
            "--init",
            "--name",
            container_name,
            "--net=none",
            "--cap-drop=ALL",
            "--security-opt",
            "label=disable",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,mode=1777",
            "--device",
            dev_path,
            "-e",
            "HOME=/tmp",
            "-e",
            "WINEPREFIX=/tmp/.wine",
            "-e",
            "WINEDLLOVERRIDES=mscoree,mshtml=",
            "-e",
            f"WINEPATH={opt_dir};{MINGW_WINEPATH}",
            "-e",
            f"WINEDEBUG={winedebug}",
            "-e",
            "USB_SCRIPT=/dev/null",
            "-w",
            opt_dir,
        ]
        + mounts
        + [image, "sh", "-c", entry_script, "_", exe_in_container]
    )


def stop_container_proc(proc, container_name, clean_env, needs_rm=True):
    """Terminate container subprocess cleanly and force-remove container if needed."""
    clean_exit = False
    if proc is not None:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
        elif proc.returncode == 0:
            clean_exit = True

    if needs_rm and not clean_exit:
        try:
            subprocess.run(
                ["podman", "rm", "-f", container_name],
                env=clean_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=4,
            )
        except Exception:
            pass


class SensorSession:
    """
    Unified lifecycle manager handling hardware lock acquisition, signal handlers,
    temporary binary cleanup, and container teardown before lock release.
    """

    def __init__(self, tool_name, mode="interactive", lock_timeout=3.5, uid=None):
        self.tool_name = tool_name
        self.mode = mode
        self.lock_timeout = lock_timeout
        self.uid = os.geteuid() if uid is None else uid
        self.pid = os.getpid()
        self.container_name = f"synaptics-bio-{tool_name}-{self.pid}"
        self.clean_env = get_clean_env(self.uid)
        self.lock_fd = None
        self.needs_rm = False
        self._temp_files = []
        self._cleaned = False

    def acquire(self):
        self.lock_fd = acquire_hardware_lock(mode=self.mode, timeout=self.lock_timeout)
        if not self.lock_fd:
            return False
        atexit.register(self.cleanup)

        def _sig_handler(signum, frame):
            sys.exit(1)

        import sys

        signal.signal(signal.SIGTERM, _sig_handler)
        signal.signal(signal.SIGINT, _sig_handler)
        try:
            signal.signal(signal.SIGHUP, _sig_handler)
        except Exception:
            pass
        return True

    def register_temp_file(self, path):
        if path and path not in self._temp_files:
            self._temp_files.append(path)
        return path

    def remove_temp_files(self):
        while self._temp_files:
            p = self._temp_files.pop()
            try:
                if os.path.exists(p) or os.path.islink(p):
                    os.unlink(p)
            except OSError:
                pass

    def stop_proc(self, proc):
        stop_container_proc(proc, self.container_name, self.clean_env, needs_rm=self.needs_rm)
        self.needs_rm = False

    def run_monitored(self, cmd, on_line, total_timeout=180.0, idle_timeout=60.0, cwd=None):
        """
        Execute a container command while streaming stdout lines to on_line(line)
        and enforcing both total and idle timeouts so interactive tools never hold
        the hardware lock indefinitely.
        Returns (returncode, timed_out).
        """
        proc = None
        timed_out = False
        start_t = time.monotonic()
        last_activity = start_t
        try:
            self.needs_rm = True
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=self.clean_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                bufsize=1,
            )
            while True:
                now = time.monotonic()
                if (total_timeout and now - start_t > total_timeout) or (
                    idle_timeout and now - last_activity > idle_timeout
                ):
                    timed_out = True
                    break

                rlist, _, _ = select.select([proc.stdout], [], [], 0.5)
                if not rlist:
                    if proc.poll() is not None:
                        break
                    continue

                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    continue

                last_activity = time.monotonic()
                if on_line(line) is False:
                    break

            if not timed_out and proc.poll() is None:
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    timed_out = True
            return (proc.returncode if proc is not None else None), timed_out
        finally:
            self.stop_proc(proc)

    def cleanup(self):
        if self._cleaned:
            return
        self._cleaned = True
        if self.needs_rm:
            stop_container_proc(None, self.container_name, self.clean_env, needs_rm=True)
            self.needs_rm = False
        self.remove_temp_files()
        release_hardware_lock(self.lock_fd)
        self.lock_fd = None


def parse_decrypted_identity_label(line):
    """
    Extract the biometric payload identity label from a decrypted WinUSB trace line.
    Packet format:
      [+0..+4]   08 00 03 00  (payload record type 8, storage id 3)
      [+4..+8]   record size  (4-byte LE)
      [+8..+10]  00 01        (identity string subtype tag)
      [+10..+12] id_len       (2-byte LE, includes trailing NUL)
      [+12..+12+id_len]       NUL-terminated UTF-8 identity label
    """
    if not line.startswith("Decrypted:"):
        return None
    try:
        parts = line.split()
        if len(parts) < 2:
            return None
        raw_bytes = bytes.fromhex(parts[1])
        idx = raw_bytes.find(b"\x08\x00\x03\x00")
        if idx != -1 and len(raw_bytes) >= idx + 12:
            if raw_bytes[idx + 8 : idx + 10] == b"\x00\x01":
                id_len = int.from_bytes(raw_bytes[idx + 10 : idx + 12], "little")
                if 2 <= id_len <= 32 and len(raw_bytes) >= idx + 12 + id_len:
                    raw_id = raw_bytes[idx + 12 : idx + 12 + id_len]
                    if raw_id.endswith(b"\x00"):
                        ident = raw_id.rstrip(b"\x00").decode("utf-8", errors="strict")
                        if IDENTITY_LABEL_RE.match(ident):
                            return ident
    except Exception:
        pass
    return None


def parse_winbio_sid_rid(winbio_identity):
    """
    Extract the 32-bit RID (Linux UID) from a 0x4c-byte WINBIO_IDENTITY structure.
    """
    if len(winbio_identity) < 0x4C:
        return None
    id_type, sid_size = struct.unpack_from("<II", winbio_identity, 0)
    if id_type != 3:
        return None
    if sid_size < 12 or sid_size > 0x4C - 8:
        return None
    rev = winbio_identity[8]
    subauth_count = winbio_identity[9]
    if rev != 1 or not (1 <= subauth_count <= 15):
        return None
    if sid_size != 8 + 4 * subauth_count:
        return None
    rid_offset = 8 + 8 + 4 * (subauth_count - 1)
    return struct.unpack_from("<I", winbio_identity, rid_offset)[0]


def parse_identify_buffer(line, all_identities=None):
    """
    Parse the authoritative IdentifyFeatureSet (IOCTL 0x442004) return buffer
    printed as 'Got back 0x888 bytes: <hex>' or 'Got back 0x1890 bytes: <hex>'.
    """
    if "Got back 0x888 bytes:" not in line and "Got back 0x1890 bytes:" not in line:
        return None
    try:
        hex_part = line.split("bytes:", 1)[1].strip()
        raw_bytes = bytes.fromhex(hex_part)
    except Exception:
        return None

    if len(raw_bytes) == 0x1890:
        block = raw_bytes[0x1008:]
    elif len(raw_bytes) == 0x888:
        block = raw_bytes
    else:
        return None

    rc = struct.unpack_from("<I", block, 0x50)[0]
    subfactor = block[0x4C]
    if rc != 0:
        return {
            "matched": False,
            "rc": rc,
            "rid": None,
            "label": None,
            "subfactor": subfactor,
        }

    rid = parse_winbio_sid_rid(block[:0x4C])
    label = None
    payload_len = struct.unpack_from("<Q", block, 0x78)[0]
    if 2 <= payload_len <= 32 and 0x80 + payload_len <= len(block):
        raw_id = block[0x80 : 0x80 + payload_len]
        if raw_id.endswith(b"\x00"):
            try:
                cand = raw_id.rstrip(b"\x00").decode("utf-8", errors="strict")
                if IDENTITY_LABEL_RE.match(cand):
                    label = cand
            except UnicodeDecodeError:
                pass

    return {
        "matched": True,
        "rc": 0,
        "rid": rid,
        "label": label,
        "subfactor": subfactor,
    }


def parse_duplicate_check_buffer(line):
    """
    Parse EngineAdapterCheckForDuplicate (IOCTL 0x442014) 0x50-byte response:
      [+0x00..+0x4B] WINBIO_IDENTITY of existing template owner (if duplicate)
      [+0x4C]        WINBIO_BIOMETRIC_SUBTYPE (0xF5..0xFE -> slot 1..10)
      [+0x4D]        BOOLEAN Duplicate
    """
    if "Got back 0x50 bytes:" not in line:
        return None
    try:
        hex_part = line.split("bytes:", 1)[1].strip()
        raw_bytes = bytes.fromhex(hex_part)
    except Exception:
        return None
    if len(raw_bytes) != 0x50:
        return None

    rid = parse_winbio_sid_rid(raw_bytes[:0x4C])
    subfactor = raw_bytes[0x4C]
    dup_flag = raw_bytes[0x4D]
    slot = (subfactor - 0xF4) if (0xF5 <= subfactor <= 0xFE) else None
    is_dup = bool(dup_flag) or (rid is not None)
    return {
        "duplicate": is_dup,
        "rid": rid,
        "slot": slot,
        "subfactor": subfactor,
    }


def _default_uid_lookup(username):
    try:
        return pwd.getpwnam(username).pw_uid
    except KeyError:
        return None


def build_auth_policy(ident_map, target_user, uid_lookup=None):
    """
    Build strict authorization rules for target_user from identities.json.
    Fails closed: if target_user has no configured aliases, returns empty rules.
    """
    if uid_lookup is None:
        uid_lookup = _default_uid_lookup

    all_identities = set()
    uid_to_user = {}
    rules = []

    if not isinstance(ident_map, dict):
        return rules, all_identities, uid_to_user

    for user, aliases in ident_map.items():
        if not isinstance(user, str) or user.startswith("_"):
            continue
        all_identities.add(user)
        trunc_user = truncate_utf8_label(user, 7)
        if trunc_user != user and trunc_user:
            all_identities.add(trunc_user)
        u_uid = uid_lookup(user)
        if u_uid is not None:
            uid_to_user[u_uid] = user
        if isinstance(aliases, list):
            for alias in aliases:
                if not isinstance(alias, str) or not alias:
                    continue
                all_identities.add(alias)
                trunc_alias = truncate_utf8_label(alias, 7)
                if trunc_alias != alias and trunc_alias:
                    all_identities.add(trunc_alias)
                a_uid = uid_lookup(alias)
                if a_uid is not None and a_uid not in uid_to_user:
                    uid_to_user[a_uid] = alias

    target_aliases = ident_map.get(target_user)
    if not isinstance(target_aliases, list) or not target_aliases:
        return rules, all_identities, uid_to_user

    target_uid = uid_lookup(target_user)
    target_trunc = truncate_utf8_label(target_user, 7)
    for alias in target_aliases:
        if not isinstance(alias, str) or not alias:
            continue
        labels = {alias}
        trunc_alias = truncate_utf8_label(alias, 7)
        if trunc_alias != alias and trunc_alias:
            labels.add(trunc_alias)

        alias_uid = uid_lookup(alias)
        if alias_uid is not None:
            rules.append({"uid": alias_uid, "labels": labels, "alias": alias})
        elif target_uid is not None and alias == target_trunc:
            rules.append({"uid": target_uid, "labels": labels, "alias": alias})

    return rules, all_identities, uid_to_user


def evaluate_match(rules, matched_rid, matched_label):
    """
    Evaluate whether an on-chip match (rid, label) satisfies any authorization rule.
    Every rule requires matched_rid to strictly match the expected Linux UID.
    """
    if not rules or matched_rid is None:
        return False

    for rule in rules:
        if matched_rid != rule["uid"]:
            continue
        if matched_label is None or matched_label in rule["labels"]:
            return True

    return False


def pe_vma_to_offset(data, vma):
    """
    Resolve a .text Virtual Memory Address (VMA) in a PE32+ executable to its raw file offset.
    """
    if len(data) < 0x200 or data[:2] != b"MZ":
        raise ValueError("Invalid PE executable header (missing MZ signature).")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE executable header (missing PE signature).")
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_table_off = pe_off + 24 + opt_hdr_size
    rva = vma - _PE_IMAGE_BASE

    for i in range(num_sections):
        sh_off = sec_table_off + i * 40
        if sh_off + 40 > len(data):
            break
        name = bytes(data[sh_off : sh_off + 8]).rstrip(b"\x00")
        virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, sh_off + 8)
        span = max(virt_size, raw_size)
        if name == b".text" and virt_addr <= rva < virt_addr + span:
            file_off = raw_ptr + (rva - virt_addr)
            if file_off < len(data):
                return file_off

    raise ValueError(f"VMA 0x{vma:x} not found in PE .text section.")


def _apply_pe_vma_patches(src_path, dst_path, expected_vmas, patch_vmas, mode=0o700):
    with open(src_path, "rb") as f:
        data = bytearray(f.read())

    for vma, expected in expected_vmas.items():
        off = pe_vma_to_offset(data, vma)
        actual = bytes(data[off : off + len(expected)])
        if actual != expected:
            raise ValueError(
                f"Unexpected enroll.exe binary bytes at VMA 0x{vma:x} (offset 0x{off:x}): "
                f"expected {expected.hex()}, got {actual.hex()}. "
                "Refusing to patch an unrecognized enroll.exe binary."
            )

    for vma, patch_bytes in patch_vmas.items():
        off = pe_vma_to_offset(data, vma)
        data[off : off + len(patch_bytes)] = patch_bytes

    tmp_dst = f"{dst_path}.tmp.{os.getpid()}"
    fd = os.open(tmp_dst, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as f_out:
            f_out.write(data)
        os.chmod(tmp_dst, mode)
        os.replace(tmp_dst, dst_path)
    except Exception:
        try:
            os.unlink(tmp_dst)
        except OSError:
            pass
        raise


def patch_identify_binary(src_path, dst_path, mode=0o755):
    """
    Synthesize identify.exe from the canonical enroll.exe binary by NOP-ing out
    Sleep(3000), enroll(), and Sleep(10000) so main() runs setMode(2) -> identify().
    """
    patches = {
        0x40489E: b"\x90" * 14,
        0x4048B8: b"\x90" * 5,
        0x4048E1: b"\x90" * 14,
    }
    _apply_pe_vma_patches(src_path, dst_path, _IDENTIFY_EXPECTED_VMA, patches, mode=mode)


def patch_enroll_binary(src_path, dst_path, target_user, target_uid, finger_id=1):
    """
    Validate expected bytes in enroll.exe and write a patched copy configured for
    (target_user, target_uid, finger_id).
    """
    if not (1 <= finger_id <= 10):
        raise ValueError(f"finger_id must be between 1 and 10, got {finger_id}")
    if not isinstance(target_uid, int) or isinstance(target_uid, bool) or not (0 <= target_uid <= MAX_WINBIO_RID):
        raise ValueError(f"target_uid must be between 0 and {MAX_WINBIO_RID}, got {target_uid}")

    name_bytes = truncate_utf8_label(target_user, 7).encode("utf-8") + b"\x00"
    name_padded = name_bytes.ljust(8, b"\x00")
    patches = {
        0x401E13: struct.pack("<I", target_uid),
        0x401E3A: struct.pack("<I", 0xF4 + finger_id),
        0x401E47: struct.pack("<I", len(name_bytes)),
        0x401E4D: name_padded,
        0x4048AA: b"\x90\x90",
        0x4048BD: b"\xeb\x41",
    }
    _apply_pe_vma_patches(src_path, dst_path, _ENROLL_EXPECTED_VMA, patches, mode=0o700)


def patch_delete_binary(src_path, dst_path, target_uid, finger_id=None):
    """
    Validate expected bytes in enroll.exe and patch it to invoke deleteRecord()
    (IOCTL 0x442034) for (target_uid, finger_id or WINBIO_SUBTYPE_ANY=0xFF).
    """
    if finger_id is not None and finger_id not in (0, 0xFF) and not (1 <= finger_id <= 10):
        raise ValueError(f"finger_id must be 1..10 or None/0/0xff, got {finger_id}")
    if not isinstance(target_uid, int) or isinstance(target_uid, bool) or not (0 <= target_uid <= MAX_WINBIO_RID):
        raise ValueError(f"target_uid must be between 0 and {MAX_WINBIO_RID}, got {target_uid}")

    rel_delete = 0x402DD7 - (0x4048B8 + 5)
    subfactor = 0xFF if (finger_id is None or finger_id in (0, 0xFF)) else (0xF4 + finger_id)
    patches = {
        0x4048B8: b"\xe8" + struct.pack("<i", rel_delete),
        0x402E23: struct.pack("<I", target_uid),
        0x402E4A: struct.pack("<I", subfactor),
        0x4048AA: b"\x90\x90",
        0x4048BD: b"\xeb\x41",
    }
    _apply_pe_vma_patches(src_path, dst_path, _DELETE_EXPECTED_VMA, patches, mode=0o700)


def atomic_write_json(path, data, mode=0o644):
    """Atomically write JSON to path via a sibling temp file + os.replace."""
    tmp_path = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
            f.write("\n")
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def update_identities_file(opt_dir, target_user, finger_id):
    """Record a newly enrolled finger slot in identities.json atomically."""
    cfg_file = os.path.join(opt_dir, "identities.json")
    data = load_identities(opt_dir)

    if target_user not in data or not isinstance(data[target_user], list):
        data[target_user] = []
    if target_user not in data[target_user]:
        data[target_user].append(target_user)

    if "_metadata" not in data or not isinstance(data["_metadata"], dict):
        data["_metadata"] = {}
    if target_user not in data["_metadata"] or not isinstance(data["_metadata"][target_user], dict):
        data["_metadata"][target_user] = {"enrolled_fingers": []}
    enrolled = data["_metadata"][target_user].setdefault("enrolled_fingers", [])
    if finger_id not in enrolled:
        enrolled.append(finger_id)
        enrolled.sort()

    atomic_write_json(cfg_file, data, mode=0o644)


def _prune_shared_aliases(data, removed_user):
    """Remove an unenrolled username from any shared-account alias lists (e.g. 'root')."""
    empty_accounts = []
    for account, aliases in list(data.items()):
        if account.startswith("_") or not isinstance(aliases, list):
            continue
        if removed_user in aliases:
            data[account] = [a for a in aliases if a != removed_user]
            if not data[account] and account not in data.get("_metadata", {}):
                empty_accounts.append(account)
    for account in empty_accounts:
        data.pop(account, None)


def update_identities_after_delete(opt_dir, target_user, finger_id=None):
    """
    Update identities.json after deleting a single slot or unenrolling a user.
    If a user is completely unenrolled (or their last tracked slot is deleted),
    also prune their username from shared-account alias lists so no dangling aliases remain.
    """
    cfg_file = os.path.join(opt_dir, "identities.json")
    if not os.path.exists(cfg_file):
        return

    try:
        with open(cfg_file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return

    if not isinstance(data, dict):
        return

    meta = data.get("_metadata")
    if not isinstance(meta, dict):
        meta = {}

    if finger_id is None or finger_id in (0, 0xFF):
        meta.pop(target_user, None)
        data.pop(target_user, None)
        _prune_shared_aliases(data, target_user)
    else:
        user_meta = meta.get(target_user)
        if isinstance(user_meta, dict) and isinstance(user_meta.get("enrolled_fingers"), list):
            enrolled = user_meta["enrolled_fingers"]
            had_slots = len(enrolled) > 0
            if finger_id in enrolled:
                enrolled.remove(finger_id)
                user_meta["enrolled_fingers"] = sorted(enrolled)
            if had_slots and not enrolled:
                meta.pop(target_user, None)
                data.pop(target_user, None)
                _prune_shared_aliases(data, target_user)

    atomic_write_json(cfg_file, data, mode=0o644)
