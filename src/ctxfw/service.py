# manifest_hash: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19
# manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
"""
src/ctxfw/service.py — Background service manager for Windows & systemd (macOS: see launchd note)
Provides native OS daemon lifecycle integration without shell invocation (shell=False):
- Windows Service Manager (sc.exe via explicit argv)
- Linux / POSIX systemd unit file generator and systemctl controller (explicit argv)
- Cross-platform detached background process daemon with PID tracking
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
from typing import Dict, List, Optional
import urllib.request

from ctxfw.storage.cache import get_canonical_cache_path

DEFAULT_SERVICE_PORT: int = 8765
MAX_EXE_PATH_LEN: int = 1024
MIN_DAEMON_PID: int = 1
MAX_DAEMON_PID: int = 4_194_304
_FORBIDDEN_EXE_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\"'`&|;$<>^%!(){}*?\[\]~]")


def validate_exe_path(exe_path: str) -> str:
    """Strictly validate an executable path before constructing OS service commands or unit files.

    Rejects NUL bytes, line breaks, control characters, quotes, and shell metacharacters.
    """
    if not isinstance(exe_path, str):
        raise ValueError("exe_path must be a string")
    stripped = exe_path.strip()
    if not stripped or len(stripped) > MAX_EXE_PATH_LEN:
        raise ValueError(f"exe_path length must be between 1 and {MAX_EXE_PATH_LEN} characters")
    if _FORBIDDEN_EXE_CHARS_RE.search(stripped):
        raise ValueError(
            "exe_path contains forbidden characters (NUL, control/newline, quotes, or shell metacharacters)"
        )
    return stripped


def _validate_pid(pid: int) -> int:
    """Validate process ID integer bounds [1, 4194304]."""
    if isinstance(pid, bool) or not isinstance(pid, int) or not (MIN_DAEMON_PID <= pid <= MAX_DAEMON_PID):
        raise ValueError(f"pid must be an integer in [{MIN_DAEMON_PID}, {MAX_DAEMON_PID}]")
    return pid


def get_pid_file_path() -> Path:
    """Returns the persistent PID file path for the detached background service."""
    return get_canonical_cache_path().parent / "ctxfw_service.pid"


def get_executable_command() -> str:
    """Returns the validated invocation command string for ctxfw (binary or python entrypoint)."""
    if getattr(sys, "frozen", False):
        return validate_exe_path(str(Path(sys.executable).resolve()))
    validated_py = validate_exe_path(sys.executable)
    return f"{validated_py} -m ctxfw.cli"


def _validate_port(port: int) -> int:
    """Validate TCP port bounds [1, 65535]."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("port must be an integer in [1, 65535]")
    return port


def _resolve_bin_command(exe_path: Optional[str], port: int = DEFAULT_SERVICE_PORT) -> str:
    """Resolve and validate service executable command string for Windows/systemd."""
    suffix = "" if _validate_port(port) == DEFAULT_SERVICE_PORT else f" --port {port}"
    if exe_path is not None:
        return f"{validate_exe_path(exe_path)} proxy{suffix}"
    return f"{get_executable_command()} proxy{suffix}"


# =========================================================================
# Windows Service Manager (sc.exe)
# =========================================================================

class WindowsServiceManager:
    SERVICE_NAME = "ctxfw"
    DISPLAY_NAME = "Context Firewall Gateway"

    @classmethod
    def generate_install_argv(cls, exe_path: Optional[str] = None, port: int = DEFAULT_SERVICE_PORT) -> List[str]:
        bin_cmd = _resolve_bin_command(exe_path, port)
        return [
            "sc.exe",
            "create",
            cls.SERVICE_NAME,
            "binPath=",
            bin_cmd,
            "start=",
            "auto",
            "DisplayName=",
            cls.DISPLAY_NAME,
        ]

    @classmethod
    def generate_install_command(cls, exe_path: Optional[str] = None, port: int = DEFAULT_SERVICE_PORT) -> str:
        bin_cmd = _resolve_bin_command(exe_path, port)
        return f'sc.exe create {cls.SERVICE_NAME} binPath= "{bin_cmd}" start= auto DisplayName= "{cls.DISPLAY_NAME}"'

    @classmethod
    def install(cls, exe_path: Optional[str] = None, port: int = DEFAULT_SERVICE_PORT) -> bool:
        argv = cls.generate_install_argv(exe_path, port)
        p = subprocess.run(argv, shell=False, capture_output=True, text=True)
        return p.returncode == 0

    @classmethod
    def start(cls) -> bool:
        p = subprocess.run(["sc.exe", "start", cls.SERVICE_NAME], shell=False, capture_output=True, text=True)
        return p.returncode == 0

    @classmethod
    def stop(cls) -> bool:
        p = subprocess.run(["sc.exe", "stop", cls.SERVICE_NAME], shell=False, capture_output=True, text=True)
        return p.returncode == 0

    @classmethod
    def query(cls) -> Dict[str, str]:
        p = subprocess.run(["sc.exe", "query", cls.SERVICE_NAME], shell=False, capture_output=True, text=True)
        output = p.stdout
        status = "STOPPED"
        if "RUNNING" in output:
            status = "RUNNING"
        elif "PAUSED" in output:
            status = "PAUSED"
        elif "PENDING" in output:
            status = "PENDING"
        elif "1060" in output:
            status = "NOT_INSTALLED"
        return {"service": cls.SERVICE_NAME, "status": status, "raw": output}

    @classmethod
    def uninstall(cls) -> bool:
        p = subprocess.run(["sc.exe", "delete", cls.SERVICE_NAME], shell=False, capture_output=True, text=True)
        return p.returncode == 0


# =========================================================================
# Linux / POSIX systemd Daemon
# =========================================================================

class SystemdServiceManager:
    SERVICE_NAME = "ctxfw.service"

    @classmethod
    def _systemctl_argv(cls, *args: str, user_mode: bool = False) -> List[str]:
        if user_mode:
            return ["systemctl", "--user", *args]
        return ["systemctl", *args]

    @classmethod
    def generate_unit_content(
        cls,
        exe_path: Optional[str] = None,
        user_mode: bool = False,
        port: int = DEFAULT_SERVICE_PORT,
    ) -> str:
        exec_start = _resolve_bin_command(exe_path, port)
        user_line = "" if user_mode else "User=ctxfw\nGroup=ctxfw\n"
        return f"""[Unit]
Description=Context Firewall Reverse Proxy Gateway (local)
After=network.target

[Service]
Type=simple
ExecStart={exec_start}
Restart=always
RestartSec=3
MemoryMax=45M
{user_line}Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
"""

    @classmethod
    def get_unit_path(cls, user_mode: bool = False) -> Path:
        if user_mode:
            return Path.home() / ".config" / "systemd" / "user" / cls.SERVICE_NAME
        return Path("/etc/systemd/system") / cls.SERVICE_NAME

    @classmethod
    def install(
        cls,
        exe_path: Optional[str] = None,
        user_mode: bool = False,
        port: int = DEFAULT_SERVICE_PORT,
    ) -> bool:
        unit_content = cls.generate_unit_content(exe_path, user_mode, port)
        unit_path = cls.get_unit_path(user_mode)
        try:
            unit_path.parent.mkdir(parents=True, exist_ok=True)
            unit_path.write_text(unit_content, encoding="utf-8")
            subprocess.run(
                cls._systemctl_argv("daemon-reload", user_mode=user_mode),
                shell=False,
                check=False,
            )
            subprocess.run(
                cls._systemctl_argv("enable", cls.SERVICE_NAME, user_mode=user_mode),
                shell=False,
                check=False,
            )
            return True
        except Exception:
            return False

    @classmethod
    def uninstall(cls, user_mode: bool = False) -> bool:
        """Stop, disable, and remove the systemd unit file."""
        try:
            for action in ("stop", "disable"):
                subprocess.run(
                    cls._systemctl_argv(action, cls.SERVICE_NAME, user_mode=user_mode),
                    shell=False,
                    check=False,
                )
            cls.get_unit_path(user_mode).unlink(missing_ok=True)
            subprocess.run(cls._systemctl_argv("daemon-reload", user_mode=user_mode), shell=False, check=False)
            return True
        except Exception:
            return False

    @classmethod
    def start(cls, user_mode: bool = False) -> bool:
        p = subprocess.run(
            cls._systemctl_argv("start", cls.SERVICE_NAME, user_mode=user_mode),
            shell=False,
            check=False,
        )
        return p.returncode == 0

    @classmethod
    def stop(cls, user_mode: bool = False) -> bool:
        p = subprocess.run(
            cls._systemctl_argv("stop", cls.SERVICE_NAME, user_mode=user_mode),
            shell=False,
            check=False,
        )
        return p.returncode == 0

    @classmethod
    def status(cls, user_mode: bool = False) -> Dict[str, str]:
        p = subprocess.run(
            cls._systemctl_argv("status", cls.SERVICE_NAME, user_mode=user_mode),
            shell=False,
            capture_output=True,
            text=True,
        )
        return {
            "service": cls.SERVICE_NAME,
            "status": "RUNNING" if p.returncode == 0 else "INACTIVE",
            "raw": p.stdout or p.stderr,
        }


# =========================================================================
# Cross-Platform Detached Background Daemon
# =========================================================================

class DetachedDaemonManager:

    @classmethod
    def start_detached(cls, port: int = DEFAULT_SERVICE_PORT, host: str = "127.0.0.1") -> int:
        """Starts ctxfw proxy in a detached background process and saves PID."""
        pid_file = get_pid_file_path()
        if pid_file.is_file():
            try:
                old_pid = _validate_pid(int(pid_file.read_text(encoding="utf-8").strip()))
                # Check if still running without shell invocation
                if platform.system() == "Windows":
                    p = subprocess.run(
                        ["tasklist", "/FI", f"PID eq {old_pid}"],
                        shell=False,
                        capture_output=True,
                        text=True,
                    )
                    if str(old_pid) in p.stdout:
                        return old_pid
                else:
                    os.kill(old_pid, 0)
                    return old_pid
            except Exception:
                pass

        validated_exe = validate_exe_path(sys.executable)
        cmd = [validated_exe, "-m", "ctxfw.proxy", "--port", str(port), "--host", host]
        if getattr(sys, "frozen", False):
            cmd = [validated_exe, "proxy", "--port", str(port), "--host", host]

        flags = 0
        if platform.system() == "Windows":
            flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags if platform.system() == "Windows" else 0,
            start_new_session=True if platform.system() != "Windows" else False,
        )

        pid_file.write_text(str(proc.pid), encoding="utf-8")
        return proc.pid

    @classmethod
    def stop_detached(cls) -> bool:
        """Stops the detached background process without shell invocation."""
        pid_file = get_pid_file_path()
        if not pid_file.is_file():
            return False

        try:
            pid = _validate_pid(int(pid_file.read_text(encoding="utf-8").strip()))
            if platform.system() == "Windows":
                subprocess.run(
                    ["taskkill", "/F", "/PID", str(pid)],
                    shell=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                os.kill(pid, signal.SIGTERM)
            pid_file.unlink(missing_ok=True)
            return True
        except Exception:
            pid_file.unlink(missing_ok=True)
            return False

    @classmethod
    def check_health(cls, port: int = DEFAULT_SERVICE_PORT) -> bool:
        """Checks if the proxy service is actively listening on health endpoint (stdlib only)."""
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{int(port)}/health", timeout=1.0) as resp:
                return getattr(resp, "status", 200) == 200
        except Exception:
            return False


def handle_service_command(args: list[str]) -> int:
    """Dispatches `ctxfw service` subcommands."""
    parser = argparse.ArgumentParser(
        prog="ctxfw service",
        description="ctxfw service: background service lifecycle manager (Windows sc.exe & Linux systemd)",
    )
    parser.add_argument(
        "action",
        choices=["install", "uninstall", "start", "stop", "status", "generate"],
        help="Service lifecycle action",
    )
    parser.add_argument("--user", action="store_true", help="Use systemd user service on Linux")
    parser.add_argument("--port", type=int, default=DEFAULT_SERVICE_PORT, help=f"Proxy port (default: {DEFAULT_SERVICE_PORT})")
    opts = parser.parse_args(args)

    system = platform.system()

    if opts.action == "generate":
        if system == "Windows":
            print("[*] Windows Service Command (Run as Administrator):")
            print(f"    {WindowsServiceManager.generate_install_command(port=opts.port)}")
        else:
            print("[*] systemd Unit File Content:")
            print(SystemdServiceManager.generate_unit_content(user_mode=opts.user, port=opts.port))
        return 0

    if system == "Darwin":
        sys.stderr.write(
            "[ERROR] macOS uses launchd, not systemd or sc.exe, so 'ctxfw service' is not supported here.\n"
            f"        Run the proxy in a terminal instead: ctxfw proxy --port {opts.port}\n"
            "        To start it at login, create a launchd agent in ~/Library/LaunchAgents that runs that command.\n"
        )
        return 1

    if system == "Windows":
        if opts.action == "install":
            ok = WindowsServiceManager.install(port=opts.port)
            print(f"[*] Windows Service install: {'OK' if ok else 'FAILED (Administrator privileges required)'}")
            return 0 if ok else 1
        elif opts.action == "start":
            ok = WindowsServiceManager.start()
            print(f"[*] Windows Service start: {'OK' if ok else 'FAILED'}")
            return 0 if ok else 1
        elif opts.action == "stop":
            ok = WindowsServiceManager.stop()
            print(f"[*] Windows Service stop: {'OK' if ok else 'FAILED'}")
            return 0 if ok else 1
        elif opts.action == "status":
            info = WindowsServiceManager.query()
            print(f"[*] Service: {info['service']} | Status: {info['status']}")
            return 0
        elif opts.action == "uninstall":
            ok = WindowsServiceManager.uninstall()
            print(f"[*] Windows Service uninstall: {'OK' if ok else 'FAILED'}")
            return 0 if ok else 1
    else:
        # Linux / POSIX systemd
        if opts.action == "install":
            ok = SystemdServiceManager.install(user_mode=opts.user, port=opts.port)
            print(f"[*] systemd install: {'OK' if ok else 'FAILED'}")
            return 0 if ok else 1
        elif opts.action == "start":
            ok = SystemdServiceManager.start(user_mode=opts.user)
            print(f"[*] systemd start: {'OK' if ok else 'FAILED'}")
            return 0 if ok else 1
        elif opts.action == "stop":
            ok = SystemdServiceManager.stop(user_mode=opts.user)
            print(f"[*] systemd stop: {'OK' if ok else 'FAILED'}")
            return 0 if ok else 1
        elif opts.action == "status":
            info = SystemdServiceManager.status(user_mode=opts.user)
            print(f"[*] Service: {info['service']} | Status: {info['status']}")
            return 0
        elif opts.action == "uninstall":
            ok = SystemdServiceManager.uninstall(user_mode=opts.user)
            print(f"[*] systemd uninstall: {'OK' if ok else 'FAILED'}")
            return 0 if ok else 1

    return 0
