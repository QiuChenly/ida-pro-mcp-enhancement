"""Instance discovery for IDA Pro MCP.

IDA plugin instances register themselves by writing JSON files to
{ida_user_dir}/mcp/instances/. The MCP server discovers running
instances by reading these files and validating PID liveness.
"""

import datetime
import glob
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from typing import TypedDict


class LaunchInstanceResult(TypedDict, total=False):
    success: bool
    host: str
    port: int
    binary: str
    pid: int
    message: str
    error: str


class InstanceInfo(TypedDict, total=False):
    host: str
    port: int
    pid: int
    binary: str
    idb_path: str
    started_at: str
    backend: str  # "gui" or "worker"


def _get_ida_user_dir() -> str:
    if sys.platform == "win32":
        return os.path.join(os.environ["APPDATA"], "Hex-Rays", "IDA Pro")
    return os.path.join(os.path.expanduser("~"), ".idapro")


def get_instances_dir() -> str:
    return os.path.join(_get_ida_user_dir(), "mcp", "instances")


def _instance_file_path(port: int) -> str:
    return os.path.join(get_instances_dir(), f"instance_{port}.json")


def register_instance(
    host: str, port: int, pid: int, binary: str, idb_path: str, backend: str = "gui"
) -> str:
    """Write an instance registration file. Returns the file path."""
    info: InstanceInfo = {
        "host": host,
        "port": port,
        "pid": pid,
        "binary": binary,
        "idb_path": idb_path,
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "backend": backend,
    }
    instances_dir = get_instances_dir()
    os.makedirs(instances_dir, exist_ok=True)
    file_path = _instance_file_path(port)
    # Atomic write
    fd, tmp_path = tempfile.mkstemp(dir=instances_dir, prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(info, f, indent=2)
        os.replace(tmp_path, file_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return file_path


def unregister_instance(port: int) -> bool:
    """Remove an instance registration file. Returns True if removed."""
    file_path = _instance_file_path(port)
    try:
        os.unlink(file_path)
        return True
    except OSError:
        return False


def is_pid_alive(pid: int) -> bool:
    """Check if a process is still running."""
    if sys.platform == "win32":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, pid
        )
        if handle:
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        return False
    else:
        try:
            os.kill(pid, 0)
            return True
        except PermissionError:
            return True  # Process exists, we lack permission
        except ProcessLookupError:
            return False
        except OSError:
            return False


def probe_instance(host: str, port: int, timeout: float = 2.0) -> bool:
    """Check if an instance is reachable via TCP."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def _connectable_host(host: str) -> str:
    """Map a recorded bind address to an address we can connect to.

    A registration stores the address the instance bound to, and a wildcard
    bind is not connectable: Winsock rejects connect("0.0.0.0") / connect("::")
    with WSAEADDRNOTAVAIL (10049) where BSD sockets route them to loopback, so
    a live instance read its own registration as unreachable.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host  # a name ("localhost") or an explicit interface address
    if address.is_unspecified:
        return "127.0.0.1" if address.version == 4 else "::1"
    return host


def discover_instances() -> list[InstanceInfo]:
    """Scan for registered instances, cleaning up stale entries."""
    instances_dir = get_instances_dir()
    if not os.path.isdir(instances_dir):
        return []

    result: list[InstanceInfo] = []
    pattern = os.path.join(instances_dir, "instance_*.json")
    for file_path in glob.glob(pattern):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                info: InstanceInfo = json.load(f)
        except (json.JSONDecodeError, OSError):
            try:
                os.unlink(file_path)
            except OSError:
                pass
            continue

        if not all(k in info for k in ("host", "port", "pid")):
            try:
                os.unlink(file_path)
            except OSError:
                pass
            continue

        # Consumers (the probe below and the supervisor sessions adopted from
        # this result) connect to this host, so record a connectable one.
        info["host"] = _connectable_host(info["host"])

        if not is_pid_alive(info["pid"]):
            try:
                os.unlink(file_path)
            except OSError:
                pass
            continue

        # Secondary check: verify the instance is actually listening.
        # Catches PID reuse (Windows can recycle PIDs quickly) and
        # cases where the process is alive but the server crashed.
        if not probe_instance(info["host"], info["port"], timeout=1.0):
            try:
                os.unlink(file_path)
            except OSError:
                pass
            continue

        result.append(info)

    result.sort(key=lambda x: x.get("started_at", ""))
    return result


def _find_existing_idb(file_path: str) -> str | None:
    """Return the path of an existing IDB next to `file_path`, if any."""
    base = os.path.splitext(file_path)[0]
    for ext in (".i64", ".idb"):
        idb_path = base + ext
        if os.path.isfile(idb_path):
            return idb_path
    return None


def _get_ida_executable() -> str:
    """Return the path of the IDA executable to launch new instances with.

    Order of preference:
    1. ``IDA_MCP_IDA_EXE`` env override (explicit operator choice);
    2. the path saved by the installer into ``{ida_user_dir}/mcp/install.json``
       (see ``load_install_state``) — the server process is not IDA, so it
       must not inspect the install dirs on every launch.

    Returns an empty string when nothing is known (callers report "not found");
    never falls back to ``sys.executable``, which would pretend that a venv
    Python is IDA.
    """
    override = os.environ.get("IDA_MCP_IDA_EXE", "").strip()
    if override and os.path.isfile(override):
        return override

    saved = load_install_state().get("ida_exe", "")
    if saved and os.path.isfile(saved):
        return saved

    return ""


# install.json 的键：安装时探测到的 IDA GUI 可执行文件路径
_KEY_IDA_EXE = "ida_exe"


def _install_state_path() -> str:
    """Return the path of the installer-written state file."""
    return os.path.join(_get_ida_user_dir(), "mcp", "install.json")


def load_install_state() -> dict:
    """Load the installer state (e.g. the detected IDA executable path)."""
    try:
        with open(_install_state_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_install_state(updates: dict) -> str:
    """Merge ``updates`` into the installer state file and write it atomically."""
    path = _install_state_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    state = load_install_state()
    state.update(updates)
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return path


def find_installed_ida_exe() -> str | None:
    """Scan the platform IDA installation dir for a launchable IDA binary.

    Called once by the installer; the result is persisted so the stdio MCP
    server never has to scan at launch time. Picks the numerically highest
    version found in the folder name (9.10 > 9.9) and verifies the binary
    exists so a stray folder cannot be returned.
    """
    names = ["ida64", "ida", "ida64.exe", "ida.exe"]
    if sys.platform == "darwin":
        roots = ["/Applications"]
        suffixes = (".app",)
    elif sys.platform == "win32":
        roots = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        suffixes = ("",)
    else:
        roots = [os.path.expanduser("~"), "/opt"]
        suffixes = ("",)

    candidates: list[tuple[tuple[int, ...], str]] = []
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        try:
            entries = os.listdir(root)
        except OSError:
            continue
        for entry in entries:
            if not entry.startswith("IDA"):
                continue
            if not entry.endswith(suffixes):
                continue
            base = os.path.join(root, entry)
            search = [base]
            if sys.platform == "darwin":
                search.insert(0, os.path.join(base, "Contents", "MacOS"))
            for search_dir in search:
                for name in names:
                    exe = os.path.join(search_dir, name)
                    if os.path.isfile(exe) and os.access(exe, os.X_OK):
                        candidates.append((_version_tuple(entry), exe))
    if not candidates:
        return None
    # 按数值版本比较，避免 "9.9" > "9.10" 的字典序错误
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _version_tuple(name: str) -> tuple[int, ...]:
    """从目录名中提取版本号（如 "IDA Pro 9.5.app" → (9, 5)）用于数值排序。"""
    return tuple(int(part) for part in re.findall(r"\d+", name))


def save_detected_ida_exe() -> str | None:
    """扫描并保存安装时探测到的 IDA 可执行文件路径。

    供安装流程调用；返回写入的路径（未找到则为 None，且不改动已有状态）。
    """
    ida_exe = find_installed_ida_exe()
    if not ida_exe:
        return None
    save_install_state({_KEY_IDA_EXE: ida_exe})
    return ida_exe


def launch_gui_instance(
    file_path: str,
    *,
    autonomous: bool = False,
    new_database: bool = False,
    timeout: int = 30,
) -> LaunchInstanceResult:
    """Launch a new IDA GUI process for `file_path` and wait for it to register."""
    if not os.path.isfile(file_path):
        return {"success": False, "error": f"File not found: {file_path}"}

    ida_exe = _get_ida_executable()
    if not os.path.isfile(ida_exe):
        return {
            "success": False,
            "error": "未找到 IDA 可执行文件。请重新运行 `ida-pro-mcp --install` "
            "以自动探测，或设置环境变量 IDA_MCP_IDA_EXE。",
        }

    target = file_path
    if not new_database:
        existing_idb = _find_existing_idb(file_path)
        if existing_idb:
            target = existing_idb

    args = [ida_exe]
    if autonomous:
        args.append("-A")
    # -c：忽略已有 IDB、重新分析，且不在“Other”加载方式下弹“Load a new file”选框；
    # 没有 .i64（只有上次残留的 .id0/.nam）时应重建完整数据库
    if new_database or not _find_existing_idb(target):
        args.append("-c")
    args.append(target)

    existing_instances = discover_instances()
    before = {(i["host"], i["port"]) for i in existing_instances}
    before_pids = {i.get("pid") for i in existing_instances}

    # The parent (often a uv/venv python) exports PYTHONHOME/PYTHONPATH etc.
    # point at a different interpreter. IDA's bundled python then fails to
    # import `encodings` and dies on startup, so strip those vars for the child.
    child_env = dict(os.environ)
    for var in (
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONSAFEPATH",
        "PYTHONPLATLIBDIR",
        "PYTHONPYCACHEPREFIX",
        "PYTHONNOUSERSITE",
        "PYTHONUSERBASE",
        "VIRTUAL_ENV",
        # uv run 会把这些指向当前 venv，泄漏给 IDA 会让其内嵌 Python 预加载
        # 错误版本的 site/pydantic 等模块，启动后卡在加载阶段
        "VIRTUAL_ENV_PROMPT",
        "UV_PROJECT_ENVIRONMENT",
        "UV_RUN_RECURSION_DEPTH",
        "__PYVENV_LAUNCHER__",
    ):
        child_env.pop(var, None)

    try:
        subprocess.Popen(
            args,
            env=child_env,
            creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            if sys.platform == "win32" else 0,
        )
    except Exception as e:
        return {"success": False, "error": f"Failed to launch IDA: {e}"}

    if timeout == 0:
        return {"success": True, "message": "IDA launched, not waiting for registration"}

    deadline = time.monotonic() + timeout
    new_instance = None
    while time.monotonic() < deadline:
        time.sleep(1)
        for inst in discover_instances():
            key = (inst["host"], inst["port"])
            if key not in before and inst.get("pid") not in before_pids:
                new_instance = inst
                break
        if new_instance:
            break

    if not new_instance:
        return {
            "success": False,
            "error": f"IDA 已拉起但 {timeout}s 内未注册（可能因许可证未接受直接退出；"
            "请先手动打开一次 IDA 接受许可，或检查 IDA 控制台报错）。",
        }

    return {
        "success": True,
        "host": new_instance["host"],
        "port": new_instance["port"],
        "binary": new_instance.get("binary", ""),
        "pid": int(new_instance["pid"]) if new_instance.get("pid") is not None else 0,
    }
