"""缓存写者：写权接管、IDB 事件增量、队列攒批提交。

写者模型（一文件一写者，后到接管）：
- 打开 IDB 时尝试获取写权：meta.owner_pid 若为空或对应进程已退出，则
  本进程接管；否则本进程降级为只读，不监听事件。
- 接管成功后先做一次全量播种（``status=building`` → ``ready``），之后
  所有变化由 ``IDB_Hooks`` 事件增量维护。
- 普通事件入队，由后台线程每 100ms / 满 500 条批量事务提交；
  破坏性事件（函数/段删除、整库刷新请求）与保存/关闭事件同步 flush。

线程安全：
- ``_queue`` 由 ``_lock`` 保护；后台线程是唯一常规写者；
- 同步 flush 只在 IDA 主线程、并在暂停后台写入的前提下执行，
  保证不会与后台批写交叠破坏 sqlite 连接。
"""

from __future__ import annotations

import os
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from . import entities
from .connection import open_writer
from .paths import SCHEMA_VERSION, file_identity, resolve_cache_path
from .schema import ensure_schema, get_meta, set_meta

# 攒批参数：另外两个触发条件是同步事件与进程退出
FLUSH_INTERVAL_SEC = 0.1
FLUSH_BATCH_MAX = 500


def _log(msg: str) -> None:
    """统一输出到 stderr，避免污染 IDA 输出窗口之外的协议流。"""
    print(f"[MCP][cache] {msg}", file=sys.stderr)


def _pid_alive(pid: int) -> bool:
    """判断写者进程是否仍存活（跨平台）。

    Windows 用 OpenProcess 探测；POSIX 用 ``os.kill(pid, 0)``。
    所有异常都按“无法确认存活”处理为 False，允许接管。
    """
    if pid <= 0:
        return False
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
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def try_acquire_owner(db_path: str, idb_path: str, session_id: str) -> bool:
    """尝试在 meta 中登记写权；成功返回 True。

    打开一个短连接检查并写入 owner_pid / owner_session；若已有存活的
    其它写者则返回 False（本进程降级只读）。idb_path 显式传入，
    用于登记 file_identity。
    """
    conn = open_writer(db_path)
    try:
        ensure_schema(conn)
        with conn:
            owner_pid = int(get_meta(conn, "owner_pid", "0") or 0)
            owner_session = get_meta(conn, "owner_session", "")
            my_pid = os.getpid()

            # 已被其他存活进程持有 → 本会话只读
            if owner_pid and owner_pid != my_pid and _pid_alive(owner_pid):
                _log(f"缓存写权由 pid={owner_pid}({owner_session}) 持有，本会话只读")
                return False
            # 被同进程的另一个存活会话持有 → 本会话只读
            if (
                owner_pid == my_pid
                and owner_session
                and owner_session != session_id
                and _pid_alive(owner_pid)
            ):
                _log(f"缓存写权由同进程会话 {owner_session} 持有，本会话只读")
                return False

            # 接管（或续写）：登记写者身份
            set_meta(conn, "owner_pid", str(my_pid))
            set_meta(conn, "owner_session", session_id)
            set_meta(conn, "schema_version", str(SCHEMA_VERSION))
            set_meta(conn, "file_identity", file_identity(idb_path))
        return True
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 写者单例状态
# ---------------------------------------------------------------------------


@dataclass
class _WriterState:
    db_path: str
    idb_path: str
    session_id: str
    conn_sqlite: sqlite3.Connection
    queue: list[Callable[[sqlite3.Connection], None]]
    queue_lock: threading.Lock
    stop_event: threading.Event
    wake_event: threading.Event
    thread: Optional[threading.Thread] = None
    hook: Optional[object] = None
    paused: bool = False
    released: bool = False


_state: Optional[_WriterState] = None
_state_lock = threading.Lock()


# ---------------------------------------------------------------------------
# 全量播种
# ---------------------------------------------------------------------------


def _seed_in_main(fn: Callable[[], dict[str, list[tuple]]]) -> dict[str, list[tuple]]:
    """在 IDA 主线程执行全量收集；若当前已在主线程则直接调用。"""
    import idaapi

    if idaapi.is_main_thread():
        return fn()
    box: list = [None]
    err: list = [None]

    def runner():
        try:
            box[0] = fn()
        except Exception as e:  # noqa: BLE001
            err[0] = e
        return 1

    import ida_kernwin

    ida_kernwin.execute_sync(runner, ida_kernwin.MFF_WRITE)
    if err[0] is not None:
        raise err[0]
    return box[0]


def _write_seed(conn: sqlite3.Connection, tables: dict[str, list[tuple]]) -> None:
    """清空业务表并写入全量播种数据，最后置 status=ready。"""
    with conn:
        set_meta(conn, "status", "building")
        conn.execute("DELETE FROM strings")
        conn.execute("DELETE FROM string_xrefs")
        conn.execute("DELETE FROM functions")
        conn.execute("DELETE FROM function_xrefs")
        conn.execute("DELETE FROM globals")
        conn.execute("DELETE FROM imports")

        conn.executemany(
            "INSERT OR REPLACE INTO strings(addr, ea, text, length, segment) VALUES(?,?,?,?,?)",
            tables.get("strings", []),
        )
        conn.executemany(
            "INSERT OR REPLACE INTO functions(addr, ea, name, size, segment, has_type) VALUES(?,?,?,?,?,?)",
            tables.get("functions", []),
        )
        conn.executemany(
            "INSERT OR REPLACE INTO globals(addr, ea, name, size, segment) VALUES(?,?,?,?,?)",
            tables.get("globals", []),
        )
        conn.executemany(
            "INSERT OR REPLACE INTO imports(addr, ea, name, module) VALUES(?,?,?,?)",
            tables.get("imports", []),
        )

        set_meta(conn, "built_at", str(int(time.time())))
        set_meta(conn, "status", "ready")


# ---------------------------------------------------------------------------
# 后台批写线程
# ---------------------------------------------------------------------------


def _drain(state: _WriterState) -> int:
    """从队列取出全部待写操作，在一个事务中执行；返回执行条数。"""
    with state.queue_lock:
        if state.paused or not state.queue:
            return 0
        batch = state.queue
        state.queue = []

    try:
        with state.conn_sqlite:
            for op in batch:
                op(state.conn_sqlite)
    except Exception as e:  # noqa: BLE001
        _log(f"批写失败（丢弃 {len(batch)} 条）：{e}")
    return len(batch)


def _worker_loop(state: _WriterState) -> None:
    """后台线程主循环：按时间/数量阈值把队列写入 SQLite。"""
    while not state.stop_event.is_set():
        # 等待时间内被唤醒也继续下一轮（wake_event 用于阈值/同步触发）
        state.wake_event.wait(FLUSH_INTERVAL_SEC)
        state.wake_event.clear()
        if state.stop_event.is_set():
            break
        _drain(state)
    # 退出前清空队列
    _drain(state)


# ---------------------------------------------------------------------------
# 事件 -> 写操作
# ---------------------------------------------------------------------------


def _enqueue(state: _WriterState, op: Callable[[sqlite3.Connection], None], *, sync: bool = False) -> None:
    """把写操作放入队列；sync=True 时立即在调用线程执行（关键事件）。

    写权已释放（IDB 已关闭）后忽略所有事件，避免与新的接管者冲突。
    """
    if state.released:
        return
    if sync:
        _flush_sync(state, op)
        return
    with state.queue_lock:
        state.queue.append(op)
        overflow = len(state.queue) >= FLUSH_BATCH_MAX
    if overflow:
        state.wake_event.set()


def _flush_sync(state: _WriterState, op: Optional[Callable[[sqlite3.Connection], None]] = None) -> None:
    """同步 flush：暂停后台写入，先执行 op，再清空队列，最后恢复。

    在 IDA 主线程回调中调用；sqlite 连接由本函数独占，避免并发。
    """
    with state.queue_lock:
        state.paused = True
        pending = state.queue
        state.queue = []
        try:
            with state.conn_sqlite:
                if op is not None:
                    op(state.conn_sqlite)
                for queued in pending:
                    queued(state.conn_sqlite)
        except Exception as e:  # noqa: BLE001
            _log(f"同步 flush 失败：{e}")
        finally:
            state.paused = False


def _upsert_function(ea: int):
    """生成“插入/更新单个函数”的写操作；函数已不存在则删除对应行。"""
    row = entities.function_row(ea)

    def op(conn: sqlite3.Connection) -> None:
        if row is None:
            conn.execute("DELETE FROM functions WHERE ea=?", (ea,))
        else:
            conn.execute(
                "INSERT OR REPLACE INTO functions(addr, ea, name, size, segment, has_type) "
                "VALUES(?,?,?,?,?,?)",
                row,
            )

    return op


def _upsert_global(ea: int):
    """生成“插入/更新单个全局变量”的写操作；不再是全局则删除。"""
    row = entities.global_row(ea)

    def op(conn: sqlite3.Connection) -> None:
        # 先删同名地址（可能是从函数变全局或反之）
        if row is None:
            conn.execute("DELETE FROM globals WHERE ea=?", (ea,))
        else:
            conn.execute(
                "INSERT OR REPLACE INTO globals(addr, ea, name, size, segment) VALUES(?,?,?,?,?)",
                row,
            )

    return op


def _upsert_string(ea: int):
    """生成“插入/更新单条字符串”的写操作；不再是字符串则删除。"""
    row = entities.string_row(ea)

    def op(conn: sqlite3.Connection) -> None:
        if row is None:
            conn.execute("DELETE FROM strings WHERE ea=?", (ea,))
        else:
            conn.execute(
                "INSERT OR REPLACE INTO strings(addr, ea, text, length, segment) VALUES(?,?,?,?,?)",
                row,
            )

    return op


def _delete_function(ea: int):
    """生成“删除函数及其引用”的写操作（关键事件，同步执行）。"""

    def op(conn: sqlite3.Connection) -> None:
        addr = hex(ea)
        conn.execute("DELETE FROM functions WHERE ea=?", (ea,))
        conn.execute("DELETE FROM function_xrefs WHERE func_addr=?", (addr,))

    return op


def _refresh_imports():
    """生成“重建导入表”的写操作（导入只在加载/段变化时改变）。"""
    rows = entities.import_rows()

    def op(conn: sqlite3.Connection) -> None:
        conn.execute("DELETE FROM imports")
        conn.executemany(
            "INSERT OR REPLACE INTO imports(addr, ea, name, module) VALUES(?,?,?,?)",
            rows,
        )

    return op


# ---------------------------------------------------------------------------
# IDB_Hooks
# ---------------------------------------------------------------------------


def _build_hook(state: _WriterState):
    """构造 IDB_Hooks 子类实例；必须在 IDA 主线程中调用。"""
    import ida_idp

    class _CacheHook(ida_idp.IDB_Hooks):
        """把 IDB 事件翻译成缓存增量写操作。"""

        # ---- 普通事件：入队异步写 ----

        def func_added(self, pfn):
            _enqueue(state, _upsert_function(int(pfn.start_ea)))
            return 0

        def func_updated(self, pfn):
            _enqueue(state, _upsert_function(int(pfn.start_ea)))
            return 0

        def set_func_start(self, pfn, new_start):
            _enqueue(state, _upsert_function(int(pfn.start_ea)))
            return 0

        def set_func_end(self, pfn, new_end):
            _enqueue(state, _upsert_function(int(pfn.start_ea)))
            return 0

        def renamed(self, ea, new_name, local_name):
            # 改名影响函数名或全局名；两者都尝试更新，成本很低
            _enqueue(state, _upsert_function(int(ea)))
            _enqueue(state, _upsert_global(int(ea)))
            return 0

        def segm_added(self, s):
            _enqueue(state, _refresh_imports())
            return 0

        def segm_deleted(self, ea):
            _enqueue(state, _refresh_imports())
            return 0

        def byte_patched(self, ea, old_value):
            # 可能的字符串变化：按地址重扫该字符串
            _enqueue(state, _upsert_string(int(ea)))
            return 0

        def destroyed_items(self, ea1, ea2, will_disable_range):
            _enqueue(state, _upsert_string(int(ea1)))
            return 0

        # ---- 关键事件：同步 flush ----

        def func_deleted(self, ea):
            # 删除函数会级联影响引用，立即同步保证一致性
            _enqueue(state, _delete_function(int(ea)), sync=True)
            return 0

        def savebase(self):
            # 保存前同步落盘，避免缓存落后于磁盘 IDB
            _flush_sync(state)
            return 0

        def closebase(self):
            # 关闭时同步落盘并释放写权；之后钩子不再写入（写权已交给可能的接管者）
            def _release(conn: sqlite3.Connection) -> None:
                set_meta(conn, "owner_pid", "0")
                set_meta(conn, "built_at", str(int(time.time())))

            _flush_sync(state, _release)
            state.released = True
            return 0

    return _CacheHook()


# ---------------------------------------------------------------------------
# 对外接口：install / shutdown
# ---------------------------------------------------------------------------


def install(idb_path: str, session_id: str) -> None:
    """为指定 IDB 安装缓存写者。幂等：同一 IDB 重复调用直接返回。

    idb_path 为空或无法获取写权时静默返回（缓存保持只读/缺席，
    工具层会透明回落到实时实现）。
    """
    global _state

    if not idb_path:
        return
    db_path = resolve_cache_path(idb_path)
    if not db_path:
        return

    with _state_lock:
        if _state is not None and _state.idb_path == idb_path:
            return

    # 尝试接管写权；失败则本会话只读，不安装监听
    try:
        acquired = try_acquire_owner(db_path, idb_path, session_id)
    except Exception as e:  # noqa: BLE001
        _log(f"写权检查失败，跳过缓存：{e}")
        return
    if not acquired:
        return

    conn = open_writer(db_path)
    ensure_schema(conn)

    state = _WriterState(
        db_path=db_path,
        idb_path=idb_path,
        session_id=session_id,
        conn_sqlite=conn,
        queue=[],
        queue_lock=threading.Lock(),
        stop_event=threading.Event(),
        wake_event=threading.Event(),
    )

    # 首次播种：在主线程全量收集后写入
    try:
        tables = _seed_in_main(entities.collect_all)
        _write_seed(conn, tables)
        _log(f"全量播种完成 {db_path}: "
             f"strings={len(tables.get('strings', []))} "
             f"functions={len(tables.get('functions', []))} "
             f"globals={len(tables.get('globals', []))} "
             f"imports={len(tables.get('imports', []))}")
    except Exception as e:  # noqa: BLE001
        _log(f"全量播种失败：{e}")
        conn.close()
        return

    # 安装 IDB_Hooks：必须在主线程，失败不影响已播种数据
    try:
        state.hook = _seed_in_main(lambda: _build_hook(state))
        state.hook.hook()
    except Exception as e:  # noqa: BLE001
        _log(f"IDB_Hooks 注册失败（缓存将仅静态可用）：{e}")
        state.hook = None

    # 启动后台批写线程
    state.thread = threading.Thread(
        target=_worker_loop,
        args=(state,),
        name=f"mcp-cache:{os.path.basename(idb_path)}",
        daemon=True,
    )
    state.thread.start()

    with _state_lock:
        _state = state
    _log(f"缓存写者已启动：{db_path}")


def request_refresh() -> bool:
    """要求重新全量播种当前缓存（例如 IDB 发生不可追踪的大规模变化）。"""
    state = _state
    if state is None:
        return False
    try:
        tables = _seed_in_main(entities.collect_all)
    except Exception as e:  # noqa: BLE001
        _log(f"刷新失败：{e}")
        return False

    def op(conn: sqlite3.Connection) -> None:
        _write_seed(conn, tables)

    _flush_sync(state, op)
    return True


def shutdown() -> None:
    """卸载钩子、停止后台线程并释放写权。幂等。"""
    global _state

    with _state_lock:
        state = _state
        _state = None
    if state is None:
        return

    if state.hook is not None:
        try:
            state.hook.unhook()
        except Exception:
            pass

    state.stop_event.set()
    state.wake_event.set()
    if state.thread is not None:
        state.thread.join(timeout=5.0)

    try:
        with state.conn_sqlite:
            set_meta(state.conn_sqlite, "owner_pid", "0")
    except Exception:
        pass
    try:
        state.conn_sqlite.close()
    except Exception:
        pass


def is_active(idb_path: str | None) -> bool:
    """当前进程是否正持有该 IDB 的写者。"""
    return _state is not None and _state.idb_path == idb_path
