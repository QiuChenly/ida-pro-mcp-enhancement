"""缓存只读查询层：输出结构与上游工具（api_core.py）完全一致。

不 import 任何 IDA 模块，可在任意线程/进程调用。所有函数在缓存
不可用（文件缺失、schema/文件身份不匹配、status != ready）时抛出
``CacheUnavailable``，调用方据此回落到上游实时实现。
"""

from __future__ import annotations

import sqlite3

from .connection import open_reader
from .paths import file_identity, resolve_cache_path
from .schema import get_meta


class CacheUnavailable(RuntimeError):
    """缓存当前不可用于查询（不存在 / 未就绪 / 已过期）。"""


_READY_STATUS = "ready"


def _open_ready(idb_path: str) -> sqlite3.Connection:
    """打开只读连接并校验缓存就绪且与 IDB 文件匹配。失败抛 CacheUnavailable。"""
    db_path = resolve_cache_path(idb_path)
    if not db_path:
        raise CacheUnavailable("no idb path")

    try:
        conn = open_reader(db_path)
    except sqlite3.Error as e:
        raise CacheUnavailable(str(e)) from e

    try:
        status = get_meta(conn, "status")
        if status != _READY_STATUS:
            raise CacheUnavailable(f"status={status!r}")

        # 文件身份不匹配：IDB 已在磁盘上变化，缓存视为过期
        cached_identity = get_meta(conn, "file_identity")
        if cached_identity and cached_identity != file_identity(idb_path):
            raise CacheUnavailable("file identity mismatch")
    except CacheUnavailable:
        conn.close()
        raise
    except sqlite3.Error as e:
        conn.close()
        raise CacheUnavailable(str(e)) from e

    return conn


def is_ready(idb_path: str | None) -> bool:
    """轻量判断当前 IDB 的缓存是否可用于查询。"""
    if not idb_path:
        return False
    try:
        conn = _open_ready(idb_path)
    except CacheUnavailable:
        return False
    conn.close()
    return True


def _count(conn: sqlite3.Connection, sql: str, params: tuple) -> int:
    """执行 COUNT(*) 查询并返回整数结果。"""
    row = conn.execute(sql, params).fetchone()
    return int(row[0]) if row else 0


# ---------------------------------------------------------------------------
# find_regex
# ---------------------------------------------------------------------------


def find_regex(
    idb_path: str,
    pattern: str,
    limit: int,
    offset: int,
) -> dict:
    """正则搜索字符串，返回与上游 find_regex 相同的 {n,matches,cursor}。"""
    conn = _open_ready(idb_path)
    try:
        matches: list[dict] = []
        more = False
        cur = conn.execute(
            "SELECT addr, ea, text FROM strings "
            "WHERE text REGEXP ? ORDER BY ea LIMIT ? OFFSET ?",
            (pattern, int(limit) + 1, int(offset)),
        )
        rows = cur.fetchall()
        # 多取一条用于判断是否还有后续页（对齐上游 cursor 语义）
        for row in rows[:limit]:
            matches.append({"addr": str(row["addr"]), "string": str(row["text"])})
        if len(rows) > limit:
            more = True
        return {
            "n": len(matches),
            "matches": matches,
            "cursor": {"next": int(offset) + int(limit)} if more else {"done": True},
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# list_funcs / func_query 共用：读取函数行
# ---------------------------------------------------------------------------


def _function_rows(conn: sqlite3.Connection) -> list[dict]:
    """读取全部函数行，字段与上游 _collect_entities('functions') 一致。"""
    cur = conn.execute(
        "SELECT addr, ea, name, size, segment, has_type FROM functions ORDER BY ea"
    )
    return [
        {
            "kind": "function",
            "addr": str(r["addr"]),
            "name": str(r["name"]),
            "size": hex(int(r["size"])),
            "size_int": int(r["size"]),
            "segment": r["segment"],
            "has_type": bool(r["has_type"]),
        }
        for r in cur.fetchall()
    ]


# ---------------------------------------------------------------------------
# list_globals / entity_query 共用：读取全局变量行
# ---------------------------------------------------------------------------


def _global_rows(conn: sqlite3.Connection) -> list[dict]:
    """读取全部全局变量行，字段与上游 _collect_entities('globals') 一致。"""
    cur = conn.execute("SELECT addr, ea, name, size, segment FROM globals ORDER BY ea")
    return [
        {
            "kind": "global",
            "addr": str(r["addr"]),
            "name": str(r["name"]),
            "size": int(r["size"] or 0),
            "segment": r["segment"],
        }
        for r in cur.fetchall()
    ]


# ---------------------------------------------------------------------------
# imports / imports_query 共用：读取导入行
# ---------------------------------------------------------------------------


def _import_rows(conn: sqlite3.Connection) -> list[dict]:
    """读取全部导入行，返回上游 Import 结构（addr/imported_name/module）。"""
    cur = conn.execute("SELECT addr, ea, name, module FROM imports ORDER BY ea")
    return [
        {
            "addr": str(r["addr"]),
            "imported_name": str(r["name"]),
            "module": str(r["module"] or "<unnamed>"),
        }
        for r in cur.fetchall()
    ]


def function_dicts(idb_path: str) -> list[dict]:
    """返回全部函数行（list_funcs 用的 dict 形式，含 size_int）。"""
    conn = _open_ready(idb_path)
    try:
        return _function_rows(conn)
    finally:
        conn.close()


def global_dicts(idb_path: str) -> list[dict]:
    """返回全部全局变量行。"""
    conn = _open_ready(idb_path)
    try:
        return _global_rows(conn)
    finally:
        conn.close()


def import_dicts(idb_path: str) -> list[dict]:
    """返回全部导入行。"""
    conn = _open_ready(idb_path)
    try:
        return _import_rows(conn)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# strings（entity_query kind=strings / names 需要）
# ---------------------------------------------------------------------------


def string_rows(idb_path: str) -> list[dict]:
    """读取全部字符串行，字段与上游 _collect_entities('strings') 一致。"""
    conn = _open_ready(idb_path)
    try:
        cur = conn.execute("SELECT addr, ea, text, length, segment FROM strings ORDER BY ea")
        return [
            {
                "kind": "string",
                "addr": str(r["addr"]),
                "text": str(r["text"]),
                "length": int(r["length"]),
                "segment": r["segment"],
            }
            for r in cur.fetchall()
        ]
    finally:
        conn.close()
