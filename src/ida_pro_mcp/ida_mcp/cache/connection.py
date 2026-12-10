"""SQLite 连接工厂：写连接（WAL）与只读连接（mode=ro + REGEXP）。

写入方只有一个（写者会话），读者可以有多个。WAL 允许单写多读，
因此查询线程不会阻塞写线程，写线程也不会阻塞查询。
"""

from __future__ import annotations

import os
import re
import sqlite3


def open_writer(db_path: str) -> sqlite3.Connection:
    """打开写连接。启用 WAL、NORMAL 同步与内存临时表。

    ``check_same_thread=False`` 是必要的：写连接由后台批写线程持有，
    但也可能在同步 flush 时被 IDA 主线程触碰；写操作本身通过队列串行化。
    """
    conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    return conn


def _regexp_impl(expr: str | None, item: str | None) -> int:
    """SQLite REGEXP 运算符实现：大小写不敏感，按 Python re 语义。"""
    if item is None or expr is None:
        return 0
    try:
        return 1 if re.search(expr, item, re.IGNORECASE) else 0
    except re.error:
        return 0


def open_reader(db_path: str) -> sqlite3.Connection:
    """以只读 URI 打开查询连接，并注册 REGEXP 函数。

    文件不存在时抛出 ``sqlite3.OperationalError``，由上层转换为
    “缓存不可用”并回落。
    """
    if not os.path.exists(db_path):
        raise sqlite3.OperationalError(f"cache database missing: {db_path}")

    uri = f"file:{db_path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.create_function("REGEXP", 2, _regexp_impl, deterministic=True)
    return conn
