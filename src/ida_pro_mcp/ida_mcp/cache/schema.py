"""缓存 SQLite schema 定义、建表与版本迁移。

表设计目标：只存查询加速所需的最小字段；主键统一用 16 进制字符串地址
（与工具返回格式一致），另存整数 ``ea`` 用于排序与范围查询。
"""

from __future__ import annotations

import sqlite3

from .paths import SCHEMA_VERSION


# 建表语句与索引。全部 IF NOT EXISTS，重复执行幂等。
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS strings (
    addr    TEXT PRIMARY KEY,
    ea      INTEGER NOT NULL,
    text    TEXT NOT NULL,
    length  INTEGER NOT NULL,
    segment TEXT
);
CREATE INDEX IF NOT EXISTS idx_strings_ea ON strings(ea);
CREATE INDEX IF NOT EXISTS idx_strings_segment ON strings(segment);

CREATE TABLE IF NOT EXISTS string_xrefs (
    str_addr  TEXT NOT NULL,
    xref_addr TEXT NOT NULL,
    xref_ea   INTEGER NOT NULL,
    type      TEXT NOT NULL,
    PRIMARY KEY (str_addr, xref_addr)
);

CREATE TABLE IF NOT EXISTS functions (
    addr     TEXT PRIMARY KEY,
    ea       INTEGER NOT NULL,
    name     TEXT NOT NULL,
    size     INTEGER NOT NULL,
    segment  TEXT,
    has_type INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_functions_ea ON functions(ea);
CREATE INDEX IF NOT EXISTS idx_functions_segment ON functions(segment);

CREATE TABLE IF NOT EXISTS function_xrefs (
    func_addr TEXT NOT NULL,
    xref_addr TEXT NOT NULL,
    xref_ea   INTEGER NOT NULL,
    direction TEXT NOT NULL,
    type      TEXT NOT NULL,
    PRIMARY KEY (func_addr, xref_addr, direction)
);

CREATE TABLE IF NOT EXISTS globals (
    addr    TEXT PRIMARY KEY,
    ea      INTEGER NOT NULL,
    name    TEXT NOT NULL,
    size    INTEGER,
    segment TEXT
);
CREATE INDEX IF NOT EXISTS idx_globals_ea ON globals(ea);
CREATE INDEX IF NOT EXISTS idx_globals_segment ON globals(segment);

CREATE TABLE IF NOT EXISTS imports (
    addr   TEXT PRIMARY KEY,
    ea     INTEGER NOT NULL,
    name   TEXT NOT NULL,
    module TEXT
);
CREATE INDEX IF NOT EXISTS idx_imports_ea ON imports(ea);
CREATE INDEX IF NOT EXISTS idx_imports_module ON imports(module);
"""


def ensure_schema(conn: sqlite3.Connection) -> None:
    """建表并按需迁移；版本不匹配时清空业务表强制重建。

    只在写连接上调用（建表 + 可能删除）。版本检查失败时抛
    ``schema_version`` 判断，由调用方决定是否触发全量重建。
    """
    conn.executescript(SCHEMA_SQL)

    cur = conn.execute("SELECT value FROM meta WHERE key='schema_version'")
    row = cur.fetchone()
    current = str(row[0]) if row else ""

    # 版本一致：直接返回
    if current == str(SCHEMA_VERSION):
        return

    # 版本不一致（含首次创建）：清空所有业务表，写入新版本号
    conn.execute("DELETE FROM strings")
    conn.execute("DELETE FROM string_xrefs")
    conn.execute("DELETE FROM functions")
    conn.execute("DELETE FROM function_xrefs")
    conn.execute("DELETE FROM globals")
    conn.execute("DELETE FROM imports")
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)",
        (str(SCHEMA_VERSION),),
    )
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES('status', 'building')"
    )


def get_meta(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    """读取 meta 表中的一个键值。"""
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return str(row[0]) if row else default


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    """写入 meta 表中的一个键值（存在则覆盖）。"""
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
        (key, str(value)),
    )
