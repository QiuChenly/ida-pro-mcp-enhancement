"""缓存文件路径解析与缓存数据库独立常量。

缓存文件命名规则：``<idb_path>.mcp.sqlite``。例如
``/work/target.i64`` 对应 ``/work/target.i64.mcp.sqlite``。
这样 IDB 文件重命名时缓存会自然失联，不会误读旧数据。
"""

from __future__ import annotations

import os


# 缓存 schema 版本。不匹配时整库重建（见 schema.py ensure_schema）。
SCHEMA_VERSION = 2


def resolve_cache_path(idb_path: str | None) -> str | None:
    """根据 IDB 路径推导缓存数据库路径；idb_path 为空时返回 None。"""
    if not idb_path:
        return None
    return idb_path + ".mcp.sqlite"


def get_current_idb_path() -> str | None:
    """取当前 IDB 在磁盘上的路径（GUI/idalib 均可用）。

    优先使用 ``ida_loader.PATH_TYPE_IDB``（与上游 idb_save 保持一致），
    失败时退回 ``idc.get_idb_path()``。
    """

    # 延迟 import：paths 模块在非 IDA 环境（如文档生成）也可能被引用
    try:
        import ida_loader

        path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        if path:
            return path
    except Exception:
        pass
    try:
        import idc

        return idc.get_idb_path() or None
    except Exception:
        return None


def file_identity(idb_path: str) -> str:
    """生成 IDB 文件的身份指纹（大小 + mtime）。

    用于判断缓存是否仍然对应当前磁盘上的 IDB；IDB 被替换或大幅修改后
    指纹变化，缓存会被视为过期并重建。
    """
    try:
        st = os.stat(idb_path)
        return f"{st.st_size}:{int(st.st_mtime)}"
    except OSError:
        return ""
