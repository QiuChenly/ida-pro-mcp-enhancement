"""IDB 静态索引缓存（事件驱动增量）。

缓存把 IDB 里的静态信息（字符串、函数、全局变量、导入）镜像到与 IDB
同目录同名的 ``xxx.idb.mcp.sqlite`` 中，供查询类工具（find_regex /
list_funcs / list_globals / entity_query / imports / imports_query）
在 SQLite 上加速执行，从而：

- 大样本上无需每次遍历 ``idautils``；
- 查询不占用 IDA 主线程；
- 同一 IDB 第二次打开时经 WAL 直接复用已有数据。

设计约束：
- 缓存只是**加速层**：未就绪时调用方必须透明回落到上游实时实现；
- 缓存文件与 IDB 一一对应，后到会话接管写权（详见 ``writer.py``）；
- 缓存内容随 IDB_Hooks 事件实时增量更新，不等待自动分析结束。
"""

from . import paths, reader, writer
from .paths import resolve_cache_path
from .reader import CacheUnavailable

__all__ = ["resolve_cache_path", "CacheUnavailable", "paths", "reader", "writer"]
