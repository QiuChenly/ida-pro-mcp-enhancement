"""在 IDA 主线程收集单个/全部实体，产出与 schema.py 表列一一对应的元组。

本模块只在 IDA 主线程调用（事件回调或 @idasync 内）。所有函数返回
dict[str, tuple] 或单个 tuple，写者（writer.py）直接 executemany。

设计要点：
- **单实体收集**（func/global/import/string）供 IDB_Hooks 事件增量使用；
- **全量收集**（snapshot/seed）供接管时的首次播种使用；
- 字段范围刻意与 api_core 的实时实现对齐（函数 size 用整数、字符串用
  ``str(s)`` 文本），保证缓存查询与实时查询结果一致。
"""

from __future__ import annotations


def _segment_name(ea: int) -> str | None:
    """取地址所在段名；无段时返回 None（对齐 _segment_name_for_ea）。

    用非弃用接口 ``ida_segment.get_segment_name(ea)``：无段时返回 None。
    """
    import ida_segment

    try:
        return ida_segment.get_segment_name(ea)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 单实体收集（事件增量）
# ---------------------------------------------------------------------------


def function_row(ea: int) -> tuple | None:
    """收集单个函数的行元组 (addr, ea, name, size, segment, has_type)。"""
    import ida_funcs
    import ida_nalt
    import ida_typeinf
    import idaapi

    fn = idaapi.get_func(ea)
    if not fn:
        return None
    name = ida_funcs.get_func_name(fn.start_ea) or "<unnamed>"
    size = int(fn.end_ea - fn.start_ea)
    # has_type 与上游 func_query 判定一致
    try:
        has_type = 1 if ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), fn.start_ea) else 0
    except Exception:
        has_type = 0
    return (
        hex(fn.start_ea),
        int(fn.start_ea),
        name,
        size,
        _segment_name(fn.start_ea),
        has_type,
    )


def global_row(ea: int) -> tuple | None:
    """收集单个命名项作为全局变量；若是函数或无名则返回 None。"""
    import idaapi
    import idc

    if idaapi.get_func(ea):
        return None
    name = idaapi.get_name(ea)
    if not name:
        return None
    try:
        size = int(idc.get_item_size(ea) or 0)
    except Exception:
        size = 0
    return (hex(ea), int(ea), name, size, _segment_name(ea))


def import_rows() -> list[tuple]:
    """收集全部导入行 (addr, ea, name, module)。"""
    import ida_nalt

    out: list[tuple] = []

    def _collect_module(module_index: int, module_name: str) -> None:
        # 单模块的导入符号收集：无名符号用序号 #N 表示
        def _cb(ea, symbol_name, ordinal):
            if not symbol_name:
                symbol_name = f"#{ordinal}"
            out.append((hex(ea), int(ea), symbol_name, module_name))
            return True

        ida_nalt.enum_import_names(module_index, _cb)

    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        module = ida_nalt.get_import_module_name(i) or "<unnamed>"
        _collect_module(i, module)
    return out


def string_row(ea: int) -> tuple | None:
    """收集单个字符串行 (addr, ea, text, length, segment)；非字符串返回 None。"""
    import ida_bytes
    import ida_nalt

    flags = ida_bytes.get_flags(ea)
    if not ida_bytes.is_strlit(flags):
        return None
    try:
        # 读取字符串文本（与 idautils.Strings 语义一致：按 IDA 识别的类型解码）
        text = ida_bytes.get_strlit_contents(
            ea, -1, ida_nalt.get_str_type(ea)
        )
        if text is None:
            return None
        s = text.decode("utf-8", errors="replace")
    except Exception:
        return None
    return (hex(ea), int(ea), s, len(s), _segment_name(ea))


# ---------------------------------------------------------------------------
# 全量收集（接管播种）
# ---------------------------------------------------------------------------


def collect_all() -> dict[str, list[tuple]]:
    """全量收集五类实体，返回 {表名: [行元组...]}。

    在 IDA 主线程调用。大型 IDB 上耗时与数据量成正比，但仍远快于一次
    完整的 auto-analysis；后续所有变化都由事件增量维护。
    """
    import ida_funcs
    import ida_nalt
    import ida_typeinf
    import idaapi
    import idautils
    import idc

    tables: dict[str, list[tuple]] = {
        "strings": [],
        "functions": [],
        "globals": [],
        "imports": [],
    }

    # 函数
    for fea in idautils.Functions():
        fn = idaapi.get_func(fea)
        if not fn:
            continue
        name = ida_funcs.get_func_name(fn.start_ea) or "<unnamed>"
        size = int(fn.end_ea - fn.start_ea)
        try:
            has_type = 1 if ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), fn.start_ea) else 0
        except Exception:
            has_type = 0
        tables["functions"].append(
            (hex(fn.start_ea), int(fn.start_ea), name, size, _segment_name(fn.start_ea), has_type)
        )

    # 全局变量（非函数命名项）
    for ea, name in idautils.Names():
        if name is None or idaapi.get_func(ea):
            continue
        try:
            size = int(idc.get_item_size(ea) or 0)
        except Exception:
            size = 0
        tables["globals"].append((hex(ea), int(ea), name, size, _segment_name(ea)))

    # 导入
    tables["imports"] = import_rows()

    # 字符串：同时扫描 C 字符串与 UTF-16（对齐上游 _get_strings_cache）
    strings = idautils.Strings()
    try:
        strings.setup(strtypes=[0, 1])
    except Exception:
        pass
    for s in strings:
        if s is None:
            continue
        try:
            ea = int(s.ea)
            text = str(s)
        except Exception:
            continue
        tables["strings"].append((hex(ea), ea, text, len(text), _segment_name(ea)))

    return tables
