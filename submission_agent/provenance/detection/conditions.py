"""阶段 2.1：受限声明式条件求值器（禁止 eval/exec，区分缺字段 NOT_APPLICABLE）。"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from typing import Any

SUPPORTED_OPS = frozenset(
    {
        "eq",
        "ne",
        "ieq",
        "ine",
        "in",
        "not_in",
        "iin",
        "inot_in",
        "contains",
        "icontains",
        "contains_any",
        "icontains_any",
        "startswith",
        "istartswith",
        "endswith",
        "iendswith",
        "endswith_any",
        "iendswith_any",
        "regex",
        "iregex",
        "gt",
        "gte",
        "lt",
        "lte",
        "len_gt",
        "len_gte",
        "exists",
        "not_exists",
        "is_private_ip",
        "is_public_ip",
        "bitmask_any",
        "bitmask_all",
    }
)


@lru_cache(maxsize=512)
def _compile_regex(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    flags = re.IGNORECASE if ignore_case else 0
    return re.compile(pattern, flags)


def extract_field(record: dict[str, Any], field_path: str) -> Any:
    """按点分路径安全提取嵌套字段（如 'edge.outcome'、'attrs.command_line'、'subject.display_name'）。"""
    cur: Any = record
    for part in field_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str) and value == "":
        return True
    return False


def _parse_int_maybe_hex(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip().lower()
        if not s:
            return None
        try:
            return int(s, 16) if s.startswith("0x") else int(s, 10)
        except ValueError:
            return None
    return None


_RFC5737_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_rfc5737_test_net(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _RFC5737_TEST_NETS)


def _parse_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def validate_condition_tree(node: dict[str, Any] | None) -> None:
    """在加载规则时静态校验条件树结构与操作符，拒绝非法配置。"""
    if node is None:
        return
    if not isinstance(node, dict):
        raise ValueError(f"条件节点必须为字典: {node!r}")
    if "all" in node:
        children = node["all"]
        if not isinstance(children, list) or not children:
            raise ValueError("'all' 必须为非空列表")
        for child in children:
            validate_condition_tree(child)
        return
    if "any" in node:
        children = node["any"]
        if not isinstance(children, list) or not children:
            raise ValueError("'any' 必须为非空列表")
        for child in children:
            validate_condition_tree(child)
        return
    if "not" in node:
        validate_condition_tree(node["not"])
        return
    field = node.get("field")
    op = node.get("op")
    if not isinstance(field, str) or not field:
        raise ValueError(f"叶子条件缺少 field: {node!r}")
    if op not in SUPPORTED_OPS:
        raise ValueError(f"不支持的操作符 {op!r}，允许: {sorted(SUPPORTED_OPS)}")
    if op in {"regex", "iregex"}:
        val = node.get("value")
        if not isinstance(val, str):
            raise ValueError(f"正则操作符要求字符串 value: {node!r}")
        _compile_regex(val, op == "iregex")


def _eval_leaf(
    record: dict[str, Any],
    node: dict[str, Any],
    matched_fields: dict[str, Any],
) -> bool:
    field_path: str = node["field"]
    op: str = node["op"]
    expected = node.get("value")
    actual = extract_field(record, field_path)

    if op == "exists":
        ok = not is_missing(actual)
        if ok:
            matched_fields[field_path] = actual
        return ok
    if op == "not_exists":
        return is_missing(actual)

    if is_missing(actual):
        return False

    ok = False
    if op == "eq":
        ok = actual == expected
    elif op == "ne":
        ok = actual != expected
    elif op == "ieq":
        ok = str(actual).lower() == str(expected).lower()
    elif op == "ine":
        ok = str(actual).lower() != str(expected).lower()
    elif op == "in":
        ok = actual in (expected or ())
    elif op == "not_in":
        ok = actual not in (expected or ())
    elif op == "iin":
        al = str(actual).lower()
        ok = any(al == str(v).lower() for v in (expected or ()))
    elif op == "inot_in":
        al = str(actual).lower()
        ok = all(al != str(v).lower() for v in (expected or ()))
    elif op == "contains":
        ok = str(expected) in str(actual)
    elif op == "icontains":
        ok = str(expected).lower() in str(actual).lower()
    elif op == "contains_any":
        s = str(actual)
        ok = any(str(v) in s for v in (expected or ()))
    elif op == "icontains_any":
        s = str(actual).lower()
        ok = any(str(v).lower() in s for v in (expected or ()))
    elif op == "startswith":
        ok = str(actual).startswith(str(expected))
    elif op == "istartswith":
        ok = str(actual).lower().startswith(str(expected).lower())
    elif op == "endswith":
        ok = str(actual).endswith(str(expected))
    elif op == "iendswith":
        ok = str(actual).lower().endswith(str(expected).lower())
    elif op == "endswith_any":
        s = str(actual)
        ok = any(s.endswith(str(v)) for v in (expected or ()))
    elif op == "iendswith_any":
        s = str(actual).lower()
        ok = any(s.endswith(str(v).lower()) for v in (expected or ()))
    elif op == "regex":
        ok = _compile_regex(str(expected), False).search(str(actual)) is not None
    elif op == "iregex":
        ok = _compile_regex(str(expected), True).search(str(actual)) is not None
    elif op in {"gt", "gte", "lt", "lte"}:
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if op == "gt":
            ok = a_num > e_num
        elif op == "gte":
            ok = a_num >= e_num
        elif op == "lt":
            ok = a_num < e_num
        else:
            ok = a_num <= e_num
    elif op == "len_gt":
        ok = len(actual) > int(expected) if hasattr(actual, "__len__") else False
    elif op == "len_gte":
        ok = len(actual) >= int(expected) if hasattr(actual, "__len__") else False
    elif op == "is_private_ip":
        ip = _parse_ip(actual)
        ok = bool(
            ip is not None
            and not _is_rfc5737_test_net(ip)
            and (ip.is_private or ip.is_loopback or ip.is_link_local)
        )
    elif op == "is_public_ip":
        ip = _parse_ip(actual)
        ok = bool(
            ip is not None
            and (
                _is_rfc5737_test_net(ip)
                or not (
                    ip.is_private
                    or ip.is_loopback
                    or ip.is_link_local
                    or ip.is_multicast
                    or ip.is_reserved
                    or ip.is_unspecified
                )
            )
        )
    elif op in {"bitmask_any", "bitmask_all"}:
        a_int = _parse_int_maybe_hex(actual)
        e_int = _parse_int_maybe_hex(expected)
        if a_int is None or e_int is None:
            return False
        if op == "bitmask_any":
            ok = (a_int & e_int) != 0
        else:
            ok = (a_int & e_int) == e_int

    if ok:
        matched_fields[field_path] = actual
    return ok


def evaluate_condition(
    record: dict[str, Any],
    condition: dict[str, Any] | None,
) -> tuple[bool, dict[str, Any]]:
    """求值条件树，返回 (是否命中, 命中的字段与实际值)。"""
    if condition is None:
        return True, {}

    matched: dict[str, Any] = {}

    def _eval(node: dict[str, Any]) -> bool:
        if "all" in node:
            local: dict[str, Any] = {}
            for child in node["all"]:
                sub: dict[str, Any] = {}
                if not _eval_with(child, sub):
                    return False
                local.update(sub)
            matched.update(local)
            return True
        if "any" in node:
            for child in node["any"]:
                sub: dict[str, Any] = {}
                if _eval_with(child, sub):
                    matched.update(sub)
                    return True
            return False
        if "not" in node:
            sub: dict[str, Any] = {}
            return not _eval_with(node["not"], sub)
        return _eval_leaf(record, node, matched)

    def _eval_with(node: dict[str, Any], target: dict[str, Any]) -> bool:
        if "all" in node:
            local: dict[str, Any] = {}
            for child in node["all"]:
                sub: dict[str, Any] = {}
                if not _eval_with(child, sub):
                    return False
                local.update(sub)
            target.update(local)
            return True
        if "any" in node:
            for child in node["any"]:
                sub: dict[str, Any] = {}
                if _eval_with(child, sub):
                    target.update(sub)
                    return True
            return False
        if "not" in node:
            sub: dict[str, Any] = {}
            return not _eval_with(node["not"], sub)
        return _eval_leaf(record, node, target)

    ok = _eval(condition)
    return ok, (matched if ok else {})


def check_required_fields(
    record: dict[str, Any],
    required_fields: list[str],
) -> list[str]:
    """返回缺失的必要字段列表；非空表示该边对该规则为 NOT_APPLICABLE。"""
    missing: list[str] = []
    for fp in required_fields:
        if is_missing(extract_field(record, fp)):
            missing.append(fp)
    return missing


def collect_missing_context_fields(
    record: dict[str, Any],
    context_fields: list[str],
) -> list[str]:
    """收集规则期望的防误判上下文中缺失的字段名。"""
    return [fp for fp in context_fields if is_missing(extract_field(record, fp))]
