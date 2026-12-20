"""
core/policy.py - conditions that must be true before a file is decrypted.

A policy is a small tree. Only these shapes exist:

    {"all": [node, ...]}      AND
    {"any": [node, ...]}      OR
    {"not": node}             NOT
    {"c": "<type>", ...}      one condition ("leaf")

Condition types and their fields (all values are normalised, see normalize()):

    time     after / before     ISO UTC time, e.g. "2026-01-01T00:00:00Z"   (one or both)
    ip       in                 public IP addresses or CIDR ranges
    country  in                 2-letter country codes (from the public IP)
    hwid     in                 hardware ids of computers (64 hex characters)
    os       in                 "windows", "linux", "macos"
    machine  in                 computer names
    tenant   in                 Microsoft Entra ID tenant ids
    keyfile  in                 fingerprints of key files (the file itself is never stored)
    bssid    in                 MAC address of the Wi-Fi access point you are connected to

THREE-VALUED LOGIC. A check can be True, False or None (= unknown: no internet,
registry unreadable ...). AND/OR/NOT follow the usual "unknown" rules and the file
opens ONLY when the final result is True. So NOT(ip = X) cannot be passed by simply
unplugging the network cable.

The canonical text of a policy (canonical()) is what gets hashed and bound into the
encryption (crypto/modern.py). Same meaning -> same text, always.
"""

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import List, Optional, Set, Tuple

LEAF_TYPES = ("time", "ip", "country", "hwid", "os", "machine", "tenant", "keyfile", "bssid")
LABELS = {"time": "Time", "ip": "Public IP", "country": "Country", "hwid": "Computer (HWID)",
          "os": "Operating system", "machine": "Computer name", "tenant": "Tenant ID",
          "keyfile": "Key file", "bssid": "Wi-Fi access point"}
OS_NAMES = ("windows", "linux", "macos")
MAX_DEPTH = 8
MAX_LEAVES = 40
MAX_JSON_BYTES = 2800          # must fit inside the encrypted header (4096 bytes)
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


# ----------------------------------------------------------------------------
# Time helpers
# ----------------------------------------------------------------------------
def parse_time(text: str) -> datetime:
    try:
        value = datetime.strptime(text, TIME_FORMAT)
    except (TypeError, ValueError):
        raise ValueError(f"Invalid time: {text!r}")
    return value.replace(tzinfo=timezone.utc)


def format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(TIME_FORMAT)


# ----------------------------------------------------------------------------
# Normalising / validating
# ----------------------------------------------------------------------------
def _values(leaf: dict, convert) -> List[str]:
    raw = leaf.get("in")
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{LABELS[leaf['c']]}: give at least one value.")
    return sorted({convert(str(item).strip()) for item in raw if str(item).strip()})


def _network(text: str) -> str:
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        raise ValueError(f"Invalid IP address or range: {text!r}")


def _country(text: str) -> str:
    if not re.fullmatch(r"[A-Za-z]{2}", text):
        raise ValueError(f"Invalid country code: {text!r}")
    return text.upper()


def _hwid(text: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise ValueError("A computer id is 64 hexadecimal characters.")
    return text.lower()


def _sha256_hex(text: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise ValueError("A key file fingerprint is 64 hexadecimal characters.")
    return text.lower()


def _bssid(text: str) -> str:
    digits = re.sub(r"[^0-9a-fA-F]", "", text)
    if len(digits) != 12 or re.search(r"[^0-9a-fA-F:.\-\s]", text):
        raise ValueError(f"Invalid access point address (BSSID): {text!r}")
    digits = digits.lower()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def _os(text: str) -> str:
    if text.lower() not in OS_NAMES:
        raise ValueError(f"Unknown operating system: {text!r}")
    return text.lower()


def _lower(text: str) -> str:
    return text.lower()


def _normalize_leaf(leaf: dict) -> dict:
    kind = leaf.get("c")
    if kind not in LEAF_TYPES:
        raise ValueError(f"Unknown condition type: {kind!r}")
    if kind == "time":
        after, before = leaf.get("after"), leaf.get("before")
        if after is None and before is None:
            raise ValueError("Time: set a start, an end, or both.")
        out = {"c": "time"}
        if after is not None:
            out["after"] = format_time(parse_time(after))
        if before is not None:
            out["before"] = format_time(parse_time(before))
        if after is not None and before is not None and parse_time(after) > parse_time(before):
            raise ValueError("Time: the start must be before the end.")
        return out
    convert = {"ip": _network, "country": _country, "hwid": _hwid, "os": _os,
               "machine": _lower, "tenant": _lower, "keyfile": _sha256_hex, "bssid": _bssid}[kind]
    return {"c": kind, "in": _values(leaf, convert)}


def normalize(node, _depth: int = 0) -> dict:
    """Validate a policy and return its simplest, canonical shape (raises ValueError)."""
    if _depth > MAX_DEPTH:
        raise ValueError("The conditions are nested too deeply.")
    if not isinstance(node, dict) or len(node) == 0:
        raise ValueError("Invalid conditions.")
    if "c" in node:
        return _normalize_leaf(node)
    if "not" in node and len(node) == 1:
        inner = normalize(node["not"], _depth + 1)
        return inner["not"] if "not" in inner else {"not": inner}          # NOT NOT x = x
    for op in ("all", "any"):
        if op in node and len(node) == 1:
            items = node[op]
            if not isinstance(items, list) or not items:
                raise ValueError("An empty group of conditions.")
            flat = []
            for item in items:
                child = normalize(item, _depth + 1)
                flat.extend(child[op] if op in child else [child])          # (a AND (b AND c))
            unique = {_dump(child): child for child in flat}
            ordered = [unique[key] for key in sorted(unique)]
            result = ordered[0] if len(ordered) == 1 else {op: ordered}
            if _depth == 0 and len(leaf_types_list(result)) > MAX_LEAVES:
                raise ValueError("Too many conditions.")
            return result
    raise ValueError("Invalid conditions.")


def _dump(node) -> str:
    return json.dumps(node, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def canonical(node) -> str:
    """The ONE text that represents this policy (used for hashing)."""
    text = _dump(normalize(node))
    if len(text.encode("utf-8")) > MAX_JSON_BYTES:
        raise ValueError("The conditions are too long.")
    return text


def leaf_types_list(node) -> List[str]:
    if "c" in node:
        return [node["c"]]
    if "not" in node:
        return leaf_types_list(node["not"])
    return [t for child in node.get("all", node.get("any", [])) for t in leaf_types_list(child)]


def leaf_types(node) -> Set[str]:
    return set(leaf_types_list(node))


# ----------------------------------------------------------------------------
# Evaluating
# ----------------------------------------------------------------------------
def _fmt_now(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def check_leaf(leaf: dict, env) -> Tuple[Optional[bool], str]:
    """-> (True / False / None, what was found on this computer). env: see platform/environment.py"""
    kind = leaf["c"]
    if kind == "time":
        now = env.time()
        if now is None:
            return None, "time unavailable"
        after = leaf.get("after")
        before = leaf.get("before")
        ok = ((after is None or now >= parse_time(after))
              and (before is None or now <= parse_time(before)))
        return ok, _fmt_now(now)
    if kind == "ip":
        ip = env.ip()
        if ip is None:
            return None, "IP unavailable"
        address = ipaddress.ip_address(ip)
        return any(address in ipaddress.ip_network(n) for n in leaf["in"]), ip
    if kind == "country":
        country = env.country()
        return (None, "country unavailable") if country is None else (country in leaf["in"], country)
    if kind == "hwid":
        value = env.hwid()
        return (None, "id unavailable") if value is None else (value in leaf["in"], value[:12] + "…")
    if kind == "os":
        value = env.os()
        return value in leaf["in"], value
    if kind == "machine":
        name = (env.machine() or "").lower()
        return (name in leaf["in"]) if name else None, name or "name unavailable"
    if kind == "keyfile":
        fingerprint = env.keyfile_fp()
        if fingerprint is None:
            return None, "key file unreadable"
        return fingerprint in leaf["in"], "provided" if fingerprint else "no key file given"
    if kind == "bssid":
        bssid = env.bssid()
        return (None, "access point unavailable") if bssid is None else (bssid in leaf["in"], bssid)
    ids = env.tenants()
    if ids is None:
        return None, "tenant unavailable"
    return any(i.lower() in leaf["in"] for i in ids), ", ".join(ids) or "not joined"


def _and(values: List[Optional[bool]]) -> Optional[bool]:
    if any(v is False for v in values):
        return False
    return None if any(v is None for v in values) else True


def _or(values: List[Optional[bool]]) -> Optional[bool]:
    if any(v is True for v in values):
        return True
    return None if any(v is None for v in values) else False


def evaluate(node, env) -> Optional[bool]:
    """True = the conditions are met. False / None = they are not (or cannot be checked)."""
    if "c" in node:
        return check_leaf(node, env)[0]
    if "not" in node:
        inner = evaluate(node["not"], env)
        return None if inner is None else not inner
    if "all" in node:
        return _and([evaluate(child, env) for child in node["all"]])
    return _or([evaluate(child, env) for child in node["any"]])


def explain(node, env) -> Tuple[Optional[bool], List[Tuple[Optional[bool], str]]]:
    """Like evaluate() but also lists every condition with what this computer reports.
    Only for the 'Test on this PC' button - never shown when a file is opened."""
    lines: List[Tuple[Optional[bool], str]] = []

    def leaves(item, negate: bool) -> None:
        if "c" in item:
            result, found = check_leaf(item, env)
            shown = None if result is None else (not result if negate else result)
            lines.append((shown, f"{'NOT ' if negate else ''}{LABELS[item['c']]}: {found}"))
        elif "not" in item:
            leaves(item["not"], not negate)
        else:
            for child in item.get("all", item.get("any", [])):
                leaves(child, negate)

    final = evaluate(node, env)
    leaves(node, False)
    return final, lines


def permits(policy_json: str, env) -> bool:
    """Used when opening a file: parse the stored text and demand a definite True."""
    try:
        node = normalize(json.loads(policy_json))
    except (ValueError, TypeError):
        return False
    return evaluate(node, env) is True


def count_leaves(node) -> int:
    return len(leaf_types_list(node))
