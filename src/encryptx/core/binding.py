"""
core/binding.py - put the VALUES of some conditions into the encryption key.

Checking a condition happens inside the program, so someone with the password who changes the
program can skip it. A value that is part of the KEY cannot be skipped: without the real value
the file key simply cannot be unwrapped.

Bindable conditions (high-entropy values that stay the same):

    hwid      the computer id           -> only that computer opens the file
    tenant    the Entra ID tenant       -> only computers of that organisation
    keyfile   the content of a file     -> only with that file (e.g. on a USB stick)

Not bindable (they change, or have no value to hash): time, IP, country, BSSID, OS, computer
name, and everything under NOT. These stay ordinary checks (core/policy.py).

HOW. The conditions are turned into alternatives ("OR of ANDs", disjunctive normal form).
Every alternative gets its own key slot whose key needs the password AND the values of its
bindable conditions. When opening, the program does not know which alternative applies
(the conditions are encrypted), so it tries every combination of the values it can read from
THIS computer (candidates()). A wrong value looks exactly like a wrong password.

    (hwid = A AND country = EG)  OR  (hwid = B)   ->  slot(password + A), slot(password + B)
    (country = EG)                                 ->  a plain password slot (nothing to bind)
"""

import hashlib
from itertools import product
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

BINDABLE = ("hwid", "tenant", "keyfile")
MAX_ALTERNATIVES = 7                 # key slots: 8 in the file format, 1 stays free for the recovery key
MAX_TERMS = 256                      # guard against exploding AND/OR combinations

Pair = Tuple[str, str]               # ("hwid", "<value>")


def secret_for(pairs: Iterable[Pair]) -> bytes:
    """32-byte binding secret of a set of (type, value) pairs (order does not matter)."""
    text = "|".join(f"{kind}={value}" for kind, value in sorted(pairs))
    return hashlib.sha256(b"EncryptX binding|" + text.encode("utf-8")).digest()


def keyfile_fingerprint(file_hash: str) -> str:
    """What the conditions store about a key file: a hash of its hash (it reveals nothing
    useful, but lets the program recognise the right file)."""
    return hashlib.sha256(b"EncryptX keyfile fp|" + file_hash.encode("ascii")).hexdigest()


# ----------------------------------------------------------------------------
# Conditions -> alternatives
# ----------------------------------------------------------------------------
def to_dnf(node, negate: bool = False) -> List[List[Tuple[dict, bool]]]:
    """OR of ANDs. Every item is (leaf, negated). NOT is pushed down to the leaves."""
    if "c" in node:
        return [[(node, negate)]]
    if "not" in node:
        return to_dnf(node["not"], not negate)
    key = "all" if "all" in node else "any"
    is_and = (key == "all") != negate                    # De Morgan
    parts = [to_dnf(child, negate) for child in node[key]]
    if not is_and:
        return [conjunction for part in parts for conjunction in part]
    result: List[list] = [[]]
    for part in parts:
        result = [done + conjunction for done in result for conjunction in part]
        if len(result) > MAX_TERMS:
            raise ValueError("The conditions are too complex to bind to the key.")
    return result


def _bindable_terms(conjunction, keyfile_hashes: Dict[str, str]) -> List[List[Pair]]:
    """The first positive bindable condition of each type -> the values it allows."""
    seen, terms = set(), []
    for leaf, negated in conjunction:
        kind = leaf["c"]
        if negated or kind not in BINDABLE or kind in seen:
            continue
        seen.add(kind)
        if kind == "keyfile":
            values = [keyfile_hashes[fp] for fp in leaf["in"] if fp in keyfile_hashes]
            if not values:
                raise ValueError("Choose the key file again (it is needed to build the key).")
        else:
            values = list(leaf["in"])
        terms.append([(kind, value) for value in values])
    return terms


def alternatives(policy: dict, keyfile_hashes: Optional[Dict[str, str]] = None) -> List[bytes]:
    """Binding secrets, one per way of opening. b"" = an alternative with nothing to bind
    (it opens with the password alone, the conditions are only checked)."""
    secrets_found: Dict[bytes, None] = {}
    for conjunction in to_dnf(policy):
        terms = _bindable_terms(conjunction, keyfile_hashes or {})
        if not terms:
            secrets_found[b""] = None
            continue
        for combo in product(*terms):
            secrets_found[secret_for(combo)] = None
    if len(secrets_found) > MAX_ALTERNATIVES:
        raise ValueError(f"Too many computers / combinations to bind ({len(secrets_found)}; "
                         f"at most {MAX_ALTERNATIVES}).")
    return list(secrets_found)


def unbound_groups(policy: dict) -> List[int]:
    """Numbers (1, 2, ...) of the alternatives that contain nothing bindable, so the password
    alone opens them. Used for the warning in the Conditions window."""
    return [number for number, conjunction in enumerate(to_dnf(policy), 1)
            if not any(not neg and leaf["c"] in BINDABLE for leaf, neg in conjunction)]


# ----------------------------------------------------------------------------
# Values of THIS computer -> candidate secrets (used when opening)
# ----------------------------------------------------------------------------
def candidates(hwid: Optional[str], tenants: Sequence[str], keyfile_hash: Optional[str]) -> List[bytes]:
    """Every secret this computer could present: at most one value per type, any subset."""
    choices = [
        [("hwid", hwid)] if hwid else [],
        [("tenant", t.lower()) for t in tenants],
        [("keyfile", keyfile_hash)] if keyfile_hash else [],
    ]
    found: Dict[bytes, None] = {}
    for pick in product(*[[None] + options for options in choices]):
        pairs = [p for p in pick if p]
        if pairs:
            found[secret_for(pairs)] = None
    return list(found)
