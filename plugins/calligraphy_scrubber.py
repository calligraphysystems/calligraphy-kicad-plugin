"""MIT-licensed, zero-dependency local Blind-Copper IP Scrubber for KiCad 8/9/10/11.

Runs 100% offline on the engineer's machine BEFORE any file leaves disk.
- Never reads or uploads `.kicad_sch` schematics.
- Strips title blocks, embedded files, tables, dimensions, groups, silkscreen/fab/
  user/dwgs/copper graphic text, footprint descriptions, tags, schematic sheet
  paths, 3D model paths, pad pinfunction/pintype, MPNs, BOM values, and custom
  properties.
- Deterministically pseudonymizes footprint library IDs, net names, custom
  netclasses, and reference designators consistently across `.kicad_pcb`,
  `.kicad_pro`, and `.kicad_dru` while preserving differential-pair `_P`/`_N`
  suffixes, solver-compatible ground/power tokens (`GND`, `VCC_NNN`), standard
  netclasses (`Default`, `RF_50R`), zone bindings, netclass clearances/widths,
  and exact pad coordinates (0.000000 mm drift).
- Fails closed on `.kicad_dru` parse errors and unmappable IP/wildcard rules.
- Emits an auditable plain-ASCII outbound byte-inspection report before upload.
- Re-hydrates returned routed copper (`segment`, `via`, `arc`, and added `zone`/
  `teardrops`) back into the untouched original `.kicad_pcb` strictly locally,
  resolving net IDs by name to prevent silent net-shorting on net compaction.

Zero network calls. Zero telemetry. Pure Python standard library.
License: MIT
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import io
import json
import os
import re
import sys
import uuid
import zipfile
from pathlib import Path
from typing import Any


SCRUBBER_VERSION = "1.4.4"
_MAX_ZIP_ENTRIES = 256
_MAX_ZIP_ENTRY_BYTES = 32 * 1024 * 1024
_MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024
_MAX_PRO_BYTES = 4 * 1024 * 1024

_GENERIC_STACKUP_MATERIALS = frozenset({
    "",
    "fr4",
    "fr-4",
    "copper",
    "core",
    "prepreg",
    "solder mask",
    "silk screen",
    "dielectric",
})

_KICAD_RESERVED_LITERALS = frozenset({
    "Default",
    "Edge.Cuts",
    "Margin",
    "F.Cu",
    "B.Cu",
    "F.SilkS",
    "B.SilkS",
    "F.Silkscreen",
    "B.Silkscreen",
    "F.Mask",
    "B.Mask",
    "F.Paste",
    "B.Paste",
    "F.Fab",
    "B.Fab",
    "F.CrtYd",
    "B.CrtYd",
    "F.Adhes",
    "B.Adhes",
    "Dwgs.User",
    "Cmts.User",
    "Eco1.User",
    "Eco2.User",
    *(f"In{i}.Cu" for i in range(1, 31)),
})

_STRIP_TEXT_LAYERS = frozenset({
    "F.SilkS",
    "B.SilkS",
    "F.Silkscreen",
    "B.Silkscreen",
    "F.Fab",
    "B.Fab",
    "Cmts.User",
    "Dwgs.User",
    "Eco1.User",
    "Eco2.User",
    "F.Mask",
    "B.Mask",
    "F.Paste",
    "B.Paste",
    "F.Adhes",
    "B.Adhes",
    "F.CrtYd",
    "B.CrtYd",
    "Edge.Cuts",
    "Margin",
    "F.Cu",
    "B.Cu",
    *(f"In{i}.Cu" for i in range(1, 31)),
})

_STRIP_GRAPHIC_LAYERS = frozenset({
    "F.SilkS",
    "B.SilkS",
    "F.Silkscreen",
    "B.Silkscreen",
    "F.Fab",
    "B.Fab",
    "Dwgs.User",
    "Cmts.User",
    "Eco1.User",
    "Eco2.User",
    "F.Adhes",
    "B.Adhes",
})

_TOP_GRAPHIC_TAGS = frozenset({
    "gr_line",
    "gr_rect",
    "gr_arc",
    "gr_circle",
    "gr_poly",
    "gr_curve",
    "gr_bezier",
})

_FP_GRAPHIC_TAGS = frozenset({
    "fp_line",
    "fp_rect",
    "fp_arc",
    "fp_circle",
    "fp_poly",
    "fp_curve",
    "fp_bezier",
})

_STRIP_TOP_LEVEL_TAGS = frozenset({
    "embedded_files",
    "generated",
    "group",
    "table",
    "dimension",
    "image",
})

_STRIP_FP_TAGS = frozenset({
    "descr",
    "tags",
    "path",
    "sheetname",
    "sheetfile",
    "model",
    "fp_text_box",
    "dimension",
    "group",
    "image",
    "embedded_files",
    "generated",
    "table",
})

_NESTED_FORBIDDEN_TAGS = frozenset({
    "embedded_files",
    "sheetname",
    "sheetfile",
})

_STRIP_PAD_TAGS = frozenset({
    "pinfunction",
    "pintype",
})

_PRESERVED_NETCLASSES = frozenset({"Default", "RF_50R"})

_SECONDARY_GND_NAMES = ("AGND", "DGND", "PGND")

_DIFF_PAIR_SUFFIXES = (
    ("_D+", "_D-"),
    ("_DP", "_DM"),
    ("_POS", "_NEG"),
    ("_P", "_N"),
    ("+", "-"),
)

_GND_EXACT_OR_RE = re.compile(
    r"^(A?D?P?GND[A-Z0-9_]*|GND_[A-Z0-9_]*|VSS[A-Z0-9_]*|0V|AGND|DGND|PGND|GNDA|GNDD|EARTH|CHASSIS)$",
    re.IGNORECASE,
)

_PWR_RE = re.compile(
    r"^([+-]?\d+V\d*[A-Z0-9_]*|VCC[A-Z0-9_]*|VDD[A-Z0-9_]*|AVDD[A-Z0-9_]*|DVDD[A-Z0-9_]*|"
    r"PVDD[A-Z0-9_]*|VBUS[A-Z0-9_]*|VBAT[A-Z0-9_]*|VIN[A-Z0-9_]*|VOUT[A-Z0-9_]*|"
    r"VREF[A-Z0-9_]*|VSYS[A-Z0-9_]*|VUSB[A-Z0-9_]*|PWR[A-Z0-9_]*)$",
    re.IGNORECASE,
)

_COPPER_LAYER_NAMES = frozenset({
    "F.Cu", "B.Cu",
    *(f"In{i}.Cu" for i in range(1, 31)),
})

_PRO_STRIP_TOP_KEYS = (
    "sheets",
    "erc",
    "pcbnew",
    "schematic",
    "libraries",
    "cvpcb",
    "bom",
)

_DRU_QUOTED_CALL_RE = re.compile(
    r"""(?P<fn>\b(?:inNet|inNetClass|inDiffPair|inComponentClass|NetName|NetClass|Reference|Footprint|MemberOfFootprint|Value|Description|Datasheet|hasProperty|inArea|intersectsArea)\b(?:\s*\(\s*|\s*[!=][=~]\s*))(?P<q>['"])(?P<val>(?:\\.|[^\\'"])*)(?P=q)""",
    re.IGNORECASE,
)
_DRU_WILDCARD_RE = re.compile(r"[*?]|regex\s*\(|[!=]~", re.IGNORECASE)
_DRU_HAS_NET_OR_REF_RE = re.compile(
    r"\b(?:NetName|inNet|inNetClass|inDiffPair|Reference|Footprint|MemberOfFootprint|Value|Description|Datasheet|inComponentClass|hasProperty|inArea|intersectsArea)\b",
    re.IGNORECASE,
)
_DRU_REGEX_OP_RE = re.compile(r"[!=]~")


class _QuotedStr(str):
    """String token originating from a double-quoted KiCad S-expression literal."""


def parse_sexpr(text: str, allow_hash_comments: bool = False) -> list[Any]:
    """Parse a KiCad S-expression string into nested Python lists, atoms, and _QuotedStr.

    `allow_hash_comments` defaults to False so `.kicad_pcb` atoms starting with `#`
    are preserved faithfully; `.kicad_dru` passes `True`.
    """
    tokens: list[Any] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch == "(":
            tokens.append("(")
            i += 1
        elif ch == ")":
            tokens.append(")")
            i += 1
        elif allow_hash_comments and ch == "#":
            j = text.find("\n", i)
            i = n if j == -1 else j + 1
        elif ch == '"':
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt == "n":
                        buf.append("\n")
                    elif nxt == "r":
                        buf.append("\r")
                    elif nxt == "t":
                        buf.append("\t")
                    else:
                        buf.append(nxt)
                    i += 2
                elif c == '"':
                    i += 1
                    closed = True
                    break
                else:
                    buf.append(c)
                    i += 1
            if not closed:
                raise ValueError("Unterminated quoted string in KiCad S-expression.")
            tokens.append(_QuotedStr("".join(buf)))
        else:
            start = i
            while i < n and text[i] not in ' \t\r\n()"':
                i += 1
            tokens.append(text[start:i])

    root: list[Any] = []
    stack: list[list[Any]] = [root]
    for tok in tokens:
        if tok == "(":
            node: list[Any] = []
            stack[-1].append(node)
            stack.append(node)
        elif tok == ")":
            if len(stack) == 1:
                raise ValueError("Unbalanced ')' in KiCad S-expression.")
            stack.pop()
        else:
            stack[-1].append(tok)
    if len(stack) != 1:
        raise ValueError("Unbalanced '(' in KiCad S-expression.")
    return root


def _quote_sexpr_str(val: str) -> str:
    escaped = (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _format_atom(atom: Any) -> str:
    if isinstance(atom, _QuotedStr):
        return _quote_sexpr_str(str(atom))
    s = str(atom)
    if s == "" or any(c in s for c in ' \t\r\n()"'):
        return _quote_sexpr_str(s)
    return s


def dump_sexpr(node: Any, indent: int = 0) -> str:
    """Serialize a parsed KiCad S-expression node cleanly with deterministic indentation."""
    if not isinstance(node, list):
        return _format_atom(node)
    if not node:
        return "()"
    has_child_list = any(isinstance(c, list) for c in node)
    if not has_child_list:
        return "(" + " ".join(_format_atom(c) for c in node) + ")"

    if indent > 0 and len(node) <= 5 and sum(len(str(c)) for c in node) < 64:
        inner_compact = " ".join(dump_sexpr(c, 0) for c in node)
        if len(inner_compact) < 96:
            return "(" + inner_compact + ")"

    pad = "  " * indent
    child_pad = "  " * (indent + 1)
    parts: list[str] = ["(" + _format_atom(node[0])]
    inline_tail: list[str] = []
    idx = 1
    while idx < len(node) and not isinstance(node[idx], list):
        inline_tail.append(_format_atom(node[idx]))
        idx += 1
    if inline_tail:
        parts.append(" " + " ".join(inline_tail))
    for child in node[idx:]:
        if isinstance(child, list):
            parts.append("\n" + child_pad + dump_sexpr(child, indent + 1))
        else:
            parts.append(" " + _format_atom(child))
    parts.append("\n" + pad + ")")
    return "".join(parts)


def _find_children(node: list[Any], tag: str) -> list[list[Any]]:
    return [c for c in node if isinstance(c, list) and c and str(c[0]) == tag]


def _find_first(node: list[Any], tag: str) -> list[Any] | None:
    for c in node:
        if isinstance(c, list) and c and str(c[0]) == tag:
            return c
    return None


def _is_strip_layer(layer_name: str) -> bool:
    if layer_name in _STRIP_TEXT_LAYERS:
        return True
    if layer_name.startswith("User."):
        return True
    return False


def _is_strip_graphic_layer(layer_name: str) -> bool:
    if layer_name in _STRIP_GRAPHIC_LAYERS:
        return True
    if layer_name.startswith("User."):
        return True
    return False


def _strip_nested_forbidden_tags(node: list[Any], counter: list[int]) -> None:
    """Recursively remove forbidden metadata tags (`embedded_files`, `sheetname`, `sheetfile`)."""
    kept: list[Any] = [node[0]]
    for sub in node[1:]:
        if isinstance(sub, list) and sub:
            stag = str(sub[0])
            if stag in _NESTED_FORBIDDEN_TAGS:
                counter[0] += 1
                continue
            _strip_nested_forbidden_tags(sub, counter)
        kept.append(sub)
    node[:] = kept


def _replace_uuids_recursive(node: Any, counter: list[int]) -> None:
    """Replace every `(uuid ...)` and `(tstamp ...)` recursively with deterministic RFC 4122 UUIDs."""
    if not isinstance(node, list) or not node:
        return
    tag = str(node[0])
    if tag in ("uuid", "tstamp") and len(node) >= 2:
        counter[0] += 1
        fresh = str(uuid.uuid5(uuid.NAMESPACE_OID, f"calligraphy-blind-copper:{counter[0]}"))
        node[1] = _QuotedStr(fresh) if (tag == "uuid" or isinstance(node[1], _QuotedStr)) else fresh
        return
    for child in node[1:]:
        if isinstance(child, list):
            _replace_uuids_recursive(child, counter)


def _node_layer_name(node: list[Any]) -> str:
    lyr = _find_first(node, "layer")
    if lyr and len(lyr) >= 2:
        return str(lyr[1])
    return ""


def _node_layers_sig(node: list[Any]) -> str:
    lyr = _find_first(node, "layer")
    if lyr and len(lyr) >= 2:
        return str(lyr[1])
    lyrs = _find_first(node, "layers")
    if lyrs and len(lyrs) >= 2:
        return ",".join(sorted(str(x) for x in lyrs[1:]))
    return ""


def _read_zip_member_bounded(zf: zipfile.ZipFile, member: str, max_bytes: int) -> bytes:
    with zf.open(member, "r") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Refusing oversized ZIP entry '{member}' (>{max_bytes} bytes).")
    return data


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(str(val))
    except (ValueError, TypeError):
        return default


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _angle_diff_deg(a: float, b: float) -> float:
    """Return minimal angular separation in degrees modulo 360."""
    return abs(((a - b + 180.0) % 360.0) - 180.0)


def _parse_net_node(net_node: list[Any]) -> tuple[int | None, str]:
    """Parse both KiCad 8/9 `(net <id> "<name>")` / `(net <id>)` and KiCad 10 `(net "<name>")`.

    Returns `(net_id_or_None, net_name)`. Quoted single-argument literals are always
    treated as KiCad 10 string net names (even when the name looks numeric, e.g. `"0"`).
    """
    if not net_node or len(net_node) < 2:
        return None, ""
    if len(net_node) >= 3:
        try:
            return int(str(net_node[1])), str(net_node[2])
        except ValueError:
            return None, str(net_node[2])
    arg = net_node[1]
    if isinstance(arg, _QuotedStr):
        return None, str(arg)
    try:
        return int(str(arg)), ""
    except ValueError:
        return None, str(arg)


def _extract_all_board_nets(root: list[Any]) -> tuple[dict[int, str], set[str], set[str], bool]:
    """Extract all board nets across KiCad 8/9 (integer IDs) and KiCad 10 (name-only strings).

    Returns `(nets_by_id, all_nonempty_net_names, gnd_zone_names, uses_string_nets)`.
    """
    nets_by_id: dict[int, str] = {}
    all_names: set[str] = set()
    gnd_zone_names: set[str] = set()
    uses_string_nets = False

    def _record_net_node(node: list[Any] | None, is_zone: bool = False) -> str:
        nonlocal uses_string_nets
        if not node or len(node) < 2:
            return ""
        nid, nm = _parse_net_node(node)
        if nid is not None:
            if nm and nid > 0:
                all_names.add(nm)
            if is_zone and nm and _GND_EXACT_OR_RE.match(nm.lstrip("/")):
                gnd_zone_names.add(nm)
            return nm
        if nm:
            uses_string_nets = True
            all_names.add(nm)
            if is_zone and _GND_EXACT_OR_RE.match(nm.lstrip("/")):
                gnd_zone_names.add(nm)
        return nm

    for child in root[1:]:
        if not isinstance(child, list) or not child:
            continue
        tag = str(child[0])
        if tag == "net":
            nid, nm = _parse_net_node(child)
            if nid is not None:
                nets_by_id[nid] = nm
                if nid > 0 and nm:
                    all_names.add(nm)
            elif nm:
                uses_string_nets = True
                all_names.add(nm)
        elif tag in ("segment", "via", "arc"):
            _record_net_node(_find_first(child, "net"))
        elif tag == "zone":
            zn_nm = _record_net_node(_find_first(child, "net"), is_zone=True)
            zn_name_node = _find_first(child, "net_name")
            if zn_name_node and len(zn_name_node) >= 2:
                nn = str(zn_name_node[1])
                if nn:
                    all_names.add(nn)
                    if _GND_EXACT_OR_RE.match(nn.lstrip("/")):
                        gnd_zone_names.add(nn)
            elif zn_nm and _GND_EXACT_OR_RE.match(zn_nm.lstrip("/")):
                gnd_zone_names.add(zn_nm)
        elif tag == "net_class":
            for sub in child[1:]:
                if isinstance(sub, list) and sub and str(sub[0]) == "add_net" and len(sub) >= 2:
                    nn = str(sub[1])
                    if nn:
                        all_names.add(nn)
        elif tag == "footprint":
            for sub in child[1:]:
                if not isinstance(sub, list) or not sub:
                    continue
                st = str(sub[0])
                if st == "pad":
                    _record_net_node(_find_first(sub, "net"))
                elif st == "zone":
                    _record_net_node(_find_first(sub, "net"), is_zone=True)
                    zn_name_node = _find_first(sub, "net_name")
                    if zn_name_node and len(zn_name_node) >= 2:
                        nn = str(zn_name_node[1])
                        if nn:
                            all_names.add(nn)
                            if _GND_EXACT_OR_RE.match(nn.lstrip("/")):
                                gnd_zone_names.add(nn)

    return nets_by_id, all_names, gnd_zone_names, uses_string_nets


def _build_net_pseudonym_map(
    orig_nets_by_id: dict[int, str],
    gnd_zone_net_ids: set[int] | set[str],
    all_net_names: set[str] | None = None,
    gnd_zone_names: set[str] | None = None,
) -> tuple[dict[str, str], dict[str, str], dict[str, str], int]:
    """Deterministically map non-zero/non-empty net names to solver-compatible opaque tokens.

    Preserves:
    - Primary ground net as literal `GND` (secondary: `AGND`, `DGND`, `PGND`, `GND_2`, ...)
    - Power nets as `VCC_001`, `VCC_002`, ... (matched automatically by routing rules)
    - Differential pairs as `DIFF_001_P` / `DIFF_001_N`
    - General signal nets as `N_0001`, `N_0002`, ...
    """
    names_pool = {n for nid, n in orig_nets_by_id.items() if nid > 0 and n}
    if all_net_names:
        names_pool.update(n for n in all_net_names if n)
    unique_names = sorted(names_pool)
    name_set = set(unique_names)
    orig_to_scrub: dict[str, str] = {}
    diff_pairs = 0

    # Pass 1: Differential pairs (exact case-preserving partner match)
    lower_to_orig: dict[str, str] = {}
    for nm in unique_names:
        lower_to_orig.setdefault(nm.lower(), nm)

    for nm in unique_names:
        if nm in orig_to_scrub:
            continue
        for pos_suf, neg_suf in _DIFF_PAIR_SUFFIXES:
            if len(nm) <= len(pos_suf):
                continue
            if nm.upper().endswith(pos_suf.upper()):
                stem = nm[:-len(pos_suf)]
                if not stem:
                    continue
                partner = lower_to_orig.get((stem + neg_suf).lower())
                if partner and partner != nm and partner in name_set and partner not in orig_to_scrub:
                    diff_pairs += 1
                    orig_to_scrub[nm] = f"DIFF_{diff_pairs:03d}_P"
                    orig_to_scrub[partner] = f"DIFF_{diff_pairs:03d}_N"
                    break

    # Pass 2: Ground nets (exact "GND" gets literal "GND" first)
    gnd_name_set = {
        orig_nets_by_id[nid] for nid in gnd_zone_net_ids
        if isinstance(nid, int) and nid in orig_nets_by_id and orig_nets_by_id[nid]
    }
    for entry in gnd_zone_net_ids:
        if isinstance(entry, str) and entry:
            gnd_name_set.add(entry)
    if gnd_zone_names:
        gnd_name_set.update(n for n in gnd_zone_names if n)
    gnd_candidates = [
        nm for nm in unique_names
        if nm not in orig_to_scrub and (nm in gnd_name_set or _GND_EXACT_OR_RE.match(nm.lstrip("/")))
    ]
    gnd_candidates.sort(key=lambda s: (0 if s.lstrip("/").upper() == "GND" else 1, s))
    used_gnd_tokens: set[str] = set()
    for idx, nm in enumerate(gnd_candidates):
        if idx == 0:
            tok = "GND"
        elif idx - 1 < len(_SECONDARY_GND_NAMES):
            tok = _SECONDARY_GND_NAMES[idx - 1]
        else:
            tok = f"GND_{idx - len(_SECONDARY_GND_NAMES) + 2}"
        while tok in used_gnd_tokens:
            tok = f"{tok}_X"
        used_gnd_tokens.add(tok)
        orig_to_scrub[nm] = tok

    # Pass 3: Power nets (`VCC_001`.. preserves power-class detection without leaking rail names)
    pwr_idx = 0
    for nm in unique_names:
        if nm in orig_to_scrub:
            continue
        if _PWR_RE.match(nm.lstrip("/")):
            pwr_idx += 1
            orig_to_scrub[nm] = f"VCC_{pwr_idx:03d}"

    # Pass 4: General signal nets
    sig_idx = 0
    for nm in unique_names:
        if nm in orig_to_scrub:
            continue
        sig_idx += 1
        orig_to_scrub[nm] = f"N_{sig_idx:04d}"

    scrub_to_orig = {v: k for k, v in orig_to_scrub.items()}
    net_id_to_orig = {str(nid): nm for nid, nm in sorted(orig_nets_by_id.items())}
    return orig_to_scrub, scrub_to_orig, net_id_to_orig, diff_pairs


def _map_netclass_name(cname: str, orig_to_scrub_nc: dict[str, str]) -> tuple[str, bool]:
    """Return `(scrubbed_class_name, was_newly_anonymized)` keeping `Default` and `RF_50R`."""
    if not cname or cname in _PRESERVED_NETCLASSES:
        target = cname or "Default"
        orig_to_scrub_nc[target] = target
        return target, False
    if cname in orig_to_scrub_nc:
        return orig_to_scrub_nc[cname], False
    existing_nc = sum(1 for v in orig_to_scrub_nc.values() if v.startswith("NC_"))
    scrub = f"NC_{existing_nc + 1:03d}"
    orig_to_scrub_nc[cname] = scrub
    return scrub, True


def _scrub_pro_json(
    pro_text: str,
    orig_to_scrub_net: dict[str, str],
    seed_orig_to_scrub_nc: dict[str, str] | None = None,
) -> tuple[str, dict[str, str], int, list[str]]:
    """Scrub a `.kicad_pro` JSON file while preserving all numeric netclass rules."""
    data = json.loads(pro_text)
    warnings: list[str] = []
    orig_to_scrub_nc: dict[str, str] = {"Default": "Default"}
    if seed_orig_to_scrub_nc:
        orig_to_scrub_nc.update(seed_orig_to_scrub_nc)
    nc_count = 0

    if isinstance(data, dict):
        if isinstance(data.get("meta"), dict):
            data["meta"] = {"filename": "blind_copper_board.kicad_pro", "version": data["meta"].get("version", 1)}
        if "text_variables" in data:
            data["text_variables"] = {}

        for strip_key in _PRO_STRIP_TOP_KEYS:
            if strip_key in data:
                data.pop(strip_key, None)

        for extra_strip in ("drc_exclusions", "component_classes"):
            data.pop(extra_strip, None)
        if isinstance(data.get("board"), dict):
            data["board"].pop("drc_exclusions", None)
            data["board"].pop("component_classes", None)
            if isinstance(data["board"].get("design_settings"), dict):
                data["board"]["design_settings"].pop("drc_exclusions", None)
                data["board"]["design_settings"].pop("component_classes", None)

        ns = data.get("board", {}).get("design_settings", {})
        net_settings = data.get("net_settings")
        if isinstance(net_settings, dict):
            net_settings.pop("drc_exclusions", None)
            net_settings.pop("component_classes", None)
            classes = net_settings.get("classes")
            if isinstance(classes, list):
                for cls_obj in classes:
                    if not isinstance(cls_obj, dict):
                        continue
                    cls_obj.pop("description", None)
                    cls_obj.pop("comment", None)
                    cname = str(cls_obj.get("name") or "")
                    if cname:
                        mapped_c, is_new = _map_netclass_name(cname, orig_to_scrub_nc)
                        if is_new:
                            nc_count += 1
                        cls_obj["name"] = mapped_c

            # Remap explicit netclass_assignments - NEVER leak unmapped net/class names
            raw_assign = net_settings.get("netclass_assignments")
            new_assign: dict[str, list[str] | str] = {}
            if isinstance(raw_assign, dict):
                for net_nm, cls_val in raw_assign.items():
                    net_s = str(net_nm)
                    if net_s not in orig_to_scrub_net:
                        warnings.append(
                            ".kicad_pro netclass_assignment for an unmapped net was omitted to prevent IP leakage."
                        )
                        continue
                    snet = orig_to_scrub_net[net_s]
                    if isinstance(cls_val, list):
                        scls_list: list[str] = []
                        for c in cls_val:
                            cs = str(c)
                            if cs in orig_to_scrub_nc:
                                scls_list.append(orig_to_scrub_nc[cs])
                            elif cs in _PRESERVED_NETCLASSES:
                                scls_list.append(cs)
                            else:
                                warnings.append(
                                    ".kicad_pro netclass_assignment referenced an unknown netclass (omitted)."
                                )
                        if scls_list:
                            new_assign[snet] = scls_list
                    else:
                        cs = str(cls_val)
                        if cs in orig_to_scrub_nc:
                            new_assign[snet] = orig_to_scrub_nc[cs]
                        elif cs in _PRESERVED_NETCLASSES:
                            new_assign[snet] = cs
                        else:
                            warnings.append(
                                ".kicad_pro netclass_assignment referenced an unknown netclass (omitted)."
                            )

            # Evaluate netclass_patterns locally and materialize explicit assignments
            raw_patterns = net_settings.get("netclass_patterns")
            if isinstance(raw_patterns, list) and raw_patterns:
                for pat_obj in raw_patterns:
                    if not isinstance(pat_obj, dict):
                        continue
                    pat = str(pat_obj.get("pattern") or "")
                    target_cls = str(pat_obj.get("netclass") or "Default")
                    if not pat:
                        continue
                    if target_cls in orig_to_scrub_nc:
                        scrub_cls = orig_to_scrub_nc[target_cls]
                    elif target_cls in _PRESERVED_NETCLASSES:
                        scrub_cls = target_cls
                    else:
                        warnings.append(
                            ".kicad_pro netclass_pattern targeted an unknown netclass (omitted)."
                        )
                        continue
                    matched_any = False
                    for orig_net, scrub_net in orig_to_scrub_net.items():
                        if fnmatch.fnmatchcase(orig_net, pat) or fnmatch.fnmatch(orig_net, pat):
                            matched_any = True
                            cur = new_assign.get(scrub_net)
                            if cur is None:
                                new_assign[scrub_net] = [scrub_cls]
                            elif isinstance(cur, list):
                                if scrub_cls not in cur:
                                    cur.append(scrub_cls)
                            elif cur != scrub_cls:
                                new_assign[scrub_net] = [cur, scrub_cls]
                    if not matched_any:
                        warnings.append(
                            ".kicad_pro netclass_pattern matched 0 board nets locally (omitted)."
                        )
                net_settings["netclass_patterns"] = []

            net_settings["netclass_assignments"] = new_assign

        if isinstance(ns, dict) and "meta" in ns:
            ns.pop("meta", None)

    return json.dumps(data, indent=2, sort_keys=True) + "\n", orig_to_scrub_nc, nc_count, warnings


def _diff_pair_stem_candidates(orig_net: str) -> set[str]:
    """Return all plausible KiCad `inDiffPair(...)` stem names for an original pair partner."""
    cands: set[str] = {orig_net, orig_net.rstrip("+-")}
    upper = orig_net.upper()
    for pos_suf, neg_suf in _DIFF_PAIR_SUFFIXES:
        for suf in (pos_suf, neg_suf):
            if len(orig_net) > len(suf) and upper.endswith(suf.upper()):
                stem = orig_net[:-len(suf)]
                if stem:
                    cands.add(stem)
                    # Also handle KiCad `_D+`/`_D-` where engineers pass `USB_D` instead of `USB_`
                    if suf.upper() in ("_D+", "_D-"):
                        cands.add(stem + "_D")
    return cands


def _scrub_dru_text(
    dru_text: str,
    orig_to_scrub_net: dict[str, str],
    orig_to_scrub_nc: dict[str, str],
    orig_to_scrub_ref: dict[str, str],
    orig_to_scrub_fp: dict[str, str] | None = None,
) -> tuple[str, int, list[str]]:
    """Scrub a KiCad `.kicad_dru` custom rules file.

    Fails CLOSED on parse errors or rules containing unmappable IP/wildcard selectors
    (omits the offending rule locally and emits a warning so zero plaintext leaks out).
    """
    warnings: list[str] = []
    fp_map = orig_to_scrub_fp or {}

    # Strip `#` comments while tracking quote & backslash state across newlines
    out_chars: list[str] = []
    in_q: str | None = None
    escaped = False
    i_ch = 0
    n_dru = len(dru_text)
    while i_ch < n_dru:
        ch = dru_text[i_ch]
        if in_q is not None:
            out_chars.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_q:
                in_q = None
            i_ch += 1
            continue
        if ch == "#":
            while i_ch < n_dru and dru_text[i_ch] != "\n":
                i_ch += 1
            continue
        if ch in ('"', "'"):
            in_q = ch
            escaped = False
        out_chars.append(ch)
        i_ch += 1

    stripped = "\n".join(ln.rstrip() for ln in "".join(out_chars).splitlines() if ln.strip())
    if not stripped.strip():
        return "", 0, warnings

    try:
        top = parse_sexpr(stripped, allow_hash_comments=True)
    except ValueError as exc:
        warnings.append(
            f".kicad_dru could not be parsed cleanly ({exc}); withheld outbound .kicad_dru to prevent IP leakage."
        )
        return "", 0, warnings

    # Precompute diff-pair stem -> scrubbed stem (e.g. DIFF_001)
    diff_stem_to_scrub: dict[str, str] = {}
    for orig_n, scrub_n in orig_to_scrub_net.items():
        if scrub_n.startswith("DIFF_") and (scrub_n.endswith("_P") or scrub_n.endswith("_N")):
            base_scrub = scrub_n[:-2]
            for cand in _diff_pair_stem_candidates(orig_n):
                diff_stem_to_scrub[cand] = base_scrub
                diff_stem_to_scrub[cand.lower()] = base_scrub

    valid_scrub_nets = set(orig_to_scrub_net.values())
    valid_scrub_nc = set(orig_to_scrub_nc.values()) | set(_PRESERVED_NETCLASSES)
    valid_scrub_refs = set(orig_to_scrub_ref.values())
    valid_scrub_fps = set(fp_map.values())

    rules_count = 0

    def _remap_condition(cond_str: str) -> tuple[str, bool]:
        drop_rule = False

        def _repl(m: re.Match[str]) -> str:
            nonlocal drop_rule
            fn = m.group("fn")
            q = m.group("q")
            val = m.group("val")
            fn_l = fn.lower()

            if _DRU_WILDCARD_RE.search(val):
                drop_rule = True
                warnings.append(
                    ".kicad_dru wildcard selector rule could not be deterministically remapped (rule omitted locally)."
                )
                return f"{fn}{q}OMITTED{q}"

            if "innetclass" in fn_l or fn_l.startswith("netclass"):
                if val in orig_to_scrub_nc:
                    mapped = orig_to_scrub_nc[val]
                elif val in valid_scrub_nc:
                    mapped = val
                else:
                    drop_rule = True
                    warnings.append(".kicad_dru rule referenced an unmapped netclass (rule omitted locally).")
                    mapped = "OMITTED"
            elif "reference" in fn_l:
                if val in orig_to_scrub_ref:
                    mapped = orig_to_scrub_ref[val]
                elif val in valid_scrub_refs:
                    mapped = val
                else:
                    drop_rule = True
                    warnings.append(".kicad_dru rule referenced an unmapped component reference (rule omitted locally).")
                    mapped = "OMITTED"
            elif "footprint" in fn_l:
                if val in fp_map:
                    mapped = fp_map[val]
                elif val in valid_scrub_fps:
                    mapped = val
                else:
                    drop_rule = True
                    warnings.append(".kicad_dru rule referenced an unmapped footprint name (rule omitted locally).")
                    mapped = "OMITTED"
            elif "indiffpair" in fn_l:
                if val in diff_stem_to_scrub:
                    mapped = diff_stem_to_scrub[val]
                elif val.lower() in diff_stem_to_scrub:
                    mapped = diff_stem_to_scrub[val.lower()]
                else:
                    drop_rule = True
                    warnings.append(".kicad_dru rule referenced an unmapped diff-pair selector (rule omitted locally).")
                    mapped = "OMITTED"
            elif "innet" in fn_l or "netname" in fn_l:
                if val in orig_to_scrub_net:
                    mapped = orig_to_scrub_net[val]
                elif val in valid_scrub_nets:
                    mapped = val
                else:
                    drop_rule = True
                    warnings.append(".kicad_dru rule referenced an unmapped net name (rule omitted locally).")
                    mapped = "OMITTED"
            else:
                # Value, Description, Datasheet, inComponentClass leak proprietary metadata
                drop_rule = True
                warnings.append(
                    f".kicad_dru rule using '{fn.strip(' (')}' metadata selector was omitted locally to prevent IP leakage."
                )
                mapped = "OMITTED"

            return f"{fn}{q}{mapped}{q}"

        if _DRU_REGEX_OP_RE.search(cond_str) and _DRU_HAS_NET_OR_REF_RE.search(cond_str):
            drop_rule = True
            warnings.append(
                ".kicad_dru condition uses regex operator (=~/!~) referencing design names (rule omitted locally)."
            )
            return "OMITTED", drop_rule
        updated = _DRU_QUOTED_CALL_RE.sub(_repl, cond_str)
        if not drop_rule and _DRU_WILDCARD_RE.search(updated) and _DRU_HAS_NET_OR_REF_RE.search(updated):
            drop_rule = True
            warnings.append(
                ".kicad_dru condition contains dynamic wildcard/regex referencing design names (rule omitted locally)."
            )
        return updated, drop_rule

    def _scrub_rule_node(node: list[Any]) -> bool:
        """Mutate rule node in place; return False if rule must be omitted for IP safety."""
        nonlocal rules_count
        drop = False
        for child in node[1:]:
            if isinstance(child, list) and child:
                ctag = str(child[0])
                if ctag == "condition" and len(child) >= 2:
                    new_cond, should_drop = _remap_condition(str(child[1]))
                    if should_drop:
                        drop = True
                    else:
                        child[1] = _QuotedStr(new_cond)
        if drop:
            return False
        if len(node) >= 2:
            rules_count += 1
            node[1] = _QuotedStr(f"R_{rules_count:03d}")
        return True

    out_chunks: list[str] = []
    for item in top:
        if not isinstance(item, list) or not item:
            continue
        if str(item[0]) == "rule":
            if not _scrub_rule_node(item):
                continue
        out_chunks.append(dump_sexpr(item, 0))
    return ("\n\n".join(out_chunks) + "\n") if out_chunks else "", rules_count, warnings


def _extract_pcb_footprints_map(
    pcb_root: list[Any],
    scrub_to_orig_fp: dict[str, str] | None = None,
) -> list[tuple[str, str, float, float, float]]:
    """Return sorted footprint pose tuples `(fp_lib_name, layer, x, y, angle)` for drift checks."""
    fp_rev = scrub_to_orig_fp or {}
    poses: list[tuple[str, str, float, float, float]] = []
    for fp in _find_children(pcb_root, "footprint"):
        raw_name = str(fp[1]) if len(fp) >= 2 else ""
        fp_name = fp_rev.get(raw_name, raw_name)
        layer = _node_layer_name(fp)
        at = _find_first(fp, "at")
        x = round(_safe_float(at[1]) if at and len(at) >= 2 else 0.0, 6)
        y = round(_safe_float(at[2]) if at and len(at) >= 3 else 0.0, 6)
        ang = round(_safe_float(at[3]) if at and len(at) >= 4 else 0.0, 6) % 360.0
        poses.append((fp_name, layer, x, y, ang))
    poses.sort()
    return poses


def _extract_edge_cuts_bbox(pcb_root: list[Any]) -> tuple[bool, int, tuple[float, float, float, float] | None]:
    """Check whether Edge.Cuts graphic primitives exist and estimate board bounding box."""
    xs: list[float] = []
    ys: list[float] = []
    edge_count = 0
    for tag in ("gr_line", "gr_rect", "gr_arc", "gr_circle", "gr_poly"):
        for item in _find_children(pcb_root, tag):
            if _node_layer_name(item) != "Edge.Cuts":
                continue
            edge_count += 1
            for pt_tag in ("start", "end", "mid", "center"):
                pt = _find_first(item, pt_tag)
                if pt and len(pt) >= 3:
                    xs.append(_safe_float(pt[1]))
                    ys.append(_safe_float(pt[2]))
            pts_node = _find_first(item, "pts")
            if pts_node:
                for xy in _find_children(pts_node, "xy"):
                    if len(xy) >= 3:
                        xs.append(_safe_float(xy[1]))
                        ys.append(_safe_float(xy[2]))
    if not xs or not ys:
        return False, edge_count, None
    return edge_count > 0, edge_count, (min(xs), min(ys), max(xs), max(ys))


def _zone_geometry_sig(zone_node: list[Any]) -> str:
    """Return a geometry signature for a zone (excluding filled_polygon and name)."""
    lyr = _node_layers_sig(zone_node)
    poly = _find_first(zone_node, "polygon")
    poly_s = dump_sexpr(poly, 0) if poly else ""
    is_td = "td" if _find_first(zone_node, "teardrop") is not None else "z"
    return hashlib.sha256(f"{is_td}|{lyr}|{poly_s}".encode("utf-8")).hexdigest()[:16]


def scrub_kicad_project(
    pcb_path: str,
    pro_path: str | None = None,
    dru_path: str | None = None,
    anonymize_refdes: bool = True,
) -> dict[str, Any]:
    """Scrub a KiCad PCB (plus sibling `.kicad_pro`/`.kicad_dru`) 100% locally.

    Never reads `.kicad_sch` files. Returns scrubbed texts, local reverse-lookup
    `scrub_map` (keep strictly on disk!), outbound byte counts, stats, and warnings.
    """
    pcb_p = Path(pcb_path)
    if not pcb_p.is_file():
        raise FileNotFoundError(f"PCB file not found: {pcb_path}")

    orig_pcb_text = pcb_p.read_text(encoding="utf-8", errors="replace")
    orig_pcb_sha = _sha256_text(orig_pcb_text)

    if pro_path is None:
        sib_pro = pcb_p.with_suffix(".kicad_pro")
        pro_path = str(sib_pro) if sib_pro.is_file() else None
    if dru_path is None:
        sib_dru = pcb_p.with_suffix(".kicad_dru")
        dru_path = str(sib_dru) if sib_dru.is_file() else None

    top_nodes = parse_sexpr(orig_pcb_text, allow_hash_comments=False)
    if not top_nodes or not isinstance(top_nodes[0], list) or str(top_nodes[0][0]) != "kicad_pcb":
        raise ValueError("Input file does not contain a valid (kicad_pcb ...) root S-expression.")
    root = top_nodes[0]

    # Collect original nets across BOTH KiCad 8/9 (integer IDs) and KiCad 10 (name-only strings)
    orig_nets_by_id, all_orig_nets, gnd_zone_names, uses_string_nets = _extract_all_board_nets(root)

    orig_to_scrub_net, scrub_to_orig_net, net_id_to_orig, diff_pairs = _build_net_pseudonym_map(
        orig_nets_by_id, set(), all_net_names=all_orig_nets, gnd_zone_names=gnd_zone_names
    )

    stats: dict[str, int] = {
        "title_blocks_stripped": 0,
        "graphic_texts_stripped": 0,
        "graphic_shapes_stripped": 0,
        "uuids_replaced": 0,
        "footprint_metadata_stripped": 0,
        "models_stripped": 0,
        "properties_stripped": 0,
        "values_cleared": 0,
        "refdes_anonymized": 0,
        "footprints_anonymized": 0,
        "nets_anonymized": len(orig_to_scrub_net),
        "diff_pairs_preserved": diff_pairs,
        "netclasses_anonymized": 0,
        "dru_rules_anonymized": 0,
        "schematics_included": 0,
    }
    warnings: list[str] = []
    orig_to_scrub_ref: dict[str, str] = {}
    orig_to_scrub_fp: dict[str, str] = {}
    orig_to_scrub_nc: dict[str, str] = {"Default": "Default"}
    ref_counter = 0
    fp_counter = 0

    def _remap_net_name(nm: str) -> str:
        return orig_to_scrub_net.get(nm, nm)

    def _remap_fp_name(fp_lib: str) -> str:
        nonlocal fp_counter
        if not fp_lib:
            return fp_lib
        if fp_lib not in orig_to_scrub_fp:
            fp_counter += 1
            orig_to_scrub_fp[fp_lib] = f"FP_{fp_counter:04d}"
            stats["footprints_anonymized"] += 1
        return orig_to_scrub_fp[fp_lib]

    new_root: list[Any] = [root[0]]
    for child in root[1:]:
        if not isinstance(child, list) or not child:
            new_root.append(child)
            continue
        tag = str(child[0])

        if tag == "title_block":
            if len(child) > 1:
                stats["title_blocks_stripped"] += 1
            new_root.append(["title_block"])
            continue

        if tag == "layers":
            clean_layers: list[Any] = [child[0]]
            for sub in child[1:]:
                if isinstance(sub, list) and len(sub) >= 4:
                    clean_layers.append(sub[:3])
                    stats["footprint_metadata_stripped"] += 1
                else:
                    clean_layers.append(sub)
            new_root.append(clean_layers)
            continue

        if tag == "setup":
            for sub in child[1:]:
                if isinstance(sub, list) and sub and str(sub[0]) == "stackup":
                    clean_su: list[Any] = [sub[0]]
                    for ssub in sub[1:]:
                        if isinstance(ssub, list) and ssub:
                            stag = str(ssub[0])
                            if stag == "notes":
                                stats["footprint_metadata_stripped"] += 1
                                continue
                            if stag == "layer":
                                for lsub in ssub[1:]:
                                    if isinstance(lsub, list) and len(lsub) >= 2 and str(lsub[0]) == "material":
                                        mat_val = str(lsub[1]).strip().lower()
                                        if mat_val not in _GENERIC_STACKUP_MATERIALS:
                                            lsub[1] = _QuotedStr("dielectric")
                        clean_su.append(ssub)
                    sub[:] = clean_su
            new_root.append(child)
            continue

        if tag in _STRIP_TOP_LEVEL_TAGS:
            stats["footprint_metadata_stripped"] += 1
            continue

        if tag in ("gr_text", "gr_text_box"):
            if _is_strip_layer(_node_layer_name(child)):
                stats["graphic_texts_stripped"] += 1
                continue
            new_root.append(child)
            continue

        if tag in _TOP_GRAPHIC_TAGS:
            if _is_strip_graphic_layer(_node_layer_name(child)):
                stats["graphic_shapes_stripped"] += 1
                continue
            new_root.append(child)
            continue

        if tag == "net":
            nid, nm = _parse_net_node(child)
            if nid is not None:
                if nid > 0 and len(child) >= 3:
                    child[2] = _QuotedStr(_remap_net_name(nm))
            elif nm and len(child) >= 2:
                child[1] = _QuotedStr(_remap_net_name(nm))
            new_root.append(child)
            continue

        if tag in ("segment", "via", "arc"):
            n_node = _find_first(child, "net")
            if n_node is not None:
                nid, nm = _parse_net_node(n_node)
                if nid is None and nm and len(n_node) >= 2:
                    n_node[1] = _QuotedStr(_remap_net_name(nm))
                elif nid is not None and nid > 0 and len(n_node) >= 3:
                    n_node[2] = _QuotedStr(_remap_net_name(nm))
            new_root.append(child)
            continue

        if tag == "net_class":
            # Legacy KiCad <=7 net_class blocks inside .kicad_pcb
            new_nc: list[Any] = [child[0]]
            if len(child) >= 2:
                raw_nc_name = str(child[1])
                mapped_nc, is_new = _map_netclass_name(raw_nc_name, orig_to_scrub_nc)
                if is_new:
                    stats["netclasses_anonymized"] += 1
                new_nc.append(_QuotedStr(mapped_nc))
            if len(child) >= 3:
                new_nc.append(_QuotedStr(""))  # strip legacy description
            for sub in child[3:]:
                if isinstance(sub, list) and sub and str(sub[0]) == "add_net" and len(sub) >= 2:
                    sub[1] = _QuotedStr(_remap_net_name(str(sub[1])))
                new_nc.append(sub)
            new_root.append(new_nc)
            continue

        if tag == "zone":
            zn_node = _find_first(child, "net")
            if zn_node is not None:
                nid, nm = _parse_net_node(zn_node)
                if nid is None and nm and len(zn_node) >= 2:
                    zn_node[1] = _QuotedStr(_remap_net_name(nm))
                elif nid is not None and nid > 0 and len(zn_node) >= 3:
                    zn_node[2] = _QuotedStr(_remap_net_name(nm))
            zn = _find_first(child, "net_name")
            if zn and len(zn) >= 2 and str(zn[1]):
                zn[1] = _QuotedStr(_remap_net_name(str(zn[1])))
            z_name = _find_first(child, "name")
            if z_name and len(z_name) >= 2:
                z_name[1] = _QuotedStr("")
            # Strip zone (placement ...) which carries schematic (sheetname ...) paths
            child[:] = [sub for sub in child if not (isinstance(sub, list) and sub and str(sub[0]) == "placement")]
            new_root.append(child)
            continue

        if tag == "footprint":
            orig_fp_lib = str(child[1]) if len(child) >= 2 else ""
            scrub_fp_lib = _remap_fp_name(orig_fp_lib)

            ref_val = ""
            for sub in child[1:]:
                if isinstance(sub, list) and sub:
                    st = str(sub[0])
                    if st == "property" and len(sub) >= 3 and str(sub[1]) == "Reference":
                        ref_val = str(sub[2])
                        break
                    if st == "fp_text" and len(sub) >= 3 and str(sub[1]) == "reference":
                        ref_val = str(sub[2])
                        break

            scrub_ref = ref_val
            if anonymize_refdes and ref_val:
                if ref_val not in orig_to_scrub_ref:
                    ref_counter += 1
                    orig_to_scrub_ref[ref_val] = f"C_{ref_counter:04d}"
                scrub_ref = orig_to_scrub_ref[ref_val]
                stats["refdes_anonymized"] += 1

            new_fp: list[Any] = [child[0]]
            if len(child) >= 2:
                new_fp.append(_QuotedStr(scrub_fp_lib))
            for sub in child[2:]:
                if not isinstance(sub, list) or not sub:
                    new_fp.append(sub)
                    continue
                st = str(sub[0])
                if st in _STRIP_FP_TAGS:
                    if st == "model":
                        stats["models_stripped"] += 1
                    else:
                        stats["footprint_metadata_stripped"] += 1
                    continue
                if st in _FP_GRAPHIC_TAGS:
                    if _is_strip_graphic_layer(_node_layer_name(sub)):
                        stats["graphic_shapes_stripped"] += 1
                        continue
                    new_fp.append(sub)
                    continue
                if st == "zone":
                    # Preserve footprint-embedded keepouts/copper zones, scrub identifying names
                    zn_node = _find_first(sub, "net")
                    if zn_node is not None:
                        nid, nm = _parse_net_node(zn_node)
                        if nid is None and nm and len(zn_node) >= 2:
                            zn_node[1] = _QuotedStr(_remap_net_name(nm))
                        elif nid is not None and nid > 0 and len(zn_node) >= 3:
                            zn_node[2] = _QuotedStr(_remap_net_name(nm))
                    zn = _find_first(sub, "net_name")
                    if zn and len(zn) >= 2 and str(zn[1]):
                        zn[1] = _QuotedStr(_remap_net_name(str(zn[1])))
                    z_name = _find_first(sub, "name")
                    if z_name and len(z_name) >= 2:
                        z_name[1] = _QuotedStr("")
                    sub[:] = [zch for zch in sub if not (isinstance(zch, list) and zch and str(zch[0]) == "placement")]
                    new_fp.append(sub)
                    continue
                if st == "property" and len(sub) >= 3:
                    pkey = str(sub[1])
                    if pkey == "Reference":
                        sub[2] = _QuotedStr(scrub_ref)
                        new_fp.append(sub)
                    elif pkey == "Value":
                        if str(sub[2]):
                            stats["values_cleared"] += 1
                        sub[2] = _QuotedStr("")
                        new_fp.append(sub)
                    elif pkey == "Footprint":
                        sub[2] = _QuotedStr(scrub_fp_lib)
                        new_fp.append(sub)
                    else:
                        stats["properties_stripped"] += 1
                    continue
                if st == "fp_text" and len(sub) >= 3:
                    ftype = str(sub[1])
                    if ftype == "reference":
                        sub[2] = _QuotedStr(scrub_ref)
                        new_fp.append(sub)
                    elif ftype == "value":
                        if str(sub[2]):
                            stats["values_cleared"] += 1
                        sub[2] = _QuotedStr("")
                        new_fp.append(sub)
                    elif ftype == "user":
                        if _is_strip_layer(_node_layer_name(sub)):
                            stats["graphic_texts_stripped"] += 1
                            continue
                        sub[2] = _QuotedStr("")
                        new_fp.append(sub)
                    else:
                        sub[2] = _QuotedStr("")
                        new_fp.append(sub)
                    continue
                if st == "pad":
                    new_pad: list[Any] = [sub[0]]
                    for psub in sub[1:]:
                        if isinstance(psub, list) and psub:
                            ptag = str(psub[0])
                            if ptag in _STRIP_PAD_TAGS:
                                stats["footprint_metadata_stripped"] += 1
                                continue
                            if ptag == "net":
                                pnid, pnm = _parse_net_node(psub)
                                if pnid is not None:
                                    if pnid > 0 and len(psub) >= 3:
                                        psub[2] = _QuotedStr(_remap_net_name(pnm))
                                elif pnm and len(psub) >= 2:
                                    psub[1] = _QuotedStr(_remap_net_name(pnm))
                        new_pad.append(psub)
                    new_fp.append(new_pad)
                    continue
                new_fp.append(sub)
            new_root.append(new_fp)
            continue

        new_root.append(child)

    nested_stripped = [0]
    _strip_nested_forbidden_tags(new_root, nested_stripped)
    stats["footprint_metadata_stripped"] += nested_stripped[0]

    uuid_counter = [0]
    _replace_uuids_recursive(new_root, uuid_counter)
    stats["uuids_replaced"] = uuid_counter[0]

    # Fail-closed post-scrub net verification: NEVER let unrenamed original nets slip through
    _, scrubbed_net_names, _, _ = _extract_all_board_nets(new_root)
    allowed_gnd = frozenset({"GND", "AGND", "DGND", "PGND"})
    orig_non_gnd = {n for n in all_orig_nets if n not in allowed_gnd}
    renamed_count = sum(1 for o, s in orig_to_scrub_net.items() if o != s)
    leaked_orig_nets = sorted(orig_non_gnd & scrubbed_net_names)
    if leaked_orig_nets or (orig_non_gnd and renamed_count == 0):
        raise ValueError(
            f"Blind-Copper safety block: {len(leaked_orig_nets)} original net name(s) "
            f"were not anonymized; upload blocked."
        )

    scrubbed_pcb_text = dump_sexpr(new_root, 0) + "\n"
    scrubbed_pcb_sha = _sha256_text(scrubbed_pcb_text)

    scrubbed_pro_text: str | None = None
    if pro_path and os.path.isfile(pro_path):
        raw_pro = Path(pro_path).read_text(encoding="utf-8", errors="replace")
        scrubbed_pro_text, orig_to_scrub_nc, nc_cnt, pro_warns = _scrub_pro_json(
            raw_pro, orig_to_scrub_net, seed_orig_to_scrub_nc=orig_to_scrub_nc
        )
        stats["netclasses_anonymized"] += nc_cnt
        warnings.extend(pro_warns)

    scrubbed_dru_text: str | None = None
    if dru_path and os.path.isfile(dru_path):
        raw_dru = Path(dru_path).read_text(encoding="utf-8", errors="replace")
        scrubbed_dru_text, dru_cnt, dru_warns = _scrub_dru_text(
            raw_dru,
            orig_to_scrub_net,
            orig_to_scrub_nc,
            orig_to_scrub_ref,
            orig_to_scrub_fp=orig_to_scrub_fp,
        )
        stats["dru_rules_anonymized"] = dru_cnt
        warnings.extend(dru_warns)

    outbound_bytes = len(scrubbed_pcb_text.encode("utf-8"))
    if scrubbed_pro_text is not None:
        outbound_bytes += len(scrubbed_pro_text.encode("utf-8"))
    if scrubbed_dru_text is not None:
        outbound_bytes += len(scrubbed_dru_text.encode("utf-8"))

    scrub_to_orig_fp = {v: k for k, v in orig_to_scrub_fp.items()}
    scrub_map = {
        "schema": "calligraphy_blind_copper_map_v2",
        "scrubber_version": SCRUBBER_VERSION,
        "original_filename": pcb_p.name,
        "original_pcb_sha256": orig_pcb_sha,
        "scrubbed_pcb_sha256": scrubbed_pcb_sha,
        "net_id_to_orig": net_id_to_orig,
        "orig_to_scrub_net": orig_to_scrub_net,
        "scrub_to_orig_net": scrub_to_orig_net,
        "orig_to_scrub_ref": orig_to_scrub_ref,
        "orig_to_scrub_fp": orig_to_scrub_fp,
        "scrub_to_orig_fp": scrub_to_orig_fp,
        "orig_to_scrub_netclass": orig_to_scrub_nc,
        "orig_uses_string_nets": uses_string_nets,
        "stats": stats,
        "warnings": warnings,
    }

    verification = verify_scrubbed_board(
        orig_pcb_text,
        scrubbed_pcb_text,
        scrub_map=scrub_map,
        check_refdes=anonymize_refdes,
        scrubbed_pro_text=scrubbed_pro_text,
        scrubbed_dru_text=scrubbed_dru_text,
    )
    if not verification["passed"]:
        raise ValueError(
            "Blind-Copper forensic verification failed closed: "
            + json.dumps(verification["leaks"])
        )

    return {
        "scrubbed_pcb_text": scrubbed_pcb_text,
        "scrubbed_pro_text": scrubbed_pro_text,
        "scrubbed_dru_text": scrubbed_dru_text,
        "scrub_map": scrub_map,
        "outbound_bytes_total": outbound_bytes,
        "stats": stats,
        "warnings": warnings,
        "verification": verification,
        "has_companion_rules": bool(scrubbed_pro_text is not None or scrubbed_dru_text),
    }


def build_outbound_zip_bytes(scrub_result: dict[str, Any], base_name: str = "blind_copper_board") -> bytes:
    """Bundle scrubbed `.kicad_pcb` + scrubbed `.kicad_pro`/`.kicad_dru` into an in-memory ZIP."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr(f"{base_name}.kicad_pcb", scrub_result["scrubbed_pcb_text"].encode("utf-8"))
        if scrub_result.get("scrubbed_pro_text") is not None:
            zf.writestr(f"{base_name}.kicad_pro", scrub_result["scrubbed_pro_text"].encode("utf-8"))
        if scrub_result.get("scrubbed_dru_text"):
            zf.writestr(f"{base_name}.kicad_dru", scrub_result["scrubbed_dru_text"].encode("utf-8"))
    return buf.getvalue()


def build_outbound_inspection_report(scrub_result: dict[str, Any], max_preview_lines: int = 80) -> str:
    """Build a plain-ASCII byte-level inspector showing exact outbound payload contents."""
    st = scrub_result["stats"]
    smap = scrub_result["scrub_map"]
    pcb_bytes = len(scrub_result["scrubbed_pcb_text"].encode("utf-8"))
    pro_bytes = len(scrub_result["scrubbed_pro_text"].encode("utf-8")) if scrub_result.get("scrubbed_pro_text") is not None else 0
    dru_bytes = len(scrub_result["scrubbed_dru_text"].encode("utf-8")) if scrub_result.get("scrubbed_dru_text") else 0

    lines = [
        f"Calligraphy EDA - Outbound Byte Inspector (Blind-Copper Mode v{SCRUBBER_VERSION})",
        "=" * 70,
        f"Total Outbound Payload : {scrub_result['outbound_bytes_total']} bytes (0 network calls made yet)",
        f"  blind_copper_board.kicad_pcb : {pcb_bytes} bytes",
    ]
    if pro_bytes:
        lines.append(f"  blind_copper_board.kicad_pro : {pro_bytes} bytes (numeric rules kept, patterns materialized)")
    if dru_bytes:
        lines.append(f"  blind_copper_board.kicad_dru : {dru_bytes} bytes (comments stripped, selectors remapped)")

    lines += [
        "  .kicad_sch schematics sent   : 0 (schematics stay offline)",
        "  scrub_map.json sent          : 0 (stored strictly on your local disk)",
        "",
        "Semantic IP Stripped Locally:",
        f"  Title blocks cleared         : {st['title_blocks_stripped']}",
        f"  Silkscreen/fab/user texts    : {st['graphic_texts_stripped']}",
        f"  Silkscreen/fab/user graphics : {st.get('graphic_shapes_stripped', 0)}",
        f"  Original KiCad UUIDs replaced: {st.get('uuids_replaced', 0)}",
        f"  Footprint MPN/custom props   : {st['properties_stripped']}",
        f"  Component values cleared     : {st['values_cleared']}",
        f"  Footprint lib IDs mapped     : {st.get('footprints_anonymized', 0)}",
        f"  Metadata/pin/group/tables    : {st['footprint_metadata_stripped']}",
        f"  3D model paths removed       : {st['models_stripped']}",
        f"  Reference designators mapped : {st['refdes_anonymized']}",
        f"  Net names pseudonymized      : {st['nets_anonymized']} ({st['diff_pairs_preserved']} diff pair(s) preserved)",
        f"  Custom netclasses mapped     : {st['netclasses_anonymized']}",
        f"  Custom .kicad_dru rules      : {st['dru_rules_anonymized']}",
    ]

    orig_to_scrub = smap.get("orig_to_scrub_net", {})
    if orig_to_scrub:
        lines.append("")
        lines.append("Sample Local Net Mapping (kept offline):")
        for orig_n, scrub_n in list(orig_to_scrub.items())[:12]:
            lines.append(f"  {orig_n}  ->  {scrub_n}")
        if len(orig_to_scrub) > 12:
            lines.append(f"  ... (+{len(orig_to_scrub) - 12} more nets in local scrub_map.json)")

    warns = scrub_result.get("warnings") or []
    if warns:
        lines.append("")
        lines.append("WARNINGS (Review Before Uploading):")
        for w in warns:
            lines.append(f"  [!] {w}")

    lines.append("")
    lines.append(f"Exact Outbound .kicad_pcb Preview (first {max_preview_lines} lines):")
    lines.append("-" * 70)
    preview_lines = scrub_result["scrubbed_pcb_text"].splitlines()
    lines.extend(preview_lines[:max_preview_lines])
    if len(preview_lines) > max_preview_lines:
        lines.append(f"... ({len(preview_lines) - max_preview_lines} more lines)")
    return "\n".join(lines)


def rehydrate_routed_pcb(
    original_pcb_text: str,
    routed_scrubbed_pcb_text: str,
    scrub_map: dict[str, Any],
) -> dict[str, Any]:
    """Merge routed copper from a scrubbed board back into the untouched original `.kicad_pcb`.

    Resolves EVERY routed net ID by name (`routed_id -> scrub_name -> orig_name -> orig_id`)
    so net-ID compaction/reordering cannot silently short nets. Verifies footprint pose
    (including layer and angle mod 360) invariance (0.000000 mm drift). Also preserves
    cloud-added `teardrops` settings and non-duplicate `zone` / teardrop copper zones.
    """
    orig_top = parse_sexpr(original_pcb_text, allow_hash_comments=False)
    routed_top = parse_sexpr(routed_scrubbed_pcb_text, allow_hash_comments=False)
    if not orig_top or str(orig_top[0][0]) != "kicad_pcb":
        raise ValueError("Original file is not a valid (kicad_pcb ...).")
    if not routed_top or str(routed_top[0][0]) != "kicad_pcb":
        raise ValueError("Routed file is not a valid (kicad_pcb ...).")

    orig_root = orig_top[0]
    routed_root = routed_top[0]

    scrub_to_orig_net: dict[str, str] = dict(scrub_map.get("scrub_to_orig_net") or {})
    scrub_to_orig_fp: dict[str, str] = dict(scrub_map.get("scrub_to_orig_fp") or {})

    # 1. Verify footprint count, layer & pose parity (0.000000 mm drift, angle mod 360)
    orig_fps = _extract_pcb_footprints_map(orig_root)
    routed_fps = _extract_pcb_footprints_map(routed_root, scrub_to_orig_fp=scrub_to_orig_fp)
    if len(orig_fps) != len(routed_fps):
        raise ValueError(
            f"Footprint count mismatch during rehydration: original={len(orig_fps)} routed={len(routed_fps)}."
        )
    max_drift = 0.0
    for (ofp, olyr, ox, oy, oang), (rfp, rlyr, rx, ry, rang) in zip(orig_fps, routed_fps):
        drift = max(abs(ox - rx), abs(oy - ry))
        if drift > max_drift:
            max_drift = drift
        if ofp != rfp or olyr != rlyr or drift > 1e-4 or _angle_diff_deg(oang, rang) > 1e-3:
            raise ValueError(
                f"Footprint drift detected during rehydration: {ofp}@{olyr}({ox},{oy},{oang}) "
                f"vs {rfp}@{rlyr}({rx},{ry},{rang})."
            )

    # 2. Build authoritative name-based net resolution supporting BOTH KiCad 8/9 and KiCad 10
    orig_nets_by_id, orig_all_nets, _, orig_uses_string_nets = _extract_all_board_nets(orig_root)
    orig_id_to_name: dict[int, str] = dict(orig_nets_by_id)
    orig_name_to_id: dict[str, int] = {nm: nid for nid, nm in orig_nets_by_id.items() if nm}

    routed_nets_by_id, _, _, _ = _extract_all_board_nets(routed_root)
    routed_id_to_name: dict[int, str] = dict(routed_nets_by_id)

    def _resolve_routed_net_to_orig(n_node: list[Any], tag: str) -> tuple[int | None, str]:
        rid, rname = _parse_net_node(n_node)
        if rid == 0:
            return 0, ""
        if rid is not None:
            rname = routed_id_to_name.get(rid, rname)
        if rname in scrub_to_orig_net:
            orig_name = scrub_to_orig_net[rname]
        elif rname in orig_all_nets:
            orig_name = rname
        else:
            raise ValueError(
                f"Routed {tag} net ({rid!r}, '{rname}') could not be resolved safely in scrub_map or original board."
            )
        if orig_name not in orig_all_nets and orig_name not in orig_name_to_id:
            raise ValueError(
                f"Net '{orig_name}' (from routed {tag} net {rid!r} '{rname}') is missing in original board."
            )
        return orig_name_to_id.get(orig_name), orig_name

    def _apply_orig_net_node(node: list[Any], n_node: list[Any], oid_val: int | None, orig_name: str) -> None:
        if oid_val is None or (orig_uses_string_nets and not orig_name_to_id):
            n_node[:] = ["net", _QuotedStr(orig_name)]
        elif len(n_node) >= 3:
            n_node[1] = str(oid_val)
            n_node[2] = _QuotedStr(orig_name)
        else:
            n_node[:] = ["net", str(oid_val)]

    def _remap_copper_node_net(node: list[Any], tag: str) -> None:
        n_node = _find_first(node, "net")
        if n_node and len(n_node) >= 2:
            oid_val, orig_name = _resolve_routed_net_to_orig(n_node, tag)
            _apply_orig_net_node(node, n_node, oid_val, orig_name)

    # 3. Extract routed copper nodes (segment, via, arc) with safe name-resolved net IDs
    routed_copper: list[list[Any]] = []
    seg_cnt = 0
    via_cnt = 0
    arc_cnt = 0
    for child in routed_root[1:]:
        if not isinstance(child, list) or not child:
            continue
        tag = str(child[0])
        if tag in ("segment", "via", "arc"):
            _remap_copper_node_net(child, tag)
            routed_copper.append(child)
            if tag == "segment":
                seg_cnt += 1
            elif tag == "via":
                via_cnt += 1
            elif tag == "arc":
                arc_cnt += 1

    # 4. Detect cloud-added zones (e.g. teardrop zones or newly generated pour zones)
    orig_zone_sigs: set[str] = set()
    for z in _find_children(orig_root, "zone"):
        orig_zone_sigs.add(_zone_geometry_sig(z))

    added_zones: list[list[Any]] = []
    for rz in _find_children(routed_root, "zone"):
        sig = _zone_geometry_sig(rz)
        is_teardrop_zone = _find_first(rz, "teardrop") is not None
        if sig in orig_zone_sigs and not is_teardrop_zone:
            continue
        if is_teardrop_zone and sig in orig_zone_sigs:
            continue
        # Remap net and net_name cleanly back to original board (KiCad 8/9 or KiCad 10 syntax)
        zn_node = _find_first(rz, "net")
        zn_name = _find_first(rz, "net_name")
        drop_legacy_net_name = False
        if zn_node and len(zn_node) >= 2:
            oid_val, orig_name = _resolve_routed_net_to_orig(zn_node, "zone")
            if oid_val is None or (orig_uses_string_nets and not orig_name_to_id):
                zn_node[:] = ["net", _QuotedStr(orig_name)]
                drop_legacy_net_name = True
            else:
                zn_node[:] = ["net", str(oid_val)]
                if zn_name and len(zn_name) >= 2:
                    zn_name[1] = _QuotedStr(orig_name)
        elif zn_name and len(zn_name) >= 2:
            rnm = str(zn_name[1])
            if rnm in scrub_to_orig_net:
                zn_name[1] = _QuotedStr(scrub_to_orig_net[rnm])
        # Strip stale filled_polygon (and legacy net_name on KiCad 10) so KiCad refills fresh on pressing B
        skip_zone_tags = ("filled_polygon", "net_name") if drop_legacy_net_name else ("filled_polygon",)
        cleaned_rz = [
            sub for sub in rz if not (isinstance(sub, list) and sub and str(sub[0]) in skip_zone_tags)
        ]
        added_zones.append(cleaned_rz)

    # Preserve cloud teardrops config block if present in routed setup and absent in original
    routed_setup = _find_first(routed_root, "setup")
    routed_teardrops = _find_first(routed_setup, "teardrops") if routed_setup else None

    # 5. Preserve original board verbatim, replacing only copper and clearing stale zone fills
    new_root: list[Any] = [orig_root[0]]
    for child in orig_root[1:]:
        if isinstance(child, list) and child:
            tag = str(child[0])
            if tag in ("segment", "via", "arc"):
                continue
            if tag == "zone":
                cleaned_zone = [
                    sub for sub in child if not (isinstance(sub, list) and sub and str(sub[0]) == "filled_polygon")
                ]
                new_root.append(cleaned_zone)
                continue
            if tag == "setup" and routed_teardrops is not None and _find_first(child, "teardrops") is None:
                child = list(child) + [routed_teardrops]
                new_root.append(child)
                continue
        new_root.append(child)

    new_root.extend(added_zones)
    new_root.extend(routed_copper)
    rehydrated_text = dump_sexpr(new_root, 0) + "\n"

    return {
        "rehydrated_pcb_text": rehydrated_text,
        "segments_merged": seg_cnt,
        "vias_merged": via_cnt,
        "arcs_merged": arc_cnt,
        "zones_added": len(added_zones),
        "max_footprint_drift_mm": round(max_drift, 6),
        "netlist_parity_ok": True,
    }


def _rehydrate_pro_json(routed_pro_text: str, scrub_map: dict[str, Any], target_pro_filename: str) -> str:
    """Restore scrubbed net and netclass names inside a companion `.kicad_pro` JSON file."""
    data = json.loads(routed_pro_text)
    scrub_to_orig_net = dict(scrub_map.get("scrub_to_orig_net") or {})
    orig_to_scrub_nc = dict(scrub_map.get("orig_to_scrub_netclass") or {})
    scrub_to_orig_nc = {v: k for k, v in orig_to_scrub_nc.items()}
    if isinstance(data, dict):
        if isinstance(data.get("meta"), dict):
            data["meta"]["filename"] = target_pro_filename
        ns = data.get("net_settings")
        if isinstance(ns, dict):
            if isinstance(ns.get("classes"), list):
                for cls_obj in ns["classes"]:
                    if isinstance(cls_obj, dict):
                        cn = str(cls_obj.get("name") or "")
                        if cn in scrub_to_orig_nc:
                            cls_obj["name"] = scrub_to_orig_nc[cn]
            if isinstance(ns.get("netclass_assignments"), dict):
                restored_assign: dict[str, Any] = {}
                for k, v in ns["netclass_assignments"].items():
                    rk = scrub_to_orig_net.get(str(k), str(k))
                    if isinstance(v, list):
                        restored_assign[rk] = [scrub_to_orig_nc.get(str(c), str(c)) for c in v]
                    else:
                        restored_assign[rk] = scrub_to_orig_nc.get(str(v), str(v))
                ns["netclass_assignments"] = restored_assign
    return json.dumps(data, indent=2) + "\n"


def verify_scrubbed_board(
    orig_pcb_text: str,
    scrubbed_pcb_text: str,
    scrub_map: dict[str, Any] | None = None,
    check_refdes: bool = True,
    scrubbed_pro_text: str | None = None,
    scrubbed_dru_text: str | None = None,
) -> dict[str, Any]:
    """Independent 10-check forensic leak and geometry verifier for scrubbed KiCad boards."""
    orig_top = parse_sexpr(orig_pcb_text, allow_hash_comments=False)
    scrub_top = parse_sexpr(scrubbed_pcb_text, allow_hash_comments=False)
    if not orig_top or not isinstance(orig_top[0], list) or str(orig_top[0][0]) != "kicad_pcb":
        raise ValueError("Original file is not a valid (kicad_pcb ...).")
    if not scrub_top or not isinstance(scrub_top[0], list) or str(scrub_top[0][0]) != "kicad_pcb":
        raise ValueError("Scrubbed file is not a valid (kicad_pcb ...).")
    orig_root = orig_top[0]
    scrub_root = scrub_top[0]

    allowed_gnd = frozenset({"GND", "AGND", "DGND", "PGND"})
    _, orig_nets, _, _ = _extract_all_board_nets(orig_root)
    _, scrub_nets, _, _ = _extract_all_board_nets(scrub_root)
    orig_non_gnd = {n for n in orig_nets if n not in allowed_gnd}
    ast_net_leaks = sorted(orig_non_gnd & scrub_nets)
    quoted_net_leaks = sorted(
        n for n in orig_non_gnd
        if len(n) > 1
        and n not in ast_net_leaks
        and n not in _KICAD_RESERVED_LITERALS
        and f'"{n}"' in scrubbed_pcb_text
    )
    net_leaks = sorted(set(ast_net_leaks) | set(quoted_net_leaks))

    # Original footprint library IDs, refdes, title_block strings, and MPNs
    orig_fp_ids: set[str] = set()
    orig_refdes: set[str] = set()
    orig_meta_secrets: set[str] = set()
    orig_pad_count = 0
    tb = _find_first(orig_root, "title_block")
    if tb:
        for sub in tb[1:]:
            if isinstance(sub, list) and len(sub) >= 2:
                val = str(sub[-1]).strip()
                if len(val) >= 4 and val not in _KICAD_RESERVED_LITERALS:
                    orig_meta_secrets.add(val)
    for fp in _find_children(orig_root, "footprint"):
        if len(fp) >= 2 and str(fp[1]):
            orig_fp_ids.add(str(fp[1]))
        for sub in fp[2:]:
            if not isinstance(sub, list) or not sub:
                continue
            st = str(sub[0])
            if st == "pad":
                orig_pad_count += 1
            elif st == "property" and len(sub) >= 3:
                pkey = str(sub[1])
                pval = str(sub[2]).strip()
                if pkey == "Reference" and pval:
                    orig_refdes.add(pval)
                elif pkey.upper() in ("MPN", "MFN", "MANF", "PARTNUMBER") and len(pval) >= 4:
                    orig_meta_secrets.add(pval)
            elif st == "fp_text" and len(sub) >= 3 and str(sub[1]) == "reference" and str(sub[2]):
                orig_refdes.add(str(sub[2]))

    metadata_string_leaks = sorted(s for s in orig_meta_secrets if f'"{s}"' in scrubbed_pcb_text)

    scrub_fp_ids: set[str] = set()
    scrub_refdes: set[str] = set()
    scrub_pad_count = 0
    forbidden_tags_found: set[str] = set()
    stripped_texts_found: list[str] = []
    stripped_shapes_found: list[str] = []
    check_tags = (
        _STRIP_TOP_LEVEL_TAGS
        | _STRIP_FP_TAGS
        | _STRIP_PAD_TAGS
        | _NESTED_FORBIDDEN_TAGS
        | {"placement"}
    )

    def _scan_tags(node: list[Any], in_fp: bool = False) -> None:
        tag = str(node[0]) if node else ""
        if tag in check_tags:
            forbidden_tags_found.add(tag)
        if tag in ("gr_text", "gr_text_box") and _is_strip_layer(_node_layer_name(node)):
            stripped_texts_found.append(f"{tag}@{_node_layer_name(node)}")
        if tag in _TOP_GRAPHIC_TAGS and _is_strip_graphic_layer(_node_layer_name(node)):
            stripped_shapes_found.append(f"{tag}@{_node_layer_name(node)}")
        if in_fp and tag in _FP_GRAPHIC_TAGS and _is_strip_graphic_layer(_node_layer_name(node)):
            stripped_shapes_found.append(f"{tag}@{_node_layer_name(node)}")
        for sub in node[1:]:
            if isinstance(sub, list) and sub:
                _scan_tags(sub, in_fp=in_fp or (tag == "footprint"))

    for ch in scrub_root[1:]:
        if not isinstance(ch, list) or not ch:
            continue
        _scan_tags(ch, in_fp=False)
        if str(ch[0]) == "footprint":
            if len(ch) >= 2 and str(ch[1]):
                scrub_fp_ids.add(str(ch[1]))
            for sub in ch[2:]:
                if not isinstance(sub, list) or not sub:
                    continue
                st = str(sub[0])
                if st == "pad":
                    scrub_pad_count += 1
                elif st == "property" and len(sub) >= 3 and str(sub[1]) == "Reference" and str(sub[2]):
                    scrub_refdes.add(str(sub[2]))
                elif st == "fp_text" and len(sub) >= 3 and str(sub[1]) == "reference" and str(sub[2]):
                    scrub_refdes.add(str(sub[2]))

    fp_id_leaks = sorted(f for f in (orig_fp_ids & scrub_fp_ids) if not re.match(r"^FP_\d{4}$", f))
    refdes_leaks = (
        sorted(r for r in (orig_refdes & scrub_refdes) if not re.match(r"^C_\d{4}$", r))
        if check_refdes
        else []
    )

    def _collect_uuids(node: list[Any], out: set[str]) -> None:
        if not node:
            return
        tag = str(node[0])
        if tag in ("uuid", "tstamp") and len(node) >= 2:
            out.add(str(node[1]))
            return
        for ch in node[1:]:
            if isinstance(ch, list) and ch:
                _collect_uuids(ch, out)

    orig_uuids: set[str] = set()
    scrub_uuids: set[str] = set()
    _collect_uuids(orig_root, orig_uuids)
    _collect_uuids(scrub_root, scrub_uuids)
    uuid_overlap = sorted(orig_uuids & scrub_uuids)

    # Pose parity (using scrub_to_orig_fp from scrub_map when provided)
    scrub_to_orig_fp = dict((scrub_map or {}).get("scrub_to_orig_fp") or {})
    orig_fps = _extract_pcb_footprints_map(orig_root)
    scrub_fps = _extract_pcb_footprints_map(scrub_root, scrub_to_orig_fp=scrub_to_orig_fp)
    max_drift = 0.0
    pose_parity_ok = len(orig_fps) == len(scrub_fps)
    if pose_parity_ok:
        for (ofp, olyr, ox, oy, oang), (sfp, slyr, sx, sy, sang) in zip(orig_fps, scrub_fps):
            drift = max(abs(ox - sx), abs(oy - sy))
            if drift > max_drift:
                max_drift = drift
            if (scrub_to_orig_fp and ofp != sfp) or olyr != slyr or drift > 1e-4 or _angle_diff_deg(oang, sang) > 1e-3:
                pose_parity_ok = False

    orig_has_edge, orig_edge_cnt, _ = _extract_edge_cuts_bbox(orig_root)
    scrub_has_edge, scrub_edge_cnt, _ = _extract_edge_cuts_bbox(scrub_root)
    geometry_ok = (orig_pad_count == scrub_pad_count) and (orig_has_edge == scrub_has_edge) and (orig_edge_cnt == scrub_edge_cnt)

    # 10th check: companion .kicad_pro and .kicad_dru leak verification
    companion_leaks: list[str] = []
    if scrubbed_pro_text is not None:
        try:
            pdata = json.loads(scrubbed_pro_text)
        except Exception:
            pdata = None
            companion_leaks.append("pro:invalid_json")
        if isinstance(pdata, dict):
            for bad_k in (*_PRO_STRIP_TOP_KEYS, "drc_exclusions", "component_classes"):
                if bad_k in pdata:
                    companion_leaks.append(f"pro:key:{bad_k}")
            if isinstance(pdata.get("board"), dict):
                for bad_k in ("drc_exclusions", "component_classes"):
                    if bad_k in pdata["board"]:
                        companion_leaks.append(f"pro:board.{bad_k}")
                if isinstance(pdata["board"].get("design_settings"), dict):
                    for bad_k in ("drc_exclusions", "component_classes"):
                        if bad_k in pdata["board"]["design_settings"]:
                            companion_leaks.append(f"pro:board.design_settings.{bad_k}")
            if pdata.get("text_variables"):
                companion_leaks.append("pro:text_variables_nonempty")
            pns = pdata.get("net_settings")
            if isinstance(pns, dict):
                for bad_k in ("drc_exclusions", "component_classes"):
                    if bad_k in pns:
                        companion_leaks.append(f"pro:net_settings.{bad_k}")
                if pns.get("netclass_patterns"):
                    companion_leaks.append("pro:netclass_patterns_nonempty")
                if isinstance(pns.get("netclass_assignments"), dict):
                    for k in pns["netclass_assignments"]:
                        if k in orig_non_gnd:
                            companion_leaks.append(f"pro:net_assignment:{k}")
            for nm in orig_non_gnd:
                if len(nm) > 1 and nm not in _KICAD_RESERVED_LITERALS and f'"{nm}"' in scrubbed_pro_text:
                    companion_leaks.append(f"pro:net:{nm}")
    if scrubbed_dru_text:
        if _DRU_REGEX_OP_RE.search(scrubbed_dru_text) and _DRU_HAS_NET_OR_REF_RE.search(scrubbed_dru_text):
            companion_leaks.append("dru:regex_operator")
        for tok in sorted(orig_non_gnd | orig_fp_ids | (orig_refdes if check_refdes else set())):
            if len(tok) > 1 and tok not in _KICAD_RESERVED_LITERALS:
                if f'"{tok}"' in scrubbed_dru_text or f"'{tok}'" in scrubbed_dru_text:
                    companion_leaks.append(f"dru:literal:{tok}")

    checks = {
        "zero_net_name_leaks": len(net_leaks) == 0,
        "zero_footprint_id_leaks": len(fp_id_leaks) == 0,
        "zero_refdes_leaks": len(refdes_leaks) == 0,
        "zero_uuid_overlap": len(uuid_overlap) == 0,
        "zero_forbidden_metadata_tags": len(forbidden_tags_found) == 0 and len(metadata_string_leaks) == 0,
        "zero_stripped_layer_texts": len(stripped_texts_found) == 0,
        "zero_stripped_layer_graphics": len(stripped_shapes_found) == 0,
        "zero_companion_rule_leaks": len(companion_leaks) == 0,
        "footprint_pose_parity": pose_parity_ok,
        "pad_and_outline_parity": geometry_ok,
    }
    return {
        "passed": all(checks.values()),
        "checks": checks,
        "leaks": {
            "net_names": net_leaks[:50],
            "footprint_ids": fp_id_leaks[:50],
            "refdes": refdes_leaks[:50],
            "uuid_overlap_count": len(uuid_overlap),
            "forbidden_tags": sorted(forbidden_tags_found),
            "metadata_strings": metadata_string_leaks[:25],
            "stripped_layer_texts": stripped_texts_found[:25],
            "stripped_layer_graphics_count": len(stripped_shapes_found),
            "companion_rule_leaks": companion_leaks[:50],
        },
        "summary": {
            "orig_nets": len(orig_nets),
            "scrub_nets": len(scrub_nets),
            "orig_footprints": len(orig_fps),
            "scrub_footprints": len(scrub_fps),
            "orig_pads": orig_pad_count,
            "scrub_pads": scrub_pad_count,
            "orig_uuids": len(orig_uuids),
            "scrub_uuids": len(scrub_uuids),
            "orig_edge_cuts": orig_edge_cnt,
            "scrub_edge_cuts": scrub_edge_cnt,
            "max_footprint_drift_mm": round(max_drift, 6),
        },
    }


def run_offline_preflight_audit(pcb_path: str) -> dict[str, Any]:
    """Run a 100% offline pre-flight readiness check on a `.kicad_pcb` (zero network calls)."""
    p = Path(pcb_path)
    if not p.is_file():
        raise FileNotFoundError(f"PCB file not found: {pcb_path}")

    text = p.read_text(encoding="utf-8", errors="replace")
    top = parse_sexpr(text, allow_hash_comments=False)
    if not top or not isinstance(top[0], list) or str(top[0][0]) != "kicad_pcb":
        raise ValueError("Invalid KiCad PCB file: missing (kicad_pcb ...) root.")
    root = top[0]

    layers_node = _find_first(root, "layers")
    cu_layers = 0
    if layers_node:
        for entry in layers_node[1:]:
            if isinstance(entry, list) and len(entry) >= 2 and str(entry[1]) in _COPPER_LAYER_NAMES:
                cu_layers += 1

    fps = _find_children(root, "footprint")
    smd_pads = 0
    tht_pads = 0
    for fp in fps:
        for pad in _find_children(fp, "pad"):
            ptype = str(pad[2]) if len(pad) >= 3 else ""
            if ptype == "smd":
                smd_pads += 1
            elif ptype in ("thru_hole", "np_thru_hole"):
                tht_pads += 1

    _, all_nets_preflight, _, _ = _extract_all_board_nets(root)
    nets = sorted(all_nets_preflight)
    zones = _find_children(root, "zone")
    tracks = (
        len(_find_children(root, "segment"))
        + len(_find_children(root, "via"))
        + len(_find_children(root, "arc"))
    )
    has_outline, edge_cnt, bbox = _extract_edge_cuts_bbox(root)
    sib_pro = p.with_suffix(".kicad_pro")
    sib_dru = p.with_suffix(".kicad_dru")

    total_pads = smd_pads + tht_pads
    warnings: list[str] = []
    if not has_outline:
        warnings.append("No Edge.Cuts board outline found (add a closed outline before routing).")
    if len(nets) == 0:
        warnings.append("0 non-empty nets found on board.")
    if cu_layers > 4 and total_pads > 1300:
        warnings.append(f"High-density {cu_layers}L / {total_pads} pads requires Concierge review.")
    elif cu_layers <= 4 and total_pads > 600:
        warnings.append(f"Board has {total_pads} pads (>600 self-serve copper cap); routes to Concierge.")
    if not sib_pro.is_file():
        warnings.append("No sibling .kicad_pro found (cloud will use selected fab-rule profile).")

    if cu_layers <= 2 and total_pads <= 250:
        est_tier = "$0 OPENHW (public OSI repo) or $19 copper"
    elif cu_layers <= 2 and total_pads <= 600:
        est_tier = "$19 self-serve copper"
    elif cu_layers <= 4 and total_pads <= 600:
        est_tier = "$29-$49 self-serve copper / $149-$295 turnkey"
    elif 6 <= cu_layers <= 8 and total_pads <= 1300:
        est_tier = "$495-$1,495 pre-flight-qualified auto"
    else:
        est_tier = "$1,495+ Concierge (scoped directly)"

    return {
        "ok": True,
        "offline_only": True,
        "network_calls": 0,
        "copper_layers": cu_layers,
        "footprints": len(fps),
        "total_pads": total_pads,
        "smd_pads": smd_pads,
        "tht_pads": tht_pads,
        "net_count": len(nets),
        "zone_count": len(zones),
        "track_items": tracks,
        "has_edge_cuts": has_outline,
        "edge_cuts_count": edge_cnt,
        "board_size_mm": (round(bbox[2] - bbox[0], 2), round(bbox[3] - bbox[1], 2)) if bbox else None,
        "has_kicad_pro": sib_pro.is_file(),
        "has_kicad_dru": sib_dru.is_file(),
        "estimated_tier": est_tier,
        "warnings": warnings,
    }


def _cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Calligraphy EDA MIT Local Blind-Copper IP Scrubber (100% offline, zero network calls)"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pre = sub.add_parser("preflight", help="Run zero-network local pre-flight audit")
    p_pre.add_argument("pcb", help="Path to .kicad_pcb")
    p_pre.add_argument("--json", action="store_true", help="Emit JSON output")

    p_ins = sub.add_parser("inspect", help="Print exact outbound byte inspection report without writing")
    p_ins.add_argument("pcb", help="Path to .kicad_pcb")
    p_ins.add_argument("--pro", default=None, help="Optional .kicad_pro path")
    p_ins.add_argument("--dru", default=None, help="Optional .kicad_dru path")
    p_ins.add_argument("--preview-lines", type=int, default=80, help="Lines of scrubbed PCB to preview")
    p_ins.add_argument("--json", action="store_true", help="Emit JSON verification summary")

    p_scr = sub.add_parser("scrub", help="Write anonymized copper files and local scrub_map.json")
    p_scr.add_argument("pcb", help="Path to .kicad_pcb")
    p_scr.add_argument("--pro", default=None, help="Optional .kicad_pro path")
    p_scr.add_argument("--dru", default=None, help="Optional .kicad_dru path")
    p_scr.add_argument("--out-dir", required=True, help="Output directory for scrubbed files")
    p_scr.add_argument("--map-out", default=None, help="Optional separate private path for scrub_map.json (defaults to <out-dir>/scrub_map.json)")
    p_scr.add_argument("--keep-refdes", action="store_true", help="Do not anonymize reference designators")
    p_scr.add_argument("--zip", action="store_true", help="Also write blind_copper_board.zip bundle")
    p_scr.add_argument("--json", action="store_true", help="Emit JSON summary")

    p_ver = sub.add_parser("verify", help="Run independent 10-check forensic leak audit against original PCB")
    p_ver.add_argument("original_pcb", help="Untouched original .kicad_pcb")
    p_ver.add_argument("scrubbed_pcb", help="Anonymized .kicad_pcb to audit")
    p_ver.add_argument("--scrubbed-pro", default=None, help="Optional scrubbed .kicad_pro to audit")
    p_ver.add_argument("--scrubbed-dru", default=None, help="Optional scrubbed .kicad_dru to audit")
    p_ver.add_argument("--scrub-map", default=None, help="Optional scrub_map.json for footprint ID pose check")
    p_ver.add_argument("--keep-refdes", action="store_true", help="Skip refdes leak check")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")

    p_reh = sub.add_parser("rehydrate", help="Merge routed scrubbed copper back into original .kicad_pcb")
    p_reh.add_argument("original_pcb", help="Untouched original .kicad_pcb")
    p_reh.add_argument("routed_scrubbed_pcb", help="Returned routed scrubbed .kicad_pcb or .zip bundle")
    p_reh.add_argument("scrub_map", help="Local scrub_map.json created by scrub")
    p_reh.add_argument("--out", required=True, help="Destination path for rehydrated .kicad_pcb")
    p_reh.add_argument("--json", action="store_true", help="Emit JSON summary")

    args = parser.parse_args(argv)

    if args.cmd == "preflight":
        print(json.dumps(run_offline_preflight_audit(args.pcb), indent=2))
        return 0
    if args.cmd == "inspect":
        res = scrub_kicad_project(args.pcb, pro_path=args.pro, dru_path=args.dru)
        ver = res["verification"]
        passed_cnt = sum(1 for v in ver["checks"].values() if v)
        total_cnt = len(ver["checks"])
        if args.json:
            print(json.dumps({"stats": res["stats"], "warnings": res["warnings"], "verification": ver}, indent=2))
        else:
            print(build_outbound_inspection_report(res, max_preview_lines=args.preview_lines))
            print(f"\nForensic Verify: {'PASS' if ver['passed'] else 'FAIL'} ({passed_cnt}/{total_cnt})", flush=True)
        return 0 if ver["passed"] else 1
    if args.cmd == "scrub":
        res = scrub_kicad_project(
            args.pcb,
            pro_path=args.pro,
            dru_path=args.dru,
            anonymize_refdes=not args.keep_refdes,
        )
        ver = res["verification"]
        passed_cnt = sum(1 for v in ver["checks"].values() if v)
        total_cnt = len(ver["checks"])
        if not ver["passed"]:
            print(json.dumps({"ok": False, "error": "Forensic verification failed closed.", "verification": ver}, indent=2), file=sys.stderr)
            return 1
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        pcb_out = out_dir / "blind_copper_board.kicad_pcb"
        pcb_out.write_text(res["scrubbed_pcb_text"], encoding="utf-8")
        if res.get("scrubbed_pro_text") is not None:
            (out_dir / "blind_copper_board.kicad_pro").write_text(res["scrubbed_pro_text"], encoding="utf-8")
        if res.get("scrubbed_dru_text"):
            (out_dir / "blind_copper_board.kicad_dru").write_text(res["scrubbed_dru_text"], encoding="utf-8")
        zip_out_path = None
        if args.zip:
            zip_out_path = out_dir / "blind_copper_board.zip"
            zip_out_path.write_bytes(build_outbound_zip_bytes(res, base_name="blind_copper_board"))
        map_path = Path(args.map_out) if args.map_out else (out_dir / "scrub_map.json")
        map_path.parent.mkdir(parents=True, exist_ok=True)
        o_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(map_path), o_flags, 0o600)
        mf = None
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            mf = os.fdopen(fd, "w", encoding="utf-8")
            mf.write(json.dumps(res["scrub_map"], indent=2) + "\n")
        finally:
            if mf is not None:
                mf.close()
            else:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if args.json:
            print(json.dumps({
                "ok": True,
                "scrubbed_pcb": str(pcb_out),
                "scrubbed_zip": str(zip_out_path) if zip_out_path else None,
                "scrub_map": str(map_path),
                "outbound_bytes_total": res["outbound_bytes_total"],
                "stats": res["stats"],
                "warnings": res["warnings"],
                "verification": ver,
            }, indent=2))
        else:
            print(build_outbound_inspection_report(res, max_preview_lines=20))
            if zip_out_path:
                print(f"\nZIP Bundle Saved: {zip_out_path} ({zip_out_path.stat().st_size} bytes)")
            print(f"Forensic Verify: PASS ({passed_cnt}/{total_cnt}) | scrub_map saved (0600): {map_path}")
            print("WARNING: KEEP scrub_map.json PRIVATE (NEVER UPLOAD). Losing it permanently prevents restoring original net names.")
        return 0
    if args.cmd == "verify":
        orig_txt = Path(args.original_pcb).read_text(encoding="utf-8", errors="replace")
        scrub_txt = Path(args.scrubbed_pcb).read_text(encoding="utf-8", errors="replace")
        scrub_pro_txt = Path(args.scrubbed_pro).read_text(encoding="utf-8", errors="replace") if args.scrubbed_pro else None
        scrub_dru_txt = Path(args.scrubbed_dru).read_text(encoding="utf-8", errors="replace") if args.scrubbed_dru else None
        smap = json.loads(Path(args.scrub_map).read_text(encoding="utf-8")) if args.scrub_map else None
        ver = verify_scrubbed_board(
            orig_txt,
            scrub_txt,
            scrub_map=smap,
            check_refdes=not args.keep_refdes,
            scrubbed_pro_text=scrub_pro_txt,
            scrubbed_dru_text=scrub_dru_txt,
        )
        if args.json:
            print(json.dumps(ver, indent=2))
        else:
            status = "PASS" if ver["passed"] else "FAIL"
            passed_cnt = sum(1 for v in ver["checks"].values() if v)
            print(f"Blind-Copper Forensic Verification: {status} ({passed_cnt}/{len(ver['checks'])} checks)")
            for k, v in ver["checks"].items():
                print(f"  [{'PASS' if v else 'FAIL'}] {k}")
            if not ver["passed"]:
                print("\nLeaks detected:")
                print(json.dumps(ver["leaks"], indent=2))
        return 0 if ver["passed"] else 1
    if args.cmd == "rehydrate":
        orig_txt = Path(args.original_pcb).read_text(encoding="utf-8", errors="replace")
        smap = json.loads(Path(args.scrub_map).read_text(encoding="utf-8"))
        routed_p = Path(args.routed_scrubbed_pcb)
        companion_pro_bytes: bytes | None = None
        if routed_p.suffix.lower() == ".zip":
            with zipfile.ZipFile(routed_p, "r") as zf:
                infos = zf.infolist()
                if len(infos) > _MAX_ZIP_ENTRIES:
                    raise ValueError(f"Refusing ZIP with too many entries ({len(infos)} > {_MAX_ZIP_ENTRIES}).")
                pcb_members = [m.filename for m in infos if m.filename.lower().endswith(".kicad_pcb") and not m.filename.startswith("__MACOSX")]
                if not pcb_members:
                    raise ValueError(f"No .kicad_pcb found inside {routed_p}")
                routed_txt = _read_zip_member_bounded(zf, pcb_members[0], _MAX_ZIP_ENTRY_BYTES).decode("utf-8", errors="replace")
                pro_members = [m.filename for m in infos if m.filename.lower().endswith(".kicad_pro") and not m.filename.startswith("__MACOSX")]
                if pro_members:
                    companion_pro_bytes = _read_zip_member_bounded(zf, pro_members[0], _MAX_PRO_BYTES)
        else:
            routed_txt = routed_p.read_text(encoding="utf-8", errors="replace")
        out = rehydrate_routed_pcb(orig_txt, routed_txt, smap)
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(out["rehydrated_pcb_text"], encoding="utf-8")
        saved_pro_path = None
        if companion_pro_bytes is not None:
            sib_pro = out_p.with_suffix(".kicad_pro")
            if not sib_pro.exists():
                restored_pro = _rehydrate_pro_json(companion_pro_bytes.decode("utf-8", errors="replace"), smap, sib_pro.name)
                sib_pro.write_text(restored_pro, encoding="utf-8")
                saved_pro_path = str(sib_pro)
        summary = {k: v for k, v in out.items() if k != "rehydrated_pcb_text"}
        if saved_pro_path:
            summary["companion_pro_saved"] = saved_pro_path
        print(json.dumps(summary, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())
