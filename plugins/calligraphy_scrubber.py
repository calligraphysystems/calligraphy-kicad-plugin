"""MIT-licensed, zero-dependency local Blind-Copper IP Scrubber for KiCad 8/9/10/11.

Runs 100% offline on the engineer's machine BEFORE any file leaves disk.
- Never reads or uploads `.kicad_sch` schematics.
- Strips title blocks, silkscreen/fab/user graphic text, footprint descriptions,
  tags, schematic sheet paths, 3D model paths, MPNs, BOM values, and custom properties.
- Deterministically pseudonymizes net names, custom netclasses, and reference
  designators consistently across `.kicad_pcb`, `.kicad_pro`, and `.kicad_dru`
  while preserving differential-pair suffixes (`_P`/`_N`), ground/power zone
  bindings, netclass clearances/widths, and exact pad coordinates (0.000000 mm drift).
- Emits an auditable plain-ASCII outbound byte-inspection report before upload.
- Re-hydrates returned routed copper (`segment`, `via`, `arc`) back into the
  untouched original `.kicad_pcb` strictly locally, verifying net-ID and
  footprint-position parity.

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
import zipfile
from pathlib import Path
from typing import Any


SCRUBBER_VERSION = "1.0.0"

_STRIP_TEXT_LAYERS = frozenset({
    "F.SilkS",
    "B.SilkS",
    "F.Silkscreen",
    "B.Silkscreen",
    "F.Fab",
    "B.Fab",
    "Cmts.User",
    "Eco1.User",
    "Eco2.User",
})

_KEEP_FP_PROPERTIES = frozenset({"Reference", "Value", "Footprint"})

_STRIP_FP_TAGS = frozenset({
    "descr",
    "tags",
    "path",
    "sheetname",
    "sheetfile",
    "model",
})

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

_DRU_QUOTED_CALL_RE = re.compile(
    r"""(?P<fn>\b(?:inNet|inDiffPair|NetName|NetClass|Reference|Footprint|MemberOfFootprint)\b(?:\s*\(\s*|\s*[!=]=\s*))(?P<q>['"])(?P<val>(?:\\.|[^\\'"])*)(?P=q)""",
    re.IGNORECASE,
)
_DRU_WILDCARD_RE = re.compile(r"[*?]|regex\s*\(", re.IGNORECASE)
_DRU_HAS_NET_OR_REF_RE = re.compile(
    r"\b(?:NetName|inNet|inDiffPair|Reference|Footprint|Value|Description|Datasheet|inComponentClass)\b",
    re.IGNORECASE,
)


class _QuotedStr(str):
    """String token originating from a double-quoted KiCad S-expression literal."""


def parse_sexpr(text: str) -> list[Any]:
    """Parse a KiCad S-expression string into nested Python lists, atoms, and _QuotedStr."""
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
        elif ch == "#":
            # Line comment (allowed in .kicad_dru)
            j = text.find("\n", i)
            i = n if j == -1 else j + 1
        elif ch == '"':
            i += 1
            buf: list[str] = []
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
                    break
                else:
                    buf.append(c)
                    i += 1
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

    # Keep short single-nested expressions compact unless top-level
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


def _node_layer_name(node: list[Any]) -> str:
    lyr = _find_first(node, "layer")
    if lyr and len(lyr) >= 2:
        return str(lyr[1])
    return ""


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(str(val))
    except (ValueError, TypeError):
        return default


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _build_net_pseudonym_map(
    orig_nets_by_id: dict[int, str],
    gnd_zone_net_ids: set[int],
) -> tuple[dict[str, str], dict[str, str], dict[str, str], int]:
    """Deterministically map non-zero net names to role-preserving opaque tokens.

    Preserves differential-pair `_P`/`_N` partner suffixes, ground (`GND_NNN`),
    and power (`PWR_NNN`) role cues without leaking product or schematic semantics.
    """
    unique_names = sorted({n for nid, n in orig_nets_by_id.items() if nid > 0 and n})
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

    # Pass 2: Ground nets (name pattern or bound to a GND-named zone)
    gnd_name_set = {
        orig_nets_by_id[nid] for nid in gnd_zone_net_ids if nid in orig_nets_by_id and orig_nets_by_id[nid]
    }
    gnd_idx = 0
    for nm in unique_names:
        if nm in orig_to_scrub:
            continue
        if nm in gnd_name_set or _GND_EXACT_OR_RE.match(nm.lstrip("/")):
            gnd_idx += 1
            orig_to_scrub[nm] = f"GND_{gnd_idx:03d}"

    # Pass 3: Power nets
    pwr_idx = 0
    for nm in unique_names:
        if nm in orig_to_scrub:
            continue
        if _PWR_RE.match(nm.lstrip("/")):
            pwr_idx += 1
            orig_to_scrub[nm] = f"PWR_{pwr_idx:03d}"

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


def _scrub_pro_json(
    pro_text: str,
    orig_to_scrub_net: dict[str, str],
) -> tuple[str, dict[str, str], int, list[str]]:
    """Scrub a `.kicad_pro` JSON file while preserving all numeric netclass rules."""
    data = json.loads(pro_text)
    warnings: list[str] = []
    orig_to_scrub_nc: dict[str, str] = {"Default": "Default"}
    nc_count = 0

    if isinstance(data, dict):
        # Strip identifying metadata/text variables
        if isinstance(data.get("meta"), dict):
            data["meta"] = {"filename": "blind_copper_board.kicad_pro", "version": data["meta"].get("version", 1)}
        if "text_variables" in data:
            data["text_variables"] = {}

        ns = data.get("board", {}).get("design_settings", {})
        net_settings = data.get("net_settings")
        if isinstance(net_settings, dict):
            # 1. Anonymize custom netclasses
            classes = net_settings.get("classes")
            if isinstance(classes, list):
                for cls_obj in classes:
                    if not isinstance(cls_obj, dict):
                        continue
                    cname = str(cls_obj.get("name") or "")
                    if cname and cname != "Default":
                        if cname not in orig_to_scrub_nc:
                            nc_count += 1
                            orig_to_scrub_nc[cname] = f"NC_{nc_count:03d}"
                        cls_obj["name"] = orig_to_scrub_nc[cname]

            # 2. Remap existing explicit netclass_assignments
            raw_assign = net_settings.get("netclass_assignments")
            new_assign: dict[str, list[str] | str] = {}
            if isinstance(raw_assign, dict):
                for net_nm, cls_val in raw_assign.items():
                    snet = orig_to_scrub_net.get(str(net_nm), str(net_nm))
                    if isinstance(cls_val, list):
                        scls: list[str] | str = [orig_to_scrub_nc.get(str(c), str(c)) for c in cls_val]
                    else:
                        scls = orig_to_scrub_nc.get(str(cls_val), str(cls_val))
                    new_assign[snet] = scls

            # 3. Evaluate netclass_patterns locally and materialize explicit assignments
            raw_patterns = net_settings.get("netclass_patterns")
            if isinstance(raw_patterns, list) and raw_patterns:
                for pat_obj in raw_patterns:
                    if not isinstance(pat_obj, dict):
                        continue
                    pat = str(pat_obj.get("pattern") or "")
                    target_cls = str(pat_obj.get("netclass") or "Default")
                    if not pat:
                        continue
                    scrub_cls = orig_to_scrub_nc.get(target_cls, target_cls)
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
                            f".kicad_pro netclass_pattern '{pat}' matched 0 nets locally (omitted)."
                        )
                net_settings["netclass_patterns"] = []

            net_settings["netclass_assignments"] = new_assign

        # Remove any project-specific schematic sheet/title metadata if present
        if isinstance(data.get("schematic"), dict):
            data.pop("schematic", None)
        if isinstance(data.get("libraries"), dict):
            data.pop("libraries", None)
        if isinstance(ns, dict) and "meta" in ns:
            ns.pop("meta", None)

    return json.dumps(data, indent=2, sort_keys=True) + "\n", orig_to_scrub_nc, nc_count, warnings


def _scrub_dru_text(
    dru_text: str,
    orig_to_scrub_net: dict[str, str],
    orig_to_scrub_nc: dict[str, str],
    orig_to_scrub_ref: dict[str, str],
) -> tuple[str, int, list[str]]:
    """Scrub a KiCad `.kicad_dru` custom rules file and flag unmappable wildcards."""
    warnings: list[str] = []
    # Strip # comments line by line
    clean_lines: list[str] = []
    for raw_ln in dru_text.splitlines():
        s = raw_ln.strip()
        if s.startswith("#"):
            continue
        # Remove inline unquoted # comments safely
        in_q: str | None = None
        out_chars: list[str] = []
        for idx, ch in enumerate(raw_ln):
            if ch in ('"', "'") and (idx == 0 or raw_ln[idx - 1] != "\\"):
                if in_q is None:
                    in_q = ch
                elif in_q == ch:
                    in_q = None
            elif ch == "#" and in_q is None:
                break
            out_chars.append(ch)
        line = "".join(out_chars).rstrip()
        if line.strip():
            clean_lines.append(line)

    stripped = "\n".join(clean_lines)
    if not stripped.strip():
        return "", 0, warnings

    rules_count = 0
    try:
        top = parse_sexpr(stripped)
    except ValueError as exc:
        warnings.append(f".kicad_dru could not be parsed cleanly ({exc}); manual review required.")
        return stripped + "\n", 0, warnings

    def _remap_condition(cond_str: str) -> str:
        def _repl(m: re.Match[str]) -> str:
            fn = m.group("fn")
            q = m.group("q")
            val = m.group("val")
            fn_l = fn.lower()
            if "netclass" in fn_l:
                mapped = orig_to_scrub_nc.get(val, val)
            elif "reference" in fn_l:
                mapped = orig_to_scrub_ref.get(val, val)
            elif "indiffpair" in fn_l:
                # Match base stem of a scrubbed DIFF_NNN pair
                mapped = val
                for orig_n, scrub_n in orig_to_scrub_net.items():
                    if scrub_n.startswith("DIFF_") and (scrub_n.endswith("_P") or scrub_n.endswith("_N")):
                        base_orig = orig_n[:-2] if orig_n.upper().endswith(("_P", "_N")) else orig_n.rstrip("+-")
                        if val == base_orig or val == orig_n:
                            mapped = scrub_n[:-2]
                            break
            elif "innet" in fn_l or "netname" in fn_l:
                mapped = orig_to_scrub_net.get(val, val)
            else:
                mapped = orig_to_scrub_net.get(val, orig_to_scrub_ref.get(val, val))
            if mapped == val and _DRU_WILDCARD_RE.search(val):
                warnings.append(
                    f".kicad_dru wildcard selector '{val}' in condition could not be deterministically remapped."
                )
            elif mapped == val and ("innet" in fn_l or "netname" in fn_l) and val not in orig_to_scrub_net.values():
                warnings.append(
                    f".kicad_dru net reference '{val}' did not match a board net; review outbound bytes."
                )
            return f"{fn}{q}{mapped}{q}"

        updated = _DRU_QUOTED_CALL_RE.sub(_repl, cond_str)
        # Flag any remaining wildcards/regexes targeting net/reference/footprint names
        if _DRU_WILDCARD_RE.search(updated) and _DRU_HAS_NET_OR_REF_RE.search(updated):
            warnings.append(
                f".kicad_dru condition contains dynamic wildcard/regex referencing design names: '{updated[:80]}'."
            )
        return updated

    def _walk_dru(node: list[Any]) -> None:
        nonlocal rules_count
        if not node:
            return
        tag = str(node[0])
        if tag == "rule" and len(node) >= 2:
            rules_count += 1
            node[1] = _QuotedStr(f"R_{rules_count:03d}")
        elif tag == "condition" and len(node) >= 2:
            node[1] = _QuotedStr(_remap_condition(str(node[1])))
        for child in node[1:]:
            if isinstance(child, list):
                _walk_dru(child)

    out_chunks: list[str] = []
    for item in top:
        if isinstance(item, list):
            _walk_dru(item)
            out_chunks.append(dump_sexpr(item, 0))
    return "\n\n".join(out_chunks) + "\n", rules_count, warnings


def _extract_pcb_footprints_map(pcb_root: list[Any]) -> list[tuple[str, float, float, float]]:
    """Return sorted footprint pose tuples `(fp_lib_name, x, y, angle)` for drift checks."""
    poses: list[tuple[str, float, float, float]] = []
    for fp in _find_children(pcb_root, "footprint"):
        fp_name = str(fp[1]) if len(fp) >= 2 else ""
        at = _find_first(fp, "at")
        x = round(_safe_float(at[1]) if at and len(at) >= 2 else 0.0, 6)
        y = round(_safe_float(at[2]) if at and len(at) >= 3 else 0.0, 6)
        ang = round(_safe_float(at[3]) if at and len(at) >= 4 else 0.0, 6)
        poses.append((fp_name, x, y, ang))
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

    top_nodes = parse_sexpr(orig_pcb_text)
    if not top_nodes or not isinstance(top_nodes[0], list) or str(top_nodes[0][0]) != "kicad_pcb":
        raise ValueError("Input file does not contain a valid (kicad_pcb ...) root S-expression.")
    root = top_nodes[0]

    # Collect original nets and GND-bound zone nets
    orig_nets_by_id: dict[int, str] = {}
    for net_node in _find_children(root, "net"):
        if len(net_node) >= 3:
            try:
                nid = int(str(net_node[1]))
                orig_nets_by_id[nid] = str(net_node[2])
            except ValueError:
                pass

    gnd_zone_net_ids: set[int] = set()
    for z in _find_children(root, "zone"):
        zn = _find_first(z, "net")
        zn_name = _find_first(z, "net_name")
        if zn and len(zn) >= 2 and zn_name and len(zn_name) >= 2:
            if _GND_EXACT_OR_RE.match(str(zn_name[1]).lstrip("/")):
                try:
                    gnd_zone_net_ids.add(int(str(zn[1])))
                except ValueError:
                    pass

    orig_to_scrub_net, scrub_to_orig_net, net_id_to_orig, diff_pairs = _build_net_pseudonym_map(
        orig_nets_by_id, gnd_zone_net_ids
    )

    stats: dict[str, int] = {
        "title_blocks_stripped": 0,
        "graphic_texts_stripped": 0,
        "footprint_metadata_stripped": 0,
        "models_stripped": 0,
        "properties_stripped": 0,
        "values_cleared": 0,
        "refdes_anonymized": 0,
        "nets_anonymized": len(orig_to_scrub_net),
        "diff_pairs_preserved": diff_pairs,
        "netclasses_anonymized": 0,
        "dru_rules_anonymized": 0,
        "schematics_included": 0,
    }
    warnings: list[str] = []
    orig_to_scrub_ref: dict[str, str] = {}
    ref_counter = 0

    def _remap_net_name(nm: str) -> str:
        return orig_to_scrub_net.get(nm, nm)

    # Rewrite board-level children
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

        if tag in ("gr_text", "gr_text_box"):
            if _is_strip_layer(_node_layer_name(child)):
                stats["graphic_texts_stripped"] += 1
                continue
            new_root.append(child)
            continue

        if tag == "net" and len(child) >= 3:
            try:
                nid = int(str(child[1]))
            except ValueError:
                nid = 0
            if nid > 0:
                child[2] = _QuotedStr(_remap_net_name(str(child[2])))
            new_root.append(child)
            continue

        if tag == "net_class":
            # Legacy KiCad <=7 net_class blocks inside .kicad_pcb
            new_nc: list[Any] = [child[0]]
            for sub in child[1:]:
                if isinstance(sub, list) and sub and str(sub[0]) == "add_net" and len(sub) >= 2:
                    sub[1] = _QuotedStr(_remap_net_name(str(sub[1])))
                new_nc.append(sub)
            new_root.append(new_nc)
            continue

        if tag == "zone":
            zn = _find_first(child, "net_name")
            if zn and len(zn) >= 2:
                zn[1] = _QuotedStr(_remap_net_name(str(zn[1])))
            # Remove identifying zone names if present
            z_name = _find_first(child, "name")
            if z_name and len(z_name) >= 2:
                z_name[1] = _QuotedStr("")
            new_root.append(child)
            continue

        if tag == "footprint":
            # First locate reference so orig_to_scrub_ref is deterministic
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
            for sub in child[1:]:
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
                        new_fp.append(sub)
                    continue
                if st == "pad":
                    pnet = _find_first(sub, "net")
                    if pnet and len(pnet) >= 3:
                        try:
                            pnid = int(str(pnet[1]))
                        except ValueError:
                            pnid = 0
                        if pnid > 0:
                            pnet[2] = _QuotedStr(_remap_net_name(str(pnet[2])))
                    new_fp.append(sub)
                    continue
                new_fp.append(sub)
            new_root.append(new_fp)
            continue

        new_root.append(child)

    scrubbed_pcb_text = dump_sexpr(new_root, 0) + "\n"
    scrubbed_pcb_sha = _sha256_text(scrubbed_pcb_text)

    scrubbed_pro_text: str | None = None
    orig_to_scrub_nc: dict[str, str] = {"Default": "Default"}
    if pro_path and os.path.isfile(pro_path):
        raw_pro = Path(pro_path).read_text(encoding="utf-8", errors="replace")
        scrubbed_pro_text, orig_to_scrub_nc, nc_cnt, pro_warns = _scrub_pro_json(
            raw_pro, orig_to_scrub_net
        )
        stats["netclasses_anonymized"] = nc_cnt
        warnings.extend(pro_warns)

    scrubbed_dru_text: str | None = None
    if dru_path and os.path.isfile(dru_path):
        raw_dru = Path(dru_path).read_text(encoding="utf-8", errors="replace")
        scrubbed_dru_text, dru_cnt, dru_warns = _scrub_dru_text(
            raw_dru, orig_to_scrub_net, orig_to_scrub_nc, orig_to_scrub_ref
        )
        stats["dru_rules_anonymized"] = dru_cnt
        warnings.extend(dru_warns)

    outbound_bytes = len(scrubbed_pcb_text.encode("utf-8"))
    if scrubbed_pro_text is not None:
        outbound_bytes += len(scrubbed_pro_text.encode("utf-8"))
    if scrubbed_dru_text is not None:
        outbound_bytes += len(scrubbed_dru_text.encode("utf-8"))

    scrub_map = {
        "schema": "calligraphy_blind_copper_map_v1",
        "scrubber_version": SCRUBBER_VERSION,
        "original_filename": pcb_p.name,
        "original_pcb_sha256": orig_pcb_sha,
        "scrubbed_pcb_sha256": scrubbed_pcb_sha,
        "net_id_to_orig": net_id_to_orig,
        "orig_to_scrub_net": orig_to_scrub_net,
        "scrub_to_orig_net": scrub_to_orig_net,
        "orig_to_scrub_ref": orig_to_scrub_ref,
        "orig_to_scrub_netclass": orig_to_scrub_nc,
        "stats": stats,
        "warnings": warnings,
    }

    return {
        "scrubbed_pcb_text": scrubbed_pcb_text,
        "scrubbed_pro_text": scrubbed_pro_text,
        "scrubbed_dru_text": scrubbed_dru_text,
        "scrub_map": scrub_map,
        "outbound_bytes_total": outbound_bytes,
        "stats": stats,
        "warnings": warnings,
        "has_companion_rules": bool(scrubbed_pro_text is not None or scrubbed_dru_text is not None),
    }


def build_outbound_zip_bytes(scrub_result: dict[str, Any], base_name: str = "blind_copper_board") -> bytes:
    """Bundle scrubbed `.kicad_pcb` + scrubbed `.kicad_pro`/`.kicad_dru` into an in-memory ZIP."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr(f"{base_name}.kicad_pcb", scrub_result["scrubbed_pcb_text"].encode("utf-8"))
        if scrub_result.get("scrubbed_pro_text") is not None:
            zf.writestr(f"{base_name}.kicad_pro", scrub_result["scrubbed_pro_text"].encode("utf-8"))
        if scrub_result.get("scrubbed_dru_text") is not None:
            zf.writestr(f"{base_name}.kicad_dru", scrub_result["scrubbed_dru_text"].encode("utf-8"))
    return buf.getvalue()


def build_outbound_inspection_report(scrub_result: dict[str, Any], max_preview_lines: int = 80) -> str:
    """Build a plain-ASCII byte-level inspector showing exact outbound payload contents."""
    st = scrub_result["stats"]
    smap = scrub_result["scrub_map"]
    pcb_bytes = len(scrub_result["scrubbed_pcb_text"].encode("utf-8"))
    pro_bytes = len(scrub_result["scrubbed_pro_text"].encode("utf-8")) if scrub_result.get("scrubbed_pro_text") is not None else 0
    dru_bytes = len(scrub_result["scrubbed_dru_text"].encode("utf-8")) if scrub_result.get("scrubbed_dru_text") is not None else 0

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
        f"  Footprint MPN/custom props   : {st['properties_stripped']}",
        f"  Component values cleared     : {st['values_cleared']}",
        f"  Footprint descr/tags/paths   : {st['footprint_metadata_stripped']}",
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

    Verifies net-ID parity and exact footprint-pose invariance (0.000000 mm drift).
    Removes stale copper and zone fill polygons so KiCad refills fresh on pressing B.
    """
    orig_top = parse_sexpr(original_pcb_text)
    routed_top = parse_sexpr(routed_scrubbed_pcb_text)
    if not orig_top or str(orig_top[0][0]) != "kicad_pcb":
        raise ValueError("Original file is not a valid (kicad_pcb ...).")
    if not routed_top or str(routed_top[0][0]) != "kicad_pcb":
        raise ValueError("Routed file is not a valid (kicad_pcb ...).")

    orig_root = orig_top[0]
    routed_root = routed_top[0]

    # 1. Verify footprint count & pose parity (0.000000 mm drift)
    orig_fps = _extract_pcb_footprints_map(orig_root)
    routed_fps = _extract_pcb_footprints_map(routed_root)
    if len(orig_fps) != len(routed_fps):
        raise ValueError(
            f"Footprint count mismatch during rehydration: original={len(orig_fps)} routed={len(routed_fps)}."
        )
    max_drift = 0.0
    for (ofp, ox, oy, oang), (rfp, rx, ry, rang) in zip(orig_fps, routed_fps):
        drift = max(abs(ox - rx), abs(oy - ry))
        if drift > max_drift:
            max_drift = drift
        if ofp != rfp or drift > 1e-4 or abs(oang - rang) > 1e-3:
            raise ValueError(
                f"Footprint drift detected during rehydration: {ofp}@({ox},{oy},{oang}) vs {rfp}@({rx},{ry},{rang})."
            )

    # 2. Verify net-ID parity against local scrub_map
    net_id_to_orig: dict[str, str] = scrub_map.get("net_id_to_orig") or {}
    orig_net_ids: set[int] = set()
    for net_node in _find_children(orig_root, "net"):
        if len(net_node) >= 2:
            try:
                orig_net_ids.add(int(str(net_node[1])))
            except ValueError:
                pass
    for nid_s, orig_nm in net_id_to_orig.items():
        nid = int(nid_s)
        if nid not in orig_net_ids:
            raise ValueError(f"Net ID {nid} ({orig_nm}) from scrub_map missing in original board.")

    # 3. Extract routed copper nodes (segment, via, arc)
    routed_copper: list[list[Any]] = []
    seg_cnt = 0
    via_cnt = 0
    arc_cnt = 0
    for child in routed_root[1:]:
        if not isinstance(child, list) or not child:
            continue
        tag = str(child[0])
        if tag in ("segment", "via", "arc"):
            n_node = _find_first(child, "net")
            if n_node and len(n_node) >= 2:
                nid_val = int(str(n_node[1]))
                if nid_val not in orig_net_ids:
                    raise ValueError(f"Routed {tag} references unknown net ID {nid_val}.")
            routed_copper.append(child)
            if tag == "segment":
                seg_cnt += 1
            elif tag == "via":
                via_cnt += 1
            elif tag == "arc":
                arc_cnt += 1

    # 4. Preserve original board verbatim, replacing only copper and clearing stale zone fills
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
        new_root.append(child)

    new_root.extend(routed_copper)
    rehydrated_text = dump_sexpr(new_root, 0) + "\n"

    return {
        "rehydrated_pcb_text": rehydrated_text,
        "segments_merged": seg_cnt,
        "vias_merged": via_cnt,
        "arcs_merged": arc_cnt,
        "max_footprint_drift_mm": round(max_drift, 6),
        "netlist_parity_ok": True,
    }


def run_offline_preflight_audit(pcb_path: str) -> dict[str, Any]:
    """Run a 100% offline pre-flight readiness check on a `.kicad_pcb` (zero network calls)."""
    p = Path(pcb_path)
    if not p.is_file():
        raise FileNotFoundError(f"PCB file not found: {pcb_path}")

    text = p.read_text(encoding="utf-8", errors="replace")
    top = parse_sexpr(text)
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

    nets = [n for n in _find_children(root, "net") if len(n) >= 2 and str(n[1]) != "0"]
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

    p_ins = sub.add_parser("inspect", help="Print exact outbound byte inspection report without writing")
    p_ins.add_argument("pcb", help="Path to .kicad_pcb")
    p_ins.add_argument("--pro", default=None, help="Optional .kicad_pro path")
    p_ins.add_argument("--dru", default=None, help="Optional .kicad_dru path")
    p_ins.add_argument("--preview-lines", type=int, default=80, help="Lines of scrubbed PCB to preview")

    p_scr = sub.add_parser("scrub", help="Write anonymized copper files and local scrub_map.json")
    p_scr.add_argument("pcb", help="Path to .kicad_pcb")
    p_scr.add_argument("--pro", default=None, help="Optional .kicad_pro path")
    p_scr.add_argument("--dru", default=None, help="Optional .kicad_dru path")
    p_scr.add_argument("--out-dir", required=True, help="Output directory for scrubbed files + scrub_map.json")
    p_scr.add_argument("--keep-refdes", action="store_true", help="Do not anonymize reference designators")

    p_reh = sub.add_parser("rehydrate", help="Merge routed scrubbed copper back into original .kicad_pcb")
    p_reh.add_argument("original_pcb", help="Untouched original .kicad_pcb")
    p_reh.add_argument("routed_scrubbed_pcb", help="Returned routed scrubbed .kicad_pcb")
    p_reh.add_argument("scrub_map", help="Local scrub_map.json created by scrub")
    p_reh.add_argument("--out", required=True, help="Destination path for rehydrated .kicad_pcb")

    args = parser.parse_args(argv)

    if args.cmd == "preflight":
        print(json.dumps(run_offline_preflight_audit(args.pcb), indent=2))
        return 0
    if args.cmd == "inspect":
        res = scrub_kicad_project(args.pcb, pro_path=args.pro, dru_path=args.dru)
        print(build_outbound_inspection_report(res, max_preview_lines=args.preview_lines))
        return 0
    if args.cmd == "scrub":
        res = scrub_kicad_project(
            args.pcb,
            pro_path=args.pro,
            dru_path=args.dru,
            anonymize_refdes=not args.keep_refdes,
        )
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "blind_copper_board.kicad_pcb").write_text(res["scrubbed_pcb_text"], encoding="utf-8")
        if res.get("scrubbed_pro_text") is not None:
            (out_dir / "blind_copper_board.kicad_pro").write_text(res["scrubbed_pro_text"], encoding="utf-8")
        if res.get("scrubbed_dru_text") is not None:
            (out_dir / "blind_copper_board.kicad_dru").write_text(res["scrubbed_dru_text"], encoding="utf-8")
        (out_dir / "scrub_map.json").write_text(json.dumps(res["scrub_map"], indent=2) + "\n", encoding="utf-8")
        print(build_outbound_inspection_report(res, max_preview_lines=20))
        return 0
    if args.cmd == "rehydrate":
        orig_txt = Path(args.original_pcb).read_text(encoding="utf-8", errors="replace")
        routed_txt = Path(args.routed_scrubbed_pcb).read_text(encoding="utf-8", errors="replace")
        smap = json.loads(Path(args.scrub_map).read_text(encoding="utf-8"))
        out = rehydrate_routed_pcb(orig_txt, routed_txt, smap)
        Path(args.out).write_text(out["rehydrated_pcb_text"], encoding="utf-8")
        summary = {k: v for k, v in out.items() if k != "rehydrated_pcb_text"}
        print(json.dumps(summary, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())
