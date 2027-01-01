"""
Calligraphy EDA - Official KiCad 8/9/10/11 Plugin (PCM) v1.4.2
Dual-Path IPC API (kipy for KiCad 9/10/11) & Legacy SWIG Fallback (KiCad 8/9/10)
Zero-Network Local Pre-Flight, MIT Blind-Copper IP Scrubber, Byte Inspector & 0-DRC Routing Bridge
https://calligraphyeda.com
"""

import base64
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile

try:
    from . import calligraphy_scrubber as scrubber
except ImportError:
    try:
        import calligraphy_scrubber as scrubber  # type: ignore[no-redef]
    except ImportError:
        import importlib.util as _ilu
        _scrubber_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "calligraphy_scrubber.py")
        _scrubber_spec = _ilu.spec_from_file_location("calligraphy_scrubber", _scrubber_path)
        scrubber = _ilu.module_from_spec(_scrubber_spec)  # type: ignore[arg-type]
        _scrubber_spec.loader.exec_module(scrubber)  # type: ignore[union-attr]

try:
    import pcbnew
except ImportError:
    pcbnew = None

try:
    import kipy
except ImportError:
    kipy = None

try:
    import wx
except ImportError:
    wx = None


PLUGIN_VERSION = "1.4.2"
FOUNDRY_BASE_URL = os.environ.get("CALLIGRAPHY_FOUNDRY_URL", "https://calligraphyeda.com").rstrip("/")
CONFIG_PATH = os.path.expanduser("~/.calligraphy_kicad_plugin.json")
SCRUB_MAP_CACHE_DIR = os.path.expanduser("~/.cache/calligraphy/scrub_maps")
MAX_PCB_BYTES = 32 * 1024 * 1024
MAX_PRO_BYTES = 4 * 1024 * 1024
MAX_ZIP_BYTES = 64 * 1024 * 1024


class FoundryAPIError(RuntimeError):
    """Structured error raised when the Calligraphy EDA API returns a non-2xx response."""

    def __init__(self, message: str, status_code: int = 0, error_code: str = "", payload: dict | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.payload = payload or {}


def _safe_int(val, default: int) -> int:
    try:
        if val is None or val == "" or val == "?":
            return default
        return int(val)
    except (TypeError, ValueError):
        return default


def _is_openhw_eligible(quote: dict | None, local_stats: dict | None = None) -> bool:
    """Return True if the quote explicitly grants OPENHW eligibility or meets the 2L <= 250 pads rule."""
    if not quote:
        return False
    openhw_ok = quote.get("openhw_eligible")
    if openhw_ok is not None:
        return bool(openhw_ok)
    stats = local_stats or {}
    layers = quote.get("layer_count", stats.get("copper_layers"))
    p_tot = quote.get("p_total", stats.get("total_pads"))
    return _safe_int(layers or 4, 4) <= 2 and _safe_int(p_tot or 999, 999) <= 250


def load_plugin_config(config_path: str = CONFIG_PATH) -> dict:
    """Load persisted plugin settings from disk (returns empty dict on missing/corrupt file)."""
    if not config_path:
        return {}
    expanded = os.path.expanduser(config_path)
    if not os.path.isfile(expanded):
        return {}
    try:
        with open(expanded, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_plugin_config(cfg: dict, config_path: str = CONFIG_PATH) -> str:
    """Atomically write plugin settings JSON and enforce 0o600 file permissions."""
    abs_path = os.path.abspath(os.path.expanduser(config_path))
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".calligraphy_cfg_", suffix=".tmp", dir=parent or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dict(cfg or {}), fh, indent=2)
            fh.write("\n")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, abs_path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise
    try:
        os.chmod(abs_path, 0o600)
    except OSError:
        pass
    return abs_path


def _http_json_request(
    url: str,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict | None = None,
    timeout: int = 30,
    max_transient_retries: int = 0,
) -> dict:
    """Execute a JSON HTTP request and raise FoundryAPIError with parsed server context on HTTP errors."""
    req_headers = {
        "User-Agent": f"Calligraphy-KiCad-Plugin/{PLUGIN_VERSION}",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)

    retries = max(0, int(max_transient_retries))
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            status_code = int(getattr(exc, "code", 0) or 0)
            if status_code in (429, 503) and attempt < retries:
                time.sleep(0.5 * (2 ** attempt))
                continue
            err_payload = {}
            err_msg = f"HTTP {exc.code}: {exc.reason}"
            try:
                body_txt = exc.read().decode("utf-8", errors="replace")
                if body_txt:
                    parsed = json.loads(body_txt)
                    if isinstance(parsed, dict):
                        err_payload = parsed
                        err_msg = str(parsed.get("error") or parsed.get("message") or err_msg)
            except Exception:
                pass
            raise FoundryAPIError(
                err_msg,
                status_code=status_code,
                error_code=str(err_payload.get("error_code") or ""),
                payload=err_payload,
            ) from exc


def _compute_fine_pitch_ic_count(footprint_pad_centers: list[list[tuple[float, float]]]) -> int:
    """Count multi-pin footprints (>= 8 pads) whose minimum pad center pitch is <= 0.55 mm."""
    fine_pitch_fps = 0
    for centers in footprint_pad_centers:
        if len(centers) < 8:
            continue
        min_d = 999.0
        limit = min(len(centers), 40)
        for i in range(limit):
            x1, y1 = centers[i]
            for j in range(i + 1, limit):
                dx = x1 - centers[j][0]
                dy = y1 - centers[j][1]
                d = (dx * dx + dy * dy) ** 0.5
                if 0.05 < d < min_d:
                    min_d = d
        if min_d <= 0.55:
            fine_pitch_fps += 1
    return fine_pitch_fps


def _detect_board_backend(board, backend: str = "auto") -> str:
    """Select 'ipc' (kipy) or 'swig' (pcbnew) for a board object."""
    req = (backend or "auto").strip().lower()
    if req in ("ipc", "kipy"):
        return "ipc"
    if req in ("swig", "pcbnew"):
        return "swig"
    if board is not None:
        if hasattr(board, "get_footprints") and not hasattr(board, "GetFootprints"):
            return "ipc"
        mod = getattr(type(board), "__module__", "") or ""
        if mod.startswith("kipy"):
            return "ipc"
        if hasattr(board, "GetFootprints"):
            return "swig"
    if kipy is not None and os.environ.get("KICAD_API_SOCKET"):
        return "ipc"
    return "swig" if pcbnew is not None else "ipc"


def _kipy_coord_to_mm(coord_val) -> float:
    """Convert kipy integer nanometer coordinates to millimeters."""
    if kipy is not None:
        util = getattr(kipy, "util", None)
        if util is not None and hasattr(util, "to_mm"):
            try:
                return float(util.to_mm(coord_val))
            except Exception:
                pass
    return float(coord_val) / 1_000_000.0


def _classify_kipy_pad_is_smd(pad) -> bool:
    """Return True if a kipy Pad represents an SMD pad rather than PTH/NPTH."""
    ptype = getattr(pad, "pad_type", None)
    if ptype is None:
        padstack = getattr(pad, "padstack", None)
        ptype = getattr(padstack, "type", None) if padstack is not None else None
    if ptype is None:
        return True
    name = str(getattr(ptype, "name", "") or ptype).upper()
    if "PTH" in name or "THT" in name or "THROUGH" in name:
        return False
    if "SMD" in name or "SURFACE" in name:
        return True
    if isinstance(ptype, int):
        # kipy PadType protobuf enum: 1 = PT_PTH, 2 = PT_SMD, 3 = PT_EDGE_CONNECTOR, 4 = PT_NPTH
        return ptype not in (1, 4)
    return True


def _extract_kipy_board_data(board) -> dict:
    """Extract normalized board telemetry via KiCad 9/10/11 kipy IPC Board API."""
    copper_layers = 2
    if hasattr(board, "get_copper_layer_count"):
        try:
            copper_layers = int(board.get_copper_layer_count())
        except Exception:
            copper_layers = 2
    elif hasattr(board, "get_stackup"):
        try:
            stackup = board.get_stackup()
            layers = list(getattr(stackup, "layers", []) or [])
            cu_count = sum(1 for lyr in layers if "CU" in str(getattr(lyr, "type", getattr(lyr, "layer", ""))).upper())
            if cu_count > 0:
                copper_layers = cu_count
        except Exception:
            copper_layers = 2

    footprints = list(board.get_footprints()) if hasattr(board, "get_footprints") else []
    board_pads = []
    if hasattr(board, "get_pads"):
        try:
            board_pads = list(board.get_pads() or [])
        except Exception:
            board_pads = []

    pads_by_parent: dict[str, list] = {}
    for bp in board_pads:
        parent = getattr(bp, "parent", None)
        pid = str(getattr(parent, "value", parent) or "")
        if pid:
            pads_by_parent.setdefault(pid, []).append(bp)

    smd_pads = 0
    tht_pads = 0
    per_fp_centers: list[list[tuple[float, float]]] = []
    seen_pad_count = 0

    for fp in footprints:
        defn = getattr(fp, "definition", None)
        fp_pads = list(getattr(defn, "pads", []) or []) if defn is not None else []
        if not fp_pads:
            fp_pads = list(getattr(fp, "pads", []) or [])
        if not fp_pads:
            fp_id = getattr(fp, "id", None)
            pid = str(getattr(fp_id, "value", fp_id) or "")
            fp_pads = pads_by_parent.get(pid, [])

        centers: list[tuple[float, float]] = []
        for p in fp_pads:
            seen_pad_count += 1
            if _classify_kipy_pad_is_smd(p):
                smd_pads += 1
            else:
                tht_pads += 1
            pos = getattr(p, "position", None)
            if pos is not None and hasattr(pos, "x") and hasattr(pos, "y"):
                try:
                    centers.append((_kipy_coord_to_mm(pos.x), _kipy_coord_to_mm(pos.y)))
                except Exception:
                    pass
        per_fp_centers.append(centers)

    # Fallback if board.get_pads() had pads not attached to footprints
    if seen_pad_count == 0 and board_pads:
        for p in board_pads:
            if _classify_kipy_pad_is_smd(p):
                smd_pads += 1
            else:
                tht_pads += 1

    try:
        nets = len(list(board.get_nets())) if hasattr(board, "get_nets") else 0
    except Exception:
        nets = 0
    try:
        zones = len(list(board.get_zones())) if hasattr(board, "get_zones") else 0
    except Exception:
        zones = 0
    tracks = 0
    try:
        if hasattr(board, "get_tracks"):
            tracks += len(list(board.get_tracks()))
        if hasattr(board, "get_vias"):
            tracks += len(list(board.get_vias()))
    except Exception:
        pass

    unconnected = -1
    for meth_name in ("get_unconnected_count", "get_ratsnest_count"):
        meth = getattr(board, meth_name, None)
        if callable(meth):
            try:
                unconnected = int(meth())
                break
            except Exception:
                pass

    return {
        "copper_layers": copper_layers,
        "footprints": len(footprints),
        "total_pads": smd_pads + tht_pads,
        "smd_pads": smd_pads,
        "tht_pads": tht_pads,
        "fine_pitch_ics": _compute_fine_pitch_ic_count(per_fp_centers),
        "net_count": nets,
        "zone_count": zones,
        "track_items": tracks,
        "unconnected_airwires": unconnected,
        "api_backend": "ipc",
    }


def _extract_swig_board_data(board) -> dict:
    """Extract normalized board telemetry via legacy KiCad 8/9/10 SWIG pcbnew.BOARD API."""
    try:
        copper_layers = int(board.GetCopperLayerCount())
    except Exception:
        copper_layers = 2
    footprints = list(board.GetFootprints())
    smd_pads = 0
    tht_pads = 0
    per_fp_centers: list[list[tuple[float, float]]] = []
    for fp in footprints:
        pads = list(fp.Pads())
        centers: list[tuple[float, float]] = []
        for p in pads:
            try:
                attr = p.GetAttribute()
                if pcbnew is not None and attr == pcbnew.PAD_ATTRIB_SMD:
                    smd_pads += 1
                else:
                    tht_pads += 1
            except Exception:
                smd_pads += 1
            try:
                pos = p.GetPosition()
                if pcbnew is not None and hasattr(pcbnew, "ToMM"):
                    centers.append((pcbnew.ToMM(pos.x), pcbnew.ToMM(pos.y)))
                else:
                    centers.append((float(pos.x) / 1_000_000.0, float(pos.y) / 1_000_000.0))
            except Exception:
                pass
        per_fp_centers.append(centers)

    try:
        nets = int(board.GetNetCount())
    except Exception:
        nets = 0
    try:
        zones = len(list(board.Zones()))
    except Exception:
        zones = 0
    try:
        tracks = len(list(board.GetTracks()))
    except Exception:
        tracks = 0
    try:
        board.BuildConnectivity()
        conn = board.GetConnectivity()
        if conn:
            conn.RecalculateRatsnest()
            try:
                unconnected = int(conn.GetUnconnectedCount(False))  # KiCad 9/10+
            except TypeError:
                unconnected = int(conn.GetUnconnectedCount())       # KiCad 8
        else:
            unconnected = -1
    except Exception:
        unconnected = -1

    return {
        "copper_layers": copper_layers,
        "footprints": len(footprints),
        "total_pads": smd_pads + tht_pads,
        "smd_pads": smd_pads,
        "tht_pads": tht_pads,
        "fine_pitch_ics": _compute_fine_pitch_ic_count(per_fp_centers),
        "net_count": nets,
        "zone_count": zones,
        "track_items": tracks,
        "unconnected_airwires": unconnected,
        "api_backend": "swig",
    }


def analyze_board_locally(board, backend: str = "auto") -> dict:
    """Compute local board metrics via kipy IPC (KiCad 9/10/11) or SWIG pcbnew (KiCad 8/9/10)."""
    if board is None:
        return {}
    chosen = _detect_board_backend(board, backend=backend)
    if chosen == "ipc":
        return _extract_kipy_board_data(board)
    return _extract_swig_board_data(board)


def resolve_open_board_path(board=None, kicad_client=None, backend: str = "auto") -> str:
    """Resolve the active on-disk .kicad_pcb file path from either kipy Board or pcbnew.BOARD."""
    if board is None:
        return ""
    chosen = _detect_board_backend(board, backend=backend)
    if chosen == "swig":
        try:
            return str(board.GetFileName() or "")
        except Exception:
            return ""

    doc = getattr(board, "document", None)
    board_fn = str(getattr(doc, "board_filename", "") or "") if doc is not None else ""
    proj_dir = ""
    if doc is not None:
        proj = getattr(doc, "project", None)
        if proj is not None:
            proj_dir = str(getattr(proj, "path", "") or "")
    if not proj_dir and hasattr(board, "get_project"):
        try:
            proj = board.get_project()
            proj_dir = str(getattr(proj, "path", "") or "")
        except Exception:
            pass

    if board_fn:
        if os.path.isabs(board_fn) or not proj_dir:
            return board_fn
        return os.path.join(proj_dir, board_fn)

    name_attr = str(getattr(board, "name", "") or "")
    if name_attr:
        if os.path.isabs(name_attr) or not proj_dir:
            return name_attr
        return os.path.join(proj_dir, name_attr)

    if kicad_client is not None and hasattr(kicad_client, "get_open_documents"):
        try:
            for d in list(kicad_client.get_open_documents() or []):
                bf = str(getattr(d, "board_filename", "") or "")
                pd = str(getattr(getattr(d, "project", None), "path", "") or proj_dir)
                if bf:
                    return bf if (os.path.isabs(bf) or not pd) else os.path.join(pd, bf)
        except Exception:
            pass
    return ""


def trigger_ipc_board_reload(ipc_board) -> bool:
    """Ask a running KiCad 9/10/11 session via kipy IPC to revert/reload the saved .kicad_pcb."""
    if ipc_board is None:
        return False
    revert_fn = getattr(ipc_board, "revert", None)
    if not callable(revert_fn):
        return False
    try:
        revert_fn()
        return True
    except Exception:
        return False


def _write_private_json_atomic(abs_path: str, data: dict) -> str:
    """Atomically write JSON with 0o600 permissions from creation (never world-readable)."""
    target = os.path.abspath(os.path.expanduser(abs_path))
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = f"{target}.tmp.{os.getpid()}.{time.time_ns()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, target)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target


def scrub_map_path_for_board(board_path: str, job_id: str = "") -> str:
    """Return the local-only reverse-lookup map path under ~/.cache/calligraphy/scrub_maps/."""
    abs_board = os.path.abspath(os.path.expanduser(board_path))
    board_hash = hashlib.sha256(abs_board.encode("utf-8")).hexdigest()[:16]
    cache_dir = os.path.abspath(os.path.expanduser(SCRUB_MAP_CACHE_DIR))
    if job_id:
        safe_job = re.sub(r"[^A-Za-z0-9._-]", "_", str(job_id))[:64]
        return os.path.join(cache_dir, f"{board_hash}_{safe_job}.json")
    return os.path.join(cache_dir, f"{board_hash}.json")


def _prepare_upload_payload(board_path: str, blind_copper_mode: bool = False) -> tuple[dict, str]:
    """Prepare API upload fields (`filename`, `pcb_text` or `upload_b64`).

    When `blind_copper_mode=True`, runs the MIT offline S-expression scrubber,
    writes the reverse-lookup map strictly to `~/.cache/calligraphy/scrub_maps/`
    with atomic `0600` permissions, and sends ONLY scrubbed copper geometry + rules
    (zero `.kicad_sch`, zero MPNs, zero footprint library IDs, zero real net names).
    """
    if not blind_copper_mode:
        with open(board_path, "r", encoding="utf-8", errors="replace") as fh:
            pcb_text = fh.read()
        return {"filename": os.path.basename(board_path), "pcb_text": pcb_text}, ""

    scrub_res = scrubber.scrub_kicad_project(board_path)
    smap_path = scrub_map_path_for_board(board_path)
    _write_private_json_atomic(smap_path, scrub_res["scrub_map"])

    if scrub_res.get("has_companion_rules"):
        zbytes = scrubber.build_outbound_zip_bytes(scrub_res, base_name="blind_copper_board")
        return {
            "filename": "blind_copper_board.zip",
            "upload_b64": base64.b64encode(zbytes).decode("ascii"),
        }, smap_path

    return {
        "filename": "blind_copper_board.kicad_pcb",
        "pcb_text": scrub_res["scrubbed_pcb_text"],
    }, smap_path


def request_preflight_quote(board_path: str, blind_copper_mode: bool = False) -> dict:
    """Send the saved `.kicad_pcb` (optionally scrubbed locally) for a pre-flight DFM quote."""
    upload_fields, smap_path = _prepare_upload_payload(board_path, blind_copper_mode=blind_copper_mode)
    payload = {
        **upload_fields,
        "requested_sku": "route_2l_micro",
        "utm_source": "kicad_pcm_plugin",
        "utm_medium": "action_plugin",
    }
    resp = _http_json_request(
        f"{FOUNDRY_BASE_URL}/api/v1/quote",
        method="POST",
        payload=payload,
        timeout=30,
        max_transient_retries=2,
    )
    if smap_path and isinstance(resp, dict):
        job_id = str(resp.get("job_id") or "").strip()
        if job_id and os.path.isfile(smap_path):
            try:
                with open(smap_path, "r", encoding="utf-8") as mf:
                    smap_data = json.load(mf)
                job_smap_path = scrub_map_path_for_board(board_path, job_id=job_id)
                _write_private_json_atomic(job_smap_path, smap_data)
                smap_path = job_smap_path
            except Exception:
                pass
        resp.setdefault("scrub_map_path", smap_path)
        resp.setdefault("blind_copper_mode", True)
    return resp


def submit_routing_job(
    board_path: str,
    customer_email: str,
    requested_sku: str = "route_2l_micro",
    blind_copper_mode: bool = False,
) -> dict:
    """Submit a saved `.kicad_pcb` (optionally scrubbed locally) for 0-DRC routing."""
    upload_fields, smap_path = _prepare_upload_payload(board_path, blind_copper_mode=blind_copper_mode)
    payload = {
        **upload_fields,
        "customer_email": (customer_email or "").strip(),
        "requested_sku": requested_sku or "route_2l_micro",
        "tos_accepted": True,
        "fab_liability_cap_accepted": True,
        "export_control_certified": True,
        "utm_source": "kicad_pcm_plugin",
        "utm_medium": "action_plugin",
    }
    resp = _http_json_request(
        f"{FOUNDRY_BASE_URL}/api/v1/jobs",
        method="POST",
        payload=payload,
        timeout=240,
    )
    if smap_path and isinstance(resp, dict):
        job_id = str(resp.get("job_id") or "").strip()
        if job_id and os.path.isfile(smap_path):
            try:
                with open(smap_path, "r", encoding="utf-8") as mf:
                    smap_data = json.load(mf)
                job_smap_path = scrub_map_path_for_board(board_path, job_id=job_id)
                _write_private_json_atomic(job_smap_path, smap_data)
                smap_path = job_smap_path
            except Exception:
                pass
        resp.setdefault("scrub_map_path", smap_path)
        resp.setdefault("blind_copper_mode", True)
    return resp


def poll_job_progress(job_id: str, download_token: str) -> dict:
    """Poll lightweight routing progress for an active Calligraphy EDA job."""
    qid = urllib.parse.quote(job_id, safe="")
    return _http_json_request(
        f"{FOUNDRY_BASE_URL}/api/v1/jobs/{qid}/progress?lightweight=1",
        method="GET",
        headers={"X-Download-Token": download_token},
        timeout=20,
        max_transient_retries=2,
    )


def apply_promo_code(
    job_id: str,
    download_token: str,
    promo_code: str,
    customer_email: str,
    repo_url: str = "",
    showcase_opt_in: bool = False,
) -> dict:
    """Apply a promo or open-hardware grant code (e.g. OPENHW) to a completed job."""
    qid = urllib.parse.quote(job_id, safe="")
    clean_repo = (repo_url or "").strip()
    return _http_json_request(
        f"{FOUNDRY_BASE_URL}/api/v1/jobs/{qid}/apply-promo",
        method="POST",
        payload={
            "promo_code": (promo_code or "").strip(),
            "customer_email": (customer_email or "").strip(),
            "social_or_repo_url": clean_repo,
            "showcase_opt_in": bool(showcase_opt_in),
        },
        headers={"X-Download-Token": download_token},
        timeout=30,
    )


def download_job_zip(job_id: str, download_token: str, dst_path: str) -> str:
    """Download the unlocked routed delivery .zip archive to dst_path and return dst_path."""
    qid = urllib.parse.quote(job_id, safe="")
    url = f"{FOUNDRY_BASE_URL}/api/v1/jobs/{qid}/download?format=zip"
    req = urllib.request.Request(
        url,
        headers={
            "X-Download-Token": download_token,
            "User-Agent": f"Calligraphy-KiCad-Plugin/{PLUGIN_VERSION}",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read(MAX_ZIP_BYTES + 1)
            if len(data) > MAX_ZIP_BYTES:
                raise ValueError(f"Downloaded ZIP archive exceeds {MAX_ZIP_BYTES // (1024 * 1024)} MiB safety limit.")
    except urllib.error.HTTPError as exc:
        err_msg = f"HTTP {exc.code}: {exc.reason}"
        try:
            parsed = json.loads(exc.read().decode("utf-8", errors="replace"))
            if isinstance(parsed, dict) and parsed.get("error"):
                err_msg = str(parsed["error"])
        except Exception:
            pass
        raise FoundryAPIError(err_msg, status_code=int(getattr(exc, "code", 0) or 0)) from exc

    dst_abs = os.path.abspath(dst_path)
    parent = os.path.dirname(dst_abs)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(dst_abs, "wb") as fh:
        fh.write(data)
    return dst_path


def build_portal_job_url(job_id: str, download_token: str) -> str:
    """Build a direct authenticated portal URL for inspecting proofs or completing checkout."""
    return (
        f"{FOUNDRY_BASE_URL}/?job_id={urllib.parse.quote(job_id)}"
        f"&token={urllib.parse.quote(download_token)}&utm_source=kicad_pcm_plugin"
    )


def format_report_text(
    board_path: str,
    local_stats: dict,
    quote: dict | None,
    error_msg: str = "",
    offline_audit: dict | None = None,
) -> str:
    """Format a clear, pure-EE engineering summary for display inside KiCad."""
    lines = [
        f"Calligraphy EDA - KiCad Pre-Flight Audit (v{PLUGIN_VERSION})",
        "=" * 58,
        f"Board File : {os.path.basename(board_path)}",
        "Privacy    : Zero bytes sent on launch (0 network calls, 0 plugin telemetry).",
    ]
    if local_stats:
        uncon = local_stats.get("unconnected_airwires", -1)
        uncon_s = str(uncon) if uncon >= 0 else "N/A"
        lines += [
            f"Stackup    : {local_stats.get('copper_layers', '?')} Copper Layers | Zones: {local_stats.get('zone_count', 0)}",
            f"Components : {local_stats.get('footprints', 0)} footprints ({local_stats.get('total_pads', 0)} pads: "
            f"{local_stats.get('smd_pads', 0)} SMD / {local_stats.get('tht_pads', 0)} THT)",
            f"Fine-Pitch : {local_stats.get('fine_pitch_ics', 0)} IC(s) <= 0.55 mm pitch",
            f"Netlist    : {local_stats.get('net_count', 0)} nets | {local_stats.get('track_items', 0)} tracks/vias | "
            f"{uncon_s} unconnected airwires",
        ]
    if offline_audit:
        sz = offline_audit.get("board_size_mm")
        sz_s = f"{sz[0]:.2f} x {sz[1]:.2f} mm" if sz else "Unknown"
        lines += [
            "",
            "Offline Pre-Flight Readiness (Local Disk Only):",
            f"  Outline    : {'Closed/Present' if offline_audit.get('has_edge_cuts') else 'MISSING Edge.Cuts'} ({sz_s})",
            f"  Rule Files : .kicad_pro={'yes' if offline_audit.get('has_kicad_pro') else 'no'} | "
            f".kicad_dru={'yes' if offline_audit.get('has_kicad_dru') else 'no'} | .kicad_sch=NEVER UPLOADED",
            f"  Est. Tier  : {offline_audit.get('estimated_tier', 'See portal')}",
        ]
        for w in offline_audit.get("warnings") or []:
            lines.append(f"  [!] {w}")

    lines.append("")
    if quote:
        layers = quote.get("layer_count", local_stats.get("copper_layers", "?"))
        p_tot = quote.get("p_total", local_stats.get("total_pads", "?"))
        p_unr = quote.get("p_unrouted", "?")
        sku = quote.get("effective_sku") or quote.get("requested_sku") or "route_2l_micro"
        price = quote.get("final_price_usd", quote.get("charged_price_usd"))
        price_s = f"${float(price):.2f} USD" if isinstance(price, (int, float)) else "See portal"
        intake = quote.get("intake_status", "OK")

        lines += [
            "Live Pre-Flight & DFM Check:",
            f"  Intake Status : {intake}",
            f"  Detected Scope: {layers}L | {p_tot} total pads | {p_unr} unrouted pads",
            f"  Matched Tier  : {sku} ({price_s} - charged ONLY on 100% completion & 0 copper DRC)",
            "  Rate Card     : $19-$49 copper (2L-4L <= 600p) | $149-$295 4L turnkey | $495-$1,495 6L-8L auto | $1,495+ Concierge",
        ]

        dfm = quote.get("free_instant_dfm_audit") or {}
        dfm_findings = dfm.get("findings") or dfm.get("warnings") or []
        if dfm_findings:
            lines.append("  DFM Highlights:")
            for item in dfm_findings[:5]:
                if isinstance(item, dict):
                    txt = item.get("message") or item.get("summary") or item.get("title") or str(item)
                else:
                    txt = str(item)
                lines.append(f"    - {txt[:140]}")

        pwr = quote.get("power_rail_width_audit") or {}
        if pwr.get("summary"):
            lines.append(f"  Power Rails   : {str(pwr['summary'])[:140]}")

        openhw_ok = quote.get("openhw_eligible")
        if openhw_ok is None:
            openhw_ok = (_safe_int(layers or 4, 4) <= 2 and _safe_int(p_tot or 999, 999) <= 250)
        if openhw_ok:
            lines.append("")
            lines.append(
                "  Open-Hardware Grant: ELIGIBLE for $0.00 OPENHW (2L <= 250 pads, public OSI repo link required) - "
                "use code OPENHW below for 1-click auto-import."
            )
    elif error_msg:
        lines += [
            "Live Pre-Flight Check Unavailable (Offline Mode):",
            f"  {error_msg}",
        ]
    else:
        lines += [
            "Live Cloud Quote: Not requested yet (click 'Get Live Cloud Quote' or 'Inspect Outbound Bytes').",
            "  Blind-Copper Mode is ON by default: strips MPNs, BOM values, silkscreen, title blocks,",
            "  and pseudonymizes net names locally before sending anything to the cloud.",
        ]

    lines += [
        "",
        "Strict Completion Guarantee:",
        "  Every routed board is verified post-zone-fill with native KiCad 8/9/10/11 DRC",
        "  (0 unconnected items, 0 copper DRC errors, 0 SMD via-in-pad, pure 45-deg copper).",
        f"  Security & Privacy : {FOUNDRY_BASE_URL}/security",
    ]
    return "\n".join(lines)


def _read_pcb_bytes_from_source(source_path: str) -> tuple[bytes, str]:
    """Read `.kicad_pcb` bytes from a `.zip` bundle or direct `.kicad_pcb` file with size caps."""
    if source_path.lower().endswith(".zip"):
        with zipfile.ZipFile(source_path, "r") as zf:
            pcb_members = [m for m in zf.namelist() if m.lower().endswith(".kicad_pcb") and not m.startswith("__MACOSX")]
            if not pcb_members:
                raise ValueError("No .kicad_pcb file found inside the selected .zip archive.")
            member = pcb_members[0]
            info = zf.getinfo(member)
            if info.file_size > MAX_PCB_BYTES:
                raise ValueError(
                    f"Selected .kicad_pcb inside ZIP exceeds {MAX_PCB_BYTES // (1024 * 1024)} MiB safety limit."
                )
            with zf.open(member) as src_f:
                data = src_f.read(MAX_PCB_BYTES + 1)
                if len(data) > MAX_PCB_BYTES:
                    raise ValueError(
                        f"Selected .kicad_pcb inside ZIP exceeds {MAX_PCB_BYTES // (1024 * 1024)} MiB safety limit."
                    )
                return data, os.path.basename(member)
    if source_path.lower().endswith(".kicad_pcb"):
        if os.path.getsize(source_path) > MAX_PCB_BYTES:
            raise ValueError(
                f"Selected .kicad_pcb exceeds {MAX_PCB_BYTES // (1024 * 1024)} MiB safety limit."
            )
        with open(source_path, "rb") as src_f:
            data = src_f.read(MAX_PCB_BYTES + 1)
            if len(data) > MAX_PCB_BYTES:
                raise ValueError(
                    f"Selected .kicad_pcb exceeds {MAX_PCB_BYTES // (1024 * 1024)} MiB safety limit."
                )
            return data, os.path.basename(source_path)
    raise ValueError("Please choose a .kicad_pcb file or a Calligraphy delivery .zip bundle.")


def _write_bytes_atomic(target_path: str, data: bytes) -> None:
    abs_path = os.path.abspath(target_path)
    tmp_path = f"{abs_path}.tmp.{os.getpid()}.{time.time_ns()}"
    with open(tmp_path, "wb") as tf:
        tf.write(data)
    try:
        os.replace(tmp_path, abs_path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _extract_board_net_and_fp_names(pcb_text: str) -> tuple[set[str], set[str]]:
    """Extract non-empty net names and footprint library identifiers from a `.kicad_pcb` string."""
    net_names: set[str] = set()
    fp_names: set[str] = set()
    try:
        top = scrubber.parse_sexpr(pcb_text, allow_hash_comments=False)
        if top and isinstance(top[0], list) and str(top[0][0]) == "kicad_pcb":
            for child in top[0][1:]:
                if not isinstance(child, list) or not child:
                    continue
                tag = str(child[0])
                if tag == "net" and len(child) >= 3 and str(child[1]) != "0":
                    nm = str(child[2])
                    if nm:
                        net_names.add(nm)
                elif tag == "footprint" and len(child) >= 2:
                    fp = str(child[1])
                    if fp:
                        fp_names.add(fp)
    except Exception:
        pass
    return net_names, fp_names


def _read_pro_bytes_from_zip(source_path: str) -> tuple[bytes, str] | None:
    """Read optional companion `.kicad_pro` bytes from a delivery `.zip` with a strict size cap."""
    if not source_path.lower().endswith(".zip"):
        return None
    with zipfile.ZipFile(source_path, "r") as zf:
        pro_members = [m for m in zf.namelist() if m.lower().endswith(".kicad_pro") and not m.startswith("__MACOSX")]
        if not pro_members:
            return None
        member = pro_members[0]
        info = zf.getinfo(member)
        if info.file_size > MAX_PRO_BYTES:
            raise ValueError(
                f"Companion .kicad_pro inside ZIP exceeds {MAX_PRO_BYTES // (1024 * 1024)} MiB safety limit."
            )
        with zf.open(member) as src_f:
            data = src_f.read(MAX_PRO_BYTES + 1)
            if len(data) > MAX_PRO_BYTES:
                raise ValueError(
                    f"Companion .kicad_pro inside ZIP exceeds {MAX_PRO_BYTES // (1024 * 1024)} MiB safety limit."
                )
            return data, os.path.basename(member)


def _rehydrate_pro_bytes(
    pro_bytes: bytes,
    pro_dst_filename: str,
    scrub_map: dict | None = None,
) -> bytes:
    """Update `meta.filename` and reverse-map any scrubbed net/netclass names inside `.kicad_pro`."""
    try:
        data = json.loads(pro_bytes.decode("utf-8"))
    except Exception:
        return pro_bytes
    if not isinstance(data, dict):
        return pro_bytes

    meta = data.get("meta")
    if isinstance(meta, dict):
        meta["filename"] = pro_dst_filename
    else:
        data["meta"] = {"filename": pro_dst_filename, "version": 1}

    if scrub_map:
        s2o_net = scrub_map.get("scrub_to_orig_net") or {}
        o2s_nc = scrub_map.get("orig_to_scrub_netclass") or {}
        s2o_nc = {v: k for k, v in o2s_nc.items() if v}
        net_settings = data.get("net_settings")
        if isinstance(net_settings, dict):
            classes = net_settings.get("classes")
            if isinstance(classes, list) and s2o_nc:
                for cls_obj in classes:
                    if isinstance(cls_obj, dict) and cls_obj.get("name") in s2o_nc:
                        cls_obj["name"] = s2o_nc[cls_obj["name"]]
            raw_assign = net_settings.get("netclass_assignments")
            if isinstance(raw_assign, dict) and (s2o_net or s2o_nc):
                restored_assign = {}
                for net_k, cls_v in raw_assign.items():
                    orig_net_k = s2o_net.get(str(net_k), str(net_k))
                    if isinstance(cls_v, list):
                        restored_cls = [s2o_nc.get(str(c), str(c)) for c in cls_v]
                    else:
                        restored_cls = s2o_nc.get(str(cls_v), str(cls_v))
                    restored_assign[orig_net_k] = restored_cls
                net_settings["netclass_assignments"] = restored_assign

    return (json.dumps(data, indent=2) + "\n").encode("utf-8")


def import_routed_file_safely(
    current_board_path: str,
    source_path: str,
    ipc_board=None,
    scrub_map_path: str | None = None,
) -> tuple[bool, str]:
    """Safely back up current_board_path, re-hydrate scrubbed copper if applicable, and reload.

    Fails closed when a local `scrub_map` exists and the incoming board neither matches
    the scrubbed tokens nor matches the original board's real net names. When no sibling
    `.kicad_pro` exists beside `current_board_path` and the delivery `.zip` includes one,
    copies and re-hydrates the companion rules (never overwriting an existing `.kicad_pro`).
    """
    if not os.path.isfile(source_path):
        return False, f"Selected file does not exist: {source_path}"

    try:
        routed_bytes, imported_name = _read_pcb_bytes_from_source(source_path)
    except Exception as exc:
        return False, str(exc)

    pro_dst = os.path.splitext(current_board_path)[0] + ".kicad_pro"
    pending_pro_bytes: bytes | None = None
    if source_path.lower().endswith(".zip") and not os.path.exists(pro_dst):
        try:
            pro_pair = _read_pro_bytes_from_zip(source_path)
            if pro_pair is not None:
                pending_pro_bytes = pro_pair[0]
        except Exception as exc:
            return False, str(exc)

    ts = time.strftime("%Y%m%d_%H%M%S")
    backup_path = f"{current_board_path}.backup_{ts}"
    shutil.copy2(current_board_path, backup_path)

    resolved_map_path = scrub_map_path or ""
    if not resolved_map_path:
        default_map = scrub_map_path_for_board(current_board_path)
        if os.path.isfile(default_map):
            resolved_map_path = default_map

    rehydrated_note = ""
    loaded_smap: dict | None = None
    if resolved_map_path and os.path.isfile(resolved_map_path):
        try:
            with open(resolved_map_path, "r", encoding="utf-8") as mf:
                smap = json.load(mf)
            loaded_smap = smap
            routed_text = routed_bytes.decode("utf-8", errors="replace")
            with open(current_board_path, "r", encoding="utf-8", errors="replace") as of:
                orig_text = of.read()

            scrub_net_keys = set((smap.get("scrub_to_orig_net") or {}).keys())
            scrub_fp_keys = set((smap.get("scrub_to_orig_fp") or {}).keys())
            routed_nets, routed_fps = _extract_board_net_and_fp_names(routed_text)
            orig_nets, _orig_fps = _extract_board_net_and_fp_names(orig_text)

            has_scrub_fp_match = bool(scrub_fp_keys and (routed_fps & scrub_fp_keys))
            non_gnd_scrub_nets = {k for k in scrub_net_keys if k not in ("GND", "AGND", "DGND", "PGND")}
            has_scrub_net_match = bool(
                (non_gnd_scrub_nets and (routed_nets & non_gnd_scrub_nets))
                or (not non_gnd_scrub_nets and scrub_net_keys and (routed_nets & scrub_net_keys))
                or any(tok in routed_text for tok in non_gnd_scrub_nets)
            )
            is_scrubbed_return = has_scrub_fp_match or has_scrub_net_match

            if is_scrubbed_return:
                reh = scrubber.rehydrate_routed_pcb(orig_text, routed_text, smap)
                _write_bytes_atomic(current_board_path, reh["rehydrated_pcb_text"].encode("utf-8"))
                rehydrated_note = (
                    f" Re-hydrated {reh['segments_merged']} segs / {reh['vias_merged']} vias into original board "
                    f"(0.000000 mm drift; press B in KiCad to refill zones and verify DRC)."
                )
            else:
                if orig_nets and not (routed_nets & orig_nets):
                    raise ValueError(
                        "Incoming .kicad_pcb does not match the local scrub_map or the original board's netlist. "
                        "Refusing to overwrite your original board."
                    )
                _write_bytes_atomic(current_board_path, routed_bytes)
        except Exception as exc:
            return False, f"Re-hydration failed (original untouched; backup at {os.path.basename(backup_path)}): {exc}"
    else:
        _write_bytes_atomic(current_board_path, routed_bytes)

    pro_note = ""
    if pending_pro_bytes is not None and not os.path.exists(pro_dst):
        final_pro = _rehydrate_pro_bytes(
            pending_pro_bytes,
            os.path.basename(pro_dst),
            scrub_map=loaded_smap,
        )
        _write_bytes_atomic(pro_dst, final_pro)
        pro_note = f" Saved companion design rules to {os.path.basename(pro_dst)}."

    reloaded = trigger_ipc_board_reload(ipc_board)
    reload_hint = "Board reloaded in KiCad via IPC." if reloaded else "Use File -> Revert in KiCad to reload."
    return True, f"Imported {imported_name} (backup saved to {os.path.basename(backup_path)}).{rehydrated_note}{pro_note} {reload_hint}"


if wx is not None:
    class _CalligraphyDialog(wx.Dialog):
        def __init__(
            self,
            parent,
            report_text: str,
            board_path: str,
            quote: dict | None = None,
            ipc_board=None,
            local_stats: dict | None = None,
            offline_audit: dict | None = None,
        ):
            super().__init__(parent, title="Calligraphy EDA - Blind-Copper Pre-Flight & 0-DRC Routing", size=(720, 680))
            self.board_path = board_path
            self.quote = quote
            self.ipc_board = ipc_board
            self.local_stats = local_stats or {}
            self.offline_audit = offline_audit
            self._cancelled = False
            self._worker_thread = None

            openhw_ok = _is_openhw_eligible(quote, local_stats=self.local_stats)
            cfg = load_plugin_config()
            saved_email = str(cfg.get("customer_email") or "")

            sizer = wx.BoxSizer(wx.VERTICAL)

            self.tc_report = wx.TextCtrl(
                self,
                value=report_text,
                style=wx.TE_MULTILINE | wx.TE_READONLY | wx.HSCROLL,
            )
            try:
                self.tc_report.SetFont(wx.Font(9, wx.FONTFAMILY_TELETYPE, wx.FONTSTYLE_NORMAL, wx.FONTWEIGHT_NORMAL))
            except Exception:
                pass
            sizer.Add(self.tc_report, 1, wx.EXPAND | wx.ALL, 10)

            form_box = wx.StaticBoxSizer(wx.VERTICAL, self, "1-Click Autonomous Routing")
            self.chk_blind_copper = wx.CheckBox(
                self,
                label="Scrub IP locally before upload (Blind-Copper Mode: no .kicad_sch, no MPNs, no real net names)",
            )
            self.chk_blind_copper.SetValue(True)
            form_box.Add(self.chk_blind_copper, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.TOP, 6)

            grid = wx.FlexGridSizer(cols=2, vgap=6, hgap=10)
            grid.AddGrowableCol(1, 1)

            lbl_email = wx.StaticText(self, label="Email:")
            self.txt_email = wx.TextCtrl(self, value=saved_email)
            grid.Add(lbl_email, 0, wx.ALIGN_CENTER_VERTICAL)
            grid.Add(self.txt_email, 1, wx.EXPAND)

            lbl_promo = wx.StaticText(self, label="Promo Code (optional):")
            self.txt_promo = wx.TextCtrl(self, value=("OPENHW" if openhw_ok else ""))
            grid.Add(lbl_promo, 0, wx.ALIGN_CENTER_VERTICAL)
            grid.Add(self.txt_promo, 1, wx.EXPAND)

            self.lbl_repo = wx.StaticText(self, label="OSS Repo / Project URL (required for OPENHW):")
            self.txt_repo = wx.TextCtrl(self, value="")
            self.txt_repo.SetToolTip(
                "Public OSI open-hardware repository URL for the $0.00 OPENHW grant."
            )
            if hasattr(self.txt_repo, "SetHint"):
                self.txt_repo.SetHint("https://github.com/org/open-hardware-board")
            grid.Add(self.lbl_repo, 0, wx.ALIGN_CENTER_VERTICAL)
            grid.Add(self.txt_repo, 1, wx.EXPAND)

            form_box.Add(grid, 0, wx.EXPAND | wx.ALL, 6)

            self.chk_showcase_opt_in = wx.CheckBox(
                self,
                label="Optional: allow anonymous routed image in Calligraphy showcase (unchecked by default)",
            )
            self.chk_showcase_opt_in.SetValue(False)
            form_box.Add(self.chk_showcase_opt_in, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 4)

            self.chk_terms = wx.CheckBox(
                self,
                label="I accept Calligraphy EDA Terms & confirm this board is commercial/non-ITAR",
            )
            form_box.Add(self.chk_terms, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 6)

            self.lbl_status = wx.StaticText(self, label="Offline audit complete (0 bytes sent). Inspect outbound bytes or request a live quote.")
            form_box.Add(self.lbl_status, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 6)

            sizer.Add(form_box, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 10)

            util_row = wx.BoxSizer(wx.HORIZONTAL)
            btn_inspect = wx.Button(self, label="Inspect Outbound Bytes (Offline)...")
            self.btn_quote = wx.Button(self, label="Get Live Cloud Quote")
            btn_security = wx.Button(self, label="Security & Privacy")
            btn_inspect.Bind(wx.EVT_BUTTON, self._on_inspect_bytes)
            self.btn_quote.Bind(wx.EVT_BUTTON, self._on_get_quote)
            btn_security.Bind(wx.EVT_BUTTON, self._on_security)
            util_row.Add(btn_inspect, 0, wx.RIGHT, 8)
            util_row.Add(self.btn_quote, 0, wx.RIGHT, 8)
            util_row.Add(btn_security, 0, wx.RIGHT, 8)
            sizer.Add(util_row, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 8)

            btn_row = wx.BoxSizer(wx.HORIZONTAL)
            self.btn_route = wx.Button(self, label="Route This Board Now")
            self.btn_route.SetDefault()
            btn_portal = wx.Button(self, label="Open Calligraphy Portal")
            btn_import = wx.Button(self, label="Import Routed .kicad_pcb / .zip...")
            btn_close = wx.Button(self, id=wx.ID_CLOSE, label="Close")

            self.btn_route.Bind(wx.EVT_BUTTON, self._on_route_now)
            btn_portal.Bind(wx.EVT_BUTTON, self._on_portal)
            btn_import.Bind(wx.EVT_BUTTON, self._on_import)
            btn_close.Bind(wx.EVT_BUTTON, self._on_close)
            self.txt_promo.Bind(wx.EVT_TEXT, self._on_promo_changed)
            self.Bind(wx.EVT_CLOSE, self._on_close)

            btn_row.Add(self.btn_route, 0, wx.RIGHT, 8)
            btn_row.Add(btn_portal, 0, wx.RIGHT, 8)
            btn_row.Add(btn_import, 0, wx.RIGHT, 8)
            btn_row.AddStretchSpacer(1)
            btn_row.Add(btn_close, 0)
            sizer.Add(btn_row, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 10)

            self.SetSizer(sizer)
            self._sync_repo_visibility()
            self.Centre()

        def _on_inspect_bytes(self, _evt):
            try:
                res = scrubber.scrub_kicad_project(self.board_path)
                report = scrubber.build_outbound_inspection_report(res, max_preview_lines=100)
            except Exception as exc:
                wx.MessageBox(f"Local scrubber inspection failed: {exc}", "Calligraphy EDA - Byte Inspector", wx.OK | wx.ICON_ERROR)
                return
            dlg = wx.Dialog(self, title="Exact Outbound Bytes Preview (0 Network Calls Made)", size=(760, 560))
            ds = wx.BoxSizer(wx.VERTICAL)
            box = wx.TextCtrl(dlg, value=report, style=wx.TE_MULTILINE | wx.TE_READONLY | wx.HSCROLL)
            try:
                box.SetFont(wx.Font(9, wx.FONTFAMILY_TELETYPE, wx.FONTSTYLE_NORMAL, wx.FONTWEIGHT_NORMAL))
            except Exception:
                pass
            ds.Add(box, 1, wx.EXPAND | wx.ALL, 10)
            ok_btn = wx.Button(dlg, id=wx.ID_CLOSE, label="Close Preview")
            ok_btn.Bind(wx.EVT_BUTTON, lambda _e: dlg.EndModal(wx.ID_CLOSE))
            ds.Add(ok_btn, 0, wx.ALIGN_RIGHT | wx.RIGHT | wx.BOTTOM, 10)
            dlg.SetSizer(ds)
            dlg.Centre()
            dlg.ShowModal()
            dlg.Destroy()

        def _on_get_quote(self, _evt):
            blind = bool(self.chk_blind_copper.GetValue())
            mode_lbl = "scrubbed Blind-Copper payload" if blind else "raw .kicad_pcb"
            self.btn_quote.Disable()
            self._apply_status_ui(f"Requesting live quote ({mode_lbl})...")

            def _worker():
                try:
                    q = request_preflight_quote(self.board_path, blind_copper_mode=blind)
                    wx.CallAfter(self._finish_quote_ui, q, mode_lbl, "")
                except Exception as exc:
                    wx.CallAfter(self._finish_quote_ui, None, mode_lbl, str(exc))

            threading.Thread(target=_worker, daemon=True).start()

        def _finish_quote_ui(self, q, mode_lbl: str, err_txt: str):
            if self._cancelled:
                return
            try:
                self.btn_quote.Enable()
                if q is not None:
                    self.quote = q
                    updated = format_report_text(self.board_path, self.local_stats, q, "", offline_audit=self.offline_audit)
                    self.tc_report.SetValue(updated)
                    if _is_openhw_eligible(q, local_stats=self.local_stats) and not self.txt_promo.GetValue().strip():
                        self.txt_promo.SetValue("OPENHW")
                    self._apply_status_ui(f"Live quote received via {mode_lbl}.")
                else:
                    self._apply_status_ui(f"Live quote error: {err_txt}")
                    wx.MessageBox(f"Live cloud quote failed: {err_txt}", "Calligraphy EDA - Quote Notice", wx.OK | wx.ICON_WARNING)
            except RuntimeError:
                pass

        def _on_security(self, _evt):
            webbrowser.open(f"{FOUNDRY_BASE_URL}/security")

        def _sync_repo_visibility(self):
            show_repo = self.txt_promo.GetValue().strip().upper().startswith("OPENHW")
            self.lbl_repo.Show(show_repo)
            self.txt_repo.Show(show_repo)
            self.txt_repo.Enable(show_repo)
            self.Layout()

        def _on_promo_changed(self, _evt):
            self._sync_repo_visibility()

        def _on_close(self, _evt):
            self._cancelled = True
            if self.IsModal():
                self.EndModal(wx.ID_CLOSE)
            else:
                self.Destroy()

        def _set_status(self, msg: str):
            wx.CallAfter(self._apply_status_ui, msg)

        def _apply_status_ui(self, msg: str):
            if self._cancelled:
                return
            try:
                self.lbl_status.SetLabel(msg)
                self.Layout()
            except RuntimeError:
                pass

        def _finish_worker_ui(
            self,
            enable_button: bool = True,
            open_url: str = "",
            info_msg: str = "",
            warn_msg: str = "",
        ):
            if self._cancelled:
                return
            try:
                if enable_button:
                    self.btn_route.Enable()
                if open_url:
                    webbrowser.open(open_url)
                if info_msg:
                    wx.MessageBox(info_msg, "Calligraphy EDA - Routing Complete", wx.OK | wx.ICON_INFORMATION)
                elif warn_msg:
                    wx.MessageBox(warn_msg, "Calligraphy EDA - Notice", wx.OK | wx.ICON_WARNING)
            except RuntimeError:
                pass

        def _on_route_now(self, _evt):
            email = self.txt_email.GetValue().strip()
            if "@" not in email or "." not in email:
                wx.MessageBox(
                    "Please enter a valid engineering email address.",
                    "Calligraphy EDA - Email Required",
                    wx.OK | wx.ICON_WARNING,
                )
                return
            if not self.chk_terms.GetValue():
                wx.MessageBox(
                    "Please accept Calligraphy EDA Terms and confirm this board is commercial/non-ITAR.",
                    "Calligraphy EDA - Confirmation Required",
                    wx.OK | wx.ICON_WARNING,
                )
                return

            cfg = load_plugin_config()
            cfg["customer_email"] = email
            try:
                save_plugin_config(cfg)
            except Exception:
                pass

            promo_code = self.txt_promo.GetValue().strip()
            repo_url = self.txt_repo.GetValue().strip()
            showcase_opt_in = bool(self.chk_showcase_opt_in.GetValue())
            blind_copper = bool(self.chk_blind_copper.GetValue())
            requested_sku = (self.quote or {}).get("effective_sku") or (self.quote or {}).get("requested_sku") or "route_2l_micro"

            self._cancelled = False
            self.btn_route.Disable()
            mode_msg = "Scrubbing IP locally and submitting..." if blind_copper else "Submitting board to Calligraphy EDA..."
            self._apply_status_ui(mode_msg)
            self._worker_thread = threading.Thread(
                target=self._run_routing_worker,
                args=(email, promo_code, repo_url, requested_sku, blind_copper, showcase_opt_in),
                daemon=True,
            )
            self._worker_thread.start()

        def _sleep_cancelable(self, seconds: float) -> bool:
            """Sleep in short slices so dialog close cancels promptly; returns False if cancelled."""
            deadline = time.monotonic() + seconds
            while not self._cancelled:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return True
                time.sleep(min(0.5, remaining))
            return False

        def _run_routing_worker(
            self,
            email: str,
            promo_code: str,
            repo_url: str,
            requested_sku: str,
            blind_copper_mode: bool = True,
            showcase_opt_in: bool = False,
        ):
            try:
                job = submit_routing_job(
                    self.board_path,
                    email,
                    requested_sku=requested_sku,
                    blind_copper_mode=blind_copper_mode,
                )
                smap_path = str(job.get("scrub_map_path") or "")
                job_id = str(job.get("job_id") or "")
                download_token = str(job.get("download_token") or job.get("job_access_token") or "")
                if not job_id or not download_token:
                    raise RuntimeError("Foundry API response missing job_id or download_token.")

                self._set_status(f"Job {job_id} queued - polling synthesis progress...")
                transient_errors = 0
                while not self._cancelled:
                    try:
                        prog = poll_job_progress(job_id, download_token)
                        transient_errors = 0
                    except FoundryAPIError as exc:
                        if exc.status_code in (401, 403, 404):
                            raise
                        transient_errors += 1
                        if transient_errors >= 5:
                            raise
                        self._set_status(f"Status check retry ({transient_errors}/5)...")
                        if not self._sleep_cancelable(4.0):
                            return
                        continue
                    except Exception:
                        transient_errors += 1
                        if transient_errors >= 5:
                            raise
                        self._set_status(f"Connection retry ({transient_errors}/5)...")
                        if not self._sleep_cancelable(4.0):
                            return
                        continue

                    status = str(prog.get("status") or "")
                    pct = prog.get("progress_pct", 0)
                    stage_label = str(prog.get("stage_label") or "Routing in progress...")
                    self._set_status(f"[{pct}%] {stage_label}")

                    if status == "DEEP_COMPUTE_EXTENDED_CLUSTER_ESCALATION":
                        sla = str(
                            prog.get("sla_delivery_guarantee")
                            or "Extended multi-pass deep synthesis escalated (4-6h inbox delivery SLA)."
                        )
                        portal_url = build_portal_job_url(job_id, download_token)
                        self._set_status(sla)
                        wx.CallAfter(self._finish_worker_ui, True, portal_url, sla, "")
                        return

                    if bool(prog.get("board_revealed")) or status == "SYNTHESIS_COMPLETE_100PCT":
                        break

                    if not self._sleep_cancelable(4.0):
                        return

                if self._cancelled:
                    return

                portal_url = build_portal_job_url(job_id, download_token)
                if promo_code.strip().upper() == "OPENHW":
                    self._set_status("Routing complete (0 DRC) - claiming OPENHW grant & downloading ZIP...")
                    fd, tmp_zip = tempfile.mkstemp(prefix="calligraphy_", suffix=".zip")
                    os.close(fd)
                    try:
                        apply_promo_code(
                            job_id,
                            download_token,
                            "OPENHW",
                            email,
                            repo_url=repo_url,
                            showcase_opt_in=showcase_opt_in,
                        )
                        download_job_zip(job_id, download_token, tmp_zip)
                        ok, msg = import_routed_file_safely(
                            self.board_path,
                            tmp_zip,
                            ipc_board=self.ipc_board,
                            scrub_map_path=smap_path or None,
                        )
                    except Exception as promo_exc:
                        err_msg = f"OPENHW auto-import unavailable ({promo_exc}). Opening portal to complete download."
                        self._set_status(err_msg)
                        wx.CallAfter(self._finish_worker_ui, True, portal_url, "", err_msg)
                        return
                    finally:
                        try:
                            if os.path.exists(tmp_zip):
                                os.unlink(tmp_zip)
                        except OSError:
                            pass

                    if ok:
                        self._set_status("Routed board imported! Use File -> Revert in KiCad to reload.")
                        wx.CallAfter(self._finish_worker_ui, True, "", msg, "")
                    else:
                        self._set_status(msg)
                        wx.CallAfter(self._finish_worker_ui, True, portal_url, "", msg)
                else:
                    self._set_status("Routing complete (0 DRC) - opening Calligraphy Portal...")
                    wx.CallAfter(self._finish_worker_ui, True, portal_url, "", "")
            except Exception as exc:
                err_txt = f"Routing failed: {exc}"
                self._set_status(err_txt)
                wx.CallAfter(self._finish_worker_ui, True, "", "", err_txt)

        def _on_portal(self, _evt):
            webbrowser.open(f"{FOUNDRY_BASE_URL}/?utm_source=kicad_pcm_plugin")

        def _on_import(self, _evt):
            with wx.FileDialog(
                self,
                "Select Routed .kicad_pcb or Calligraphy Delivery .zip",
                wildcard="KiCad PCB or Delivery ZIP (*.kicad_pcb;*.zip)|*.kicad_pcb;*.zip",
                style=wx.FD_OPEN | wx.FD_FILE_MUST_EXIST,
            ) as dlg:
                if dlg.ShowModal() != wx.ID_OK:
                    return
                ok, msg = import_routed_file_safely(self.board_path, dlg.GetPath(), ipc_board=self.ipc_board)
                icon = wx.ICON_INFORMATION if ok else wx.ICON_ERROR
                wx.MessageBox(msg, "Calligraphy EDA - Import Routed Board", wx.OK | icon)

def _run_tkinter_dialog(
    report_text: str,
    board_path: str,
    quote: dict | None = None,
    ipc_board=None,
    local_stats: dict | None = None,
    offline_audit: dict | None = None,
) -> bool:
    """Launch a stdlib tkinter dialog when wxPython is unavailable (e.g. KiCad 9 kipy IPC venv)."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, scrolledtext
    except Exception:
        return False

    try:
        root = tk.Tk()
    except Exception:
        return False

    root.title("Calligraphy EDA - Blind-Copper Pre-Flight & 0-DRC Routing")
    root.geometry("760x700")
    state = {"quote": quote, "cancelled": False}

    cfg = load_plugin_config()
    saved_email = str(cfg.get("customer_email") or "")
    openhw_ok = _is_openhw_eligible(quote, local_stats=local_stats)

    txt_report = scrolledtext.ScrolledText(root, wrap=tk.NONE, height=18, font=("TkFixedFont", 9))
    txt_report.insert("1.0", report_text)
    txt_report.configure(state=tk.DISABLED)
    txt_report.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 6))

    form = tk.LabelFrame(root, text="1-Click Autonomous Routing", padx=8, pady=6)
    form.pack(fill=tk.X, padx=10, pady=(0, 6))

    var_blind = tk.BooleanVar(value=True)
    tk.Checkbutton(
        form,
        text="Scrub IP locally before upload (Blind-Copper Mode: no .kicad_sch, no MPNs, no real net names)",
        variable=var_blind,
        anchor="w",
    ).pack(fill=tk.X)

    grid = tk.Frame(form)
    grid.pack(fill=tk.X, pady=4)
    grid.columnconfigure(1, weight=1)

    tk.Label(grid, text="Email:").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=2)
    ent_email = tk.Entry(grid)
    ent_email.insert(0, saved_email)
    ent_email.grid(row=0, column=1, sticky="ew", pady=2)

    tk.Label(grid, text="Promo Code (optional):").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=2)
    ent_promo = tk.Entry(grid)
    if openhw_ok:
        ent_promo.insert(0, "OPENHW")
    ent_promo.grid(row=1, column=1, sticky="ew", pady=2)

    tk.Label(grid, text="OSS Repo URL (OPENHW):").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=2)
    ent_repo = tk.Entry(grid)
    ent_repo.grid(row=2, column=1, sticky="ew", pady=2)

    var_showcase = tk.BooleanVar(value=False)
    tk.Checkbutton(
        form,
        text="Optional: allow anonymous routed image in Calligraphy showcase (unchecked by default)",
        variable=var_showcase,
        anchor="w",
    ).pack(fill=tk.X)

    var_terms = tk.BooleanVar(value=False)
    tk.Checkbutton(
        form,
        text="I accept Calligraphy EDA Terms & confirm this board is commercial/non-ITAR",
        variable=var_terms,
        anchor="w",
    ).pack(fill=tk.X)

    lbl_status = tk.Label(
        form,
        text="Offline audit complete (0 bytes sent). Inspect outbound bytes or request a live quote.",
        anchor="w",
        wraplength=700,
        justify=tk.LEFT,
    )
    lbl_status.pack(fill=tk.X, pady=(4, 0))

    def _set_status(msg: str) -> None:
        if not state["cancelled"]:
            root.after(0, lambda: lbl_status.config(text=msg))

    def _on_inspect() -> None:
        try:
            res = scrubber.scrub_kicad_project(board_path)
            rpt = scrubber.build_outbound_inspection_report(res, max_preview_lines=100)
        except Exception as exc:
            messagebox.showerror("Calligraphy EDA - Byte Inspector", f"Local scrubber inspection failed: {exc}")
            return
        win = tk.Toplevel(root)
        win.title("Exact Outbound Bytes Preview (0 Network Calls Made)")
        win.geometry("760x560")
        box = scrolledtext.ScrolledText(win, wrap=tk.NONE, font=("TkFixedFont", 9))
        box.insert("1.0", rpt)
        box.configure(state=tk.DISABLED)
        box.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        tk.Button(win, text="Close Preview", command=win.destroy).pack(anchor="e", padx=10, pady=(0, 10))

    def _on_quote() -> None:
        blind = bool(var_blind.get())
        mode_lbl = "scrubbed Blind-Copper payload" if blind else "raw .kicad_pcb"
        btn_quote.config(state=tk.DISABLED)
        _set_status(f"Requesting live quote ({mode_lbl})...")

        def _worker() -> None:
            try:
                q = request_preflight_quote(board_path, blind_copper_mode=blind)
                def _ok() -> None:
                    btn_quote.config(state=tk.NORMAL)
                    state["quote"] = q
                    updated = format_report_text(board_path, local_stats or {}, q, "", offline_audit=offline_audit)
                    txt_report.configure(state=tk.NORMAL)
                    txt_report.delete("1.0", tk.END)
                    txt_report.insert("1.0", updated)
                    txt_report.configure(state=tk.DISABLED)
                    if _is_openhw_eligible(q, local_stats=local_stats) and not ent_promo.get().strip():
                        ent_promo.insert(0, "OPENHW")
                    lbl_status.config(text=f"Live quote received via {mode_lbl}.")
                root.after(0, _ok)
            except Exception as exc:
                err_s = str(exc)
                def _fail() -> None:
                    btn_quote.config(state=tk.NORMAL)
                    lbl_status.config(text=f"Live quote error: {err_s}")
                    messagebox.showwarning("Calligraphy EDA - Quote Notice", f"Live cloud quote failed: {err_s}")
                root.after(0, _fail)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_route() -> None:
        email = ent_email.get().strip()
        if "@" not in email or "." not in email:
            messagebox.showwarning("Calligraphy EDA - Email Required", "Please enter a valid engineering email address.")
            return
        if not var_terms.get():
            messagebox.showwarning(
                "Calligraphy EDA - Confirmation Required",
                "Please accept Calligraphy EDA Terms and confirm this board is commercial/non-ITAR.",
            )
            return
        c = load_plugin_config()
        c["customer_email"] = email
        try:
            save_plugin_config(c)
        except Exception:
            pass
        promo_code = ent_promo.get().strip()
        repo_url = ent_repo.get().strip()
        blind = bool(var_blind.get())
        showcase_opt = bool(var_showcase.get())
        req_sku = (state["quote"] or {}).get("effective_sku") or (state["quote"] or {}).get("requested_sku") or "route_2l_micro"
        btn_route.config(state=tk.DISABLED)
        _set_status("Scrubbing IP locally and submitting..." if blind else "Submitting board to Calligraphy EDA...")

        def _worker() -> None:
            try:
                job = submit_routing_job(board_path, email, requested_sku=req_sku, blind_copper_mode=blind)
                smap_path = str(job.get("scrub_map_path") or "")
                jid = str(job.get("job_id") or "")
                tok = str(job.get("download_token") or job.get("job_access_token") or "")
                if not jid or not tok:
                    raise RuntimeError("Foundry API response missing job_id or download_token.")
                _set_status(f"Job {jid} queued - polling synthesis progress...")
                while not state["cancelled"]:
                    prog = poll_job_progress(jid, tok)
                    st_code = str(prog.get("status") or "")
                    _set_status(f"[{prog.get('progress_pct', 0)}%] {prog.get('stage_label') or 'Routing...'}")
                    if st_code == "DEEP_COMPUTE_EXTENDED_CLUSTER_ESCALATION":
                        url = build_portal_job_url(jid, tok)
                        root.after(0, lambda: (btn_route.config(state=tk.NORMAL), webbrowser.open(url)))
                        return
                    if bool(prog.get("board_revealed")) or st_code == "SYNTHESIS_COMPLETE_100PCT":
                        break
                    time.sleep(4.0)
                if state["cancelled"]:
                    return
                portal_url = build_portal_job_url(jid, tok)
                if promo_code.upper() == "OPENHW":
                    fd, tmp_zip = tempfile.mkstemp(prefix="calligraphy_", suffix=".zip")
                    os.close(fd)
                    try:
                        apply_promo_code(jid, tok, "OPENHW", email, repo_url=repo_url, showcase_opt_in=showcase_opt)
                        download_job_zip(jid, tok, tmp_zip)
                        ok, msg = import_routed_file_safely(board_path, tmp_zip, ipc_board=ipc_board, scrub_map_path=smap_path or None)
                    finally:
                        if os.path.exists(tmp_zip):
                            os.unlink(tmp_zip)
                    root.after(
                        0,
                        lambda: (
                            btn_route.config(state=tk.NORMAL),
                            messagebox.showinfo("Calligraphy EDA", msg) if ok else messagebox.showwarning("Calligraphy EDA", msg),
                        ),
                    )
                else:
                    root.after(0, lambda: (btn_route.config(state=tk.NORMAL), webbrowser.open(portal_url)))
            except Exception as exc:
                err_s = f"Routing failed: {exc}"
                _set_status(err_s)
                root.after(0, lambda: (btn_route.config(state=tk.NORMAL), messagebox.showwarning("Calligraphy EDA - Notice", err_s)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_import() -> None:
        sel = filedialog.askopenfilename(
            title="Select Routed .kicad_pcb or Calligraphy Delivery .zip",
            filetypes=[("KiCad PCB or Delivery ZIP", "*.kicad_pcb *.zip")],
        )
        if not sel:
            return
        ok, msg = import_routed_file_safely(board_path, sel, ipc_board=ipc_board)
        if ok:
            messagebox.showinfo("Calligraphy EDA - Import Routed Board", msg)
        else:
            messagebox.showerror("Calligraphy EDA - Import Routed Board", msg)

    def _on_close() -> None:
        state["cancelled"] = True
        root.destroy()

    util_row = tk.Frame(root)
    util_row.pack(fill=tk.X, padx=10, pady=(0, 6))
    tk.Button(util_row, text="Inspect Outbound Bytes (Offline)...", command=_on_inspect).pack(side=tk.LEFT, padx=(0, 6))
    btn_quote = tk.Button(util_row, text="Get Live Cloud Quote", command=_on_quote)
    btn_quote.pack(side=tk.LEFT, padx=(0, 6))
    tk.Button(util_row, text="Security & Privacy", command=lambda: webbrowser.open(f"{FOUNDRY_BASE_URL}/security")).pack(side=tk.LEFT)

    btn_row = tk.Frame(root)
    btn_row.pack(fill=tk.X, padx=10, pady=(0, 10))
    btn_route = tk.Button(btn_row, text="Route This Board Now", command=_on_route)
    btn_route.pack(side=tk.LEFT, padx=(0, 6))
    tk.Button(btn_row, text="Open Calligraphy Portal", command=lambda: webbrowser.open(f"{FOUNDRY_BASE_URL}/?utm_source=kicad_pcm_plugin")).pack(side=tk.LEFT, padx=(0, 6))
    tk.Button(btn_row, text="Import Routed .kicad_pcb / .zip...", command=_on_import).pack(side=tk.LEFT)
    tk.Button(btn_row, text="Close", command=_on_close).pack(side=tk.RIGHT)

    root.protocol("WM_DELETE_WINDOW", _on_close)
    root.mainloop()
    return True


def _notify_user_message(title: str, message: str, is_warning: bool = False) -> None:
    """Display an informational or warning message via wx (when installed) or tkinter/stdout."""
    if wx is not None:
        app = wx.GetApp() or wx.App(False)
        style = wx.OK | (wx.ICON_WARNING if is_warning else wx.ICON_INFORMATION)
        wx.MessageBox(message, title, style)
        return
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        if is_warning:
            messagebox.showwarning(title, message)
        else:
            messagebox.showinfo(title, message)
        root.destroy()
        return
    except Exception:
        print(f"[{title}] {message}", file=sys.stderr if is_warning else sys.stdout)


def run_ipc_plugin(kicad_client=None, show_ui: bool = True, fetch_cloud_quote: bool = False) -> dict:
    """Execute the Calligraphy EDA KiCad 9/10/11 out-of-process plugin over kipy IPC.

    Makes ZERO network calls on launch unless `fetch_cloud_quote=True` is explicitly passed.
    """
    client = kicad_client
    if client is None:
        if kipy is None:
            raise RuntimeError("kicad-python (kipy) is required for KiCad IPC execution.")
        client = kipy.KiCad()

    board = client.get_board()
    board_path = resolve_open_board_path(board, kicad_client=client, backend="ipc")
    if not board_path or not os.path.isfile(board_path):
        msg = "Please save your .kicad_pcb file to disk first before running Calligraphy EDA."
        if show_ui:
            _notify_user_message("Calligraphy EDA - Save Board Required", msg)
        return {"ok": False, "error": "BOARD_NOT_SAVED", "board_path": board_path}

    local_stats = analyze_board_locally(board, backend="ipc")
    offline_audit = None
    try:
        offline_audit = scrubber.run_offline_preflight_audit(board_path)
    except Exception:
        offline_audit = None

    quote = None
    err = ""
    if fetch_cloud_quote:
        try:
            quote = request_preflight_quote(board_path, blind_copper_mode=True)
        except Exception as exc:
            err = str(exc)

    report = format_report_text(board_path, local_stats, quote, err, offline_audit=offline_audit)
    if show_ui:
        if wx is not None:
            _app = wx.GetApp() or wx.App(False)
            dlg = _CalligraphyDialog(
                None,
                report,
                board_path,
                quote=quote,
                ipc_board=board,
                local_stats=local_stats,
                offline_audit=offline_audit,
            )
            dlg.ShowModal()
            dlg.Destroy()
        else:
            launched_tk = _run_tkinter_dialog(
                report,
                board_path,
                quote=quote,
                ipc_board=board,
                local_stats=local_stats,
                offline_audit=offline_audit,
            )
            if not launched_tk:
                _notify_user_message("Calligraphy EDA - Offline Pre-Flight Audit", report)

    return {
        "ok": True,
        "backend": "ipc",
        "board_path": board_path,
        "local_stats": local_stats,
        "offline_audit": offline_audit,
        "quote": quote,
        "error": err,
        "report": report,
    }


if pcbnew is not None:
    class CalligraphyRouteActionPlugin(pcbnew.ActionPlugin):
        def defaults(self):
            self.name = "Calligraphy EDA - 0-DRC KiCad Autorouter & Blind-Copper Audit"
            self.category = "Routing & Manufacturing"
            self.description = (
                "Run a zero-network local pre-flight audit and optional MIT Blind-Copper IP scrub "
                "(no schematics, no MPNs, no real net names), then route to 0 native KiCad copper DRC errors."
            )
            self.show_toolbar_button = True
            icon_path = os.path.join(os.path.dirname(__file__), "icon_24.png")
            self.icon_file_name = icon_path if os.path.isfile(icon_path) else ""

        def Run(self):
            board = pcbnew.GetBoard()
            board_path = resolve_open_board_path(board, backend="swig")
            if not board_path or not os.path.isfile(board_path):
                if wx:
                    wx.MessageBox(
                        "Please save your .kicad_pcb file to disk first before running Calligraphy EDA.",
                        "Calligraphy EDA - Save Board Required",
                        wx.OK | wx.ICON_INFORMATION,
                    )
                return

            local_stats = analyze_board_locally(board, backend="swig")
            offline_audit = None
            try:
                offline_audit = scrubber.run_offline_preflight_audit(board_path)
            except Exception:
                offline_audit = None

            report = format_report_text(board_path, local_stats, None, "", offline_audit=offline_audit)
            if wx:
                dlg = _CalligraphyDialog(
                    None,
                    report,
                    board_path,
                    quote=None,
                    local_stats=local_stats,
                    offline_audit=offline_audit,
                )
                dlg.ShowModal()
                dlg.Destroy()
else:
    CalligraphyRouteActionPlugin = None


if __name__ == "__main__":
    run_ipc_plugin()
