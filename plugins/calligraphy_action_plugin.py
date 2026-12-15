"""
Calligraphy EDA — Official KiCad 8/9/10 Action Plugin (PCM) v1.2.1
Local Pre-Flight Board Audit, Live DFM Quote & 0-DRC Routing Bridge
https://calligraphyeda.com
"""

import json
import os
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile

try:
    import pcbnew
    import wx
except ImportError:
    pcbnew = None
    wx = None


PLUGIN_VERSION = "1.2.1"
FOUNDRY_BASE_URL = os.environ.get("CALLIGRAPHY_FOUNDRY_URL", "https://calligraphyeda.com").rstrip("/")
CONFIG_PATH = os.path.expanduser("~/.calligraphy_kicad_plugin.json")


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


def analyze_board_locally(board) -> dict:
    """Compute local board metrics directly from an open KiCad 8/9/10 pcbnew.BOARD (works offline)."""
    if board is None:
        return {}
    try:
        copper_layers = int(board.GetCopperLayerCount())
    except Exception:
        copper_layers = 2
    footprints = list(board.GetFootprints())
    smd_pads = 0
    tht_pads = 0
    fine_pitch_fps = 0
    for fp in footprints:
        pads = list(fp.Pads())
        fp_fine = False
        centers = []
        for p in pads:
            try:
                attr = p.GetAttribute()
                if attr == pcbnew.PAD_ATTRIB_SMD:
                    smd_pads += 1
                else:
                    tht_pads += 1
            except Exception:
                smd_pads += 1
            try:
                pos = p.GetPosition()
                centers.append((pcbnew.ToMM(pos.x), pcbnew.ToMM(pos.y)))
            except Exception:
                pass
        if len(centers) >= 8:
            # Quick nearest-neighbor pitch estimate on multi-pin ICs
            min_d = 999.0
            for i in range(min(len(centers), 40)):
                x1, y1 = centers[i]
                for j in range(i + 1, min(len(centers), 40)):
                    dx = x1 - centers[j][0]
                    dy = y1 - centers[j][1]
                    d = (dx * dx + dy * dy) ** 0.5
                    if 0.05 < d < min_d:
                        min_d = d
            if min_d <= 0.55:
                fp_fine = True
        if fp_fine:
            fine_pitch_fps += 1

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
        "fine_pitch_ics": fine_pitch_fps,
        "net_count": nets,
        "zone_count": zones,
        "track_items": tracks,
        "unconnected_airwires": unconnected,
    }


def request_preflight_quote(board_path: str) -> dict:
    """Send the saved .kicad_pcb to Calligraphy EDA for a free pre-flight DFM audit and quote."""
    with open(board_path, "r", encoding="utf-8", errors="replace") as fh:
        pcb_text = fh.read()
    return _http_json_request(
        f"{FOUNDRY_BASE_URL}/api/v1/quote",
        method="POST",
        payload={
            "filename": os.path.basename(board_path),
            "pcb_text": pcb_text,
            "requested_sku": "route_2l_micro",
            "utm_source": "kicad_pcm_plugin",
            "utm_medium": "action_plugin",
        },
        timeout=30,
        max_transient_retries=2,
    )


def submit_routing_job(
    board_path: str,
    customer_email: str,
    requested_sku: str = "route_2l_micro",
) -> dict:
    """Submit a saved .kicad_pcb file to Calligraphy EDA for 0-DRC autonomous routing."""
    with open(board_path, "r", encoding="utf-8", errors="replace") as fh:
        pcb_text = fh.read()
    return _http_json_request(
        f"{FOUNDRY_BASE_URL}/api/v1/jobs",
        method="POST",
        payload={
            "filename": os.path.basename(board_path),
            "pcb_text": pcb_text,
            "customer_email": (customer_email or "").strip(),
            "requested_sku": requested_sku or "route_2l_micro",
            "tos_accepted": True,
            "fab_liability_cap_accepted": True,
            "export_control_certified": True,
            "utm_source": "kicad_pcm_plugin",
            "utm_medium": "action_plugin",
        },
        timeout=240,
    )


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
            "showcase_opt_in": not bool(clean_repo),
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
            data = resp.read()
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


def format_report_text(board_path: str, local_stats: dict, quote: dict | None, error_msg: str = "") -> str:
    """Format a clear, pure-EE engineering summary for display inside KiCad."""
    lines = [
        f"Calligraphy EDA — KiCad Pre-Flight Audit (v{PLUGIN_VERSION})",
        "=" * 58,
        f"Board File : {os.path.basename(board_path)}",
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
            f"  Matched Tier  : {sku} ({price_s} — charged ONLY on 100% completion & 0 copper DRC)",
            "  Co-Processor  : $3 (2L <= 250 pads) | $9 (4L <= 300 pads) | $29 (4L 301-600 pads)",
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
                "  Open-Hardware Grant: ELIGIBLE for $0.00 OPENHW (2L <= 250 pads) — "
                "use code OPENHW below for 1-click auto-import."
            )
    elif error_msg:
        lines += [
            "Live Pre-Flight Check Unavailable (Offline Mode):",
            f"  {error_msg}",
        ]

    lines += [
        "",
        "Strict Completion Guarantee:",
        "  Every routed board is verified post-zone-fill with native KiCad 8/9/10 DRC",
        "  (0 unconnected items, 0 copper DRC errors, 0 SMD via-in-pad, pure 45-deg copper).",
        f"  Portal: {FOUNDRY_BASE_URL}",
    ]
    return "\n".join(lines)


def import_routed_file_safely(current_board_path: str, source_path: str) -> tuple[bool, str]:
    """Safely back up current_board_path and copy a routed .kicad_pcb (or extract from .zip)."""
    if not os.path.isfile(source_path):
        return False, f"Selected file does not exist: {source_path}"

    ts = time.strftime("%Y%m%d_%H%M%S")
    backup_path = f"{current_board_path}.backup_{ts}"
    shutil.copy2(current_board_path, backup_path)

    if source_path.lower().endswith(".zip"):
        with zipfile.ZipFile(source_path, "r") as zf:
            pcb_members = [m for m in zf.namelist() if m.lower().endswith(".kicad_pcb") and not m.startswith("__MACOSX")]
            if not pcb_members:
                return False, "No .kicad_pcb file found inside the selected .zip archive."
            member = pcb_members[0]
            with zf.open(member) as src_f, open(current_board_path, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)
        return True, f"Imported {os.path.basename(member)} (backup saved to {os.path.basename(backup_path)}). Use File -> Revert in KiCad to reload."

    if source_path.lower().endswith(".kicad_pcb"):
        shutil.copy2(source_path, current_board_path)
        return True, f"Imported {os.path.basename(source_path)} (backup saved to {os.path.basename(backup_path)}). Use File -> Revert in KiCad to reload."

    return False, "Please choose a .kicad_pcb file or a Calligraphy delivery .zip bundle."


if pcbnew is not None and wx is not None:
    class _CalligraphyDialog(wx.Dialog):
        def __init__(self, parent, report_text: str, board_path: str, quote: dict | None = None):
            super().__init__(parent, title="Calligraphy EDA — KiCad Pre-Flight & 0-DRC Routing", size=(680, 620))
            self.board_path = board_path
            self.quote = quote
            self._cancelled = False
            self._worker_thread = None

            openhw_ok = _is_openhw_eligible(quote)
            cfg = load_plugin_config()
            saved_email = str(cfg.get("customer_email") or "")

            sizer = wx.BoxSizer(wx.VERTICAL)

            tc = wx.TextCtrl(
                self,
                value=report_text,
                style=wx.TE_MULTILINE | wx.TE_READONLY | wx.HSCROLL,
            )
            try:
                tc.SetFont(wx.Font(9, wx.FONTFAMILY_TELETYPE, wx.FONTSTYLE_NORMAL, wx.FONTWEIGHT_NORMAL))
            except Exception:
                pass
            sizer.Add(tc, 1, wx.EXPAND | wx.ALL, 10)

            form_box = wx.StaticBoxSizer(wx.VERTICAL, self, "1-Click Autonomous Routing")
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

            self.lbl_repo = wx.StaticText(self, label="OSS Repo / Project URL (optional):")
            self.txt_repo = wx.TextCtrl(self, value="")
            self.txt_repo.SetToolTip(
                "Optional GitHub/project URL for the $0.00 OPENHW grant. "
                "Leave blank to opt into anonymous community showcase."
            )
            if hasattr(self.txt_repo, "SetHint"):
                self.txt_repo.SetHint("Blank opts into anonymous community showcase")
            grid.Add(self.lbl_repo, 0, wx.ALIGN_CENTER_VERTICAL)
            grid.Add(self.txt_repo, 1, wx.EXPAND)

            form_box.Add(grid, 0, wx.EXPAND | wx.ALL, 6)

            self.chk_terms = wx.CheckBox(
                self,
                label="I accept Calligraphy EDA Terms & confirm this board is commercial/non-ITAR",
            )
            form_box.Add(self.chk_terms, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 6)

            self.lbl_status = wx.StaticText(self, label="Ready. Click 'Route This Board Now' to submit.")
            form_box.Add(self.lbl_status, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 6)

            sizer.Add(form_box, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 10)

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
                    wx.MessageBox(info_msg, "Calligraphy EDA — Routing Complete", wx.OK | wx.ICON_INFORMATION)
                elif warn_msg:
                    wx.MessageBox(warn_msg, "Calligraphy EDA — Notice", wx.OK | wx.ICON_WARNING)
            except RuntimeError:
                pass

        def _on_route_now(self, _evt):
            email = self.txt_email.GetValue().strip()
            if "@" not in email or "." not in email:
                wx.MessageBox(
                    "Please enter a valid engineering email address.",
                    "Calligraphy EDA — Email Required",
                    wx.OK | wx.ICON_WARNING,
                )
                return
            if not self.chk_terms.GetValue():
                wx.MessageBox(
                    "Please accept Calligraphy EDA Terms and confirm this board is commercial/non-ITAR.",
                    "Calligraphy EDA — Confirmation Required",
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
            requested_sku = (self.quote or {}).get("effective_sku") or (self.quote or {}).get("requested_sku") or "route_2l_micro"

            self._cancelled = False
            self.btn_route.Disable()
            self._apply_status_ui("Submitting board to Calligraphy EDA...")
            self._worker_thread = threading.Thread(
                target=self._run_routing_worker,
                args=(email, promo_code, repo_url, requested_sku),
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

        def _run_routing_worker(self, email: str, promo_code: str, repo_url: str, requested_sku: str):
            try:
                job = submit_routing_job(self.board_path, email, requested_sku=requested_sku)
                job_id = str(job.get("job_id") or "")
                download_token = str(job.get("download_token") or job.get("job_access_token") or "")
                if not job_id or not download_token:
                    raise RuntimeError("Foundry API response missing job_id or download_token.")

                self._set_status(f"Job {job_id} queued — polling synthesis progress...")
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
                    self._set_status("Routing complete (0 DRC) — claiming OPENHW grant & downloading ZIP...")
                    fd, tmp_zip = tempfile.mkstemp(prefix="calligraphy_", suffix=".zip")
                    os.close(fd)
                    try:
                        apply_promo_code(job_id, download_token, "OPENHW", email, repo_url=repo_url)
                        download_job_zip(job_id, download_token, tmp_zip)
                        ok, msg = import_routed_file_safely(self.board_path, tmp_zip)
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
                    self._set_status("Routing complete (0 DRC) — opening Calligraphy Portal...")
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
                ok, msg = import_routed_file_safely(self.board_path, dlg.GetPath())
                icon = wx.ICON_INFORMATION if ok else wx.ICON_ERROR
                wx.MessageBox(msg, "Calligraphy EDA — Import Routed Board", wx.OK | icon)

    class CalligraphyRouteActionPlugin(pcbnew.ActionPlugin):
        def defaults(self):
            self.name = "Calligraphy EDA — 0-DRC KiCad Autorouter & Pre-Flight Audit"
            self.category = "Routing & Manufacturing"
            self.description = (
                "Run a local + cloud pre-flight DFM audit on your KiCad board, route 2L/4L layouts "
                "verified post-zone-fill to 0 native KiCad 8/9/10 copper DRC errors, and import results safely."
            )
            self.show_toolbar_button = True
            icon_path = os.path.join(os.path.dirname(__file__), "icon_24.png")
            self.icon_file_name = icon_path if os.path.isfile(icon_path) else ""

        def Run(self):
            board = pcbnew.GetBoard()
            board_path = board.GetFileName() if board else ""
            if not board_path or not os.path.isfile(board_path):
                if wx:
                    wx.MessageBox(
                        "Please save your .kicad_pcb file to disk first before running Calligraphy EDA.",
                        "Calligraphy EDA — Save Board Required",
                        wx.OK | wx.ICON_INFORMATION,
                    )
                return

            local_stats = analyze_board_locally(board)
            quote = None
            err = ""
            try:
                quote = request_preflight_quote(board_path)
            except Exception as exc:
                err = str(exc)

            report = format_report_text(board_path, local_stats, quote, err)
            if wx:
                dlg = _CalligraphyDialog(None, report, board_path, quote=quote)
                dlg.ShowModal()
                dlg.Destroy()
            else:
                webbrowser.open(f"{FOUNDRY_BASE_URL}/?utm_source=kicad_pcm_plugin")
