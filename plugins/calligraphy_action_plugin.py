"""
Calligraphy EDA — Official KiCad 8/9 Action Plugin (PCM) v1.1.0
Local Pre-Flight Board Audit, Live DFM Quote & 0-DRC Routing Bridge
https://calligraphyeda.com
"""

import json
import os
import shutil
import time
import urllib.error
import urllib.request
import webbrowser
import zipfile

try:
    import pcbnew
    import wx
except ImportError:
    pcbnew = None
    wx = None


PLUGIN_VERSION = "1.1.0"
FOUNDRY_BASE_URL = os.environ.get("CALLIGRAPHY_FOUNDRY_URL", "https://calligraphyeda.com").rstrip("/")


def analyze_board_locally(board) -> dict:
    """Compute local board metrics directly from an open KiCad 8/9 pcbnew.BOARD (works offline)."""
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
                unconnected = int(conn.GetUnconnectedCount(False))  # KiCad 9+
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
    payload = json.dumps({
        "filename": os.path.basename(board_path),
        "pcb_text": pcb_text,
        "utm_source": "kicad_pcm_plugin",
        "utm_medium": "action_plugin",
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{FOUNDRY_BASE_URL}/api/v1/quote",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"Calligraphy-KiCad-Plugin/{PLUGIN_VERSION}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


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
        sku = quote.get("effective_sku") or quote.get("requested_sku") or "standard"
        price = quote.get("final_price_usd", quote.get("charged_price_usd"))
        price_s = f"${float(price):.2f} USD" if isinstance(price, (int, float)) else "See portal"
        intake = quote.get("intake_status", "OK")

        lines += [
            "Live Pre-Flight & DFM Check:",
            f"  Intake Status : {intake}",
            f"  Detected Scope: {layers}L | {p_tot} total pads | {p_unr} unrouted pads",
            f"  Matched Tier  : {sku} ({price_s} — charged ONLY on 100% completion & 0 copper DRC)",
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

        if int(layers or 4) <= 2 and int(p_tot or 999) <= 150:
            lines.append("")
            lines.append("  Open-Hardware Note: Eligible for $0 open-hardware grant with code OPENHW.")
    elif error_msg:
        lines += [
            "Live Pre-Flight Check Unavailable (Offline Mode):",
            f"  {error_msg}",
        ]

    lines += [
        "",
        "Strict Completion Guarantee:",
        "  Every routed board is verified post-zone-fill with native KiCad 9 DRC",
        "  (0 unconnected items, 0 copper DRC errors, 0 SMD via-in-pad, pure 45° copper).",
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


if pcbnew is not None:
    class _CalligraphyDialog(wx.Dialog if wx else object):
        def __init__(self, parent, report_text: str, board_path: str):
            super().__init__(parent, title="Calligraphy EDA — KiCad Pre-Flight & 0-DRC Routing", size=(640, 470))
            self.board_path = board_path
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

            btn_row = wx.BoxSizer(wx.HORIZONTAL)
            btn_portal = wx.Button(self, label="Open Calligraphy Portal")
            btn_import = wx.Button(self, label="Import Routed .kicad_pcb / .zip...")
            btn_close = wx.Button(self, id=wx.ID_CLOSE, label="Close")

            btn_portal.Bind(wx.EVT_BUTTON, self._on_portal)
            btn_import.Bind(wx.EVT_BUTTON, self._on_import)
            btn_close.Bind(wx.EVT_BUTTON, lambda _e: self.EndModal(wx.ID_CLOSE))

            btn_row.Add(btn_portal, 0, wx.RIGHT, 8)
            btn_row.Add(btn_import, 0, wx.RIGHT, 8)
            btn_row.AddStretchSpacer(1)
            btn_row.Add(btn_close, 0)
            sizer.Add(btn_row, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 10)

            self.SetSizer(sizer)
            self.Centre()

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
                "verified post-zone-fill to 0 native KiCad copper DRC errors, and import results safely."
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
                dlg = _CalligraphyDialog(None, report, board_path)
                dlg.ShowModal()
                dlg.Destroy()
            else:
                webbrowser.open(f"{FOUNDRY_BASE_URL}/?utm_source=kicad_pcm_plugin")
