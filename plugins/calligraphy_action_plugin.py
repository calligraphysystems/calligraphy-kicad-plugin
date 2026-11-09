"""
Calligraphy EDA — Official KiCad Action Plugin (PCM)
1-Click Pre-Flight Complexity Quote & Autonomous 0-DRC PCB Routing Portal Bridge
https://calligraphyeda.com
"""

import json
import os
import urllib.error
import urllib.request
import webbrowser

try:
    import pcbnew
    import wx
except ImportError:
    pcbnew = None
    wx = None


FOUNDRY_BASE_URL = os.environ.get("CALLIGRAPHY_FOUNDRY_URL", "https://calligraphyeda.com").rstrip("/")


def request_preflight_quote(board_path: str) -> dict:
    with open(board_path, "r", encoding="utf-8", errors="replace") as fh:
        pcb_text = fh.read()
    payload = json.dumps({
        "filename": os.path.basename(board_path),
        "pcb_text": pcb_text,
        "utm_source": "github_kicad_plugin",
        "utm_medium": "pcm_action_plugin",
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{FOUNDRY_BASE_URL}/api/v1/quote",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Calligraphy-KiCad-Plugin/1.0.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


if pcbnew is not None:
    class CalligraphyRouteActionPlugin(pcbnew.ActionPlugin):
        def defaults(self):
            self.name = "Calligraphy EDA — Autonomous 0-DRC PCB Router ($0 Copper Proof)"
            self.category = "Routing & Manufacturing"
            self.description = (
                "Run an instant pre-flight complexity quote on the active KiCad board "
                "and inspect a 100% routed, 0-DRC 350-DPI Copper Proof at calligraphyeda.com"
            )
            self.show_toolbar_button = True
            self.icon_file_name = ""

        def Run(self):
            board = pcbnew.GetBoard()
            board_path = board.GetFileName() if board else ""
            if not board_path or not os.path.isfile(board_path):
                if wx:
                    wx.MessageBox(
                        "Please save your .kicad_pcb file to disk first before running the Calligraphy EDA pre-flight quote.",
                        "Calligraphy EDA — Save Board Required",
                        wx.OK | wx.ICON_INFORMATION,
                    )
                return

            try:
                quote = request_preflight_quote(board_path)
                metrics = quote.get("metrics") or {}
                pricing = quote.get("pricing") or {}
                pads = metrics.get("pad_count", "N/A")
                nets = metrics.get("net_count", "N/A")
                layers = metrics.get("copper_layers", "N/A")
                tier_label = pricing.get("tier_label", "Standard")
                price_usd = pricing.get("price_usd", "N/A")

                msg = (
                    f"Board: {os.path.basename(board_path)}\n"
                    f"Copper Layers: {layers}L | Pads: {pads} | Nets: {nets}\n"
                    f"Recommended Tier: {tier_label} (${price_usd} USD only if you unlock the factory .ZIP)\n\n"
                    f"Upfront 350-DPI Copper Proof & 3D WebGL Inspection: $0.00 (Free)\n"
                    f"Strict Completion Gate: 100.0% routed (0 unconnected items) & 0 native KiCad DRC errors.\n\n"
                    f"Open {FOUNDRY_BASE_URL} in your browser to upload and inspect your 350-DPI Copper Proof?"
                )
                if wx:
                    ans = wx.MessageBox(
                        msg,
                        "Calligraphy EDA — Pre-Flight Routing Quote",
                        wx.YES_NO | wx.YES_DEFAULT | wx.ICON_QUESTION,
                    )
                    if ans == wx.YES:
                        webbrowser.open(f"{FOUNDRY_BASE_URL}/?utm_source=kicad_plugin")
                else:
                    webbrowser.open(f"{FOUNDRY_BASE_URL}/?utm_source=kicad_plugin")
            except urllib.error.URLError as exc:
                if wx:
                    wx.MessageBox(
                        f"Could not reach {FOUNDRY_BASE_URL} ({exc}). Opening portal in browser...",
                        "Calligraphy EDA",
                        wx.OK | wx.ICON_WARNING,
                    )
                webbrowser.open(f"{FOUNDRY_BASE_URL}/?utm_source=kicad_plugin")
