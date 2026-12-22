# Calligraphy EDA - Official KiCad Plugin (`PCM` v1.3.0)

[![Foundry Portal](https://img.shields.io/badge/Foundry_Portal-calligraphyeda.com-00e5ff?style=for-the-badge)](https://calligraphyeda.com)
[![KiCad 8/9/10/11 Compatible](https://img.shields.io/badge/KiCad-8%20%7C%209%20%7C%2010%20%7C%2011-314cb0?style=for-the-badge)](https://calligraphyeda.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

**Offline pre-flight audit, 1-click KiCad job submission, and verified 0-open / 0-copper-DRC routing for KiCad 8, KiCad 9, KiCad 10, and KiCad 11.**

Stop losing your weekend fixing airwires and clearance DRC errors after pressing `B` in KiCad. **Calligraphy EDA** ([https://calligraphyeda.com](https://calligraphyeda.com)) routes placed KiCad 8/9/10/11 boards (`.kicad_pcb` or project `.zip` with `.kicad_pro` / `.kicad_dru`) in clean `45-degree` octilinear copper to **100.0% net completion (`0` unconnected items)** and **`0` native `kicad-cli pcb drc --severity-all` violations** verified after pressing `B` (fresh zone refill). Also available for **Claude Code**, **Cursor**, **OpenAI Codex**, and **Antigravity** via MCP (`https://calligraphyeda.com/api/v1/mcp`).

---

## Quickstart: Run Your First `$0 OPENHW` Board Inside KiCad (`pcbnew`)

1. **Install in KiCad Plugin & Content Manager (`PCM`):**
   - Open **KiCad** -> **Plugin and Content Manager** -> **Manage Repositories** -> **Add (`+`)**
   - Paste: `https://raw.githubusercontent.com/calligraphysystems/calligraphy-kicad-plugin/main/repository.json`
   - Install **Calligraphy EDA 0-DRC Autorouter** (auto-updates inside KiCad).
2. **Open Your Placed Board & Run Offline Pre-Flight:**
   - Open your saved `.kicad_pcb` (keep companion `.kicad_pro` / `.kicad_dru` in the same folder) in KiCad `pcbnew`.
   - Click **Tools -> External Plugins -> Calligraphy EDA** to inspect pad counts, layers, fine-pitch packages, and zones offline before uploading anything.
3. **Click `Route This Board Now` (`$0 OPENHW` or Pay Only on `0/0` Proof):**
   - **Open-Source 2L (`<= 250` pads):** Code **`OPENHW`** auto-prefills for **`$0.00`** (no card, no wallet).
   - **Paid 2L/4L Tiers (Stripe Card, Corporate P-Card, Apple Pay, or Base USDC):** **`$3`** (`2L <= 250p`), **`$9`** (`4L <= 300p` or dense `2L <= 600p`), **`$29`** (`4L 301-600p` + 3D Nodal IR-Drop), or **`$49` (`2L`) / `$149` (`4L`)** Turnkey Fab Bundles.

### Plain-English Trust & Guarantee
- **Preserves your exact rules:** Companion `.kicad_pro` and `.kicad_dru` files bind verbatim and come back inside the delivery bundle (`routed.kicad_pro` beside `routed.kicad_pcb`).
- **Verified `0/0` after pressing `B`:** Every delivered board scores `0` unconnected items and `0` native `kicad-cli pcb drc --severity-all` copper errors after a fresh zone refill.
- **`$0` charged if it does not close:** If a board fails to hit `0/0`, you pay `$0`.
- **Safe local rollback & IP privacy:** Saves a timestamped `.kicad_pcb.backup_*` for instant `File -> Revert`, and purges private design files after delivery (your IP stays untouched).

### Current Honest Scope & Limits
- **Supported today:** KiCad 8/9/10/11, `2L` and `4L` through-via boards (`<= 600` pads), clean `45-degree` octilinear copper (`6L+` HDI queues are not open yet).
- **Verified real-world benchmark rates:** `5/6` on real-world 4L `Easyduino` boards, `19/20` (`20/20` baseline) on `PCBench Tier T`, and `3/15` on extreme `Tier D` torture fixtures.
- **Locked copper & RF:** Footprints and locked pre-routed traces stay untouched. Pre-route and lock discrete chip-down RF front-ends and high-voltage creepage nets before running.

---

## What's New in `v1.3.0`

- **Dual-Path KiCad 11 IPC API (`kipy`) + Legacy SWIG Support:** Runs natively out-of-process over KiCad's modern `kicad-python` (`kipy`) IPC runtime (`plugins/plugin.json` + `plugins/ipc_entry.py` + automatic IPC `revert()` board reload) on KiCad 9/10/11 while keeping the legacy SWIG `ActionPlugin` path intact for KiCad 8/9/10.
- **1-Click In-KiCad Job Submission (`Route This Board Now`):** Submit your saved `.kicad_pcb` directly from the KiCad Plugin dialog with background progress polling and no manual browser re-upload.
- **1-Click `OPENHW` Free OSS Fast Path (`2L <= 250` pads):** Eligible boards auto-prefill `OPENHW`, claim the `$0.00` grant, create a timestamped `.kicad_pcb.backup_*`, and extract the routed board ready for `File -> Revert`.
- **Direct Proof & Checkout Deep-Link:** Paid runs open directly to your completed `350-DPI` proof loupe, `3D` viewer, and Stripe / USDC checkout with zero re-upload.

---

## Don't Trust Screenshots: Download & Verify 12 Real Routed KiCad Boards

Open any of our **12 verified 4-Gate proof bundles** (`6` 4-layer + `6` 2-layer, `.kicad_pcb` + exact `.kicad_pro`, clean `45-degree` octilinear copper) in KiCad 8, 9, or 10, press **`B`** to refill all copper zones, and run DRC yourself (`0` opens, `0` copper DRC errors):

| Proof Bundle | Spec | Download |
| :--- | :--- | :--- |
| **`pocketbone_4l_sbc`** | `4L`, `611` pads (`0` opens / `0` Cu DRC) | [Download `.zip`](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark/raw/main/verified_proofs/pocketbone_4l_sbc.zip) |
| **`4l_split_plane_471pad`** | `4L`, `471` pads, `5` zones (`0` opens / `0` Cu DRC) | [Download `.zip`](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark/raw/main/verified_proofs/4l_split_plane_471pad.zip) |
| **`easyduino_atmega_4l`** | `4L`, `186` pads, `9` zones (`0` opens / `0` Cu DRC) | [Download `.zip`](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark/raw/main/verified_proofs/easyduino_atmega_4l.zip) |
| **`trouting_2l_poured`** | `2L`, `135` pads, `1` zone (`0` opens / `0` Cu DRC) | [Download `.zip`](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark/raw/main/verified_proofs/trouting_2l_poured.zip) |

Browse all 12 boards with Copper/3D toggles at **[calligraphyeda.com/benchmarks](https://calligraphyeda.com/benchmarks)** or clone and run `python3 verify_drc_zero.py --all` in **[open-pcb-routing-benchmark](https://github.com/calligraphysystems-admin/open-pcb-routing-benchmark)**.

---

## Visual Proof - Routed to `100.0%` Completion & `0` Native KiCad DRC Errors

### 1. `Karabas-Nano` - 738 Pads, 928 Connections on **2 Copper Layers** (`0` DRC)

| 350-DPI Routed Copper Proof (`F.Cu` + `B.Cu`) | Raytraced 3D Board Verification |
| :---: | :---: |
| ![Karabas-Nano 2-Layer 738 Pads 0-DRC Copper Proof](assets/karabas_nano_2layer_738pads_0drc_copper.png) | ![Karabas-Nano 2-Layer 738 Pads 3D View](assets/karabas_nano_2layer_738pads_0drc_3d.png) |

### 2. `Decelerator-4030` - 908 Pads, High-Density Multi-Layer Breakouts (`0` DRC)

| 350-DPI Routed Copper Proof | Raytraced 3D Board Verification |
| :---: | :---: |
| ![Decelerator-4030 908 Pads 0-DRC Copper Proof](assets/decelerator4030_908pads_0drc_copper.png) | ![Decelerator-4030 908 Pads 3D View](assets/decelerator4030_908pads_0drc_3d.png) |

### 3. `Teensy MCU Breakout` - Mixed-Pitch Signal Integrity & Ground Return Continuity (`0` DRC)

| 350-DPI Routed Copper Proof | Raytraced 3D Board Verification |
| :---: | :---: |
| ![Teensy MCU Breakout 0-DRC Copper Proof](assets/teensy_mcu_breakout_0drc_copper.png) | ![Teensy MCU Breakout 3D View](assets/teensy_mcu_breakout_0drc_3d.png) |

---

## Installation (KiCad 8, 9, 10 & 11)

### Option A (Recommended): Native KiCad Plugin & Content Manager (Auto-Updates)

1. Open **KiCad** -> **Plugin and Content Manager** -> **Manage Repositories** -> **Add (`+`)**.
2. Paste the official Calligraphy EDA PCM repository URL:

```text
https://raw.githubusercontent.com/calligraphysystems/calligraphy-kicad-plugin/main/repository.json
```

3. Click **Save**, select **Calligraphy EDA Official KiCad PCM Repository**, and click **Install** on **Calligraphy EDA 0-DRC Autorouter**. Future plugin releases update automatically inside KiCad.

*(You can also subscribe to the community [`awesome-kicad`](https://github.com/joanbono/awesome-kicad/releases/latest/download/repository.json) repository, which indexes `calligraphy-kicad-plugin` `v1.2.1`+.)*

### Option B: Direct Scripting Plugin Folder Copy

Copy the `plugins/` folder into your KiCad scripting plugins directory (replace `9.0` with `8.0` or `10.0` to match your KiCad install):

- **Linux**: `~/.local/share/kicad/9.0/scripting/plugins/calligraphy_kicad_plugin/`
- **macOS**: `~/Documents/KiCad/9.0/scripting/plugins/calligraphy_kicad_plugin/`
- **Windows**: `%APPDATA%\KiCad\9.0\scripting\plugins\calligraphy_kicad_plugin\`

```bash
git clone https://github.com/calligraphysystems/calligraphy-kicad-plugin.git
mkdir -p ~/.local/share/kicad/9.0/scripting/plugins/
cp -r calligraphy-kicad-plugin/plugins ~/.local/share/kicad/9.0/scripting/plugins/calligraphy_kicad_plugin
```

Then open **KiCad PCB Editor (`pcbnew`)** -> **Tools** -> **External Plugins** -> **Refresh Plugins**, and click **Calligraphy EDA - 0-DRC KiCad Autorouter & Pre-Flight Audit**.

### Option C: Headless CLI / Claude Code & Cursor MCP Integration

Building hardware with **Claude Code**, **Cursor**, **OpenAI Codex**, or **Antigravity**? See our companion open-source MCP repository:
- **[github.com/calligraphysystems-admin/vibe-hardware-mcp](https://github.com/calligraphysystems-admin/vibe-hardware-mcp)**
- **Agent Discovery (`llms.txt`)**: [https://calligraphyeda.com/llms.txt](https://calligraphyeda.com/llms.txt)
- **MCP Manifest**: [https://calligraphyeda.com/api/v1/mcp/manifest](https://calligraphyeda.com/api/v1/mcp/manifest)

---

## License

MIT License - Copyright (c) 2026 Calligraphy Systems LLC ([https://calligraphyeda.com](https://calligraphyeda.com)).
