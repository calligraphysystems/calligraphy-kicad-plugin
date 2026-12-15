# Calligraphy EDA — Official KiCad Action Plugin (`PCM` v1.2.1)

[![Foundry Portal](https://img.shields.io/badge/Foundry_Portal-calligraphyeda.com-00e5ff?style=for-the-badge)](https://calligraphyeda.com)
[![KiCad 8/9/10 Compatible](https://img.shields.io/badge/KiCad-8%20%7C%209%20%7C%2010-314cb0?style=for-the-badge)](https://calligraphyeda.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

**1-click in-KiCad pre-flight audit, job submission, and deterministic `$3–$29` 0-DRC Copper Co-Processor bridge for KiCad 8, KiCad 9 & KiCad 10.**

Stop fighting airwires, BGA escape bottlenecks, and post-route DRC violations by hand. **Calligraphy EDA** ([https://calligraphyeda.com](https://calligraphyeda.com)) takes unrouted KiCad (`.kicad_pcb`), Altium (`.PcbDoc`), Eagle (`.brd`), and Specctra (`.dsn`) boards and routes them autonomously in clean `45°` octilinear copper to **100.0% net completion (`0` unconnected items)** and **`0` native `kicad-cli pcb drc --severity-all` violations** verified post-zone-fill. Works standalone inside KiCad or alongside **GPT-6.3 Astra**, **Claude Code**, **Cursor**, and **Backplane** via MCP (`https://calligraphyeda.com/mcp`).

---

## What's New in `v1.2.1`

- **1-Click In-KiCad Job Submission (`Route This Board Now`)**: Submit your saved `.kicad_pcb` directly from the KiCad Action Plugin dialog with live background progress polling—no manual browser re-upload.
- **1-Click `OPENHW` Free OSS Fast Path (`2L <= 250` pads)**: Eligible boards auto-prefill `OPENHW`, claim the `$0.00` grant, download the routed `.zip`, create a timestamped `.kicad_pcb.backup_*`, and extract the routed board ready for `File -> Revert`.
- **Direct Proof & Checkout Deep-Link (`$3 / $9 / $29`)**: Paid Co-Processor runs open directly to your completed 350-DPI proof and unlock screen with zero re-upload.

---

## 2-Lane Pricing & Challenge (`$0 OPENHW` Free Tier · `$3 / $9 / $29` Copper Co-Processor)

Got a dense 2-layer or multi-layer board that choked Freerouting or took all weekend to route by hand?

1. **Test-Drive Instantly in the Browser (`$0`)**: Visit **[https://calligraphyeda.com](https://calligraphyeda.com)** and click any of the **1-Click Sample Boards** (`2L Maker RP2040`, `4L Vibe Carrier`, `6L High-Speed MCU`)—or drop your own unrouted `.kicad_pcb` file.
2. **Inspect Before You Pay**: Pan and zoom across the **350-DPI Copper Proof Loupe** and interactive **3D WebGL Viewer** for `$0` upfront.
3. **Transparent Pricing (`100.0% + 0 DRC` Guarantee)**:
   - **Free OSS (`OPENHW`):** `$0` (`2L <= 250` pads, zero wallet)
   - **Copper Co-Processor:** **`$3`** (`2L <= 250p`) · **`$9`** (`4L <= 300p` or Dense `2L <= 600p`) · **`$29`** (`4L 301–600p` + 3D Nodal IR-Drop)
   - **Turnkey Fab Bundle + 30d ECO:** **`$49` (`2L`) / `$149` (`4L`)**
   - If your board does not close to `100.0%` completion and `0` native KiCad copper DRC errors, **`$0` is charged**.

---

## Visual Proof — Routed to `100.0%` Completion & `0` Native KiCad DRC Errors

### 1. `Karabas-Nano` — 738 Pads, 928 Connections on Just **2 Copper Layers** (`0` DRC)

| 350-DPI Routed Copper Proof (`F.Cu` + `B.Cu`) | Raytraced 3D Board Verification |
| :---: | :---: |
| ![Karabas-Nano 2-Layer 738 Pads 0-DRC Copper Proof](assets/karabas_nano_2layer_738pads_0drc_copper.png) | ![Karabas-Nano 2-Layer 738 Pads 3D View](assets/karabas_nano_2layer_738pads_0drc_3d.png) |

### 2. `Decelerator-4030` — 908 Pads, High-Density Multi-Layer Breakouts (`0` DRC)

| 350-DPI Routed Copper Proof | Raytraced 3D Board Verification |
| :---: | :---: |
| ![Decelerator-4030 908 Pads 0-DRC Copper Proof](assets/decelerator4030_908pads_0drc_copper.png) | ![Decelerator-4030 908 Pads 3D View](assets/decelerator4030_908pads_0drc_3d.png) |

### 3. `Teensy MCU Breakout` — Mixed-Pitch Signal Integrity & Ground Return Continuity (`0` DRC)

| 350-DPI Routed Copper Proof | Raytraced 3D Board Verification |
| :---: | :---: |
| ![Teensy MCU Breakout 0-DRC Copper Proof](assets/teensy_mcu_breakout_0drc_copper.png) | ![Teensy MCU Breakout 3D View](assets/teensy_mcu_breakout_0drc_3d.png) |

---

## Installation (KiCad 8, 9 & 10)

### Option A (Recommended): Native KiCad Plugin & Content Manager (Auto-Updates)

1. Open **KiCad** &rarr; **Plugin and Content Manager** &rarr; **Manage Repositories** &rarr; **Add (`+`)**.
2. Paste the official Calligraphy EDA PCM repository URL:

```
https://raw.githubusercontent.com/calligraphysystems/calligraphy-kicad-plugin/main/repository.json
```

3. Click **Save**, select **Calligraphy EDA Official KiCad PCM Repository**, and click **Install** on **Calligraphy EDA 0-DRC Autorouter**. Future plugin releases update automatically inside KiCad.

*(You can also subscribe to the community [`awesome-kicad`](https://github.com/joanbono/awesome-kicad/releases/latest/download/repository.json) repository.)*

### Option B: Direct Scripting Plugin Folder Copy

Copy the `plugins/` folder into your KiCad scripting plugins directory:

- **Linux**: `~/.local/share/kicad/8.0/scripting/plugins/calligraphy_kicad_plugin/`
- **macOS**: `~/Documents/KiCad/8.0/scripting/plugins/calligraphy_kicad_plugin/`
- **Windows**: `%APPDATA%\KiCad\8.0\scripting\plugins\calligraphy_kicad_plugin\`

```bash
git clone https://github.com/calligraphysystems/calligraphy-kicad-plugin.git
mkdir -p ~/.local/share/kicad/8.0/scripting/plugins/
cp -r calligraphy-kicad-plugin/plugins ~/.local/share/kicad/8.0/scripting/plugins/calligraphy_kicad_plugin
```

Then open **KiCad PCB Editor (`pcbnew`)** -> **Tools** -> **External Plugins** -> **Refresh Plugins**, and click **Calligraphy EDA — 0-DRC KiCad Autorouter & Pre-Flight Audit**.

### Option C: Headless CLI / Claude Code & Cursor MCP Integration

Building hardware with **GPT-6.3 Astra**, **Claude Code**, **Cursor**, **Backplane**, **Windsurf**, or **OpenClaw**? Check out our companion open-source MCP repository:
- **[github.com/calligraphysystems/vibe-hardware-mcp](https://github.com/calligraphysystems/vibe-hardware-mcp)**
- **Agent Discovery (`llms.txt`)**: [https://calligraphyeda.com/llms.txt](https://calligraphyeda.com/llms.txt)
- **MCP Manifest**: [https://calligraphyeda.com/api/v1/mcp/manifest](https://calligraphyeda.com/api/v1/mcp/manifest)

---

## License

MIT License — Copyright (c) 2026 Calligraphy Systems LLC ([https://calligraphyeda.com](https://calligraphyeda.com)).
