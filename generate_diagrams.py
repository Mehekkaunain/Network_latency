#!/usr/bin/env python3
"""
generate_diagrams.py
====================
Programmatically renders publication-grade PNG & SVG diagrams:
  1. System Architecture Block Diagram
  2. ESP32-S3 Hardware Circuit & Wiring Diagram

Project : Network Latency and Connectivity Forensic Analyzer
Student : MEHEK KAUNAIN SABA (Register No: 26MSDFR040)
"""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Circle, Rectangle


def draw_box(ax, x, y, w, h, title, body, fc="#EFF6FF", ec="#1D4ED8", title_color="#1E3A8A", lw=1.6, fontsize=8.2):
    box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.005,rounding_size=0.022",
                         facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3)
    ax.add_patch(box)
    ax.text(x + w / 2, y + h - 0.022, title, ha="center", va="top",
            fontsize=fontsize + 0.5, fontweight="bold", color=title_color, zorder=4)
    if body:
        ax.text(x + w / 2, y + (h - 0.042) / 2, body, ha="center", va="center",
                fontsize=fontsize - 0.4, color="#1E293B", linespacing=1.32, zorder=4)


def draw_arrow(ax, x1, y1, x2, y2, label="", color="#334155", ls="-", lw=1.5, rad=0.0, lshift=(0, 0.025)):
    arr = FancyArrowPatch((x1, y1), (x2, y2),
                          arrowstyle="-|>,head_length=6,head_width=3.5",
                          connectionstyle=f"arc3,rad={rad}",
                          color=color, linewidth=lw, linestyle=ls, zorder=2)
    ax.add_patch(arr)
    if label:
        mx, my = (x1 + x2) / 2 + lshift[0], (y1 + y2) / 2 + lshift[1]
        ax.text(mx, my, label, ha="center", va="center", fontsize=7.6, fontweight="bold",
                color=color, bbox=dict(boxstyle="round,pad=0.18", fc="white", ec="none", alpha=0.88), zorder=5)


def make_architecture_diagram(out_dir: Path):
    fig, ax = plt.subplots(figsize=(14, 8.2))
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 1.45)
    ax.set_ylim(0, 0.92)
    ax.axis("off")

    # Title banner
    ax.text(0.725, 0.885, "System Architecture Block Diagram", ha="center", va="center",
            fontsize=15.5, fontweight="bold", color="#0F172A")
    ax.text(0.725, 0.848, "Network Latency and Connectivity Forensic Analyzer  |  MEHEK KAUNAIN SABA (26MSDFR040)  |  Domain B: Wireless & Network Forensics",
            ha="center", va="center", fontsize=9.2, color="#475569")

    # Zone boxes
    zones = [
        (0.03, 0.44, 0.36, 0.36, "#F0FDF4", "#16A34A", "1. AUTHORISED 2.4 GHz TEST NETWORK"),
        (0.45, 0.14, 0.49, 0.66, "#EFF6FF", "#2563EB", "2. ESP32-S3 FORENSIC ACQUISITION NODE"),
        (1.00, 0.14, 0.42, 0.66, "#FFF7ED", "#EA580C", "3. HOST ANALYSIS & PRESERVATION SUITE"),
    ]
    for zx, zy, zw, zh, zfc, zec, zlbl in zones:
        p = FancyBboxPatch((zx, zy), zw, zh, boxstyle="round,pad=0.01,rounding_size=0.02",
                           facecolor=zfc, edgecolor=zec, linewidth=1.3, linestyle="--", alpha=0.55, zorder=1)
        ax.add_patch(p)
        ax.text(zx + zw / 2, zy + zh - 0.022, zlbl, ha="center", va="top",
                fontsize=8.3, fontweight="bold", color=zec, zorder=2)

    # Zone 1 blocks
    draw_box(ax, 0.06, 0.61, 0.30, 0.13, "Authorised 2.4 GHz AP / Router",
             "802.11 b/g/n Test LAN\nGateway TCP Port 80 Fallback\nNTP Time Sync (UTC)", fc="#DCFCE7", ec="#15803D", title_color="#14532D")
    draw_box(ax, 0.06, 0.46, 0.30, 0.12, "Companion Probe Server",
             "companion_probe_server.py\nUDP Echo (:5055) + HTTP (:8080)\nFault Injection (delay / drop)", fc="#DCFCE7", ec="#15803D", title_color="#14532D")

    # Wireshark box (below Zone 1)
    draw_box(ax, 0.03, 0.14, 0.36, 0.24, "Passive Packet Verification",
             "Wireshark / tshark Capture\nCorrelates UDP/5055, TCP/8080,\nNTP & 802.11 mgmt frames\nwith ESP32-S3 UTC timeline\n\nHost Validator:\nlive_network_probe.py",
             fc="#F5F3FF", ec="#7C3AED", title_color="#4C1D95")

    # Zone 2 blocks (ESP32-S3)
    draw_box(ax, 0.48, 0.61, 0.20, 0.13, "Wi-Fi & L2 Monitor",
             "RSSI, Channel, BSSID\nDisconnect Reason Codes\n(e.g. BEACON_TIMEOUT)", fc="#DBEAFE", ec="#1D4ED8")
    draw_box(ax, 0.71, 0.61, 0.20, 0.13, "RTT Probe Engine",
             "UDP Echo (us timer)\nTCP 3-Way Fallback\nOptional ICMP Ping", fc="#DBEAFE", ec="#1D4ED8")
    draw_box(ax, 0.48, 0.43, 0.43, 0.13, "Forensic Metrics & Outage State Machine",
             "NTP UTC Clock (+ uptime fallback flag)  |  RFC 3550 Jitter\nRolling (20) & Cumulative Loss %  |  Outage Start/End & Duration\nThresholds: High ≥100 ms  |  Critical ≥250 ms  |  Outage ≥3 drops",
             fc="#DBEAFE", ec="#1D4ED8")
    draw_box(ax, 0.48, 0.26, 0.20, 0.12, "SHA-256 Hash Chain",
             "mbedTLS HW SHA-256\nGENESIS → rec[N-1]\n→ record_hash[N]", fc="#FEF3C7", ec="#B45309", title_color="#78350F")
    draw_box(ax, 0.71, 0.26, 0.20, 0.12, "Dual Storage & UI",
             "USB Serial (JSONL/CSV)\nLittleFS Flash Log\nHTTP Dashboard (:80)", fc="#DBEAFE", ec="#1D4ED8")
    # Local hardware indicator strip cleanly separated at bottom
    draw_box(ax, 0.48, 0.155, 0.43, 0.075, "Local Hardware Indicators & Operator Input",
             "GPIO4 Green LED (Status)  |  GPIO5 Red LED (Alert)  |  GPIO6 Buzzer  |  GPIO7 Marker Button",
             fc="#E2E8F0", ec="#475569", title_color="#1E293B", fontsize=7.3)

    # Zone 3 blocks
    draw_box(ax, 1.03, 0.61, 0.36, 0.13, "Sealed Acquisition",
             "serial_evidence_logger.py\nCaptures JSONL + CSV\nCreates Manifest + .sha256", fc="#FFEDD5", ec="#C2410C", title_color="#7C2D12")
    draw_box(ax, 1.03, 0.43, 0.36, 0.13, "Integrity Verification",
             "integrity_verifier.py\nValidates file SHA-256,\nhash-chain & sequence IDs\n+ Tamper-Detection Demo", fc="#FEF3C7", ec="#B45309", title_color="#78350F")
    draw_box(ax, 1.03, 0.25, 0.36, 0.13, "Forensic Analysis & Visuals",
             "forensic_analyzer.py\nRTT CDF, P95/P99, MTTR,\nRSSI–RTT Correlation & 5 Figures", fc="#FFEDD5", ec="#C2410C", title_color="#7C2D12")
    draw_box(ax, 1.03, 0.155, 0.36, 0.075, "Deliverables & Chain of Custody",
             "Report  |  CoC Log  |  Evidence Archive  |  Viva", fc="#E2E8F0", ec="#475569", title_color="#1E293B", fontsize=7.8)

    # Arrows
    draw_arrow(ax, 0.36, 0.675, 0.48, 0.675, "2.4 GHz Wi-Fi", color="#15803D", lshift=(0, 0.032))
    draw_arrow(ax, 0.36, 0.52, 0.48, 0.64, "UDP/TCP", color="#15803D", ls="-", lshift=(-0.01, -0.025))
    draw_arrow(ax, 0.21, 0.46, 0.21, 0.38, "Packet Tap", color="#7C3AED", ls="--", lshift=(0.07, 0))
    draw_arrow(ax, 0.58, 0.61, 0.58, 0.56, "", color="#1D4ED8")
    draw_arrow(ax, 0.81, 0.61, 0.81, 0.56, "", color="#1D4ED8")
    draw_arrow(ax, 0.58, 0.43, 0.58, 0.38, "Event", color="#B45309", lshift=(-0.04, 0))
    draw_arrow(ax, 0.68, 0.32, 0.71, 0.32, "", color="#B45309")
    draw_arrow(ax, 0.695, 0.26, 0.695, 0.235, "", color="#475569")
    draw_arrow(ax, 0.91, 0.32, 1.03, 0.675, "USB Serial\n115200 bps", color="#C2410C", lshift=(-0.005, 0.04))
    draw_arrow(ax, 1.21, 0.61, 1.21, 0.56, "Verify", color="#B45309", lshift=(0.045, 0))
    draw_arrow(ax, 1.21, 0.43, 1.21, 0.38, "Intact Data", color="#C2410C", lshift=(0.065, 0))
    draw_arrow(ax, 1.21, 0.25, 1.21, 0.23, "", color="#475569")

    # Legend bar at bottom
    ax.text(0.725, 0.07,
            "Flow Summary:  Authorised 2.4 GHz Network  ⇄  ESP32-S3 Probe & HW Hash-Chain Node  →  USB Serial / LittleFS  →  SHA-256 Sealed Evidence  →  Forensic Timeline & Report",
            ha="center", va="center", fontsize=8.6, color="#1E293B",
            bbox=dict(boxstyle="round,pad=0.4", fc="#F1F5F9", ec="#94A3B8", lw=1.0))

    plt.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(out_dir / f"system_architecture_block_diagram.{ext}", dpi=180, bbox_inches="tight")
    plt.close(fig)


def make_circuit_diagram(out_dir: Path):
    fig, ax = plt.subplots(figsize=(13.5, 7.8))
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 1.35)
    ax.set_ylim(0, 0.85)
    ax.axis("off")

    ax.text(0.675, 0.81, "ESP32-S3 Hardware Circuit & Breadboard Wiring Diagram", ha="center", va="center",
            fontsize=15, fontweight="bold", color="#0F172A")
    ax.text(0.675, 0.772, "Safe GPIO Assignment (avoids strapping pins 0/3/45/46 & native USB pins 19/20)  |  Student: MEHEK KAUNAIN SABA (26MSDFR040)",
            ha="center", va="center", fontsize=8.9, color="#475569")

    # ESP32-S3 DevKitC-1 board in center
    board = FancyBboxPatch((0.46, 0.19), 0.34, 0.50, boxstyle="round,pad=0.01,rounding_size=0.025",
                           facecolor="#1E293B", edgecolor="#0F172A", linewidth=2.2, zorder=2)
    ax.add_patch(board)
    # Metal RF shield
    shield = Rectangle((0.535, 0.48), 0.19, 0.17, facecolor="#CBD5E1", edgecolor="#64748B", lw=1.5, zorder=3)
    ax.add_patch(shield)
    ax.text(0.63, 0.565, "ESP32-S3\nWROOM-1\n(2.4 GHz Wi-Fi)", ha="center", va="center",
            fontsize=8.2, fontweight="bold", color="#0F172A", zorder=4)
    # Antenna
    ant = Rectangle((0.555, 0.65), 0.15, 0.032, facecolor="#334155", edgecolor="#94A3B8", lw=1.0, zorder=3)
    ax.add_patch(ant)
    ax.text(0.63, 0.666, "PCB ANTENNA", ha="center", va="center", fontsize=5.8, color="#F8FAFC", zorder=4)
    # USB ports at bottom
    usb1 = Rectangle((0.525, 0.175), 0.08, 0.03, facecolor="#94A3B8", edgecolor="#475569", lw=1.2, zorder=4)
    usb2 = Rectangle((0.655, 0.175), 0.08, 0.03, facecolor="#94A3B8", edgecolor="#475569", lw=1.2, zorder=4)
    ax.add_patch(usb1); ax.add_patch(usb2)
    ax.text(0.565, 0.145, "USB-UART", ha="center", fontsize=7.0, fontweight="bold", color="#334155")
    ax.text(0.695, 0.145, "USB-OTG\n(Data/Power)", ha="center", fontsize=7.0, fontweight="bold", color="#334155")

    # Board pin labels
    left_pins = [
        (0.56, "GPIO 4"),
        (0.45, "GPIO 5"),
        (0.34, "GPIO 6"),
        (0.24, "3V3 / GND"),
    ]
    for py, lbl in left_pins:
        ax.add_patch(Circle((0.46, py), 0.008, fc="#FACC15", ec="#0F172A", zorder=5))
        ax.text(0.478, py, lbl, va="center", ha="left", fontsize=8.0, fontweight="bold", color="#F8FAFC", zorder=5)

    right_pins = [
        (0.56, "GPIO 7"),
        (0.42, "GND"),
        (0.28, "5V (USB)"),
    ]
    for py, lbl in right_pins:
        ax.add_patch(Circle((0.80, py), 0.008, fc="#FACC15", ec="#0F172A", zorder=5))
        ax.text(0.782, py, lbl, va="center", ha="right", fontsize=8.0, fontweight="bold", color="#F8FAFC", zorder=5)

    # LEFT SIDE: Status LED, Alert LED, Buzzer, Ground Rail
    # Ground bus line (left)
    ax.plot([0.11, 0.11], [0.24, 0.61], color="#1E293B", lw=3.0, zorder=2)
    ax.plot([0.11, 0.452], [0.24, 0.24], color="#1E293B", lw=2.2, zorder=2)
    ax.text(0.11, 0.21, "COMMON GND RAIL", ha="center", fontsize=7.5, fontweight="bold", color="#0F172A")

    # 1. Green Status LED on GPIO 4
    ax.plot([0.452, 0.34], [0.56, 0.56], color="#16A34A", lw=2.2)
    ax.add_patch(Rectangle((0.26, 0.543), 0.08, 0.034, fc="#FEF3C7", ec="#92400E", lw=1.3, zorder=4))
    ax.text(0.30, 0.56, "220 Ω", ha="center", va="center", fontsize=7.5, fontweight="bold", color="#78350F", zorder=5)
    ax.plot([0.26, 0.205], [0.56, 0.56], color="#16A34A", lw=2.2)
    ax.add_patch(Circle((0.185, 0.56), 0.021, fc="#22C55E", ec="#14532D", lw=1.6, zorder=4))
    ax.text(0.185, 0.605, "Green LED\n(Wi-Fi / Probe OK)", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#166534")
    ax.plot([0.164, 0.11], [0.56, 0.56], color="#1E293B", lw=2.2)

    # 2. Red Alert LED on GPIO 5
    ax.plot([0.452, 0.34], [0.45, 0.45], color="#DC2626", lw=2.2)
    ax.add_patch(Rectangle((0.26, 0.433), 0.08, 0.034, fc="#FEF3C7", ec="#92400E", lw=1.3, zorder=4))
    ax.text(0.30, 0.45, "220 Ω", ha="center", va="center", fontsize=7.5, fontweight="bold", color="#78350F", zorder=5)
    ax.plot([0.26, 0.205], [0.45, 0.45], color="#DC2626", lw=2.2)
    ax.add_patch(Circle((0.185, 0.45), 0.021, fc="#EF4444", ec="#7F1D1D", lw=1.6, zorder=4))
    ax.text(0.185, 0.495, "Red LED\n(Latency / Outage)", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#991B1B")
    ax.plot([0.164, 0.11], [0.45, 0.45], color="#1E293B", lw=2.2)

    # 3. Active Buzzer (3.3V piezo) on GPIO 6
    ax.plot([0.452, 0.23], [0.34, 0.34], color="#EA580C", lw=2.2)
    ax.add_patch(Circle((0.195, 0.34), 0.035, fc="#334155", ec="#0F172A", lw=1.6, zorder=4))
    ax.add_patch(Circle((0.195, 0.34), 0.011, fc="#E2E8F0", ec="#475569", lw=1.0, zorder=5))
    ax.text(0.29, 0.375, "3.3V Active Buzzer\n(Outage / Marker Beep)", ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#9A3412")
    ax.plot([0.16, 0.11], [0.34, 0.34], color="#1E293B", lw=2.2)

    # RIGHT SIDE: Tactile Manual Marker Pushbutton + Regulated USB Power & Host
    # Ground bus right
    ax.plot([1.03, 1.03], [0.42, 0.56], color="#1E293B", lw=2.4)
    ax.plot([0.808, 1.03], [0.42, 0.42], color="#1E293B", lw=2.2)

    # Push button on GPIO 7
    ax.plot([0.808, 0.90], [0.56, 0.56], color="#2563EB", lw=2.2)
    btn = FancyBboxPatch((0.90, 0.525), 0.075, 0.07, boxstyle="round,pad=0.005,rounding_size=0.01",
                         facecolor="#DBEAFE", edgecolor="#1D4ED8", lw=1.6, zorder=4)
    ax.add_patch(btn)
    ax.add_patch(Circle((0.9375, 0.56), 0.016, fc="#1D4ED8", ec="#1E3A8A", zorder=5))
    ax.plot([0.975, 1.03], [0.56, 0.56], color="#1E293B", lw=2.2)
    ax.text(0.94, 0.62, "Tactile Push Button\n(Manual Event Marker)\nInternal INPUT_PULLUP", ha="center", va="bottom",
            fontsize=7.8, fontweight="bold", color="#1E3A8A")

    # Optional note box on right
    draw_box(ax, 0.89, 0.21, 0.41, 0.16, "Optional Power / Companion Note",
             "• Primary Power: Regulated 5V via USB cable\n"
             "  from companion laptop (Serial + Power).\n"
             "• Optional Standalone: 5V/1A USB power bank\n"
             "  (logs persist to onboard LittleFS flash).\n"
             "• Note: For high-current buzzers, drive via\n"
             "  2N2222 NPN transistor + 1 kΩ base resistor.",
             fc="#F8FAFC", ec="#64748B", title_color="#0F172A", fontsize=7.6)

    # Bottom USB connection arrow to laptop
    ax.plot([0.695, 0.695], [0.13, 0.09], color="#0EA5E9", lw=2.6)
    ax.text(0.76, 0.055, "USB Data Cable (5V + 115200 bps Serial JSONL/CSV)  ↔  Companion Laptop (Python + Wireshark)",
            ha="center", va="center", fontsize=8.0, fontweight="bold", color="#0C4A6E",
            bbox=dict(boxstyle="round,pad=0.35", fc="#E0F2FE", ec="#0284C7", lw=1.2))

    # BOM Table corner note
    bom_text = (
        "Bill of Materials (Minimal Prototype):\n"
        "1× ESP32-S3-DevKitC-1   1× Breadboard + Jumpers\n"
        "1× Green LED + 1× Red LED   2× 220 Ω Resistors\n"
        "1× 3.3V Active Buzzer (opt.)   1× Tactile Push Button\n"
        "1× USB Data Cable   1× 2.4 GHz Test Wi-Fi Router"
    )
    ax.text(0.05, 0.055, bom_text, ha="left", va="center", fontsize=7.4, color="#1E293B",
            bbox=dict(boxstyle="round,pad=0.35", fc="#F1F5F9", ec="#94A3B8", lw=1.0))

    plt.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(out_dir / f"esp32s3_circuit_wiring_diagram.{ext}", dpi=180, bbox_inches="tight")
    plt.close(fig)


def main():
    out_dir = Path(__file__).resolve().parent.parent / "05_Diagrams"
    out_dir.mkdir(parents=True, exist_ok=True)
    make_architecture_diagram(out_dir)
    make_circuit_diagram(out_dir)
    print(f"[OK] Saved architecture and circuit diagrams (PNG & SVG) to {out_dir}")


if __name__ == "__main__":
    main()
