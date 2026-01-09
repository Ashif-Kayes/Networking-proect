#!/usr/bin/env python3
"""Simple GUI front-end for dns_resolver.py using Tkinter.

Clean version with:
- Legend button explaining DNS fields
- Multi-server comparison (send the same query to several servers
  and compare their answers and response times).
"""

from __future__ import annotations

import threading
import time
from datetime import datetime

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import dns.reversename
import dns.resolver

from dns_resolver import DNSResolver, format_result
from dns_monitor import DNSMonitor
try:
    from report_generator import generate_dns_report
except ImportError:
    generate_dns_report = None



# Theme color palettes
DARK_APP_BG = "#0f172a"  # dark navy
DARK_CARD_BG = "#020617"  # almost black
DARK_ACCENT = "#38bdf8"  # sky blue
DARK_TEXT_PRIMARY = "#e5e7eb"  # light gray
DARK_TEXT_MUTED = "#9ca3af"  # muted gray

LIGHT_APP_BG = "#f9fafb"  # very light gray
LIGHT_CARD_BG = "#ffffff"  # white
LIGHT_ACCENT = "#2563eb"  # blue
LIGHT_TEXT_PRIMARY = "#111827"  # near-black
LIGHT_TEXT_MUTED = "#6b7280"  # muted gray

# Active theme colors (start in dark mode)
APP_BG = DARK_APP_BG
CARD_BG = DARK_CARD_BG
ACCENT = DARK_ACCENT
TEXT_PRIMARY = DARK_TEXT_PRIMARY
TEXT_MUTED = DARK_TEXT_MUTED


PRESET_SERVERS: dict[str, str] = {
    "Google (8.8.8.8)": "8.8.8.8",
    "Cloudflare (1.1.1.1)": "1.1.1.1",
    "Quad9 (9.9.9.9)": "9.9.9.9",
    "System Default (ISP)": "SYSTEM_DEFAULT",
    "Google + Cloudflare": "8.8.8.8,1.1.1.1",
}


class Tooltip:
    """Simple tooltip that appears when hovering over a widget."""

    def __init__(self, widget: tk.Widget, text: str, *, delay: int = 400) -> None:
        self.widget = widget
        self.text = text
        self.delay = delay
        self._after_id: str | None = None
        self._tip_window: tk.Toplevel | None = None

        widget.bind("<Enter>", self._on_enter, add="+")
        widget.bind("<Leave>", self._on_leave, add="+")
        widget.bind("<Motion>", self._on_motion, add="+")

    def _on_enter(self, _event: object) -> None:
        self._schedule()

    def _on_leave(self, _event: object) -> None:
        self._cancel()
        self._hide()

    def _on_motion(self, _event: object) -> None:
        # Restart delay when moving inside the widget
        self._cancel()
        self._schedule()

    def _schedule(self) -> None:
        if self._after_id is None:
            self._after_id = self.widget.after(self.delay, self._show)

    def _cancel(self) -> None:
        if self._after_id is not None:
            try:
                self.widget.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None

    def _show(self) -> None:
        if self._tip_window is not None or not self.text:
            return

        try:
            x = self.widget.winfo_rootx() + 10
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        except Exception:
            return

        self._tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.configure(bg=APP_BG)
        tw.wm_geometry(f"+{x}+{y}")

        label = tk.Label(
            tw,
            text=self.text,
            justify=tk.LEFT,
            bg=CARD_BG,
            fg=TEXT_PRIMARY,
            relief=tk.SOLID,
            borderwidth=1,
            padx=6,
            pady=4,
            font=("Segoe UI", 9),
        )
        label.pack()

    def _hide(self) -> None:
        if self._tip_window is not None:
            try:
                self._tip_window.destroy()
            except Exception:
                pass
            self._tip_window = None


class DNSResolverGUI:
    def __init__(self, master: tk.Widget, mode: str = "forward") -> None:
        self.master = master
        self.master.title("DNS Resolver Simulation")
        self.master.geometry("820x520")
        self.master.minsize(720, 460)

        # Theme state: "dark" or "light"
        self.theme: str = "dark"

        # Text widgets that need manual recoloring on theme changes
        self.text_widgets: list[tk.Text] = []

        self.mode = mode
        self._apply_theme()

        # Dictionary of DNSResolver instances keyed by server address
        self.resolvers: dict[str, DNSResolver] = {}
        # Dictionary of DNSResolver instances keyed by server address
        self.resolvers: dict[str, DNSResolver] = {}
        # Optional explanation text for special-case demo queries
        self.demo_explanation: str | None = None
        # Store the last result for the packet inspector
        self.last_result: dict | None = None

        self._build_widgets()
        
        if mode == "reverse":
            self._configure_reverse_mode()
        else:
            self._configure_forward_mode()

    def toggle_theme(self) -> None:
        """Toggle between dark and light themes and refresh styles."""

        self.theme = "light" if self.theme == "dark" else "dark"
        self._apply_theme()

        # Update button label to show the alternative theme
        if self.theme == "dark":
            self.theme_button.config(text="Light theme")
        else:
            self.theme_button.config(text="Dark theme")
    def _configure_style(self) -> None:
        style = ttk.Style(self.master)

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TFrame", background=APP_BG)
        style.configure("Card.TFrame", background=CARD_BG, relief="flat")
        style.configure("TLabel", background=APP_BG, foreground=TEXT_PRIMARY)
        style.configure(
            "Muted.TLabel",
            background=APP_BG,
            foreground=TEXT_MUTED,
            font=("Segoe UI", 9),
        )
        style.configure(
            "TButton",
            background=ACCENT,
            foreground="#0b1120",
            borderwidth=0,
            focusthickness=3,
            focuscolor=ACCENT,
            padding=(12, 6),
            font=("Segoe UI", 9, "bold"),
        )
        style.map("TButton", background=[("active", ACCENT)])
        style.configure(
            "Header.TLabel",
            background=APP_BG,
            foreground=TEXT_PRIMARY,
            font=("Segoe UI", 14, "bold"),
        )
        style.configure(
            "SubHeader.TLabel",
            background=APP_BG,
            foreground=TEXT_MUTED,
            font=("Segoe UI", 9),
        )
        style.configure(
            "DNSSECNeutral.TLabel",
            background=APP_BG,
            foreground=TEXT_MUTED,
            font=("Segoe UI", 9),
        )
        style.configure(
            "DNSSECGood.TLabel",
            background=APP_BG,
            foreground="#22c55e",  # green
            font=("Segoe UI", 9, "bold"),
        )
        style.configure(
            "DNSSECBad.TLabel",
            background=APP_BG,
            foreground="#ef4444",  # red
            font=("Segoe UI", 9, "bold"),
        )
        style.configure(
            "TEntry",
            fieldbackground=CARD_BG,
            foreground=TEXT_PRIMARY,
            borderwidth=0,
            padding=4,
        )
        style.configure(
            "TCombobox",
            fieldbackground=CARD_BG,
            foreground=TEXT_PRIMARY,
            borderwidth=0,
            padding=4,
        )

    def _apply_theme(self) -> None:
        """Apply the current theme by updating global colors and styles."""

        global APP_BG, CARD_BG, ACCENT, TEXT_PRIMARY, TEXT_MUTED

        if self.theme == "light":
            APP_BG = LIGHT_APP_BG
            CARD_BG = LIGHT_CARD_BG
            ACCENT = LIGHT_ACCENT
            TEXT_PRIMARY = LIGHT_TEXT_PRIMARY
            TEXT_MUTED = LIGHT_TEXT_MUTED
        else:
            APP_BG = DARK_APP_BG
            CARD_BG = DARK_CARD_BG
            ACCENT = DARK_ACCENT
            TEXT_PRIMARY = DARK_TEXT_PRIMARY
            TEXT_MUTED = DARK_TEXT_MUTED

        try:
            self.master.configure(bg=APP_BG)
        except Exception:
            pass

        self._configure_style()

        # Recolor main text widgets if they have been created
        for widget in getattr(self, "text_widgets", []):
            try:
                widget.configure(bg=CARD_BG, fg=TEXT_PRIMARY, insertbackground=ACCENT)
            except Exception:
                continue

        # Update any latency visualization canvas
        canvas = getattr(self, "latency_canvas", None)
        if isinstance(canvas, tk.Canvas):
            try:
                canvas.configure(bg=CARD_BG, highlightthickness=0)
            except Exception:
                pass


    def _configure_forward_mode(self) -> None:
        """Configure UI for normal DNS lookup (domain -> records)."""

        # Disable reverse mode
        self.reverse_var.set(False)

        # Update labels and defaults
        self.domain_label.config(text="Domain:")
        self.domain_var.set("google.com")
        self.type_var.set("A")

        # Enable widgets relevant for forward lookup
        self.type_box.config(state="readonly")
        self.reverse_check.config(state=tk.NORMAL)

    def _configure_reverse_mode(self) -> None:
        """Configure UI for reverse DNS lookup (IP -> PTR)."""

        # Enable reverse mode
        self.reverse_var.set(True)

        # Update labels and defaults
        self.domain_label.config(text="IP Address:")
        self.domain_var.set("8.8.8.8")
        self.type_var.set("PTR")

        # Disable record-type selection (PTR only)
        self.type_box.config(state=tk.DISABLED)
        self.reverse_check.config(state=tk.DISABLED)

    def _build_widgets(self) -> None:
        main = ttk.Frame(self.master, padding=20, style="TFrame")
        main.pack(fill=tk.BOTH, expand=True)

        # --- 1. Header Section ---
        header = ttk.Frame(main, style="TFrame")
        header.pack(fill=tk.X, pady=(0, 15))

        title_frame = ttk.Frame(header, style="TFrame")
        title_frame.pack(fill=tk.X)
        
        ttk.Label(title_frame, text="DNS Resolver Simulation", style="Header.TLabel", font=("Segoe UI", 18, "bold")).pack(side=tk.LEFT, anchor=tk.W)
        
        # Header Buttons
        self.theme_button = ttk.Button(title_frame, text="Light theme", command=self.toggle_theme)
        self.theme_button.pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(title_frame, text="Legend", command=self.show_legend).pack(side=tk.RIGHT)

        ttk.Label(
            header,
            text="Advanced Network Analysis & Visualization Tool",
            style="SubHeader.TLabel",
        ).pack(anchor=tk.W, pady=(2, 0))

        # --- 2. Control Panel (Inputs & Primary Actions) ---
        control_card = ttk.Frame(main, padding=15, style="Card.TFrame")
        control_card.pack(fill=tk.X, pady=(0, 15))
        
        # Grid layout for inputs
        control_card.columnconfigure(1, weight=1)
        control_card.columnconfigure(3, weight=1)
        control_card.columnconfigure(5, weight=1)
        
        # Row 1: Inputs
        # Domain
        self.domain_label = ttk.Label(control_card, text="Domain / IP:", style="TLabel")
        self.domain_label.grid(row=0, column=0, sticky="w", padx=(0, 5))
        self.domain_var = tk.StringVar(value="google.com")
        self.domain_entry = ttk.Entry(control_card, textvariable=self.domain_var, width=28)
        self.domain_entry.grid(row=0, column=1, sticky="ew", padx=(0, 15))
        
        # Type
        ttk.Label(control_card, text="Type:", style="TLabel").grid(row=0, column=2, sticky="w", padx=(0, 5))
        self.type_var = tk.StringVar(value="A")
        self.type_box = ttk.Combobox(
            control_card, textvariable=self.type_var, values=("A", "AAAA", "CNAME", "MX", "TXT", "PTR", "NS", "SOA"), width=8, state="readonly"
        )
        self.type_box.grid(row=0, column=3, sticky="ew", padx=(0, 15))

        # Server
        # We define server controls first
        self.server_var = tk.StringVar(value="8.8.8.8")
        self.server_entry = ttk.Entry(control_card, textvariable=self.server_var, width=18)
        
        if self.mode != "reverse":
            ttk.Label(control_card, text="Server:", style="TLabel").grid(row=0, column=4, sticky="w", padx=(0, 5))
            self.server_entry.grid(row=0, column=5, sticky="ew", padx=(0, 15))
            
            # Preset
            ttk.Label(control_card, text="Preset:", style="TLabel").grid(row=0, column=6, sticky="w", padx=(0, 5))
            self.preset_var = tk.StringVar(value="Google (8.8.8.8)")
            preset_box = ttk.Combobox(control_card, textvariable=self.preset_var, values=list(PRESET_SERVERS.keys()), width=22, state="readonly")
            preset_box.grid(row=0, column=7, sticky="e")
            preset_box.bind("<<ComboboxSelected>>", self.on_preset_selected)
        else:
             # Just hidden widgets to prevent errors if referenced
             pass
        
        # Row 2: Actions (Centered & Big)
        action_frame = ttk.Frame(control_card, style="Card.TFrame")
        action_frame.grid(row=1, column=0, columnspan=8, pady=(15, 0))
        
        self.query_button = ttk.Button(action_frame, text="▶ RESOLVE", command=self.on_resolve_clicked, width=15)
        self.query_button.pack(side=tk.LEFT, padx=5)
        
        if self.mode != "reverse":
            self.trace_button = ttk.Button(action_frame, text="👣 TRACE ROUTE", command=self.on_trace_clicked, width=15)
            self.trace_button.pack(side=tk.LEFT, padx=5)
            
            self.prop_button = ttk.Button(action_frame, text="🌍 PROPAGATION", command=self.on_propagation_clicked, width=15)
            self.prop_button.pack(side=tk.LEFT, padx=5)
            
            self.security_button = ttk.Button(action_frame, text="🛡️ SECURITY CHECK", command=self.on_security_check_clicked, width=18)
            self.security_button.pack(side=tk.LEFT, padx=5)

        # Reverse Mode placeholders
        self.reverse_var = tk.BooleanVar(value=False)
        self.reverse_check = ttk.Checkbutton(main, variable=self.reverse_var) # hidden but needs existence

        # --- 3. Tools & Demos Panel ---
        tools_frame = ttk.Frame(main, padding=(15, 10), style="Card.TFrame")
        if self.mode != "reverse":
            tools_frame.pack(fill=tk.X, pady=(0, 15))
        
        # Demos (Left)
        if self.mode != "reverse":
            demo_lbl = ttk.Label(tools_frame, text="Demos:", style="Muted.TLabel")
            demo_lbl.pack(side=tk.LEFT, padx=(0, 10))
            
            for name, cmd in [("NXDOMAIN", self.run_nxdomain_demo), 
                              ("Timeout", self.run_timeout_demo),
                              ("SERVFAIL", self.run_servfail_demo),
                              ("DNSSEC OK", self.run_dnssec_ok_demo)]:
                btn = ttk.Button(tools_frame, text=name, command=cmd, width=12)
                btn.pack(side=tk.LEFT, padx=2)
        
        # Tools (Right)
        # Spacer
        ttk.Frame(tools_frame, style="Card.TFrame").pack(side=tk.LEFT, expand=True, fill=tk.X)
        
        tool_lbl = ttk.Label(tools_frame, text="Tools:", style="Muted.TLabel")
        tool_lbl.pack(side=tk.LEFT, padx=(10, 10))
        
        self.inspector_button = ttk.Button(tools_frame, text="🔍 Inspect Packet", command=self.show_packet_inspector)
        self.inspector_button.pack(side=tk.LEFT, padx=2)
        self.inspector_button.config(state=tk.DISABLED)
        
        self.cache_view_button = ttk.Button(tools_frame, text="📂 View Cache", command=self.show_cache)
        self.cache_view_button.pack(side=tk.LEFT, padx=2)
        
        self.cache_clear_button = ttk.Button(tools_frame, text="🗑 Clear Cache", command=self.clear_cache)
        self.cache_clear_button.pack(side=tk.LEFT, padx=2)
        
        self.save_button = ttk.Button(tools_frame, text="💾 Save Result", command=self.save_result)
        self.save_button.pack(side=tk.LEFT, padx=2)
        
        self.monitor_button = ttk.Button(tools_frame, text="📊 Live Monitor", command=self.show_live_monitor)
        self.monitor_button.pack(side=tk.LEFT, padx=2)


        # --- 4. Results Area (Split Panes) ---
        result_card = ttk.Frame(main, padding=0, style="Card.TFrame")
        result_card.pack(fill=tk.BOTH, expand=True)
        
        # Header for result with enhanced styling
        res_header = ttk.Frame(result_card, style="Card.TFrame", padding=(15, 12))
        res_header.pack(fill=tk.X)
        ttk.Label(res_header, text="📊 Simulation Output", style="Header.TLabel", font=("Segoe UI", 14, "bold")).pack(side=tk.LEFT)
        
        # Separator line
        sep1 = ttk.Separator(result_card, orient="horizontal")
        sep1.pack(fill=tk.X, padx=10)
        
        # Content with enhanced borders
        text_frame = ttk.Frame(result_card, style="Card.TFrame")
        text_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        text_frame.columnconfigure(0, weight=1)
        text_frame.columnconfigure(1, weight=1)
        text_frame.rowconfigure(0, weight=1)
        
        # Left Pane with border
        left_container = ttk.Frame(text_frame, style="Card.TFrame", relief=tk.RIDGE, borderwidth=1)
        
        # In reverse mode, center the single pane by using columnspan and adding padding
        if self.mode == "reverse":
            left_container.grid(row=0, column=0, columnspan=2, sticky="nsew", padx=150)  # Center with horizontal padding
        else:
            left_container.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        
        # Server label for left pane (only show in non-reverse mode)
        if self.mode != "reverse":
            left_header = ttk.Frame(left_container, style="Card.TFrame", padding=(8, 5))
            left_header.pack(fill=tk.X)
            ttk.Label(left_header, text="Server 1 Response", style="TLabel", font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT)
            ttk.Separator(left_container, orient="horizontal").pack(fill=tk.X)
        
        left_frame = ttk.Frame(left_container, style="Card.TFrame")
        left_frame.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        self.output_text_left = tk.Text(left_frame, wrap=tk.WORD, bg="#FFFFFF", fg="#1a1a1a",
                                        insertbackground="#0078D4", relief=tk.FLAT, padx=15, pady=15, 
                                        font=("Segoe UI", 10), selectbackground="#CCE4F7")
        self.output_text_left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # Configure center tag for reverse mode
        self.output_text_left.tag_configure("center", justify="center")
        
        s_left = ttk.Scrollbar(left_frame, command=self.output_text_left.yview)
        self.output_text_left.configure(yscrollcommand=s_left.set)
        s_left.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Right Pane with border (only in forward mode)
        right_container = ttk.Frame(text_frame, style="Card.TFrame", relief=tk.RIDGE, borderwidth=1)
        if self.mode != "reverse":
            right_container.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
            
            # Server label for right pane
            right_header = ttk.Frame(right_container, style="Card.TFrame", padding=(8, 5))
            right_header.pack(fill=tk.X)
            ttk.Label(right_header, text="Server 2 Response", style="TLabel", font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT)
            
            ttk.Separator(right_container, orient="horizontal").pack(fill=tk.X)
            
        right_frame = ttk.Frame(right_container, style="Card.TFrame")
        right_frame.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
            
        self.output_text_right = tk.Text(right_frame, wrap=tk.WORD, bg="#FFFFFF", fg="#1a1a1a",
                                         insertbackground="#0078D4", relief=tk.FLAT, padx=15, pady=15, 
                                         font=("Segoe UI", 10), selectbackground="#CCE4F7")
        self.output_text_right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        s_right = ttk.Scrollbar(right_frame, command=self.output_text_right.yview)
        self.output_text_right.configure(yscrollcommand=s_right.set)
        s_right.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Summary & Latency Bar (Bottom of result card) - Enhanced
        if self.mode != "reverse":
            # Separator before summary
            sep2 = ttk.Separator(result_card, orient="horizontal")
            sep2.pack(fill=tk.X, padx=10, pady=(10, 0))
            
            summary_frame = ttk.Frame(result_card, style="Card.TFrame", padding=15)
            summary_frame.pack(fill=tk.X)
            
            # Summary header with icon
            summary_header = ttk.Frame(summary_frame, style="Card.TFrame")
            summary_header.pack(fill=tk.X, pady=(0, 10))
            ttk.Label(summary_header, text="📈 Comparison Analysis", style="Header.TLabel", font=("Segoe UI", 12, "bold")).pack(side=tk.LEFT)
            ttk.Button(summary_header, text="🔍 Show Differences", command=self.show_diff_view).pack(side=tk.RIGHT)
            
            # Latency visualization with border
            latency_container = ttk.Frame(summary_frame, style="Card.TFrame", relief=tk.GROOVE, borderwidth=1)
            latency_container.pack(fill=tk.X, pady=(0, 10))
            
            ttk.Label(latency_container, text="Response Time Comparison", style="Muted.TLabel", padding=(8, 5)).pack(anchor=tk.W)
            
            self.latency_canvas = tk.Canvas(latency_container, height=60, bg=CARD_BG, highlightthickness=0)
            self.latency_canvas.pack(fill=tk.X, padx=8, pady=(0, 8))
            
            # Summary text with border
            summary_text_container = ttk.Frame(summary_frame, style="Card.TFrame", relief=tk.GROOVE, borderwidth=1)
            summary_text_container.pack(fill=tk.BOTH, expand=True)
            
            ttk.Label(summary_text_container, text="Detailed Comparison", style="Muted.TLabel", padding=(8, 5)).pack(anchor=tk.W)
            ttk.Separator(summary_text_container, orient="horizontal").pack(fill=tk.X)
            
            summary_text_frame = ttk.Frame(summary_text_container, style="Card.TFrame")
            summary_text_frame.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
            
            self.summary_text = tk.Text(summary_text_frame, wrap=tk.WORD, height=6, bg="#FFFFFF", fg="#1a1a1a",
                                        insertbackground="#0078D4", relief=tk.FLAT, padx=15, pady=10, 
                                        font=("Segoe UI", 10), selectbackground="#CCE4F7")
            self.summary_text.pack(fill=tk.BOTH, expand=True)
            self.summary_text.tag_configure("center", justify="center")
            self.summary_text.configure(state=tk.DISABLED)
        else:
            # For reverse mode, still need summary_text widget
            self.summary_text = tk.Text(result_card, wrap=tk.WORD, height=1, bg="#FFFFFF", fg="#1a1a1a")
            self.summary_text.pack_forget()  # Hidden
            self.latency_canvas = tk.Canvas(result_card, height=1, bg=CARD_BG)
            self.latency_canvas.pack_forget()  # Hidden

        self.text_widgets = [self.output_text_left, self.output_text_right, self.summary_text]

    def show_legend(self) -> None:
        """Show a legend explaining the DNS output fields.

        Opens a small help window with read-only text so users can
        understand the meaning of header flags, sections, TTL, etc.
        """

        win = tk.Toplevel(self.master)
        win.title("DNS Output Legend")
        win.configure(bg=APP_BG)
        win.geometry("700x420")

        frame = ttk.Frame(win, padding=14, style="TFrame")
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="DNS Output Legend", style="Header.TLabel").pack(anchor=tk.W)
        ttk.Label(
            frame,
            text="Short explanation of the main parts of a DNS response.",
            style="SubHeader.TLabel",
        ).pack(anchor=tk.W, pady=(2, 8))

        text = tk.Text(
            frame,
            wrap=tk.WORD,
            bg=CARD_BG,
            fg=TEXT_PRIMARY,
            insertbackground=ACCENT,
            relief=tk.FLAT,
            padx=10,
            pady=8,
            font=("Consolas", 10),
        )
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar = ttk.Scrollbar(frame, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        legend_text = (
            "HEADER\n"
            "  - ID: 16-bit identifier to match requests and responses.\n"
            "  - Flags: Indicators affecting query processing.\n"
            "      * QR (Query/Response): 0 = Query, 1 = Response.\n"
            "      * AA (Authoritative Answer): 1 = Server is authoritative for domain.\n"
            "      * TC (Truncated): 1 = Message was truncated (too large for UDP).\n"
            "      * RD (Recursion Desired): 1 = Client wants recursive lookup.\n"
            "      * RA (Recursion Available): 1 = Server supports recursion.\n"
            "      * AD (Authenticated Data): 1 = DNSSEC validated successfully.\n"
            "      * CD (Checking Disabled): 1 = Client disabled validation.\n"
            "  - RCODE: Response code (NOERROR, NXDOMAIN, SERVFAIL, etc.).\n\n"
            "QUESTION SECTION\n"
            "  The original question sent to the DNS server (name, type, class).\n\n"
            "ANSWER SECTION\n"
            "  Actual answers for the question (records like A, AAAA, MX, TXT).\n"
            "  Each line shows NAME, TTL, TYPE and the DATA (e.g. IP address).\n\n"
            "AUTHORITY SECTION\n"
            "  Name server (NS) records that are authoritative for the domain,\n"
            "  or SOA records indicating where the zone data comes from.\n\n"
            "ADDITIONAL SECTION\n"
            "  Extra helpful records, often glue A/AAAA records for the name\n"
            "  servers listed in the authority section.\n\n"
            "TTL (Time To Live)\n"
            "  How long a resolver may cache the record before re-querying.\n\n"
            "This tool formats dnspython's parsed response so you can inspect\n"
            "each section and compare results across multiple DNS servers.\n"
        )

        text.insert("1.0", legend_text)
        text.configure(state=tk.DISABLED)

    def on_resolve_clicked(self) -> None:
        domain = self.domain_var.get().strip()
        record_type = self.type_var.get().strip().upper() or "A"
        servers_raw = self.server_var.get().strip() or "8.8.8.8"

        # Allow multiple servers separated by comma or spaces
        servers = [part for part in {s.strip() for s in servers_raw.replace(";", ",").split(",")} if part]

        # Handle "SYSTEM_DEFAULT" placeholder
        final_servers = []
        for s in servers:
            if s == "SYSTEM_DEFAULT":
                try:
                    sys_resolvers = dns.resolver.get_default_resolver().nameservers
                    if sys_resolvers:
                        final_servers.extend(sys_resolvers)
                    else:
                        # Fallback if empty (should rare)
                        final_servers.append("8.8.8.8")
                except Exception:
                    final_servers.append("8.8.8.8")
            else:
                final_servers.append(s)
        
        servers = final_servers
        # Remove duplicates while preserving order
        servers = list(dict.fromkeys(servers))

        # In reverse mode, enforce single server (user request)
        if self.mode == "reverse" and servers:
            servers = [servers[0]]

        if not domain:
            messagebox.showwarning("Input Required", "Please enter a domain or IP address.")
            return

        is_reverse = self.reverse_var.get()

        # For reverse lookup, interpret the field as an IP and build a PTR name
        if is_reverse:
            try:
                query_name = dns.reversename.from_address(domain).to_text()
            except Exception:  # noqa: BLE001 - show generic error to user
                messagebox.showerror(
                    "Invalid IP",
                    "Please enter a valid IPv4 or IPv6 address for reverse lookup.",
                )
                return
            record_type = "PTR"
            display_target = f"reverse PTR for {domain}"
        else:
            query_name = domain
            display_target = domain

        if not servers:
            messagebox.showwarning("Input Required", "Please enter at least one DNS server.")
            return

        self.query_button.config(state=tk.DISABLED)
        # Clear both panes and show initial messages
        self.output_text_left.delete("1.0", tk.END)
        self.output_text_right.delete("1.0", tk.END)

        if len(servers) == 1:
            # In reverse mode, apply center tag to all text
            if self.mode == "reverse":
                self.output_text_left.insert(
                    tk.END,
                    f"Resolving {display_target} ({record_type}) via {servers[0]}...\n",
                    "center"
                )
            else:
                self.output_text_left.insert(
                    tk.END,
                    f"Resolving {display_target} ({record_type}) via {servers[0]}...\n",
                )
        else:
            self.output_text_left.insert(
                tk.END,
                f"Resolving {display_target} ({record_type}) via {servers[0]}...\n",
            )
            self.output_text_right.insert(
                tk.END,
                f"Resolving {display_target} ({record_type}) via {servers[1]}...\n",
            )

        # Reset DNSSEC indicators removed.

        thread = threading.Thread(
            target=self._do_resolve,
            args=(query_name, record_type, servers),
            daemon=True,
        )
        thread.start()

    def on_trace_clicked(self) -> None:
        """Handler for the Trace button."""
        raw_input = self.domain_var.get().strip()
        record_type = self.type_var.get().strip().upper() or "A"
        
        if not raw_input:
            messagebox.showwarning("Input Required", "Please enter a domain or IP.")
            return

        # Check if input is an IP address -> convert to reverse pointer
        target_name = raw_input
        try:
            # this will throw exception if not an IP
            rev_name = dns.reversename.from_address(raw_input)
            target_name = rev_name.to_text()
            record_type = "PTR" # Auto-switch to PTR for IPs
        except Exception:
            # Not an IP, treat as regular domain
            pass

        # Create the popup window immediately
        trace_win = tk.Toplevel(self.master)
        trace_win.title(f"Trace: {raw_input}")
        trace_win.geometry("700x500")
        trace_win.configure(bg=APP_BG)

        # Output area - NOW USING TREEVIEW (Table) as requested
        tree_frame = ttk.Frame(trace_win, style="Card.TFrame", padding=10)
        tree_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("Step", "IP", "Name", "Status", "Latency", "Details")
        trace_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", height=12)
        
        trace_tree.heading("Step", text="#")
        trace_tree.heading("IP", text="Server IP")
        trace_tree.heading("Name", text="Server Name")
        trace_tree.heading("Status", text="Status")
        trace_tree.heading("Latency", text="Time")
        trace_tree.heading("Details", text="Details")

        trace_tree.column("Step", width=40, anchor="center")
        trace_tree.column("IP", width=110, anchor="center")
        trace_tree.column("Name", width=180, anchor="center")
        trace_tree.column("Status", width=100, anchor="center")
        trace_tree.column("Latency", width=60, anchor="center")
        trace_tree.column("Details", width=250, anchor="center")

        trace_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Scrollbar
        scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=trace_tree.yview)
        trace_tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Initial status
        ttk.Label(trace_win, text=f"Tracing {target_name} ({record_type}) from Root...", style="Muted.TLabel", padding=(10, 0)).pack(anchor="w")
        if target_name != raw_input:
             ttk.Label(trace_win, text=f"(Converted IP {raw_input} to reverse lookup format)", style="Muted.TLabel", padding=(10, 0)).pack(anchor="w")
        ttk.Label(trace_win, text="", style="Muted.TLabel", padding=(10, 0)).pack(anchor="w") # Empty line for spacing

        self.query_button.config(state=tk.DISABLED)
        if hasattr(self, "trace_button"):
            self.trace_button.config(state=tk.DISABLED)

        def _do_trace():
            try:
                resolver = DNSResolver()
                # Simulate a little delay or just run
                steps = resolver.trace(target_name, record_type)
                
                # Store for PDF export
                self.last_trace_steps = steps

                # Update UI on main thread
                self.master.after(0, lambda: self._show_trace_results(trace_tree, steps, trace_win))
            except Exception as e:
                self.master.after(0, lambda: self._show_trace_error(trace_tree, str(e)))
            finally:
                self.master.after(0, self._reset_buttons)

        thread = threading.Thread(target=_do_trace, daemon=True)
        thread.start()

    def on_propagation_clicked(self) -> None:
        """Check DNS propagation across multiple global resolvers."""
        domain = self.domain_var.get().strip()
        record_type = self.type_var.get().strip().upper() or "A"

        if not domain:
            messagebox.showwarning("Input Required", "Please enter a domain.")
            return

        # List of popular public DNS resolvers
        # Name: IP
        resolvers = {
            "Google": "8.8.8.8",
            "Cloudflare": "1.1.1.1",
            "OpenDNS": "208.67.222.222",
            "Quad9": "9.9.9.9",
            "Level3": "4.2.2.1",
            "Verisign": "64.6.64.6",
            "Comodo": "8.26.56.26",
            "DNS.Watch": "84.200.69.80",
            "Yandex": "77.88.8.8",
            "CleanBrowsing": "185.228.168.96"
        }

        # Create results window
        prop_win = tk.Toplevel(self.master)
        prop_win.title(f"Global Propagation Checker: {domain}")
        prop_win.geometry("800x500")
        prop_win.configure(bg=APP_BG)

        # Header
        ttk.Label(prop_win, text=f"Checking {domain} ({record_type}) globally...", style="Header.TLabel", padding=10).pack(fill=tk.X)

        # Treeview for results
        cols = ("Server", "IP", "Result", "Latency")
        tree = ttk.Treeview(prop_win, columns=cols, show="headings", height=12)
        
        tree.heading("Server", text="Provider Name")
        tree.heading("IP", text="Server IP")
        tree.heading("Result", text="Answer (First IP)")
        tree.heading("Latency", text="Time (ms)")

        tree.column("Server", width=120)
        tree.column("IP", width=120)
        tree.column("Result", width=350)
        tree.column("Latency", width=100)

        tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Add scrollbar
        scrollbar = ttk.Scrollbar(prop_win, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.place(relx=1.0, rely=0.0, anchor="ne", height=500) # Simple placement or use frame

        self.prop_button.config(state=tk.DISABLED)

        def _run_propagation():
            resolver_obj = DNSResolver(timeout=2.0)
            
            for name, server_ip in resolvers.items():
                resolver_obj.server = server_ip
                try:
                    result = resolver_obj.resolve(domain, record_type)
                    
                    # Extract first answer for brevity
                    ans_text = "No Answer"
                    if result.get("answers"):
                        # Get first answer's data
                        first_ans = result["answers"][0]
                        if isinstance(first_ans, dict):
                             ans_text = str(first_ans.get("data", ""))
                    elif result.get("error"):
                         ans_text = f"Error: {result['error']}"

                    latency = f"{result.get('elapsed_ms', 0):.1f} ms"
                    
                    # Update UI safely
                    self.master.after(0, lambda n=name, i=server_ip, r=ans_text, l=latency: tree.insert("", "end", values=(n, i, r, l)))
                    
                except Exception as e:
                    self.master.after(0, lambda n=name, i=server_ip, e=str(e): tree.insert("", "end", values=(n, i, f"Error: {e}", "-")))
            
            # Re-enable button
            self.master.after(0, lambda: self.prop_button.config(state=tk.NORMAL))

        thread = threading.Thread(target=_run_propagation, daemon=True)
        thread.start()

    def on_security_check_clicked(self) -> None:
        """Perform a detailed DNSSEC security validation for the domain."""
        domain = self.domain_var.get().strip()
        server = self.server_var.get().split(",")[0].strip() # Take first server if multiple
        
        if not domain:
            messagebox.showwarning("Input Required", "Please enter a domain.")
            return
            
        # Handle "SYSTEM_DEFAULT"
        if server == "SYSTEM_DEFAULT":
            try:
                sys_resolvers = dns.resolver.get_default_resolver().nameservers
                server = sys_resolvers[0] if sys_resolvers else "8.8.8.8"
            except Exception:
                server = "8.8.8.8"

        # Create results window
        sec_win = tk.Toplevel(self.master)
        sec_win.title(f"DNSSEC Security Analysis: {domain}")
        sec_win.geometry("900x650")
        sec_win.configure(bg=APP_BG)

        # Header
        header_frame = ttk.Frame(sec_win, style="Card.TFrame", padding=15)
        header_frame.pack(fill=tk.X)
        
        status_lbl = ttk.Label(header_frame, text="🔍 Analyzing Security Status...", font=("Segoe UI", 14, "bold"), style="Header.TLabel")
        status_lbl.pack(side=tk.LEFT)
        
        # Details container
        main_content = ttk.Frame(sec_win, padding=15, style="TFrame")
        main_content.pack(fill=tk.BOTH, expand=True)
        
        # Summary Card
        summary_card = ttk.Frame(main_content, padding=15, style="Card.TFrame")
        summary_card.pack(fill=tk.X, pady=(0, 15))
        
        summary_text = tk.Text(summary_card, height=4, bg="#FFFFFF", fg="#1a1a1a",
                              relief=tk.FLAT, font=("Segoe UI", 11), state=tk.DISABLED, padx=10, pady=10)
        summary_text.pack(fill=tk.X)

        # Records Table
        ttk.Label(main_content, text="Security Records (DNSSEC)", style="Header.TLabel", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 5))
        
        cols = ("Type", "Data")
        tree = ttk.Treeview(main_content, columns=cols, show="headings", height=10)
        tree.heading("Type", text="Record Type")
        tree.heading("Data", text="Record Content (Truncated)")
        tree.column("Type", width=100)
        tree.column("Data", width=750)
        tree.pack(fill=tk.BOTH, expand=True)

        scrollbar = ttk.Scrollbar(main_content, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Legend/Hint
        hint_lbl = ttk.Label(main_content, text="💡 DS records prove the domain is signed. DNSKEY are the public keys. RRSIG are the digital signatures.", 
                            style="Muted.TLabel", padding=(0, 10))
        hint_lbl.pack(anchor=tk.W)

        self.security_button.config(state=tk.DISABLED)

        def _do_security_check():
            try:
                resolver = DNSResolver(server=server, timeout=3.0)
                sec_data = resolver.check_dnssec(domain)
                
                # Update UI on main thread
                self.master.after(0, lambda: self._show_security_results(sec_data, status_lbl, summary_text, tree))
            except Exception as e:
                self.master.after(0, lambda e=e: messagebox.showerror("Security Check Error", str(e)))
            finally:
                 self.master.after(0, self._reset_buttons)

        thread = threading.Thread(target=_do_security_check, daemon=True)
        thread.start()

    def _show_security_results(self, data: dict, status_lbl: ttk.Label, summary_text: tk.Text, tree: ttk.Treeview) -> None:
        if not status_lbl.winfo_exists(): return
        
        # 1. Update status and summary
        is_protected = data.get("is_protected", False)
        ad_flag = data.get("authenticated_data", False)
        
        if ad_flag:
            status_lbl.config(text="🛡️ SECURE: Domain is DNSSEC protected & verified!", foreground="#4CAF50")
            summary = (f"Security Analysis for {data['domain']}:\n"
                      f"✅ This domain is fully protected by DNSSEC.\n"
                      f"✅ The resolver has verified the chain of trust (AD flag set).\n"
                      f"✅ Digital signatures were found and validated.")
        elif is_protected:
            status_lbl.config(text="⚠️ PROTECTED: DNSSEC configured but not verified locally.", foreground="#FF9800")
            summary = (f"Security Analysis for {data['domain']}:\n"
                      f"ℹ️ This domain has DNSSEC records (DS/DNSKEY/RRSIG) configured.\n"
                      f"ℹ️ Your current DNS resolver ({data['server']}) did not set the 'Authenticated' flag.\n"
                      f"ℹ️ The domain is likely signed, but the validation chain is not anchored here.")
        else:
            status_lbl.config(text="❌ UNPROTECTED: DNSSEC is NOT enabled.", foreground="#F44336")
            summary = (f"Security Analysis for {data['domain']}:\n"
                      f"❌ No DNSSEC records were found for this domain.\n"
                      f"❌ This domain is vulnerable to DNS spoofing and cache poisoning.\n"
                      f"❌ It is recommended to enable DNSSEC at the registrar level.")

        summary_text.config(state=tk.NORMAL)
        summary_text.delete("1.0", tk.END)
        summary_text.insert("1.0", summary)
        summary_text.config(state=tk.DISABLED)

        # 2. Fill records table
        for rec in data.get("records", []):
            type_name = rec["type"]
            content = rec["data"]
            if len(content) > 120: content = content[:117] + "..."
            tree.insert("", "end", values=(type_name, content))

    def _show_trace_results(self, tree_widget: ttk.Treeview, steps: list[dict], trace_win: tk.Toplevel) -> None:
        try:
            # Check if window still exists
            if not tree_widget.winfo_exists():
                return
                
            final_server_ip = None
            
            for s in steps:
                step_num = str(s['step'])
                ip = s['server_ip'] or "???"
                name = s['server_name'] or ""
                status = s['status']
                latency = f"{s['latency_ms']} ms"
                details = s.get('details', '')

                # Keep track of the last valid server IP for the button
                if s.get('server_ip'):
                    final_server_ip = s['server_ip']
                
                tree_widget.insert("", "end", values=(step_num, ip, name, status, latency, details))
            
            # Add the magic button if we found a server
            if final_server_ip:
                btn_frame = ttk.Frame(trace_win, padding=10, style="Card.TFrame")
                btn_frame.pack(fill=tk.X, side=tk.BOTTOM)
                
                def _use_server():
                    # Set the main window server input to this IP
                    self.server_var.set(final_server_ip)
                    # Close trace window
                    trace_win.destroy()
                    # Trigger resolve (optional, but requested implicitly)
                    self.on_resolve_clicked()
                
                ttk.Label(
                    btn_frame, 
                    text=f"Final Server: {final_server_ip}", 
                    style="Muted.TLabel"
                ).pack(side=tk.LEFT)
                
                ttk.Button(
                    btn_frame,
                    text="Use this Server & Resolve",
                    command=_use_server
                ).pack(side=tk.RIGHT)
                
        except Exception:
            pass

    def _show_trace_error(self, tree_widget: ttk.Treeview, error_msg: str) -> None:
         try:
            if tree_widget.winfo_exists():
                tree_widget.insert("", "end", values=("err", "-", "-", "ERROR", "-", error_msg))
                messagebox.showerror("Trace Error", error_msg, parent=tree_widget.winfo_toplevel())
         except Exception:
            pass

    def _reset_buttons(self) -> None:
        self.query_button.config(state=tk.NORMAL)
        if hasattr(self, "trace_button"):
            self.trace_button.config(state=tk.NORMAL)
        if hasattr(self, "security_button"):
            self.security_button.config(state=tk.NORMAL)

    def _show_error(self, msg: str) -> None:
        # Legacy error handler for main window
        self.output_text_left.insert(tk.END, f"\nError: {msg}\n")


    def on_preset_selected(self, _event: object | None = None) -> None:
        """When a preset DNS profile is selected, update the Server(s) field."""

        name = self.preset_var.get()
        value = PRESET_SERVERS.get(name)
        if value:
            # In reverse mode, if preset has multiple IPs ("8.8.8.8,1.1.1.1"), take only the first
            if self.mode == "reverse" and "," in value:
                value = value.split(",")[0]
            self.server_var.set(value)

    # Demo helpers -----------------------------------------------------

    def run_nxdomain_demo(self) -> None:
        """Run a demo that should produce an NXDOMAIN response.

        Uses a clearly fake hostname under .com so the resolver returns
        'no such domain' when asked.
        """

        self.reverse_var.set(False)
        self.domain_var.set("this-domain-should-not-exist-123456789.com")
        self.type_var.set("A")
        self.server_var.set("8.8.8.8")

        self.demo_explanation = (
            "NXDOMAIN means the domain name does not exist in DNS.\n"
            "In this demo we query a fake hostname, so the resolver replies\n"
            "with response code NXDOMAIN and an empty Answer section."
        )
        self.on_resolve_clicked()

    def run_timeout_demo(self) -> None:
        """Run a demo that should simulate a timeout / network error.

        Uses a documentation IP (203.0.113.1) that should not be reachable
        on the public Internet, causing a timeout or network error.
        """

        self.reverse_var.set(False)
        self.domain_var.set("example.com")
        self.type_var.set("A")
        self.server_var.set("203.0.113.1")

        self.demo_explanation = (
            "This demo uses a non-routable documentation IP as DNS server.\n"
            "Because no DNS server actually listens there, the query cannot\n"
            "be completed and the tool shows a timeout or network error."
        )
        self.on_resolve_clicked()

    def run_servfail_demo(self) -> None:
        """Run a demo that should often produce SERVFAIL due to DNSSEC.

        The domain 'dnssec-failed.org' is intentionally misconfigured for\n+        DNSSEC. Validating resolvers like 8.8.8.8 usually return SERVFAIL\n+        when asked for it.
        """

        self.reverse_var.set(False)
        self.domain_var.set("dnssec-failed.org")
        self.type_var.set("A")
        self.server_var.set("8.8.8.8")

        self.demo_explanation = (
            "SERVFAIL indicates the server tried to answer but something went\n"
            "wrong (for example, a DNSSEC validation failure). In this demo\n"
            "we query 'dnssec-failed.org', a domain that is intentionally\n"
            "broken for DNSSEC, so validating resolvers often return SERVFAIL."
        )
        self.on_resolve_clicked()

    def run_dnssec_ok_demo(self) -> None:
        """Run a demo that should produce a DNSSEC-validated response.

        Uses a domain that is typically signed with DNSSEC so validating
        resolvers set the AD (Authenticated Data) flag when returning an
        answer.
        """

        self.reverse_var.set(False)
        self.domain_var.set("cloudflare.com")
        self.type_var.set("A")
        self.server_var.set("1.1.1.1")

        self.demo_explanation = (
            "This demo targets a domain that is usually protected by DNSSEC.\n"
            "When a validating resolver (like 1.1.1.1) answers successfully,\n"
            "the AD flag is set to 1, meaning the data was cryptographically\n"
            "validated. Compare this with the SERVFAIL (DNSSEC) demo where\n"
            "validation fails."
        )
        self.on_resolve_clicked()

    def _get_resolver_for_server(self, server: str) -> DNSResolver:
        """Return a DNSResolver instance for a given server, reusing it if possible."""

        if server not in self.resolvers:
            self.resolvers[server] = DNSResolver(server=server)
        return self.resolvers[server]

    def _do_resolve(self, domain: str, record_type: str, servers) -> None:
      print(f"DEBUG: Starting _do_resolve for {domain} on {servers}")
      try:
        server_texts: list[str] = []
        comparison_data: list[dict[str, object]] = []
        # Variables for DNSSEC removed.

        for server in servers:
            start = time.perf_counter()
            entry: dict[str, object] = {"server": server}
            print(f"DEBUG: resolving against {server}...")
            try:
                resolver = self._get_resolver_for_server(server)
                result = resolver.resolve(domain, record_type)
                print(f"DEBUG: Got result from {server}")
                elapsed_ms = (time.perf_counter() - start) * 1000
                server_text = format_result(result)

                entry["result"] = result
                # Capture result for inspector
                self.last_result = result
                # Enable inspector button on main thread logic later, 
                # but since we are threading, we should schedule the button state update.
                # However, updating self.last_result is enough if we enable the button in _update_ui
                entry["elapsed_ms"] = elapsed_ms
                entry["error"] = None

                if "rcode" not in result:
                     # Just safety, though result should have it
                     pass
                text_block = [
                    f"==== Server {server} ====",
                    f"Query time: {elapsed_ms:.2f} ms",
                    "",
                    server_text,
                    "",
                ]
            except Exception as exc:  # noqa: BLE001
                elapsed_ms = (time.perf_counter() - start) * 1000
                entry["result"] = None
                entry["elapsed_ms"] = elapsed_ms
                entry["error"] = str(exc)
                text_block = [
                    f"==== Server {server} ====",
                    f"Query time: {elapsed_ms:.2f} ms (error)",
                    f"Error: {exc}",
                    "",
                ]

            comparison_data.append(entry)
            server_texts.append("\n".join(text_block))
        
        print("DEBUG: Loop finished, defining update_ui")

        def update_ui() -> None:
          print("DEBUG: update_ui called")
          try:
            # Remember the last comparison for visualization/diff views
            self.last_comparison_data = comparison_data
            # Fill left/right panes based on how many servers were queried
            self.output_text_left.delete("1.0", tk.END)
            self.output_text_right.delete("1.0", tk.END)

            if not server_texts:
                if self.mode == "reverse":
                    self.output_text_left.insert(tk.END, "No data returned.\n", "center")
                else:
                    self.output_text_left.insert(tk.END, "No data returned.\n")
            elif len(server_texts) == 1:
                if self.mode == "reverse":
                    self.output_text_left.insert(tk.END, server_texts[0], "center")
                else:
                    self.output_text_left.insert(tk.END, server_texts[0])
            else:
                self.output_text_left.insert(tk.END, server_texts[0])
                self.output_text_right.insert(tk.END, server_texts[1])

                if len(server_texts) > 2:
                    self.output_text_right.insert(
                        tk.END,
                        "\n(Note: only the first two servers are shown side by side.)\n",
                    )

            # Update the dedicated comparison summary area (centered under
            # both panes) instead of appending inside the left output.
            summary_text = self._build_comparison_summary(comparison_data)
            self.summary_text.configure(state=tk.NORMAL)
            self.summary_text.delete("1.0", tk.END)
            if summary_text:
                self.summary_text.insert("1.0", summary_text, "center")
            else:
                self.summary_text.insert(
                    "1.0",
                    "Comparison summary will appear here when at least two\n"
                    "servers are queried for the same domain and type.",
                    "center",
                )
            self.summary_text.configure(state=tk.DISABLED)

            # Update latency visualization
            self._update_latency_visualization(comparison_data)

            self.query_button.config(state=tk.NORMAL)
            if self.last_result:
                self.inspector_button.config(state=tk.NORMAL)

            # If this was a demo query, append explanation text at the bottom
            if self.demo_explanation:
                self.output_text_left.insert(
                    tk.END,
                    "\n--- Demo explanation ---\n" + self.demo_explanation + "\n",
                )
                self.demo_explanation = None
          except Exception as e:
                messagebox.showerror("UI Update Error", f"Error updating UI: {e}")
                self.query_button.config(state=tk.NORMAL)

        # Schedule UI update back on the main thread
        self.master.after(0, update_ui)
      except Exception as thread_err:
            print(f"CRITICAL THREAD CRASH: {thread_err}")
            # Try to notify via main thread
            def show_crash():
                messagebox.showerror("Internal Error", f"Resolution thread crashed:\n{thread_err}")
                self.query_button.config(state=tk.NORMAL)
            self.master.after(0, show_crash)

    def _build_comparison_summary(self, comparison_data: list[dict[str, object]]) -> str | None:
        """Build a summary comparing results from multiple servers.

        The summary highlights:
        - Per-server latency and status
        - Response code agreement/disagreement
        - Common and differing answers (type + data, TTL ignored)
        """

        if len(comparison_data) < 2:
            return None

        lines: list[str] = []
        lines.append("########## MULTI-SERVER COMPARISON ##########")

        # [1] Latency / status section
        lines.append("")
        lines.append("[1] Latency & status")
        successful_entries: list[dict[str, object]] = []
        for entry in comparison_data:
            server = str(entry.get("server"))
            elapsed = entry.get("elapsed_ms")
            error = entry.get("error")
            if isinstance(entry.get("result"), dict):
                successful_entries.append(entry)

            if isinstance(elapsed, (int, float)):
                time_text = f"{elapsed:.2f} ms"
            else:
                time_text = "n/a"

            status = "error" if error else "ok"
            lines.append(f"- {server}: {time_text} ({status})")

        numeric_success = [e for e in successful_entries if isinstance(e.get("elapsed_ms"), (int, float))]
        if numeric_success:
            fastest = min(numeric_success, key=lambda e: float(e["elapsed_ms"]))  # type: ignore[arg-type]
            lines.append(
                f"Fastest (successful): {fastest['server']} ({float(fastest['elapsed_ms']):.2f} ms)"  # type: ignore[index]
            )

        # [2] Response codes
        lines.append("")
        lines.append("[2] Response codes")
        rcode_values: dict[str, str | None] = {}
        for entry in comparison_data:
            server = str(entry.get("server"))
            result = entry.get("result")
            if isinstance(result, dict):
                rcode = result.get("rcode")
                rcode_text = str(rcode) if rcode is not None else "(unknown)"
                rcode_values[server] = rcode_text
                lines.append(f"- {server}: {rcode_text}")
            else:
                rcode_values[server] = None
                if entry.get("error"):
                    lines.append(f"- {server}: (no response, error)")
                else:
                    lines.append(f"- {server}: (no response)")

        unique_rcodes = {code for code in rcode_values.values() if code is not None}
        if unique_rcodes:
            if len(unique_rcodes) == 1:
                lines.append(f"All responding servers agree on RCODE: {next(iter(unique_rcodes))}")
            else:
                lines.append("Servers disagree on RCODE.")

        # [3] Answer comparison (type + data)
        answer_sets: dict[str, set[tuple[str, str]]] = {}
        for entry in successful_entries:
            server = str(entry.get("server"))
            result = entry.get("result")
            if not isinstance(result, dict):
                continue

            raw_answers = result.get("answers") or []
            normalized: set[tuple[str, str]] = set()
            for ans in raw_answers:
                if not isinstance(ans, dict):
                    continue
                rtype = str(ans.get("type"))
                data = str(ans.get("data"))
                normalized.add((rtype, data))

            answer_sets[server] = normalized

        if answer_sets:
            lines.append("")
            lines.append("[3] Answer comparison (TYPE, DATA; TTL ignored)")

            # Intersection of answers common to all responding servers
            sets_iter = iter(answer_sets.values())
            common_answers = next(sets_iter).copy()
            for s in sets_iter:
                common_answers &= s

            if common_answers:
                lines.append("Common to all responding servers:")
                for rtype, data in sorted(common_answers):
                    lines.append(f"- {rtype} {data}")
            else:
                lines.append("No identical answers across all responding servers.")

            # Per-server unique answers
            for server, ans_set in answer_sets.items():
                only_here = ans_set - common_answers
                if not only_here:
                    continue
                lines.append(f"{server} only:")
                for rtype, data in sorted(only_here):
                    lines.append(f"- {rtype} {data}")

        lines.append("")
        return "\n".join(lines)

    def _update_latency_visualization(self, comparison_data: list[dict[str, object]]) -> None:
        """Draw simple horizontal bars for per-server latency on a canvas."""

        canvas = getattr(self, "latency_canvas", None)
        if not isinstance(canvas, tk.Canvas):
            return

        canvas.delete("all")

        # Collect (server, latency_ms) for entries with numeric elapsed_ms
        latencies: list[tuple[str, float]] = []
        for entry in comparison_data:
            elapsed = entry.get("elapsed_ms")
            if isinstance(elapsed, (int, float)):
                latencies.append((str(entry.get("server")), float(elapsed)))

        if not latencies:
            return

        max_latency = max(lat for _srv, lat in latencies) or 1.0
        width = max(int(canvas.winfo_width()) or 0, 200)
        bar_max_width = width - 160
        bar_height = 14
        padding_y = 6

        for index, (server, latency) in enumerate(latencies):
            y_top = padding_y + index * (bar_height + 4)
            y_bottom = y_top + bar_height
            bar_len = bar_max_width * (latency / max_latency)
            x_start = 140
            x_end = x_start + max(bar_len, 4)

            # Draw label and bar
            canvas.create_text(10, y_top + bar_height / 2, anchor="w", fill=TEXT_PRIMARY, text=server)
            canvas.create_rectangle(
                x_start,
                y_top,
                x_end,
                y_bottom,
                fill=ACCENT,
                outline="",
            )
            canvas.create_text(
                x_end + 6,
                y_top + bar_height / 2,
                anchor="w",
                fill=TEXT_MUTED,
                text=f"{latency:.1f} ms",
            )

    def show_cache(self) -> None:
        """Open a window displaying current cache entries with remaining TTL."""

        cache_window = tk.Toplevel(self.master)
        cache_window.title("DNS Cache Viewer")
        cache_window.configure(bg=APP_BG)
        cache_window.geometry("640x360")

        frame = ttk.Frame(cache_window, padding=14, style="TFrame")
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="DNS Cache Entries", style="Header.TLabel").pack(anchor=tk.W)
        ttk.Label(
            frame,
            text="Cached responses per server (only non-expired entries are shown).",
            style="SubHeader.TLabel",
        ).pack(anchor=tk.W, pady=(2, 8))

        text = tk.Text(
            frame,
            wrap=tk.WORD,
            bg=CARD_BG,
            fg=TEXT_PRIMARY,
            insertbackground=ACCENT,
            relief=tk.FLAT,
            padx=10,
            pady=8,
            font=("Consolas", 10),
        )
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar = ttk.Scrollbar(frame, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        lines: list[str] = []
        total_entries = 0
        for server, resolver in self.resolvers.items():
            stats = resolver.cache.stats()
            entries = resolver.cache.snapshot()

            total_entries += stats.get("entries", 0)

            lines.append(f"=== Server {server} ===")
            lines.append(
                "Entries: {entries}  Hits: {hits}  Misses: {misses}  Hit rate: {hit_rate:.1f}%".format(
                    entries=stats.get("entries", 0),
                    hits=stats.get("hits", 0),
                    misses=stats.get("misses", 0),
                    hit_rate=stats.get("hit_rate", 0.0),
                )
            )
            lines.append(
                "Inserts: {inserts}  Evictions: {evictions}".format(
                    inserts=stats.get("inserts", 0),
                    evictions=stats.get("evictions", 0),
                )
            )

            if entries:
                lines.append("Cached responses (non-expired):")
                for entry in entries:
                    lines.append(
                        f"- {entry['domain']} ({entry['record_type']}) via {entry['server']}:{entry['port']} "
                        f"- TTL remaining: {entry['expires_in']} s"
                    )
            else:
                lines.append("(No unexpired entries for this server.)")

            lines.append("")

        if not lines or total_entries == 0:
            lines.append(
                "Cache is empty (no unexpired entries). Use the resolver to\n"
                "perform some lookups and then open this viewer again to see\n"
                "per-server cache statistics."
            )

        text.insert("1.0", "\n".join(lines))
        text.configure(state=tk.DISABLED)

    def show_live_monitor(self) -> None:
        """Open real-time DNS monitoring dashboard."""
        
        # Create monitor window
        monitor_win = tk.Toplevel(self.master)
        monitor_win.title("📊 Real-time DNS Monitor")
        monitor_win.geometry("900x700")
        monitor_win.configure(bg=APP_BG)
        
        # Main container
        main_frame = ttk.Frame(monitor_win, padding=15, style="TFrame")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header
        ttk.Label(main_frame, text="Real-time DNS Performance Monitor", style="Header.TLabel", font=("Segoe UI", 14, "bold")).pack(anchor=tk.W, pady=(0, 10))
        
        # --- Control Panel ---
        control_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        control_frame.pack(fill=tk.X, pady=(0, 10))
        
        control_frame.columnconfigure(1, weight=1)
        control_frame.columnconfigure(3, weight=1)
        
        # Domain input
        ttk.Label(control_frame, text="Domain:", style="TLabel").grid(row=0, column=0, sticky="w", padx=(0, 5))
        domain_var = tk.StringVar(value=self.domain_var.get() or "google.com")
        domain_entry = ttk.Entry(control_frame, textvariable=domain_var, width=25)
        domain_entry.grid(row=0, column=1, sticky="ew", padx=(0, 15))
        
        # Server input
        ttk.Label(control_frame, text="Server:", style="TLabel").grid(row=0, column=2, sticky="w", padx=(0, 5))
        server_var = tk.StringVar(value=self.server_var.get() or "8.8.8.8")
        server_entry = ttk.Entry(control_frame, textvariable=server_var, width=15)
        server_entry.grid(row=0, column=3, sticky="ew", padx=(0, 15))
        
        # Record type
        ttk.Label(control_frame, text="Type:", style="TLabel").grid(row=0, column=4, sticky="w", padx=(0, 5))
        type_var = tk.StringVar(value=self.type_var.get() or "A")
        type_combo = ttk.Combobox(control_frame, textvariable=type_var, values=("A", "AAAA", "MX", "TXT", "NS"), width=6, state="readonly")
        type_combo.grid(row=0, column=5, sticky="w")
        
        # Interval slider
        ttk.Label(control_frame, text="Interval (sec):", style="TLabel").grid(row=1, column=0, sticky="w", padx=(0, 5), pady=(10, 0))
        interval_var = tk.DoubleVar(value=5.0)
        interval_slider = ttk.Scale(control_frame, from_=1, to=60, variable=interval_var, orient=tk.HORIZONTAL)
        interval_slider.grid(row=1, column=1, sticky="ew", pady=(10, 0))
        interval_label = ttk.Label(control_frame, text="5.0s", style="Muted.TLabel")
        interval_label.grid(row=1, column=2, sticky="w", padx=(10, 0), pady=(10, 0))
        
        def update_interval_label(*args):
            interval_label.config(text=f"{interval_var.get():.1f}s")
        interval_var.trace_add("write", update_interval_label)
        
        # Start/Stop buttons
        btn_frame = ttk.Frame(control_frame, style="Card.TFrame")
        btn_frame.grid(row=1, column=3, columnspan=3, sticky="e", pady=(10, 0))
        
        start_btn = ttk.Button(btn_frame, text="▶ Start Monitoring", width=18)
        start_btn.pack(side=tk.LEFT, padx=2)
        
        stop_btn = ttk.Button(btn_frame, text="⏹ Stop", width=12, state=tk.DISABLED)
        stop_btn.pack(side=tk.LEFT, padx=2)
        
        reset_btn = ttk.Button(btn_frame, text="🔄 Reset", width=12)
        reset_btn.pack(side=tk.LEFT, padx=2)
        
        # --- Statistics Panel ---
        stats_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        stats_frame.pack(fill=tk.X, pady=(0, 10))
        
        stats_frame.columnconfigure(0, weight=1)
        stats_frame.columnconfigure(1, weight=1)
        stats_frame.columnconfigure(2, weight=1)
        stats_frame.columnconfigure(3, weight=1)
        
        # Stat boxes
        def create_stat_box(parent, row, col, label, value_var):
            box = ttk.Frame(parent, relief=tk.GROOVE, borderwidth=1, style="Card.TFrame")
            box.grid(row=row, column=col, sticky="ew", padx=5, pady=5)
            ttk.Label(box, text=label, style="Muted.TLabel", padding=(8, 5)).pack()
            ttk.Label(box, textvariable=value_var, style="TLabel", font=("Segoe UI", 16, "bold"), padding=(8, 5)).pack()
            return value_var
        
        current_var = tk.StringVar(value="--")
        avg_var = tk.StringVar(value="--")
        min_var = tk.StringVar(value="--")
        max_var = tk.StringVar(value="--")
        uptime_var = tk.StringVar(value="--")
        queries_var = tk.StringVar(value="0")
        
        create_stat_box(stats_frame, 0, 0, "Current (ms)", current_var)
        create_stat_box(stats_frame, 0, 1, "Average (ms)", avg_var)
        create_stat_box(stats_frame, 0, 2, "Min (ms)", min_var)
        create_stat_box(stats_frame, 0, 3, "Max (ms)", max_var)
        create_stat_box(stats_frame, 1, 0, "Uptime %", uptime_var)
        create_stat_box(stats_frame, 1, 1, "Total Queries", queries_var)
        
        # --- Graph Canvas ---
        graph_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        graph_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        
        ttk.Label(graph_frame, text="Response Time Graph", style="TLabel", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 5))
        
        canvas = tk.Canvas(graph_frame, height=250, bg="#FFFFFF", highlightthickness=1, highlightbackground="#CCCCCC")
        canvas.pack(fill=tk.BOTH, expand=True)
        
        # --- Alert List ---
        alert_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        alert_frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(alert_frame, text="Alerts & Events", style="TLabel", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 5))
        
        alert_text = tk.Text(alert_frame, height=6, bg="#FFFFFF", fg="#1a1a1a", relief=tk.FLAT, padx=10, pady=8, font=("Segoe UI", 9))
        alert_text.pack(fill=tk.BOTH, expand=True)
        alert_scroll = ttk.Scrollbar(alert_frame, command=alert_text.yview)
        alert_text.configure(yscrollcommand=alert_scroll.set)
        alert_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Monitor instance
        monitor = None
        
        def draw_graph():
            """Draw the response time graph on canvas."""
            if not monitor or not canvas.winfo_exists():
                return
                
            canvas.delete("all")
            width = canvas.winfo_width()
            height = canvas.winfo_height()
            
            if width <= 1 or height <= 1:
                return
            
            # Get data
            history = monitor.get_history_data()
            if not history:
                canvas.create_text(width/2, height/2, text="No data yet...", fill="#999999", font=("Segoe UI", 12))
                return
            
            # Margins
            margin_left = 50
            margin_right = 20
            margin_top = 20
            margin_bottom = 30
            
            plot_width = width - margin_left - margin_right
            plot_height = height - margin_top - margin_bottom
            
            # Find max response time for scaling
            max_time = max((d['response_time'] for d in history), default=100)
            max_time = max(max_time, 10)  # Minimum scale
            
            # Draw zones (green/yellow/red)
            zone_green = min(50, max_time)
            zone_yellow = min(200, max_time)
            
            # Green zone
            y_green = margin_top + plot_height - (zone_green / max_time * plot_height)
            canvas.create_rectangle(margin_left, y_green, width - margin_right, height - margin_bottom, fill="#E8F5E9", outline="")
            
            # Yellow zone
            if zone_yellow > zone_green:
                y_yellow = margin_top + plot_height - (zone_yellow / max_time * plot_height)
                canvas.create_rectangle(margin_left, y_yellow, width - margin_right, y_green, fill="#FFF9C4", outline="")
            
            # Red zone
            if max_time > zone_yellow:
                canvas.create_rectangle(margin_left, margin_top, width - margin_right, y_yellow, fill="#FFEBEE", outline="")
            
            # Draw grid lines
            for i in range(5):
                y = margin_top + (plot_height / 4) * i
                canvas.create_line(margin_left, y, width - margin_right, y, fill="#E0E0E0", dash=(2, 2))
                value = max_time - (max_time / 4 * i)
                canvas.create_text(margin_left - 10, y, text=f"{value:.0f}", anchor="e", fill="#666666", font=("Segoe UI", 8))
            
            # Draw data line
            points = []
            for i, data in enumerate(history):
                x = margin_left + (i / max(len(history) - 1, 1)) * plot_width
                y = margin_top + plot_height - (data['response_time'] / max_time * plot_height)
                points.extend([x, y])
                
                # Draw point
                color = "#4CAF50" if data['status'] == 'success' else "#F44336"
                canvas.create_oval(x-3, y-3, x+3, y+3, fill=color, outline="")
            
            # Draw line connecting points
            if len(points) >= 4:
                canvas.create_line(points, fill="#2196F3", width=2, smooth=True)
            
            # Draw axes
            canvas.create_line(margin_left, margin_top, margin_left, height - margin_bottom, fill="#333333", width=2)
            canvas.create_line(margin_left, height - margin_bottom, width - margin_right, height - margin_bottom, fill="#333333", width=2)
            
            # Labels
            canvas.create_text(margin_left - 25, height/2, text="Response Time (ms)", angle=90, fill="#333333", font=("Segoe UI", 9))
            canvas.create_text(width/2, height - 10, text=f"Last {len(history)} Queries", fill="#333333", font=("Segoe UI", 9))
        
        def update_ui():
            """Update statistics and graph."""
            if not monitor or not monitor_win.winfo_exists():
                return
                
            stats = monitor.get_statistics()
            
            current_var.set(f"{stats['current_response_time']:.1f}")
            avg_var.set(f"{stats['avg_response_time']:.1f}")
            min_var.set(f"{stats['min_response_time']:.1f}")
            max_var.set(f"{stats['max_response_time']:.1f}")
            uptime_var.set(f"{stats['uptime_percent']:.1f}%")
            queries_var.set(str(stats['total_queries']))
            
            draw_graph()
        
        def add_alert(message):
            """Add alert to alert list."""
            if not alert_text.winfo_exists():
                return
            timestamp = datetime.now().strftime("%H:%M:%S")
            alert_text.insert(tk.END, f"[{timestamp}] {message}\n")
            alert_text.see(tk.END)
        
        def start_monitoring():
            nonlocal monitor
            
            domain = domain_var.get().strip()
            server = server_var.get().strip()
            record_type = type_var.get().strip()
            interval = interval_var.get()
            
            if not domain or not server:
                messagebox.showwarning("Input Required", "Please enter domain and server.")
                return
            
            # Resolve SYSTEM_DEFAULT if needed
            if server == "SYSTEM_DEFAULT":
                try:
                    sys_resolvers = dns.resolver.get_default_resolver().nameservers
                    if sys_resolvers:
                        server = sys_resolvers[0]
                    else:
                        server = "8.8.8.8"
                except Exception:
                    server = "8.8.8.8"
            
            # Create and start monitor
            try:
                monitor = DNSMonitor(domain, server, record_type, interval)
                monitor.on_data_update = lambda: monitor_win.after(0, update_ui)
                monitor.on_alert = lambda msg: monitor_win.after(0, lambda: add_alert(msg))
                monitor.start()
            except Exception as e:
                messagebox.showerror("Error", f"Failed to start monitor: {e}")
                return
            
            # Update UI
            start_btn.config(state=tk.DISABLED)
            stop_btn.config(state=tk.NORMAL)
            domain_entry.config(state=tk.DISABLED)
            server_entry.config(state=tk.DISABLED)
            type_combo.config(state=tk.DISABLED)
            interval_slider.config(state=tk.DISABLED)
            
            add_alert(f"Started monitoring {domain} ({record_type}) via {server}")
        
        def stop_monitoring():
            nonlocal monitor
            
            if monitor:
                monitor.stop()
                monitor = None
            
            start_btn.config(state=tk.NORMAL)
            stop_btn.config(state=tk.DISABLED)
            domain_entry.config(state=tk.NORMAL)
            server_entry.config(state=tk.NORMAL)
            type_combo.config(state=tk.NORMAL)
            interval_slider.config(state=tk.NORMAL)
            
            add_alert("Monitoring stopped")
        
        def reset_data():
            if monitor:
                monitor.reset_statistics()
                update_ui()
                add_alert("Statistics reset")
        
        # Connect buttons
        start_btn.config(command=start_monitoring)
        stop_btn.config(command=stop_monitoring)
        reset_btn.config(command=reset_data)
        
        # Cleanup on close
        def on_close():
            if monitor:
                monitor.stop()
            monitor_win.destroy()
        
        monitor_win.protocol("WM_DELETE_WINDOW", on_close)


    def show_diff_view(self) -> None:
        """Show only the differing answers between servers in a new window."""

        comparison_data = getattr(self, "last_comparison_data", None)
        if not isinstance(comparison_data, list) or len(comparison_data) < 2:
            messagebox.showinfo(
                "Differences",
                "Run a multi-server query first to compare answers.",
            )
            return

        successful_entries: list[dict[str, object]] = []
        for entry in comparison_data:
            if isinstance(entry.get("result"), dict):
                successful_entries.append(entry)

        if len(successful_entries) < 2:
            messagebox.showinfo(
                "Differences",
                "Need successful answers from at least two servers to show differences.",
            )
            return

        # Build per-server answer sets (TYPE, DATA)
        answer_sets: dict[str, set[tuple[str, str]]] = {}
        for entry in successful_entries:
            server = str(entry.get("server"))
            result = entry.get("result")
            if not isinstance(result, dict):
                continue

            raw_answers = result.get("answers") or []
            normalized: set[tuple[str, str]] = set()
            for ans in raw_answers:
                if not isinstance(ans, dict):
                    continue
                rtype = str(ans.get("type"))
                data = str(ans.get("data"))
                normalized.add((rtype, data))

            answer_sets[server] = normalized

        if not answer_sets:
            messagebox.showinfo("Differences", "No ANSWER records to compare.")
            return

        sets_iter = iter(answer_sets.values())
        common = next(sets_iter).copy()
        for s in sets_iter:
            common &= s

        per_server_only: dict[str, set[tuple[str, str]]] = {}
        for server, ans_set in answer_sets.items():
            only_here = ans_set - common
            if only_here:
                per_server_only[server] = only_here

        if not per_server_only:
            messagebox.showinfo(
                "Differences",
                "All servers returned identical answers (TYPE, DATA).",
            )
            return

        win = tk.Toplevel(self.master)
        win.title("DNS Answer Differences")
        win.configure(bg=APP_BG)
        win.geometry("700x400")

        frame = ttk.Frame(win, padding=14, style="TFrame")
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="Differences between servers", style="Header.TLabel").pack(anchor=tk.W)
        ttk.Label(
            frame,
            text="Only answers that are unique to a given server are shown.",
            style="SubHeader.TLabel",
        ).pack(anchor=tk.W, pady=(2, 8))

        text = tk.Text(
            frame,
            wrap=tk.WORD,
            bg=CARD_BG,
            fg=TEXT_PRIMARY,
            insertbackground=ACCENT,
            relief=tk.FLAT,
            padx=10,
            pady=8,
            font=("Consolas", 10),
        )
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar = ttk.Scrollbar(frame, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        lines: list[str] = []
        for server, answers in per_server_only.items():
            lines.append(f"=== {server} only ===")
            for rtype, data in sorted(answers):
                lines.append(f"- {rtype} {data}")
            lines.append("")

        text.insert("1.0", "\n".join(lines))
        text.configure(state=tk.DISABLED)

    # _update_dnssec_indicators logic removed.

    def save_result(self) -> None:
        """Save the current query result (both panes) to a text or PDF file."""

        left_text = self.output_text_left.get("1.0", tk.END).strip()
        right_text = self.output_text_right.get("1.0", tk.END).strip()
        summary = self.summary_text.get("1.0", tk.END).strip()

        if not left_text and not right_text:
            messagebox.showwarning("Nothing to Save", "There is no result to save yet.")
            return

        # Prepare text content (legacy format)
        parts = []
        domain = self.domain_var.get().strip()
        rtype = self.type_var.get().strip().upper() or "A"
        servers = self.server_var.get().strip() or "(none)"
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        parts.append("DNS Resolver Simulation - Saved Result")
        parts.append(f"Saved at: {timestamp}")
        parts.append("")
        parts.append(f"Domain: {domain} ({rtype}) via {servers}")
        parts.append("")
        parts.append("==== Left pane ====")
        parts.append(left_text or "(no data)")
        parts.append("")
        parts.append("==== Right pane ====")
        parts.append(right_text or "(no data)")
        
        full_text_content = "\n".join(parts)

        # Dialog
        file_types = [("Text files", "*.txt")]
        if generate_dns_report:
            file_types.insert(0, ("PDF Document", "*.pdf"))

        filename = filedialog.asksaveasfilename(
            parent=self.master,
            title="Save DNS Result",
            defaultextension=".pdf" if generate_dns_report else ".txt",
            filetypes=file_types,
        )
        if not filename:
            return

        try:
            if filename.lower().endswith(".pdf") and generate_dns_report:
                # Use PDF generator
                # Check for trace data
                trace_data = getattr(self, "last_trace_steps", None)
                
                # We need to construct a comparison text blob for the PDF
                # We can just use the full text content we prepared above
                generate_dns_report(
                    filename,
                    domain,
                    rtype,
                    [servers],
                    full_text_content,
                    trace_data
                )
            else:
                # Regular text save
                with open(filename, "w", encoding="utf-8") as f:
                    f.write(full_text_content)

            messagebox.showinfo("Saved", f"Result saved to:\n{filename}")
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Save Failed", f"Could not save result:\n{exc}")

    def clear_cache(self) -> None:
        """Clear all resolver caches used by the GUI."""

        for resolver in self.resolvers.values():
            resolver.cache.clear()

        messagebox.showinfo("Cache Cleared", "All DNS cache entries have been cleared.")

    def show_packet_inspector(self) -> None:
        """Show a window with the hex dump of the last query and response."""
        print(f"DEBUG: show_packet_inspector called. last_result is present? {bool(self.last_result)}")
        
        if not self.last_result:
            print("DEBUG: No last result found.")
            messagebox.showinfo("No Data", "No recent query to inspect.")
            return

        print(f"DEBUG: Last result keys: {self.last_result.keys()}")

        win = tk.Toplevel(self.master)
        win.title("Packet Inspector")
        win.configure(bg=APP_BG)
        win.geometry("800x600")

        frame = ttk.Frame(win, padding=14, style="TFrame")
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="DNS Packet Inspector", style="Header.TLabel").pack(anchor=tk.W)
        ttk.Label(
            frame, 
            text="Raw wire format (Hex + ASCII) of the last transaction.",
            style="SubHeader.TLabel"
        ).pack(anchor=tk.W, pady=(2, 10))

        # Notebook for Query vs Response
        notebook = ttk.Notebook(frame)
        notebook.pack(fill=tk.BOTH, expand=True)

        # Helper to create tab
        def add_tab(title: str, hex_data: str | None, raw_len: int) -> None:
            tab = ttk.Frame(notebook, style="TFrame")
            notebook.add(tab, text=f"{title} ({raw_len} bytes)")
            
            text_area = tk.Text(
                tab, 
                wrap=tk.NONE, 
                bg=CARD_BG, 
                fg=TEXT_PRIMARY, 
                font=("Consolas", 10),
                padx=10, 
                pady=10
            )
            text_area.pack(fill=tk.BOTH, expand=True)
            scrollbar_y = ttk.Scrollbar(tab, command=text_area.yview)
            scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
            text_area.configure(yscrollcommand=scrollbar_y.set)

            if hex_data:
                # Convert hex string back to bytes for formatting if we stored it as hex
                try:
                    data_bytes = bytes.fromhex(hex_data)
                    dump = self._hex_dump(data_bytes)
                    text_area.insert("1.0", dump)
                except Exception as e:
                    text_area.insert("1.0", f"Error decoding data: {e}")
            else:
                text_area.insert("1.0", "No wire data captured (was it a cached hit?).")
            
            text_area.configure(state=tk.DISABLED)

        # Wire Query
        wire_query_hex = self.last_result.get("wire_query")
        # Wire Response
        wire_response_hex = self.last_result.get("wire_response")

        q_len = len(bytes.fromhex(wire_query_hex)) if wire_query_hex else 0
        r_len = len(bytes.fromhex(wire_response_hex)) if wire_response_hex else 0

        add_tab("Sent Query", wire_query_hex, q_len)
        add_tab("Received Response", wire_response_hex, r_len)

    def _hex_dump(self, data: bytes) -> str:
        """Return a standard hex dump string for the given bytes."""
        columns = 16
        lines = []
        for i in range(0, len(data), columns):
            chunk = data[i : i + columns]
            
            # Hex part
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            # Padding if short chunk
            padding = "   " * (columns - len(chunk))
            
            # ASCII part
            ascii_part = "".join(
                (chr(b) if 32 <= b < 127 else ".") for b in chunk
            )
            
            lines.append(f"{i:04x}   {hex_part}{padding}   {ascii_part}")
        return "\n".join(lines)


class WelcomeWindow:
    def __init__(self, master: tk.Tk) -> None:
        self.master = master
        self.master.title("Welcome - DNS Resolver Simulation")
        self.master.geometry("500x300")
        self._configure_style()

        frame = ttk.Frame(self.master, padding=30, style="TFrame")
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="Welcome to DNS Resolver Simulation", style="Header.TLabel").pack(pady=(0, 20))
        
        ttk.Label(
            frame,
            text="Select a mode to launch in a new window:",
            style="SubHeader.TLabel"
        ).pack(pady=(0, 20))

        btn_dns = ttk.Button(
            frame, 
            text="DNS Lookup", 
            command=lambda: self.launch_mode("forward")
        )
        btn_dns.pack(fill=tk.X, pady=10)

        btn_reverse = ttk.Button(
            frame, 
            text="Reverse DNS Lookup", 
            command=lambda: self.launch_mode("reverse")
        )
        btn_reverse.pack(fill=tk.X, pady=10)

    def _configure_style(self) -> None:
        style = ttk.Style(self.master)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        
        # Borrow styling from main app mainly for consistency if needed, 
        # but simplifed here since we don't have all the constants easily accessible 
        # unless we move them or import them. 
        # Fortunately they are global in this file.
        style.configure("TFrame", background=APP_BG)
        style.configure("TLabel", background=APP_BG, foreground=TEXT_PRIMARY)
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"), background=APP_BG, foreground=TEXT_PRIMARY)
        style.configure("SubHeader.TLabel", font=("Segoe UI", 11), background=APP_BG, foreground=TEXT_MUTED)
        style.configure(
            "TButton",
            font=("Segoe UI", 10, "bold"),
            padding=10
        )
        self.master.configure(bg=APP_BG)

    def show_live_monitor(self) -> None:
        """Open real-time DNS monitoring dashboard."""
        monitor_win = tk.Toplevel(self.master)
        monitor_win.title("📊 Real-time DNS Monitor")
        monitor_win.geometry("900x700")
        monitor_win.configure(bg=APP_BG)
        
        main_frame = ttk.Frame(monitor_win, padding=15, style="TFrame")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(main_frame, text="Real-time DNS Performance Monitor", style="Header.TLabel", font=("Segoe UI", 14, "bold")).pack(anchor=tk.W, pady=(0, 10))
        
        # Control Panel
        control_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        control_frame.pack(fill=tk.X, pady=(0, 10))
        control_frame.columnconfigure(1, weight=1)
        control_frame.columnconfigure(3, weight=1)
        
        ttk.Label(control_frame, text="Domain:", style="TLabel").grid(row=0, column=0, sticky="w", padx=(0, 5))
        domain_var = tk.StringVar(value=self.domain_var.get() or "google.com")
        domain_entry = ttk.Entry(control_frame, textvariable=domain_var, width=25)
        domain_entry.grid(row=0, column=1, sticky="ew", padx=(0, 15))
        
        ttk.Label(control_frame, text="Server:", style="TLabel").grid(row=0, column=2, sticky="w", padx=(0, 5))
        server_var = tk.StringVar(value=self.server_var.get() or "8.8.8.8")
        server_entry = ttk.Entry(control_frame, textvariable=server_var, width=15)
        server_entry.grid(row=0, column=3, sticky="ew", padx=(0, 15))
        
        ttk.Label(control_frame, text="Type:", style="TLabel").grid(row=0, column=4, sticky="w", padx=(0, 5))
        type_var = tk.StringVar(value=self.type_var.get() or "A")
        type_combo = ttk.Combobox(control_frame, textvariable=type_var, values=("A", "AAAA", "MX", "TXT", "NS"), width=6, state="readonly")
        type_combo.grid(row=0, column=5, sticky="w")
        
        ttk.Label(control_frame, text="Interval (sec):", style="TLabel").grid(row=1, column=0, sticky="w", padx=(0, 5), pady=(10, 0))
        interval_var = tk.DoubleVar(value=5.0)
        interval_slider = ttk.Scale(control_frame, from_=1, to=60, variable=interval_var, orient=tk.HORIZONTAL)
        interval_slider.grid(row=1, column=1, sticky="ew", pady=(10, 0))
        interval_label = ttk.Label(control_frame, text="5.0s", style="Muted.TLabel")
        interval_label.grid(row=1, column=2, sticky="w", padx=(10, 0), pady=(10, 0))
        
        def update_interval_label(*args):
            interval_label.config(text=f"{interval_var.get():.1f}s")
        interval_var.trace_add("write", update_interval_label)
        
        btn_frame = ttk.Frame(control_frame, style="Card.TFrame")
        btn_frame.grid(row=1, column=3, columnspan=3, sticky="e", pady=(10, 0))
        
        start_btn = ttk.Button(btn_frame, text="▶ Start Monitoring", width=18)
        start_btn.pack(side=tk.LEFT, padx=2)
        stop_btn = ttk.Button(btn_frame, text="⏹ Stop", width=12, state=tk.DISABLED)
        stop_btn.pack(side=tk.LEFT, padx=2)
        reset_btn = ttk.Button(btn_frame, text="🔄 Reset", width=12)
        reset_btn.pack(side=tk.LEFT, padx=2)
        
        # Statistics Panel
        stats_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        stats_frame.pack(fill=tk.X, pady=(0, 10))
        for i in range(4):
            stats_frame.columnconfigure(i, weight=1)
        
        def create_stat_box(parent, row, col, label, value_var):
            box = ttk.Frame(parent, relief=tk.GROOVE, borderwidth=1, style="Card.TFrame")
            box.grid(row=row, column=col, sticky="ew", padx=5, pady=5)
            ttk.Label(box, text=label, style="Muted.TLabel", padding=(8, 5)).pack()
            ttk.Label(box, textvariable=value_var, style="TLabel", font=("Segoe UI", 16, "bold"), padding=(8, 5)).pack()
        
        current_var, avg_var, min_var, max_var = tk.StringVar(value="--"), tk.StringVar(value="--"), tk.StringVar(value="--"), tk.StringVar(value="--")
        uptime_var, queries_var = tk.StringVar(value="--"), tk.StringVar(value="0")
        
        create_stat_box(stats_frame, 0, 0, "Current (ms)", current_var)
        create_stat_box(stats_frame, 0, 1, "Average (ms)", avg_var)
        create_stat_box(stats_frame, 0, 2, "Min (ms)", min_var)
        create_stat_box(stats_frame, 0, 3, "Max (ms)", max_var)
        create_stat_box(stats_frame, 1, 0, "Uptime %", uptime_var)
        create_stat_box(stats_frame, 1, 1, "Total Queries", queries_var)
        
        # Graph Canvas
        graph_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        graph_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        ttk.Label(graph_frame, text="Response Time Graph", style="TLabel", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 5))
        canvas = tk.Canvas(graph_frame, height=250, bg="#FFFFFF", highlightthickness=1, highlightbackground="#CCCCCC")
        canvas.pack(fill=tk.BOTH, expand=True)
        
        # Alert List
        alert_frame = ttk.Frame(main_frame, padding=10, style="Card.TFrame")
        alert_frame.pack(fill=tk.BOTH, expand=True)
        ttk.Label(alert_frame, text="Alerts & Events", style="TLabel", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W, pady=(0, 5))
        alert_text = tk.Text(alert_frame, height=6, bg="#FFFFFF", fg="#1a1a1a", relief=tk.FLAT, padx=10, pady=8, font=("Segoe UI", 9))
        alert_text.pack(fill=tk.BOTH, expand=True)
        
        monitor = None
        
        def draw_graph():
            if not monitor:
                return
            canvas.delete("all")
            w, h = canvas.winfo_width(), canvas.winfo_height()
            if w <= 1 or h <= 1:
                return
            history = monitor.get_history_data()
            if not history:
                canvas.create_text(w/2, h/2, text="No data yet...", fill="#999", font=("Segoe UI", 12))
                return
            ml, mr, mt, mb = 50, 20, 20, 30
            pw, ph = w - ml - mr, h - mt - mb
            max_t = max((d['response_time'] for d in history), default=100)
            max_t = max(max_t, 10)
            for i in range(5):
                y = mt + (ph / 4) * i
                canvas.create_line(ml, y, w - mr, y, fill="#E0E0E0", dash=(2, 2))
                canvas.create_text(ml - 10, y, text=f"{max_t - (max_t/4*i):.0f}", anchor="e", fill="#666", font=("Segoe UI", 8))
            points = []
            for i, d in enumerate(history):
                x = ml + (i / max(len(history) - 1, 1)) * pw
                y = mt + ph - (d['response_time'] / max_t * ph)
                points.extend([x, y])
                c = "#4CAF50" if d['status'] == 'success' else "#F44336"
                canvas.create_oval(x-3, y-3, x+3, y+3, fill=c, outline="")
            if len(points) >= 4:
                canvas.create_line(points, fill="#2196F3", width=2, smooth=True)
            canvas.create_line(ml, mt, ml, h - mb, fill="#333", width=2)
            canvas.create_line(ml, h - mb, w - mr, h - mb, fill="#333", width=2)
        
        def update_ui():
            if not monitor:
                return
            s = monitor.get_statistics()
            current_var.set(f"{s['current_response_time']:.1f}")
            avg_var.set(f"{s['avg_response_time']:.1f}")
            min_var.set(f"{s['min_response_time']:.1f}")
            max_var.set(f"{s['max_response_time']:.1f}")
            uptime_var.set(f"{s['uptime_percent']:.1f}%")
            queries_var.set(str(s['total_queries']))
            draw_graph()
        
        def add_alert(msg):
            alert_text.insert(tk.END, f"[{datetime.now().strftime('%H:%M:%S')}] {msg}\n")
            alert_text.see(tk.END)
        
        def start_monitoring():
            nonlocal monitor
            d, srv, rt, iv = domain_var.get().strip(), server_var.get().strip(), type_var.get().strip(), interval_var.get()
            if not d or not srv:
                messagebox.showwarning("Input Required", "Please enter domain and server.")
                return
            monitor = DNSMonitor(d, srv, rt, iv)
            monitor.on_data_update = lambda: monitor_win.after(0, update_ui)
            monitor.on_alert = lambda msg: monitor_win.after(0, lambda: add_alert(msg))
            monitor.start()
            start_btn.config(state=tk.DISABLED)
            stop_btn.config(state=tk.NORMAL)
            domain_entry.config(state=tk.DISABLED)
            server_entry.config(state=tk.DISABLED)
            type_combo.config(state=tk.DISABLED)
            interval_slider.config(state=tk.DISABLED)
            add_alert(f"Started monitoring {d} ({rt}) via {srv}")
        
        def stop_monitoring():
            nonlocal monitor
            if monitor:
                monitor.stop()
                monitor = None
            start_btn.config(state=tk.NORMAL)
            stop_btn.config(state=tk.DISABLED)
            domain_entry.config(state=tk.NORMAL)
            server_entry.config(state=tk.NORMAL)
            type_combo.config(state=tk.NORMAL)
            interval_slider.config(state=tk.NORMAL)
            add_alert("Monitoring stopped")
        
        def reset_data():
            if monitor:
                monitor.reset_statistics()
                update_ui()
                add_alert("Statistics reset")
        
        start_btn.config(command=start_monitoring)
        stop_btn.config(command=stop_monitoring)
        reset_btn.config(command=reset_data)
        
        def on_close():
            if monitor:
                monitor.stop()
            monitor_win.destroy()
        
        monitor_win.protocol("WM_DELETE_WINDOW", on_close)

    def launch_mode(self, mode: str) -> None:
        new_window = tk.Toplevel(self.master)
        DNSResolverGUI(new_window, mode=mode)


def main() -> None:
    root = tk.Tk()
    # Apply initial theme globals so WelcomeWindow picks them up
    # (The default is dark mode as per top of file)
    _ = WelcomeWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
