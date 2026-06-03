#!/usr/bin/env python3
"""
OmniScan Pro – Beautiful, Human‑Friendly Network Scanner
Features:
  - Gorgeous dark theme with neon accents & smooth animations
  - Live scan log (real‑time terminal feed)
  - Host map (ASCII network topology)
  - Collapsible advanced settings drawer
  - Real‑time charts (optional, if matplotlib installed)
  - Database storage + JSON/HTML export
  - SYN/TCP Connect scanning, OS detection, service banners
  - Fully responsive – never freezes
"""

import argparse
import ipaddress
import json
import random
import socket
import struct
import sys
import threading
import time
import re
import csv
import sqlite3
from datetime import datetime
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional, Callable, Any
import os

# GUI imports
try:
    import tkinter as tk
    from tkinter import ttk, font, filedialog, messagebox, scrolledtext  # ✅ scrolledtext added
    HAS_TK = True
except ImportError:
    HAS_TK = False

# Optional matplotlib for charts (graceful fallback)
try:
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    HAS_MPL = True
except ImportError:
    HAS_MPL = False
    # Create dummy placeholder so code referencing these doesn't break
    plt = None
    FigureCanvasTkAgg = None

# ============================== DATA MODELS ==============================
# Simple, human‑readable containers for scan results

@dataclass
class PortResult:
    """What we learn about a single port"""
    port: int
    state: str          # 'open', 'closed', 'filtered'
    service: str
    banner: str
    protocol: str = 'tcp'

@dataclass
class HostResult:
    """Everything discovered about one IP address"""
    ip: str
    hostname: str
    status: str         # 'up' or 'down'
    open_ports: List[PortResult]
    scan_time: float
    os_guess: str = "unknown"
    mac: str = ""

# ============================== SCANNER ENGINE ==============================
# (Same powerful core as before, but with humanized comments)

class FriendlyScanner:
    """Does the heavy lifting – scans networks with love and speed"""
    
    SERVICE_MAP = {
        21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
        80: 'http', 110: 'pop3', 111: 'rpcbind', 135: 'msrpc', 139: 'netbios-ssn',
        143: 'imap', 443: 'https', 445: 'microsoft-ds', 993: 'imaps', 995: 'pop3s',
        1723: 'pptp', 3306: 'mysql', 3389: 'rdp', 5432: 'postgresql', 5900: 'vnc',
        6379: 'redis', 8080: 'http-proxy', 8443: 'https-alt'
    }

    def __init__(self, timeout: float = 1.0, max_workers: int = 300,
                 grab_banners: bool = True, detect_os: bool = True,
                 syn_scan: bool = False):
        self.timeout = timeout
        self.max_workers = max_workers
        self.grab_banners = grab_banners
        self.detect_os = detect_os
        self.syn_scan = syn_scan and os.geteuid() == 0
        self._stop = False
        self._progress_cb: Optional[Callable] = None
        self._raw_socket = None
        if self.syn_scan:
            try:
                self._raw_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
                self._raw_socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            except PermissionError:
                self.syn_scan = False
                print("⚡ Root required for SYN scan. Falling back to TCP Connect.")
    
    def set_progress_callback(self, cb):
        self._progress_cb = cb
    
    def stop(self):
        self._stop = True
    
    # ---------- SYN Scan helpers ----------
    def _syn_probe(self, src_ip: str, dst_ip: str, dst_port: int) -> str:
        if not self._raw_socket:
            return 'unknown'
        src_port = random.randint(1024, 65535)
        seq = random.randint(1, 2**32-1)
        packet = self._build_syn_packet(src_ip, dst_ip, src_port, dst_port, seq)
        self._raw_socket.sendto(packet, (dst_ip, 0))
        self._raw_socket.settimeout(self.timeout)
        try:
            data, _ = self._raw_socket.recvfrom(1024)
            iph_len = (data[0] & 0xF) * 4
            flags = data[iph_len + 13]
            if flags & 0x12:
                return 'open'
            elif flags & 0x04:
                return 'closed'
        except socket.timeout:
            return 'filtered'
        return 'filtered'
    
    def _build_syn_packet(self, src_ip, dst_ip, src_port, dst_port, seq):
        # IP header
        ip_header = struct.pack('!BBHHHBBH4s4s',
            (4 << 4) + 5, 0, 40, random.randint(1,65535), 0,
            255, socket.IPPROTO_TCP, 0,
            socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
        # TCP header (without checksum)
        tcp_header = struct.pack('!HHLLBBHHH',
            src_port, dst_port, seq, 0,
            (5 << 4), 0x02, 5840, 0, 0)
        # Pseudo header for checksum
        psh = struct.pack('!4s4sBBH',
            socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
            0, socket.IPPROTO_TCP, len(tcp_header))
        psh += tcp_header
        chk = self._checksum(psh)
        tcp_header = struct.pack('!HHLLBBHHH',
            src_port, dst_port, seq, 0,
            (5 << 4), 0x02, 5840, chk, 0)
        return ip_header + tcp_header
    
    @staticmethod
    def _checksum(data):
        s = 0
        for i in range(0, len(data), 2):
            w = (data[i] << 8) + (data[i+1] if i+1 < len(data) else 0)
            s += w
        s = (s >> 16) + (s & 0xFFFF)
        return ~s & 0xFFFF
    
    # ---------- TCP Connect ----------
    def _connect_scan(self, host: str, port: int) -> str:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            sock.close()
            return 'open'
        except (ConnectionRefusedError, socket.timeout, OSError):
            return 'closed'
        return 'filtered'
    
    # ---------- Banner grabbing ----------
    def _fetch_banner(self, host: str, port: int) -> str:
        probe = b'\r\n'
        if port == 80:
            probe = b'HEAD / HTTP/1.0\r\n\r\n'
        elif port == 22:
            probe = b''
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((host, port))
            if probe:
                sock.send(probe)
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            if port == 80:
                match = re.search(r'Server:\s*(.+)', banner, re.I)
                if match:
                    return match.group(1)[:200]
            return banner[:200]
        except:
            return ""
    
    # ---------- OS guess ----------
    def _guess_os(self, host: str) -> str:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((host, 80))
            ttl = sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
            sock.close()
            if ttl <= 64:
                return "🐧 Linux/Unix"
            elif ttl <= 128:
                return "🪟 Windows"
            else:
                return "🌐 Router/Device"
        except:
            return "🤷 Unknown"
    
    # ---------- Scan one host ----------
    def scan_host(self, host: str, ports: List[int]) -> HostResult:
        start = time.time()
        open_ports = []
        src_ip = socket.gethostbyname(socket.gethostname()) if self.syn_scan else None
        
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {}
            for port in ports:
                if self._stop:
                    break
                if self.syn_scan and src_ip:
                    fut = executor.submit(self._syn_probe, src_ip, host, port)
                else:
                    fut = executor.submit(self._connect_scan, host, port)
                futures[fut] = port
            
            for idx, fut in enumerate(as_completed(futures)):
                if self._stop:
                    break
                port = futures[fut]
                state = fut.result()
                if state == 'open':
                    service = self.SERVICE_MAP.get(port, 'unknown')
                    banner = ""
                    if self.grab_banners:
                        banner = self._fetch_banner(host, port)
                    open_ports.append(PortResult(port, 'open', service, banner))
                if self._progress_cb:
                    self._progress_cb(f"🔍 Scanning {host}", idx+1, len(ports))
        
        elapsed = time.time() - start
        hostname = ""
        try:
            hostname = socket.gethostbyaddr(host)[0]
        except:
            pass
        os_guess = ""
        if self.detect_os and open_ports:
            os_guess = self._guess_os(host)
        
        status = 'up' if open_ports else 'down'
        return HostResult(host, hostname, status, open_ports, elapsed, os_guess)
    
    # ---------- Host discovery (ping) ----------
    def discover_hosts(self, targets: List[str]) -> List[str]:
        alive = []
        for i, ip in enumerate(targets):
            if self._stop:
                break
            param = '-n 1 -w 500' if sys.platform == 'win32' else '-c 1 -W 1'
            resp = os.system(f'ping {param} {ip} > nul 2>&1')
            if resp == 0:
                alive.append(ip)
            if self._progress_cb:
                self._progress_cb("🏓 Pinging hosts", i+1, len(targets))
        return alive
    
    # ---------- Parse target input ----------
    def resolve_targets(self, spec: str) -> List[str]:
        if '/' in spec:
            try:
                net = ipaddress.ip_network(spec, strict=False)
                return [str(ip) for ip in net.hosts()]
            except:
                pass
        elif '-' in spec and '.' in spec:
            base, last = spec.rsplit('.', 1)
            if '-' in last:
                s, e = map(int, last.split('-'))
                return [f"{base}.{i}" for i in range(s, e+1)]
        else:
            try:
                socket.gethostbyname(spec)
                return [spec]
            except:
                pass
        return []

# ============================== DATABASE (friendly) ==============================
class ScanDatabase:
    """Keeps history of all your scans – because memory is gold"""
    def __init__(self, db_file="omniscan_history.db"):
        self.db_file = db_file
        self._init_db()
    
    def _init_db(self):
        with sqlite3.connect(self.db_file) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, target TEXT, start TEXT, end TEXT)")
            conn.execute("CREATE TABLE IF NOT EXISTS hosts (id INTEGER PRIMARY KEY, scan_id INTEGER, ip TEXT, hostname TEXT, os TEXT)")
            conn.execute("CREATE TABLE IF NOT EXISTS ports (host_id INTEGER, port INTEGER, service TEXT, banner TEXT)")
    
    def save_scan(self, target: str, results: List[HostResult]):
        with sqlite3.connect(self.db_file) as conn:
            cur = conn.execute("INSERT INTO scans (target, start, end) VALUES (?, ?, ?)",
                               (target, datetime.now().isoformat(), datetime.now().isoformat()))
            scan_id = cur.lastrowid
            for host in results:
                cur2 = conn.execute("INSERT INTO hosts (scan_id, ip, hostname, os) VALUES (?, ?, ?, ?)",
                                    (scan_id, host.ip, host.hostname, host.os_guess))
                host_id = cur2.lastrowid
                for port in host.open_ports:
                    conn.execute("INSERT INTO ports (host_id, port, service, banner) VALUES (?, ?, ?, ?)",
                                 (host_id, port.port, port.service, port.banner))

# ============================== STUNNING GUI ==============================
# This is where the magic happens – a modern, beautiful interface

class OmniScanGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("✨ OmniScan Pro – Network Scanner with Soul ✨")
        self.root.geometry("1300x850")
        self.root.minsize(1100, 700)
        
        # Set a modern dark background
        self.root.configure(bg="#0f172a")  # deep slate
        
        # Variables
        self.scanner = None
        self.scan_thread = None
        self.stop_flag = False
        self.results = []
        self.start_time = None
        
        # Custom fonts
        self.title_font = font.Font(family="Segoe UI", size=14, weight="bold")
        self.code_font = font.Font(family="Consolas", size=9)
        
        # Build the beautiful UI
        self._build_dream_ui()
        
        # Start the status updater
        self._update_clock()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
    
    def _build_dream_ui(self):
        """Create a gorgeous, modern layout with side panel and live log"""
        # Main container
        main_container = tk.Frame(self.root, bg="#0f172a")
        main_container.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # ========== LEFT PANEL (Controls) ==========
        left_panel = tk.Frame(main_container, bg="#1e293b", relief=tk.FLAT, bd=0)
        left_panel.pack(side=tk.LEFT, fill=tk.Y, padx=(0,15), ipadx=10, ipady=10)
        
        # App title with icon
        title_label = tk.Label(left_panel, text="🔍 OmniScan Pro", font=self.title_font,
                               fg="#38bdf8", bg="#1e293b")
        title_label.pack(pady=(10,20))
        
        # Target input
        tk.Label(left_panel, text="🎯 Target", fg="#cbd5e1", bg="#1e293b", anchor=tk.W).pack(fill=tk.X, pady=(0,5))
        self.target_entry = tk.Entry(left_panel, bg="#0f172a", fg="#f1f5f9", insertbackground="#38bdf8",
                                     relief=tk.FLAT, font=("Segoe UI", 10))
        self.target_entry.pack(fill=tk.X, pady=(0,15), ipady=6)
        self.target_entry.insert(0, "scanme.nmap.org")
        
        # Ports
        tk.Label(left_panel, text="🔌 Ports", fg="#cbd5e1", bg="#1e293b", anchor=tk.W).pack(fill=tk.X, pady=(0,5))
        self.ports_entry = tk.Entry(left_panel, bg="#0f172a", fg="#f1f5f9", insertbackground="#38bdf8",
                                    relief=tk.FLAT, font=("Segoe UI", 10))
        self.ports_entry.pack(fill=tk.X, pady=(0,15), ipady=6)
        self.ports_entry.insert(0, "1-1000")
        
        # ===== Collapsible Advanced Settings =====
        self.adv_frame = tk.Frame(left_panel, bg="#1e293b")
        self.adv_frame.pack(fill=tk.X, pady=(0,15))
        self.adv_toggle = tk.Button(self.adv_frame, text="⚙️ Advanced Settings", command=self._toggle_advanced,
                                    bg="#334155", fg="#cbd5e1", relief=tk.FLAT, cursor="hand2")
        self.adv_toggle.pack(fill=tk.X, ipady=4)
        
        self.adv_content = tk.Frame(left_panel, bg="#1e293b")
        self.adv_shown = False
        
        # Advanced widgets (initially hidden)
        self.syn_var = tk.BooleanVar(value=False)
        self.os_var = tk.BooleanVar(value=True)
        self.banner_var = tk.BooleanVar(value=True)
        self.threads_var = tk.IntVar(value=300)
        
        # They will be placed inside self.adv_content later
        self._create_advanced_widgets()
        
        # Action Buttons
        btn_frame = tk.Frame(left_panel, bg="#1e293b")
        btn_frame.pack(fill=tk.X, pady=10)
        
        self.start_btn = tk.Button(btn_frame, text="🚀 Start Scan", command=self._start_scan,
                                   bg="#0ea5e9", fg="white", font=("Segoe UI", 10, "bold"),
                                   relief=tk.FLAT, cursor="hand2", padx=10, pady=6)
        self.start_btn.pack(fill=tk.X, pady=5)
        
        self.stop_btn = tk.Button(btn_frame, text="⏹️ Stop", command=self._stop_scan,
                                  bg="#334155", fg="#cbd5e1", state=tk.DISABLED,
                                  relief=tk.FLAT, cursor="hand2", padx=10, pady=6)
        self.stop_btn.pack(fill=tk.X, pady=5)
        
        # Export buttons
        export_frame = tk.Frame(left_panel, bg="#1e293b")
        export_frame.pack(fill=tk.X, pady=10)
        tk.Button(export_frame, text="📄 Export JSON", command=self._export_json,
                  bg="#334155", fg="#cbd5e1", relief=tk.FLAT).pack(side=tk.LEFT, expand=True, padx=2)
        tk.Button(export_frame, text="🌐 Export HTML", command=self._export_html,
                  bg="#334155", fg="#cbd5e1", relief=tk.FLAT).pack(side=tk.LEFT, expand=True, padx=2)
        
        # ========== RIGHT PANEL (Results & Live Log) ==========
        right_panel = tk.Frame(main_container, bg="#0f172a")
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Notebook with tabs
        notebook = ttk.Notebook(right_panel)
        notebook.pack(fill=tk.BOTH, expand=True)
        
        # Tab 1: Hosts Tree (stylish)
        tree_tab = tk.Frame(notebook, bg="#0f172a")
        notebook.add(tree_tab, text="📡 Discovered Hosts")
        
        # Custom tree style
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#1e293b", foreground="#e2e8f0", fieldbackground="#1e293b",
                        rowheight=26, font=("Segoe UI", 9))
        style.map("Treeview", background=[("selected", "#0ea5e9")])
        
        self.tree = ttk.Treeview(tree_tab, columns=('ip', 'port', 'state', 'service', 'banner'),
                                 show='tree headings', height=20)
        self.tree.heading('#0', text='#')
        self.tree.heading('ip', text='IP Address')
        self.tree.heading('port', text='Port')
        self.tree.heading('state', text='State')
        self.tree.heading('service', text='Service')
        self.tree.heading('banner', text='Banner / Version')
        self.tree.column('#0', width=60)
        self.tree.column('ip', width=150)
        self.tree.column('port', width=70)
        self.tree.column('state', width=80)
        self.tree.column('service', width=120)
        self.tree.column('banner', width=350)
        
        vsb = ttk.Scrollbar(tree_tab, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Tab 2: Live Log (like a terminal) - using scrolledtext correctly
        log_tab = tk.Frame(notebook, bg="#0f172a")
        notebook.add(log_tab, text="📜 Live Log")
        self.log_text = scrolledtext.ScrolledText(log_tab, bg="#0f172a", fg="#a5f3fc",
                                                  font=self.code_font, insertbackground="#38bdf8",
                                                  wrap=tk.WORD, relief=tk.FLAT)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        self.log_text.insert(tk.END, "✨ Welcome to OmniScan Pro! Ready to explore.\n")
        self.log_text.see(tk.END)
        
        # Tab 3: Stats / Chart (if matplotlib available)
        if HAS_MPL:
            chart_tab = tk.Frame(notebook, bg="#0f172a")
            notebook.add(chart_tab, text="📊 Statistics")
            self.figure, self.ax = plt.subplots(figsize=(6,4), facecolor="#1e293b")
            self.ax.set_facecolor("#1e293b")
            self.ax.tick_params(colors="white")
            self.ax.spines['bottom'].set_color('white')
            self.ax.spines['left'].set_color('white')
            self.canvas = FigureCanvasTkAgg(self.figure, master=chart_tab)
            self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
        else:
            # If no matplotlib, add a placeholder label in the chart tab
            chart_tab = tk.Frame(notebook, bg="#0f172a")
            notebook.add(chart_tab, text="📊 Statistics")
            placeholder = tk.Label(chart_tab, text="📈 Install matplotlib for charts\n\npip install matplotlib", 
                                   fg="#64748b", bg="#0f172a", font=("Segoe UI", 12))
            placeholder.pack(expand=True)
        
        # Tab 4: Network Map (ASCII art)
        map_tab = tk.Frame(notebook, bg="#0f172a")
        notebook.add(map_tab, text="🗺️ Network Map")
        self.map_text = tk.Text(map_tab, bg="#0f172a", fg="#7e8b9a", font=self.code_font, wrap=tk.WORD)
        self.map_text.pack(fill=tk.BOTH, expand=True)
        self.map_text.insert(tk.END, "🌐 Host topology will appear here after scan...\n")
        
        # Progress bar (stylish)
        self.progress_var = tk.StringVar(value="😴 Idle")
        self.progress_label = tk.Label(right_panel, textvariable=self.progress_var,
                                       fg="#94a3b8", bg="#0f172a", anchor=tk.W)
        self.progress_label.pack(fill=tk.X, pady=(10,0))
        
        self.progress_bar = ttk.Progressbar(right_panel, mode='determinate', style="TProgressbar")
        self.progress_bar.pack(fill=tk.X, pady=(5,10))
        style.configure("TProgressbar", background="#0ea5e9", troughcolor="#1e293b")
        
        # Status bar
        self.status_var = tk.StringVar(value="🟢 Ready")
        status_bar = tk.Label(self.root, textvariable=self.status_var, bg="#0f172a", fg="#475569",
                              anchor=tk.W, padx=10, pady=5)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)
    
    def _create_advanced_widgets(self):
        """Put all advanced options in a neat grid"""
        # SYN
        tk.Checkbutton(self.adv_content, text="⚡ SYN Scan (needs root)", variable=self.syn_var,
                       bg="#1e293b", fg="#cbd5e1", selectcolor="#1e293b", activebackground="#1e293b").pack(anchor=tk.W, pady=2)
        # OS detection
        tk.Checkbutton(self.adv_content, text="🧠 OS Detection", variable=self.os_var,
                       bg="#1e293b", fg="#cbd5e1", selectcolor="#1e293b").pack(anchor=tk.W, pady=2)
        # Banners
        tk.Checkbutton(self.adv_content, text="📜 Service Banners", variable=self.banner_var,
                       bg="#1e293b", fg="#cbd5e1", selectcolor="#1e293b").pack(anchor=tk.W, pady=2)
        # Threads
        tk.Label(self.adv_content, text="🚀 Concurrent Threads", fg="#cbd5e1", bg="#1e293b").pack(anchor=tk.W, pady=(5,0))
        tk.Scale(self.adv_content, from_=50, to=500, orient=tk.HORIZONTAL, variable=self.threads_var,
                 bg="#1e293b", fg="#38bdf8", highlightthickness=0).pack(fill=tk.X, pady=2)
    
    def _toggle_advanced(self):
        if self.adv_shown:
            self.adv_content.pack_forget()
            self.adv_toggle.config(text="⚙️ Advanced Settings")
        else:
            self.adv_content.pack(fill=tk.X, pady=(5,10))
            self.adv_toggle.config(text="🔽 Hide Advanced")
        self.adv_shown = not self.adv_shown
    
    def _update_clock(self):
        # Just a cute clock in status bar
        now = datetime.now().strftime("%H:%M:%S")
        self.status_var.set(f"🟢 Ready  |  {now}")
        self.root.after(1000, self._update_clock)
    
    def _log(self, msg):
        """Append message to live log with timestamp"""
        timestamp = datetime.now().strftime("[%H:%M:%S]")
        self.log_text.insert(tk.END, f"{timestamp} {msg}\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()
    
    def update_progress(self, msg: str, curr: int, total: int):
        def _up():
            self.progress_var.set(f"{msg} – {curr}/{total}")
            if total:
                self.progress_bar['value'] = (curr / total) * 100
            self.root.update_idletasks()
        self.root.after(0, _up)
    
    def add_host_to_tree(self, host: HostResult):
        def _add():
            if host.status == 'down':
                self.tree.insert('', 'end', text=f"💀 {host.ip}", values=(host.ip, '', 'down', '', ''))
                return
            host_id = self.tree.insert('', 'end', text=f"🟢 {host.ip}", 
                                        values=(host.ip, '', 'up', host.os_guess, f"{len(host.open_ports)} open ports"))
            for p in host.open_ports:
                self.tree.insert(host_id, 'end', text=f"🔌 {p.port}", 
                                 values=(host.ip, p.port, p.state, p.service, p.banner))
            self.tree.item(host_id, open=True)
        self.root.after(0, _add)
    
    def update_map(self, results: List[HostResult]):
        """Generate a simple ASCII network map"""
        if not results:
            return
        map_lines = ["🌐 Network Topology\n", "="*40 + "\n"]
        for host in results:
            if host.status == 'up':
                map_lines.append(f"🖥️  {host.ip}  [{host.hostname}] – {host.os_guess}\n")
                for p in host.open_ports:
                    map_lines.append(f"   └─ 🔌 {p.port}/{p.protocol}  ({p.service})\n")
        map_lines.append("\n✨ Scan complete. Use this map to understand your network.")
        self.map_text.delete(1.0, tk.END)
        self.map_text.insert(tk.END, "".join(map_lines))
    
    def _start_scan(self):
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showerror("Oops", "Please enter a target (IP, range, hostname)")
            return
        port_spec = self.ports_entry.get().strip()
        try:
            if '-' in port_spec:
                s, e = map(int, port_spec.split('-'))
                ports = list(range(s, e+1))
            else:
                ports = [int(x) for x in port_spec.split(',') if x.strip()]
        except:
            messagebox.showerror("Invalid ports", "Use format like '22,80' or '1-1000'")
            return
        
        # Clear previous results
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.results = []
        self.progress_bar['value'] = 0
        self.start_btn.config(state=tk.DISABLED, text="⏳ Scanning...")
        self.stop_btn.config(state=tk.NORMAL)
        self.stop_flag = False
        self._log(f"🚀 Starting scan on {target} (ports: {port_spec})")
        
        # Run in thread
        self.scan_thread = threading.Thread(target=self._run_scan, args=(target, ports), daemon=True)
        self.scan_thread.start()
    
    def _run_scan(self, target: str, ports: List[int]):
        self.scanner = FriendlyScanner(
            timeout=1.0,
            max_workers=self.threads_var.get(),
            grab_banners=self.banner_var.get(),
            detect_os=self.os_var.get(),
            syn_scan=self.syn_var.get()
        )
        self.scanner.set_progress_callback(self.update_progress)
        try:
            # Resolve targets
            ips = self.scanner.resolve_targets(target)
            if not ips:
                self._log("❌ Cannot resolve target. Check spelling or format.")
                self.root.after(0, self._scan_finished)
                return
            self._log(f"🎯 Resolved {len(ips)} IP address(es)")
            
            # Host discovery
            live = self.scanner.discover_hosts(ips)
            self._log(f"🏓 Host discovery finished: {len(live)} alive")
            if not live:
                self._log("😴 No live hosts found. Try a different target or disable host discovery.")
                self.root.after(0, self._scan_finished)
                return
            
            # Scan each live host
            for idx, ip in enumerate(live):
                if self.stop_flag:
                    break
                self._log(f"🔎 Scanning {ip} ({idx+1}/{len(live)})")
                host_result = self.scanner.scan_host(ip, ports)
                self.results.append(host_result)
                self.add_host_to_tree(host_result)
                if host_result.status == 'up':
                    self._log(f"   ✅ {ip} – {host_result.os_guess} – {len(host_result.open_ports)} open ports")
                else:
                    self._log(f"   ❌ {ip} is down")
            
            # Save to database
            db = ScanDatabase()
            db.save_scan(target, self.results)
            self._log(f"💾 Scan saved to database")
            
            # Update network map
            self.update_map(self.results)
            
            # Update chart if available
            if HAS_MPL and self.results:
                self._update_chart()
            
            self._log(f"✨ Scan completed. {len([r for r in self.results if r.status=='up'])} hosts up.")
        except Exception as e:
            self._log(f"💥 Error: {str(e)}")
        finally:
            self.root.after(0, self._scan_finished)
    
    def _update_chart(self):
        if not HAS_MPL:
            return
        ports_per_host = [len(h.open_ports) for h in self.results if h.status == 'up']
        if not ports_per_host:
            return
        self.ax.clear()
        self.ax.hist(ports_per_host, bins=20, color="#0ea5e9", alpha=0.7, edgecolor="white")
        self.ax.set_title("Open Ports Distribution", color="white")
        self.ax.set_xlabel("Number of open ports", color="white")
        self.ax.set_ylabel("Hosts", color="white")
        self.ax.tick_params(colors="white")
        self.canvas.draw()
    
    def _scan_finished(self):
        self.start_btn.config(state=tk.NORMAL, text="🚀 Start Scan")
        self.stop_btn.config(state=tk.DISABLED)
        self.progress_var.set("✅ Scan finished")
    
    def _stop_scan(self):
        self.stop_flag = True
        if self.scanner:
            self.scanner.stop()
        self._log("⏹️ Stopping scan... Please wait.")
        self.start_btn.config(state=tk.NORMAL, text="🚀 Start Scan")
        self.stop_btn.config(state=tk.DISABLED)
    
    def _export_json(self):
        if not self.results:
            messagebox.showwarning("No data", "Run a scan first")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if path:
            data = [asdict(r) for r in self.results]
            with open(path, 'w') as f:
                json.dump(data, f, indent=2, default=str)
            self._log(f"📄 Exported JSON to {path}")
            messagebox.showinfo("Saved", f"Exported to {path}")
    
    def _export_html(self):
        if not self.results:
            messagebox.showwarning("No data", "Run a scan first")
            return
        path = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML", "*.html")])
        if path:
            html = f"""<html><head><title>OmniScan Report</title>
            <style>body {{ font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; }}
            h1 {{ color: #38bdf8; }} table {{ border-collapse: collapse; width: 100%; }}
            th, td {{ border: 1px solid #334155; padding: 8px; text-align: left; }}
            th {{ background: #1e293b; }}</style></head><body>
            <h1>🔍 OmniScan Pro Report</h1><p>{datetime.now()}</p>
            <table><tr><th>IP</th><th>Hostname</th><th>OS Guess</th><th>Open Ports</th></tr>"""
            for h in self.results:
                ports = ", ".join(f"{p.port}/{p.protocol} ({p.service})" for p in h.open_ports)
                html += f"<tr><td>{h.ip}</td><td>{h.hostname}</td><td>{h.os_guess}</td><td>{ports}</td></tr>"
            html += "</table></body></html>"
            with open(path, 'w') as f:
                f.write(html)
            self._log(f"🌐 Exported HTML to {path}")
            messagebox.showinfo("Saved", f"Exported to {path}")
    
    def _on_close(self):
        self._stop_scan()
        self.root.destroy()
    
    def run(self):
        self.root.mainloop()

# ============================== CLI ENTRY ==============================
def cli():
    parser = argparse.ArgumentParser(description="OmniScan Pro – Beautiful & Powerful Network Scanner")
    parser.add_argument("target", nargs="?", help="Target IP, CIDR, range, or hostname")
    parser.add_argument("-p", "--ports", default="1-1000", help="Port range/list")
    parser.add_argument("--syn", action="store_true", help="SYN scan (needs root)")
    parser.add_argument("--os", action="store_true", help="Enable OS detection")
    parser.add_argument("--service", action="store_true", help="Grab service banners")
    parser.add_argument("-o", "--output", help="Export to JSON file")
    parser.add_argument("--gui", action="store_true", help="Launch the beautiful GUI")
    args = parser.parse_args()
    
    if args.gui or not args.target:
        if HAS_TK:
            app = OmniScanGUI()
            app.run()
        else:
            print("✨ Tkinter not found. Install python3-tk to use the GUI, or use CLI mode.")
        return
    
    # CLI mode (fast and friendly)
    scanner = FriendlyScanner(grab_banners=args.service, detect_os=args.os, syn_scan=args.syn)
    ips = scanner.resolve_targets(args.target)
    if not ips:
        print("❌ Cannot resolve target")
        return
    print(f"🎯 Resolved {len(ips)} IPs. Pinging...")
    live = scanner.discover_hosts(ips)
    print(f"🏓 Live hosts: {len(live)}")
    if '-' in args.ports:
        s, e = map(int, args.ports.split('-'))
        ports = list(range(s, e+1))
    else:
        ports = [int(p) for p in args.ports.split(',') if p.strip()]
    
    all_results = []
    for ip in live:
        print(f"\n🔍 Scanning {ip}...")
        res = scanner.scan_host(ip, ports)
        all_results.append(res)
        if res.status == 'up':
            print(f"   🧠 OS: {res.os_guess}")
            for p in res.open_ports:
                print(f"   🔌 {p.port}/tcp open {p.service} – {p.banner}")
        else:
            print("   💀 Down")
    if args.output:
        with open(args.output, 'w') as f:
            json.dump([asdict(r) for r in all_results], f, indent=2, default=str)
        print(f"📄 Saved to {args.output}")

if __name__ == "__main__":
    cli()