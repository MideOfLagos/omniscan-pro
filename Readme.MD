# 🔍 OmniScan Pro

**OmniScan Pro** is a professional, multi‑threaded network scanner with a stunning graphical interface (GUI) and a powerful command‑line interface (CLI). It supports SYN stealth scanning, TCP Connect scanning, UDP scanning, OS fingerprinting, service banner grabbing, and live host discovery – all in a single, human‑friendly Python script.


## ✨ Features

- **Fast** – Asynchronous multi‑threaded scanning (up to 500 concurrent threads).
- **Powerful** – SYN scan (raw sockets), TCP Connect, UDP, OS detection, service banners.
- **Beautiful GUI** – Dark theme, live log, network map (ASCII), real‑time progress, collapsible advanced settings.
- **CLI mode** – Perfect for scripts and headless servers.
- **Database** – Automatically stores scan history in SQLite.
- **Exports** – JSON, HTML, CSV reports.
- **Cross‑platform** – Works on Windows, Linux, macOS (SYN scan requires root on Linux/macOS).

## 📦 Installation

No external dependencies required – only Python 3.6+ and Tkinter (usually pre‑installed).

```bash
# Clone the repository
git clone https://github.com/mideoflagos/omniscan-pro.git
cd omniscan-pro

# (Optional) Install matplotlib for statistics charts
pip install matplotlib