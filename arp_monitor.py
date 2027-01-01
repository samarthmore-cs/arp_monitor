#!/usr/bin/env python3
"""ARP Monitor: alerts when an unknown MAC address appears on your network.
Run as Administrator (Windows, with Npcap) or with sudo (Linux/macOS).
"""
import json
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

from scapy.all import ARP, AsyncSniffer, conf

DB_FILE = Path(__file__).with_name("devices.json")
COLUMNS = ("mac", "status", "ip", "name", "vendor", "last_seen")


def normalize_mac(text):
    digits = re.sub(r"[\s:.\-]", "", text).lower()
    if not re.fullmatch(r"[0-9a-f]{12}", digits):
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def vendor_of(mac):
    if int(mac[:2], 16) & 2:
        return "Private/randomized MAC"
    try:
        vendor = conf.manufdb._get_manuf(mac)
        return vendor if vendor.lower() != mac else "Unknown"
    except Exception:
        return "Unknown"


def computer_name(ip):
    """Try reverse DNS first, then NetBIOS."""
    if ip == "0.0.0.0":
        return "Unknown"
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        pass
    cmd = ["nbtstat", "-A", ip] if os.name == "nt" else ["nmblookup", "-A", ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5,
                             errors="ignore").stdout
        match = re.search(r"^\s*([^\s<]+)\s+<00>", out, re.MULTILINE)
        if match:
            return match.group(1)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "Unknown"


class App:
    def __init__(self, root):
        self.root = root
        root.title("ARP Monitor")
        root.geometry("950x450")
        self.devices = self.load()
        self.events = queue.Queue()
        self.pending = []       # MACs waiting for a popup
        self.popup_open = False
        self.alerted = set()    # blacklisted MACs already alerted this session
        self.sniffer = None
        self.hidden = set()     # saved MACs cleared from the screen

        bar = ttk.Frame(root, padding=6)
        bar.pack(fill="x")
        self.iface = ttk.Combobox(bar, width=35, state="readonly",
                                  values=[i.name for i in conf.ifaces.values()])
        self.iface.set(getattr(conf.iface, "name", str(conf.iface)))
        self.iface.pack(side="left")
        self.button = ttk.Button(bar, text="Start", command=self.toggle)
        self.button.pack(side="left", padx=6)
        self.entry = ttk.Entry(bar, width=20)
        self.entry.pack(side="left", padx=(20, 4))
        ttk.Button(bar, text="Add to whitelist",
                   command=self.add_manual).pack(side="left")

        filters = ttk.Frame(root, padding=(6, 0, 6, 6))
        filters.pack(fill="x")
        ttk.Label(filters, text="Filter:").pack(side="left")
        self.search = tk.StringVar()
        ttk.Entry(filters, textvariable=self.search,
                  width=30).pack(side="left", padx=4)
        self.status_filter = tk.StringVar(value="all")
        ttk.Combobox(filters, textvariable=self.status_filter, width=12,
                     state="readonly",
                     values=("all", "unknown", "whitelist", "blacklist")
                     ).pack(side="left", padx=4)
        ttk.Button(filters, text="Reset filter",
                   command=self.reset_filter).pack(side="left", padx=4)
        self.clear_button = ttk.Button(filters, text="Clear screen",
                                       command=self.clear_screen)
        self.clear_button.pack(side="right")
        ttk.Button(filters, text="Show all saved",
                   command=self.show_saved).pack(side="right", padx=6)
        for var in (self.search, self.status_filter):
            var.trace_add("write", lambda *_: self.refresh())

        self.tree = ttk.Treeview(root, columns=COLUMNS, show="headings")
        for col in COLUMNS:
            self.tree.heading(col, text=col.replace("_", " ").title())
            self.tree.column(col, width=140)
        self.tree.tag_configure("blacklist", foreground="red")
        self.tree.tag_configure("unknown", foreground="darkorange")
        self.tree.pack(fill="both", expand=True, padx=6)

        actions = ttk.Frame(root, padding=6)
        actions.pack(fill="x")
        for text, status in (("Whitelist", "whitelist"),
                             ("Blacklist", "blacklist"), ("Remove", None)):
            ttk.Button(actions, text=text,
                       command=lambda s=status: self.set_selected(s)
                       ).pack(side="left", padx=(0, 6))
        self.info = ttk.Label(actions, text="Stopped")
        self.info.pack(side="right")

        self.refresh()
        root.after(200, self.poll)
        root.protocol("WM_DELETE_WINDOW", self.close)

    # ---------- storage ----------
    def load(self):
        if not DB_FILE.exists():
            return {}
        try:
            return json.loads(DB_FILE.read_text())
        except (OSError, ValueError) as e:
            messagebox.showerror("Cannot read device list", f"{DB_FILE}\n{e}")
            sys.exit(1)

    def save(self):
        tmp = DB_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.devices, indent=2))
        tmp.replace(DB_FILE)

    # ---------- capture ----------
    def on_packet(self, pkt):  # runs in the sniffer thread: no GUI calls here
        if ARP in pkt:
            mac = normalize_mac(pkt[ARP].hwsrc)
            if mac and mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                self.events.put(("seen", mac, pkt[ARP].psrc))

    def toggle(self):
        if self.sniffer:
            self.stop()
            return
        try:
            started = threading.Event()
            self.sniffer = AsyncSniffer(iface=self.iface.get(), filter="arp",
                                        prn=self.on_packet, store=False,
                                        started_callback=started.set)
            self.sniffer.start()
            if not started.wait(3):
                raise RuntimeError("Capture did not start. Run as admin/root "
                                   "and check the interface.")
        except Exception as e:
            self.sniffer = None
            messagebox.showerror("Capture failed", str(e))
            return
        self.button.config(text="Stop")
        self.clear_button.config(state="disabled")
        self.info.config(text="Listening for ARP packets...")

    def stop(self):
        try:
            if self.sniffer and self.sniffer.running:
                self.sniffer.stop()
        except Exception as e:
            print("Stop error:", e, file=sys.stderr)
        self.sniffer = None
        self.button.config(text="Start")
        self.clear_button.config(state="normal")
        self.info.config(text="Stopped")

    # ---------- processing ----------
    def poll(self):
        changed = False
        while not self.events.empty():
            kind, mac, value = self.events.get()
            changed = True
            if kind == "name":
                if mac in self.devices:
                    self.devices[mac]["name"] = value
                continue
            self.hidden.discard(mac)
            dev = self.devices.get(mac)
            new = dev is None
            if new:
                dev = self.devices[mac] = {"status": "unknown", "ip": "0.0.0.0",
                                           "name": "Resolving...",
                                           "vendor": vendor_of(mac)}
                self.pending.append(mac)
            ip_changed = value != "0.0.0.0" and value != dev.get("ip")
            if ip_changed:
                dev["ip"] = value
            if new or ip_changed:
                self.resolve(mac, dev["ip"])
            dev["last_seen"] = datetime.now().isoformat(sep=" ", timespec="seconds")
            if dev["status"] == "blacklist" and mac not in self.alerted:
                self.alerted.add(mac)
                self.pending.append(mac)
        if changed:
            self.save()
            self.refresh()
        if self.pending and not self.popup_open:
            self.show_popup(self.pending.pop(0))
        self.root.after(200, self.poll)

    def resolve(self, mac, ip):
        threading.Thread(
            target=lambda: self.events.put(("name", mac, computer_name(ip))),
            daemon=True).start()

    # ---------- GUI ----------
    def show_popup(self, mac):
        dev = self.devices.get(mac)
        if not dev or dev["status"] == "whitelist":
            return
        self.popup_open = True
        win = tk.Toplevel(self.root)
        win.title("Blacklisted device!" if dev["status"] == "blacklist"
                  else "New device detected")
        win.attributes("-topmost", True)
        win.resizable(False, False)
        win.bell()
        label = ttk.Label(win, padding=15, justify="left")
        label.pack()

        def update():  # name arrives a few seconds after detection
            if not win.winfo_exists():
                return
            d = self.devices.get(mac, dev)
            label.config(text=(f"MAC address:   {mac}\n"
                               f"IP address:       {d['ip']}\n"
                               f"Computer name: {d.get('name', 'Unknown')}\n"
                               f"Vendor:             {d['vendor']}\n"
                               f"Last seen:        {d.get('last_seen', '-')}"))
            win.after(500, update)

        def choose(status):
            if status:
                self.set_status(mac, status)
            self.popup_open = False
            win.destroy()

        buttons = ttk.Frame(win, padding=10)
        buttons.pack()
        for text, status in (("Whitelist", "whitelist"),
                             ("Blacklist", "blacklist"), ("Decide later", None)):
            ttk.Button(buttons, text=text,
                       command=lambda s=status: choose(s)).pack(side="left", padx=4)
        win.protocol("WM_DELETE_WINDOW", lambda: choose(None))
        update()

    def set_status(self, mac, status):
        if status is None:
            self.devices.pop(mac, None)
            self.alerted.discard(mac)
        elif mac in self.devices:
            self.devices[mac]["status"] = status
            if status == "blacklist":
                self.alerted.add(mac)
        self.save()
        self.refresh()

    def set_selected(self, status):
        for mac in self.tree.selection():
            self.set_status(mac, status)

    def add_manual(self):
        mac = normalize_mac(self.entry.get())
        if not mac:
            messagebox.showwarning("Invalid MAC", "Example: AA:BB:CC:DD:EE:FF")
            return
        dev = self.devices.setdefault(
            mac, {"ip": "0.0.0.0", "name": "Unknown", "vendor": vendor_of(mac)})
        dev["status"] = "whitelist"
        self.hidden.discard(mac)
        self.entry.delete(0, "end")
        self.save()
        self.refresh()

    def refresh(self):
        selected = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for mac, d in sorted(self.devices.items()):
            if mac in self.hidden or not self.matches(mac, d):
                continue
            self.tree.insert("", "end", iid=mac, tags=(d["status"],), values=[
                mac if c == "mac" else d.get(c, "-") for c in COLUMNS])
        self.tree.selection_set([m for m in selected if self.tree.exists(m)])

    # ---------- filters and clearing ----------
    def matches(self, mac, dev):
        """Every word must match. 'ip:192.168' searches one column only."""
        if self.status_filter.get() not in ("all", dev["status"]):
            return False
        row = {c: str(dev.get(c, "")).lower() for c in COLUMNS}
        row["mac"] = mac
        for word in self.search.get().lower().split():
            field, sep, value = word.partition(":")
            if sep and field in row:
                if value not in row[field]:
                    return False
            elif not any(word in v for v in row.values()):
                return False
        return True

    def reset_filter(self):
        self.search.set("")
        self.status_filter.set("all")

    def clear_screen(self):
        # Forget unclassified devices; keep whitelist and blacklist on disk
        self.devices = {m: d for m, d in self.devices.items()
                        if d["status"] != "unknown"}
        self.hidden = set(self.devices)
        self.pending.clear()
        self.alerted.clear()
        while not self.events.empty():
            self.events.get()
        self.save()
        self.refresh()

    def show_saved(self):
        self.hidden.clear()
        self.refresh()

    def close(self):
        self.stop()
        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    App(window)
    window.mainloop()
