#!/usr/bin/env python3
"""MASS Portal V6.1.0 — Cross-Platform Linux GUI Installer (Warm Obsidian & Cream)."""
import os
import re
import socket
import subprocess
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import webbrowser

BG = "#0B0A08"
SURFACE = "#131210"
SURFACE2 = "#1B1916"
BORDER = "#2E2B25"
CREAM = "#F3EBDA"
ON_CREAM = "#0B0A08"
TEXT2 = "#CFC6B2"
TEXT3 = "#9A9282"
WARN = "#E0A83A"


class MassLinuxInstaller(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("MASS Portal V6.1.0 — Linux Setup & Fleet Manager")
        self.geometry("760x620")
        self.minsize(700, 560)
        self.configure(bg=BG)

        self.mode_var = tk.StringVar(value="node")
        self.dir_var = tk.StringVar(value=os.path.expanduser("~/mass-portal/backend"))
        self.name_var = tk.StringVar(value=socket.gethostname() or "mass-node-01")
        self.role_var = tk.StringVar(value="workstation")
        self.join_var = tk.StringVar(value="")

        self._build_ui()

    def _build_ui(self):
        hdr = tk.Frame(self, bg=BG, padx=22, pady=16)
        hdr.pack(fill="x")
        tk.Label(hdr, text="MASS PORTAL  V6.1.0", bg=BG, fg=CREAM, font=("DejaVu Sans", 15, "bold")).pack(anchor="w")
        tk.Label(
            hdr,
            text="1-Click Master Setup & Automatic mTLS Node Enrollment (Linux / Raspberry Pi)",
            bg=BG, fg=TEXT3, font=("DejaVu Sans", 10),
        ).pack(anchor="w", pady=(2, 0))

        card = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=18, pady=16)
        card.pack(fill="x", padx=22)

        mode_row = tk.Frame(card, bg=SURFACE)
        mode_row.pack(fill="x", pady=(0, 12))
        for val, lbl in [("master", "Main Server (Master + WebUI)"), ("node", "Join as Worker Node (1-Click Join Token)")]:
            rb = tk.Radiobutton(
                mode_row, text=lbl, variable=self.mode_var, value=val, command=self._toggle_fields,
                bg=SURFACE, fg=CREAM, selectcolor=SURFACE2, activebackground=SURFACE, activeforeground=CREAM,
                font=("DejaVu Sans", 10, "bold"),
            )
            rb.pack(side="left", padx=(0, 20))

        self.join_frame = tk.Frame(card, bg=SURFACE)
        self.join_frame.pack(fill="x", pady=(0, 10))
        tk.Label(self.join_frame, text="JOIN TOKEN (mass-join://...)", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        tk.Entry(
            self.join_frame, textvariable=self.join_var, bg=SURFACE2, fg=CREAM, insertbackground=CREAM,
            relief="flat", highlightbackground=BORDER, highlightthickness=1, font=("DejaVu Sans Mono", 10),
        ).pack(fill="x", ipady=5, pady=(3, 0))

        row_id = tk.Frame(card, bg=SURFACE)
        row_id.pack(fill="x", pady=(0, 10))
        c1 = tk.Frame(row_id, bg=SURFACE)
        c1.pack(side="left", fill="x", expand=True, padx=(0, 10))
        tk.Label(c1, text="DEVICE NAME (NODE ID)", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        tk.Entry(
            c1, textvariable=self.name_var, bg=SURFACE2, fg=CREAM, insertbackground=CREAM,
            relief="flat", highlightbackground=BORDER, highlightthickness=1, font=("DejaVu Sans", 10),
        ).pack(fill="x", ipady=5, pady=(3, 0))

        c2 = tk.Frame(row_id, bg=SURFACE)
        c2.pack(side="left", fill="x")
        tk.Label(c2, text="ROLE", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        ttk.Combobox(c2, textvariable=self.role_var, values=["workstation", "server", "rack", "nas", "pc"], state="readonly", width=16).pack(pady=(3, 0))

        row_dir = tk.Frame(card, bg=SURFACE)
        row_dir.pack(fill="x", pady=(0, 14))
        tk.Label(row_dir, text="INSTALL DIRECTORY", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        dbar = tk.Frame(row_dir, bg=SURFACE)
        dbar.pack(fill="x", pady=(3, 0))
        tk.Entry(
            dbar, textvariable=self.dir_var, bg=SURFACE2, fg=CREAM, insertbackground=CREAM,
            relief="flat", highlightbackground=BORDER, highlightthickness=1, font=("DejaVu Sans", 10),
        ).pack(side="left", fill="x", expand=True, ipady=5)
        tk.Button(
            dbar, text="...", command=self._browse, bg=SURFACE2, fg=CREAM, relief="flat",
            padx=12, pady=5, cursor="hand2",
        ).pack(side="left", padx=(8, 0))

        btns = tk.Frame(card, bg=SURFACE)
        btns.pack(fill="x")
        self.run_btn = tk.Button(
            btns, text="Install & Connect", command=self._run_action,
            bg=CREAM, fg=ON_CREAM, relief="flat", font=("DejaVu Sans", 10, "bold"),
            padx=18, pady=8, cursor="hand2",
        )
        self.run_btn.pack(side="left")
        tk.Button(
            btns, text="Open Master WebUI (:6280)", command=lambda: webbrowser.open("http://127.0.0.1:6280"),
            bg=SURFACE2, fg=CREAM, relief="flat", font=("DejaVu Sans", 10),
            padx=14, pady=8, cursor="hand2",
        ).pack(side="left", padx=(10, 0))

        log_wrap = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        log_wrap.pack(fill="both", expand=True, padx=22, pady=14)
        self.log = scrolledtext.ScrolledText(log_wrap, bg=BG, fg=TEXT2, relief="flat", font=("DejaVu Sans Mono", 9))
        self.log.pack(fill="both", expand=True)
        self._toggle_fields()

    def _toggle_fields(self):
        if self.mode_var.get() == "node":
            self.join_frame.pack(fill="x", pady=(0, 10))
            self.run_btn.config(text="Install & Connect Node")
        else:
            self.join_frame.pack_forget()
            self.run_btn.config(text="Install / Upgrade Master")

    def _browse(self):
        d = filedialog.askdirectory(initialdir=self.dir_var.get())
        if d:
            self.dir_var.set(d)

    def _append_log(self, line):
        self.after(0, lambda: (self.log.insert("end", line), self.log.see("end")))

    def _run_action(self):
        mode = self.mode_var.get()
        install_dir = self.dir_var.get().strip()
        node_id = re.sub(r"[^A-Za-z0-9._-]", "", self.name_var.get().strip()) or "mass-node-01"
        role = self.role_var.get().strip() or "workstation"
        join_uri = self.join_var.get().strip()

        if mode == "node" and not join_uri.startswith("mass-join://"):
            messagebox.showwarning("MASS Portal", "Paste a valid 'mass-join://...' Join Token from Master WebUI (+ Add Node).")
            return

        script_dir = os.path.dirname(os.path.abspath(__file__))
        backend_dir = os.path.abspath(os.path.join(script_dir, "..", "..", "backend"))
        if mode == "master":
            cmd = ["bash", os.path.join(backend_dir, "start_mass_v3.bash"), "--auto"]
        else:
            cmd = [
                "bash", os.path.join(backend_dir, "setup_mass_node_v3.bash"),
                "--node-id", node_id, "--role", role, "--join", join_uri, "--auto",
            ]

        self.run_btn.config(state="disabled")
        self._append_log("$ " + " ".join(cmd) + "\n")

        def worker():
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=backend_dir if os.path.isdir(backend_dir) else install_dir)
                for line in proc.stdout:
                    self._append_log(line)
                rc = proc.wait()
                self._append_log(f"\n[Exit code: {rc}]\n")
            except Exception as exc:
                self._append_log(f"[ERROR] {exc}\n")
            finally:
                self.after(0, lambda: self.run_btn.config(state="normal"))

        threading.Thread(target=worker, daemon=True).start()


if __name__ == "__main__":
    MassLinuxInstaller().mainloop()
