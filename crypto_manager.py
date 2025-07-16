import os
import shutil
import subprocess
import logging
import ctypes
import string
from pathlib import Path
from typing import List, Dict, Tuple

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID

# Base directory where containers with .key and .cer files are stored
DEFAULT_CONTAINER_DIR = "containers"
LOG_FILE = "crypto_manager.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s: %(message)s",
)

# Mapping of drive type constants to names
DRIVE_TYPES = {
    2: "Removable",
    3: "Fixed",
    4: "Network",
    5: "CD/DVD",
    6: "RAM",
}


def list_domain_users() -> List[str]:
    """Return a list of domain users using the `net user /domain` command."""
    try:
        output = subprocess.check_output(
            ["net", "user", "/domain"],
            text=True,
            encoding="cp866",
            errors="ignore",
        )
    except Exception as exc:
        logging.exception("Failed to list domain users: %s", exc)
        return []

    users: List[str] = []
    capture = False
    for line in output.splitlines():
        if "----" in line:
            capture = not capture
            continue
        if capture:
            users.extend(line.split())
    return users


def list_drives() -> List[Tuple[str, str]]:
    """Return a list of available drive letters and their types."""
    drives: List[Tuple[str, str]] = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        if bitmask & (1 << i):
            letter = f"{string.ascii_uppercase[i]}:"
            dtype = ctypes.windll.kernel32.GetDriveTypeW(f"{letter}\\")
            drives.append((letter, DRIVE_TYPES.get(dtype, "Unknown")))
    return drives


def scan_containers(container_dir: Path = Path(DEFAULT_CONTAINER_DIR)) -> List[Dict[str, str]]:
    """Scan `container_dir` and collect info about each container."""
    info: List[Dict[str, str]] = []
    if not container_dir.exists():
        logging.warning("Container directory %s does not exist", container_dir)
        return info

    for item in container_dir.iterdir():
        if not item.is_dir():
            continue
        key_exists = any(item.glob("*.key"))
        cert_path = next(item.glob("*.cer"), None)
        subject = ""
        cn = ""
        not_before = ""
        not_after = ""
        if cert_path:
            data = cert_path.read_bytes()
            try:
                try:
                    cert = x509.load_pem_x509_certificate(data, default_backend())
                except ValueError:
                    cert = x509.load_der_x509_certificate(data, default_backend())
                subject = cert.subject.rfc4514_string()
                try:
                    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                except IndexError:
                    cn = ""
                not_before = cert.not_valid_before.strftime("%Y-%m-%d")
                not_after = cert.not_valid_after.strftime("%Y-%m-%d")
            except Exception as exc:
                logging.warning("Failed to parse certificate %s: %s", cert_path, exc)
        info.append({
            "name": item.name,
            "has_key": str(key_exists),
            "cert_file": cert_path.name if cert_path else "",
            "subject": subject,
            "cn": cn,
            "not_before": not_before,
            "not_after": not_after,
        })
    return info


def user_container_path(username: str, container: str, machine: str | None = None) -> Path:
    """Return path to user's CryptoPro container directory."""
    if machine:
        return Path(rf"\\\\{machine}\\C$\\Users\\{username}\\AppData\\Roaming\\Crypto Pro\\CSP\\Containers\\{container}")
    return Path(rf"C:\\Users\\{username}\\AppData\\Roaming\\Crypto Pro\\CSP\\Containers\\{container}")


def copy_container(
    username: str,
    container: str,
    container_dir: Path = Path(DEFAULT_CONTAINER_DIR),
    machine: str | None = None,
) -> None:
    """Copy container directory to user's profile and set permissions."""
    src = container_dir / container
    dst = user_container_path(username, container, machine)
    logging.info("Copying %s -> %s", src, dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst, dirs_exist_ok=True)

    # Set ownership using icacls
    icacls_cmd = ["icacls", str(dst), "/inheritance:r"]
    if machine:
        icacls_cmd = ["psexec", rf"\\{machine}"] + icacls_cmd
    subprocess.run(icacls_cmd, capture_output=True)

    icacls_cmd = ["icacls", str(dst), "/grant:r", f"{username}:(OI)(CI)F"]
    if machine:
        icacls_cmd = ["psexec", rf"\\{machine}"] + icacls_cmd
    subprocess.run(icacls_cmd, capture_output=True)

    cert = next(dst.glob("*.cer"), None)
    if cert:
        logging.info("Registering certificate %s", cert)
        cert_cmd = ["certmgr", "-inst", "-file", str(cert), "-cont", dst.name, "-store", "uMy"]
        if machine:
            cert_cmd = ["psexec", rf"\\{machine}"] + cert_cmd
        subprocess.run(cert_cmd, capture_output=True)


def install_selected(
    username: str,
    containers: List[str],
    container_dir: Path,
    machine: str | None = None,
) -> None:
    for cont in containers:
        try:
            copy_container(username, cont, container_dir, machine)
        except Exception as exc:
            logging.exception(
                "Failed to install container %s for %s: %s",
                cont,
                username,
                exc,
            )
            raise


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Crypto Manager")
        self.users = list_domain_users()
        self.drives = list_drives()
        self.selected_drive = self.drives[0][0] if self.drives else "C:"
        self.container_dir = Path(self.selected_drive) / DEFAULT_CONTAINER_DIR
        self.containers = scan_containers(self.container_dir)
        self.create_widgets()
        self.update_container_list()

    def create_widgets(self) -> None:
        frame = ttk.Frame(self)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        drive_label = ttk.Label(frame, text="Source drive")
        drive_label.grid(row=0, column=0, sticky=tk.W)
        drive_values = [f"{d} ({t})" for d, t in self.drives]
        self.drive_combo = ttk.Combobox(frame, values=drive_values, state="readonly")
        if drive_values:
            self.drive_combo.current(0)
        self.drive_combo.grid(row=1, column=0, sticky=tk.W)
        self.drive_combo.bind("<<ComboboxSelected>>", self.on_drive_selected)

        dir_label = ttk.Label(frame, text="Containers folder")
        dir_label.grid(row=0, column=1, sticky=tk.W)
        self.dir_var = tk.StringVar(value=str(self.container_dir))
        dir_entry = ttk.Entry(frame, textvariable=self.dir_var, width=40)
        dir_entry.grid(row=1, column=1, sticky=tk.W)
        browse_btn = ttk.Button(frame, text="Browse...", command=self.on_browse_dir)
        browse_btn.grid(row=1, column=2, sticky=tk.W)

        host_label = ttk.Label(frame, text="Target PC")
        host_label.grid(row=0, column=3, sticky=tk.W)
        self.host_var = tk.StringVar()
        host_entry = ttk.Entry(frame, textvariable=self.host_var, width=15)
        host_entry.grid(row=1, column=3, sticky=tk.W)

        user_label = ttk.Label(frame, text="Domain users")
        user_label.grid(row=2, column=0, sticky=tk.W)
        self.user_list = tk.Listbox(frame, height=12)
        self.user_list.grid(row=3, column=0, sticky=tk.NSEW)
        for user in self.users:
            self.user_list.insert(tk.END, user)

        cont_label = ttk.Label(frame, text="Available containers")
        cont_label.grid(row=2, column=1, sticky=tk.W)
        self.cont_list = tk.Listbox(frame, selectmode=tk.EXTENDED, height=12, width=50)
        self.cont_list.grid(row=3, column=1, sticky=tk.NSEW)

        frame.columnconfigure(0, weight=1)
        frame.columnconfigure(1, weight=3)
        frame.columnconfigure(3, weight=1)
        frame.rowconfigure(3, weight=1)

        install_btn = ttk.Button(self, text="Install", command=self.on_install)
        install_btn.pack(fill=tk.X, padx=10, pady=5)

    def update_container_list(self) -> None:
        self.cont_list.delete(0, tk.END)
        for c in self.containers:
            label = (
                f"{c['name']} | {c['cert_file']} | CN:{c['cn']} | "
                f"{c['not_before']}..{c['not_after']} | key:{c['has_key']}"
            )
            self.cont_list.insert(tk.END, label)

    def on_browse_dir(self) -> None:
        path = filedialog.askdirectory(initialdir=str(self.selected_drive))
        if not path:
            return
        self.container_dir = Path(path)
        self.dir_var.set(str(self.container_dir))
        self.containers = scan_containers(self.container_dir)
        self.update_container_list()

    def on_drive_selected(self, event: tk.Event | None = None) -> None:
        value = self.drive_combo.get()
        if not value:
            return
        drive = value.split()[0]
        self.selected_drive = drive
        self.container_dir = Path(drive) / DEFAULT_CONTAINER_DIR
        self.dir_var.set(str(self.container_dir))
        self.containers = scan_containers(self.container_dir)
        self.update_container_list()

    def on_install(self) -> None:
        user_sel = self.user_list.curselection()
        cont_sel = self.cont_list.curselection()
        if not user_sel:
            messagebox.showerror("Error", "Select a user")
            return
        if not cont_sel:
            messagebox.showerror("Error", "Select container(s)")
            return
        username = self.user_list.get(user_sel[0])
        containers = [self.containers[i]['name'] for i in cont_sel]
        host = self.host_var.get().strip() or None
        try:
            install_selected(username, containers, self.container_dir, host)
        except Exception as exc:
            messagebox.showerror("Error", str(exc))
            return
        messagebox.showinfo("Success", "Containers installed")


def main() -> None:
    logging.info("Starting Crypto Manager")
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
