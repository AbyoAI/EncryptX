"""
platform/environment.py - what is true about THIS computer right now.

The conditions of a file (core/policy.py) ask an Environment object:

    env.time()      trusted UTC time          (Google NTP, cross-checked over HTTPS)
    env.ip()        public IP address         (two services must agree)
    env.country()   country of that IP
    env.hwid()      hardware id (hash of the machine id)
    env.os()        "windows" | "linux" | "macos"
    env.machine()   computer name
    env.tenants()   Microsoft Entra ID tenant ids ([] = not joined)
    env.bssid()     MAC address of the Wi-Fi access point (Windows)
    env.keyfile_hash() / keyfile_fp()   the key file the user gave (if any)

Every method returns None when the value cannot be determined (no internet ...).
None means "unknown" and a file never opens on an unknown (see policy.py).

The local clock is NEVER used for the time condition: changing the Windows
clock or time zone does not help.
"""

import hashlib
import ipaddress
import os
import platform
import re
import secrets
import socket
import struct
import sys
import threading
import time as _time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, Dict, List, Optional

NTP_HOST = "time.google.com"
HTTPS_DATE_URL = "https://www.google.com"
IP_SERVICES = ("https://www.cloudflare.com/cdn-cgi/trace", "https://api.ipify.org")
NTP_EPOCH_DELTA = 2208988800           # seconds between 1900-01-01 and 1970-01-01
MAX_RTT = 1.0                          # an NTP answer that took longer is not trusted
MAX_SKEW = 5.0                         # NTP and HTTPS time may differ by this many seconds


# ----------------------------------------------------------------------------
# Time
# ----------------------------------------------------------------------------
def _ntp_sample(host: str, port: int, timeout: float) -> Optional[tuple]:
    """One SNTP request -> (unix time, round trip) or None. The answer must echo our random
    transmit stamp, so an attacker who cannot see our packet cannot forge a reply."""
    try:
        address = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        nonce = secrets.token_bytes(8)
        request = bytearray(48)
        request[0] = 0x23                                  # leap 0, version 4, mode 3 (client)
        request[40:48] = nonce
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            start = _time.monotonic()
            sock.sendto(bytes(request), address)
            data, source = sock.recvfrom(512)
            rtt = _time.monotonic() - start
    except OSError:
        return None
    if len(data) < 48 or source[0] != address[0]:
        return None
    leap, mode, stratum = data[0] >> 6, data[0] & 7, data[1]
    if leap == 3 or mode != 4 or not 1 <= stratum <= 15 or data[24:32] != nonce or rtt > MAX_RTT:
        return None
    seconds, fraction = struct.unpack("!II", data[40:48])
    if seconds == 0:
        return None
    server = seconds - NTP_EPOCH_DELTA + fraction / 2 ** 32
    return server + rtt / 2, rtt                           # the answer was sent ~half a trip ago


def ntp_time(host: str = NTP_HOST, port: int = 123, timeout: float = 0.8,
             samples: int = 3) -> Optional[datetime]:
    """UTC time from an NTP server; of several samples the fastest one is used."""
    best = None
    for _ in range(samples):
        sample = _ntp_sample(host, port, timeout)
        if sample and (best is None or sample[1] < best[1]):
            best = sample
    return datetime.fromtimestamp(best[0], timezone.utc) if best else None


def https_date(url: str = HTTPS_DATE_URL, timeout: float = 1.5) -> Optional[datetime]:
    """The 'Date' header of an HTTPS answer (the certificate is verified by Python)."""
    try:
        request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "EncryptX"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            header = response.headers.get("Date")
        return parsedate_to_datetime(header).astimezone(timezone.utc) if header else None
    except Exception:
        return None


def secure_time(ntp: Callable = ntp_time, https: Callable = https_date,
                max_skew: float = MAX_SKEW) -> Optional[datetime]:
    """Google NTP time, accepted only if an HTTPS server agrees within a few seconds.
    NTP alone is unauthenticated: this blocks a fake NTP answer on the local network."""
    results = {}

    def run(name, func):
        results[name] = func()

    threads = [threading.Thread(target=run, args=(n, f), daemon=True)
               for n, f in (("ntp", ntp), ("https", https))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    a, b = results.get("ntp"), results.get("https")
    if a is None or b is None or abs((a - b).total_seconds()) > max_skew:
        return None
    return a


# ----------------------------------------------------------------------------
# Public IP and country
# ----------------------------------------------------------------------------
def _get_text(url: str, timeout: float = 1.5) -> Optional[str]:
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "EncryptX"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read(4096).decode("ascii", "ignore")
    except Exception:
        return None


def public_network(fetch: Callable = _get_text, services=IP_SERVICES) -> Optional[dict]:
    """{'ip': ..., 'country': ...} - two independent services must report the same IP."""
    with ThreadPoolExecutor(len(services)) as pool:
        texts = list(pool.map(fetch, services))
    ips, country = [], None
    for text in texts:
        if not text:
            return None
        trace = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        candidate = trace.get("ip", text.strip().splitlines()[0] if "=" not in text else "")
        try:
            ips.append(str(ipaddress.ip_address(candidate.strip())))
        except ValueError:
            return None
        loc = trace.get("loc", "")
        if re.fullmatch(r"[A-Z]{2}", loc) and loc != "XX":
            country = loc
    if len(set(ips)) != 1:
        return None
    return {"ip": ips[0], "country": country}


# ----------------------------------------------------------------------------
# This computer
# ----------------------------------------------------------------------------
def hardware_id() -> Optional[str]:
    """SHA-256 of the machine id (Windows MachineGuid, /etc/machine-id, macOS platform UUID)."""
    raw = None
    try:
        if os.name == "nt":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                raw = winreg.QueryValueEx(key, "MachineGuid")[0]
        elif sys.platform == "darwin":
            import subprocess
            out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                                 capture_output=True, text=True, timeout=3).stdout
            match = re.search(r'"IOPlatformUUID" = "([^"]+)"', out)
            raw = match.group(1) if match else None
        else:
            for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                if os.path.exists(path):
                    raw = open(path).read().strip()
                    break
    except Exception:
        raw = None
    if not raw:
        return None
    return hashlib.sha256(f"EncryptX|hwid|v1|{raw}".lower().encode()).hexdigest()


def wifi_bssid(runner=None) -> Optional[str]:
    """MAC address of the access point the PC is connected to (Windows, via netsh). The label
    is matched as 'BSSID' and the value as a MAC pattern, so the language of Windows does not
    matter. None = unknown (not Windows, not on Wi-Fi, or Windows hides it: Windows 11 24H2
    needs the Location permission)."""
    if os.name != "nt" and runner is None:
        return None
    try:
        if runner is None:
            import subprocess
            runner = lambda: subprocess.run(
                ["netsh", "wlan", "show", "interfaces"], capture_output=True, text=True,
                timeout=4, creationflags=0x08000000).stdout          # CREATE_NO_WINDOW
        for line in runner().splitlines():
            if "bssid" in line.lower():
                match = re.search(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", line)
                if match:
                    return match.group(0).lower().replace("-", ":")
    except Exception:
        pass
    return None


def keyfile_hash(path: str) -> Optional[str]:
    """SHA-256 of the content of a key file (the secret that goes into the key)."""
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def os_type() -> str:
    return {"windows": "windows", "darwin": "macos"}.get(platform.system().lower(), "linux")


def machine_name() -> Optional[str]:
    return (os.environ.get("COMPUTERNAME") or socket.gethostname() or None)


def tenant_ids() -> Optional[List[str]]:
    """Entra ID (Azure AD) tenant ids this PC is joined to. [] = not joined / not Windows."""
    if os.name != "nt":
        return []
    import winreg
    path = r"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo"
    try:
        found = []
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as parent:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(parent, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(parent, name) as sub:
                        found.append(str(winreg.QueryValueEx(sub, "TenantId")[0]))
                except OSError:
                    continue
        return found
    except FileNotFoundError:
        return []
    except OSError:
        return None


# ----------------------------------------------------------------------------
# The object the conditions talk to
# ----------------------------------------------------------------------------
class Environment:
    """Looks values up on demand and remembers them. prefetch() fetches the slow (network)
    ones in parallel under ONE time budget: whatever is not ready in time is 'unknown'."""

    def __init__(self, budget: float = 2.0, providers: Optional[Dict[str, Callable]] = None,
                 keyfile: Optional[str] = None):
        self._budget = budget
        self._keyfile = keyfile
        self._cache: Dict[str, object] = {}
        self._providers: Dict[str, Callable] = {
            "time": secure_time, "network": public_network, "hwid": hardware_id,
            "os": os_type, "machine": machine_name, "tenants": tenant_ids, "bssid": wifi_bssid,
            "keyfile": lambda: keyfile_hash(self._keyfile) if self._keyfile else ""}
        self._providers.update(providers or {})

    _KIND_TO_PROVIDER = {"time": "time", "ip": "network", "country": "network", "hwid": "hwid",
                         "os": "os", "machine": "machine", "tenant": "tenants", "bssid": "bssid",
                         "keyfile": "keyfile"}

    def prefetch(self, kinds) -> None:
        names = sorted({self._KIND_TO_PROVIDER[k] for k in kinds} - set(self._cache))
        if not names:
            return
        pool = ThreadPoolExecutor(len(names))
        futures = {n: pool.submit(self._safe, n) for n in names}
        deadline = _time.monotonic() + self._budget
        for name, future in futures.items():
            try:
                self._cache[name] = future.result(max(0.0, deadline - _time.monotonic()))
            except Exception:
                self._cache[name] = None
        pool.shutdown(wait=False, cancel_futures=True)

    def _safe(self, name: str):
        try:
            return self._providers[name]()
        except Exception:
            return None

    def _get(self, name: str):
        if name not in self._cache:
            self.prefetch([k for k, v in self._KIND_TO_PROVIDER.items() if v == name][:1])
        return self._cache.get(name)

    def time(self) -> Optional[datetime]:
        return self._get("time")

    def ip(self) -> Optional[str]:
        network = self._get("network")
        return network["ip"] if network else None

    def country(self) -> Optional[str]:
        network = self._get("network")
        return network.get("country") if network else None

    def hwid(self) -> Optional[str]:
        return self._get("hwid")

    def os(self) -> str:
        return self._get("os")

    def machine(self) -> Optional[str]:
        return self._get("machine")

    def tenants(self) -> Optional[List[str]]:
        return self._get("tenants")

    def bssid(self) -> Optional[str]:
        return self._get("bssid")

    def keyfile_hash(self) -> Optional[str]:
        """Hash of the key file ('' = none given, None = could not be read)."""
        return self._get("keyfile")

    def keyfile_fp(self) -> Optional[str]:
        from ..core.binding import keyfile_fingerprint
        value = self.keyfile_hash()
        return None if value is None else (keyfile_fingerprint(value) if value else "")

    def binding_values(self):
        """(hwid, tenant ids, key file hash) of this computer: what a bound key slot needs."""
        self.prefetch(["hwid", "tenant", "keyfile"])
        return self.hwid(), self.tenants() or [], self.keyfile_hash() or None
