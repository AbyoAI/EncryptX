"""NTP client (against a fake server), time/IP agreement rules, environment budget."""
import socket
import struct
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from encryptx.platform import environment as E

FAKE_NOW = datetime(2031, 5, 17, 12, 0, 0, tzinfo=timezone.utc)      # far from the real clock


@pytest.fixture
def ntp_server():
    sockets = []

    def start(mode="good", unix=FAKE_NOW.timestamp()):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)

        def serve():
            while True:
                try:
                    data, addr = sock.recvfrom(512)
                except OSError:
                    return
                if mode == "silent":
                    continue
                reply = bytearray(48)
                reply[0] = 0x24 if mode != "bad_mode" else 0x23
                reply[1] = 1 if mode != "bad_stratum" else 0
                reply[24:32] = data[40:48] if mode != "wrong_origin" else bytes(8)
                reply[40:48] = struct.pack("!II", int(unix) + E.NTP_EPOCH_DELTA,
                                           int((unix % 1) * 2 ** 32))
                sock.sendto(bytes(reply), addr)

        threading.Thread(target=serve, daemon=True).start()
        return sock.getsockname()[1]

    yield start
    for sock in sockets:
        sock.close()


def test_ntp_returns_the_server_time_not_the_local_clock(ntp_server):
    got = E.ntp_time("127.0.0.1", ntp_server(), timeout=1)
    assert abs((got - FAKE_NOW).total_seconds()) < 1
    assert got.year == 2031 != datetime.now().year


@pytest.mark.parametrize("mode", ["wrong_origin", "bad_mode", "bad_stratum", "silent"])
def test_ntp_rejects_bad_answers(ntp_server, mode):
    assert E.ntp_time("127.0.0.1", ntp_server(mode), timeout=0.2, samples=1) is None


def test_secure_time_needs_ntp_and_https_to_agree():
    https_ok = lambda: FAKE_NOW + timedelta(seconds=2)
    assert E.secure_time(lambda: FAKE_NOW, https_ok) == FAKE_NOW
    assert E.secure_time(lambda: FAKE_NOW, lambda: FAKE_NOW + timedelta(minutes=5)) is None
    assert E.secure_time(lambda: FAKE_NOW, lambda: None) is None
    assert E.secure_time(lambda: None, lambda: FAKE_NOW) is None


def test_public_network_needs_two_services_to_agree():
    trace = "fl=1\nip=203.0.113.7\nloc=EG\n"
    first, second = E.IP_SERVICES
    assert E.public_network(lambda u: {first: trace, second: "203.0.113.7"}[u]) == \
        {"ip": "203.0.113.7", "country": "EG"}
    assert E.public_network(lambda u: {first: trace, second: "198.51.100.1"}[u]) is None
    assert E.public_network(lambda u: None if u == second else trace) is None
    assert E.public_network(lambda u: {first: "ip=not-an-ip\n", second: "x"}[u]) is None


def test_slow_providers_become_unknown_after_the_budget():
    env = E.Environment(budget=0.4, providers={"time": lambda: (time.sleep(2), FAKE_NOW)[1],
                                               "hwid": lambda: "ab" * 32})
    started = time.monotonic()
    env.prefetch(["time", "hwid"])
    assert time.monotonic() - started < 1.0
    assert env.time() is None and env.hwid() == "ab" * 32


def test_failing_provider_is_unknown_not_an_error():
    env = E.Environment(providers={"network": lambda: 1 / 0})
    assert env.ip() is None and env.country() is None


def test_this_machine_values():
    env = E.Environment()
    assert env.os() in ("windows", "linux", "macos")
    assert env.machine()
    assert env.tenants() is not None
    hwid = E.hardware_id()
    assert hwid is None or len(hwid) == 64
