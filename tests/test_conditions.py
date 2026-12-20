"""Conditions (policy), recovery key, refusal behaviour, verification, old-format files."""
import hashlib
import os
import time
from datetime import datetime, timedelta, timezone

import pytest

from encryptx.core import file_operations as ops
from encryptx.core import policy
from encryptx.crypto import modern
from encryptx.crypto.modern import DecryptionFailed, generate_recovery_key

PW = "correct horse"
DATA = b"@echo off\nrem top secret\n" * 5000


class FakeEnv:
    """Stands in for platform.environment.Environment."""

    def __init__(self, **values):
        self.values = {"os": "windows", "machine": "PC-1", "tenants": [], **values}
        self.prefetched = None

    def prefetch(self, kinds):
        self.prefetched = set(kinds)

    def time(self): return self.values.get("time")
    def ip(self): return self.values.get("ip")
    def country(self): return self.values.get("country")
    def hwid(self): return self.values.get("hwid")
    def os(self): return self.values["os"]
    def machine(self): return self.values["machine"]
    def tenants(self): return self.values["tenants"]
    def bssid(self): return self.values.get("bssid")
    def keyfile_hash(self): return self.values.get("keyfile_hash")
    def keyfile_fp(self):
        from encryptx.core.binding import keyfile_fingerprint
        value = self.values.get("keyfile_hash")
        return keyfile_fingerprint(value) if value else ""

    def binding_values(self):
        return self.values.get("hwid"), self.values["tenants"], self.values.get("keyfile_hash")


@pytest.fixture
def src(tmp_path):
    path = tmp_path / "secret.bat"
    path.write_bytes(DATA)
    return path


def encrypt(src, tmp_path, pol=None, recovery=None, **kw):
    return ops.encrypt_path(src, tmp_path / "o", PW, policy=pol, recovery_key=recovery,
                            hide_name=False, **kw)


def decrypt(path, tmp_path, secret=PW, env=None):
    return ops.decrypt_path(path, tmp_path / "r", secret, env=env)


# ---------------------------------------------------------------- conditions ---------------------
def test_conditions_met_opens_the_file(src, tmp_path):
    pol = {"all": [{"c": "os", "in": ["windows"]}, {"not": {"c": "country", "in": ["US"]}}]}
    out = encrypt(src, tmp_path, pol)
    result = decrypt(out, tmp_path, env=FakeEnv(country="EG"))
    assert result.conditions == "met" and open(result.path, "rb").read() == DATA


@pytest.mark.parametrize("env", [FakeEnv(country="US"),            # condition false
                                 FakeEnv(country=None),            # unknown (offline): never opens
                                 FakeEnv(os="linux", country="EG")])
def test_conditions_not_met_refuse(src, tmp_path, env):
    pol = {"all": [{"c": "os", "in": ["windows"]}, {"not": {"c": "country", "in": ["US"]}}]}
    out = encrypt(src, tmp_path, pol)
    with pytest.raises(DecryptionFailed):
        decrypt(out, tmp_path, env=env)
    assert not (tmp_path / "r").exists()                     # nothing was written


def test_or_group(src, tmp_path):
    pol = {"any": [{"c": "machine", "in": ["office-pc"]}, {"c": "country", "in": ["EG"]}]}
    out = encrypt(src, tmp_path, pol)
    assert decrypt(out, tmp_path, env=FakeEnv(machine="HOME", country="EG")).conditions == "met"
    with pytest.raises(DecryptionFailed):
        decrypt(out, tmp_path, env=FakeEnv(machine="HOME", country="FR"))


def test_time_window_uses_the_given_clock(src, tmp_path):
    now = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
    pol = {"c": "time", "after": "2026-01-01T00:00:00Z", "before": "2026-12-31T00:00:00Z"}
    out = encrypt(src, tmp_path, pol)
    assert decrypt(out, tmp_path, env=FakeEnv(time=now)).conditions == "met"
    for bad in (now - timedelta(days=200), now + timedelta(days=300), None):
        with pytest.raises(DecryptionFailed):
            decrypt(out, tmp_path, env=FakeEnv(time=bad))


def test_only_needed_checks_are_prefetched(src, tmp_path):
    out = encrypt(src, tmp_path, {"c": "os", "in": ["windows"]})
    env = FakeEnv()
    decrypt(out, tmp_path, env=env)
    assert env.prefetched == {"os"}                          # no network needed for an OS check


# ---------------------------------------------------------------- recovery key -------------------
def test_recovery_key_skips_the_conditions(src, tmp_path):
    key = generate_recovery_key()
    out = encrypt(src, tmp_path, {"c": "country", "in": ["EG"]}, recovery=key)
    with pytest.raises(DecryptionFailed):
        decrypt(out, tmp_path, env=FakeEnv(country="FR"))
    with pytest.raises(DecryptionFailed):
        decrypt(out, tmp_path, secret=generate_recovery_key(), env=FakeEnv(country="FR"))
    lower = key.lower().replace("-", " ")                   # typed by hand, any case/spacing
    result = decrypt(out, tmp_path, secret=lower, env=FakeEnv(country="FR"))
    assert result.conditions == "recovery" and open(result.path, "rb").read() == DATA


def test_password_still_works_next_to_a_recovery_key(src, tmp_path):
    out = encrypt(src, tmp_path, {"c": "os", "in": ["windows"]}, recovery=generate_recovery_key())
    assert decrypt(out, tmp_path, env=FakeEnv()).conditions == "met"


def test_nobody_can_tell_whether_a_recovery_key_exists(src, tmp_path):
    a = encrypt(src, tmp_path, None)
    b = encrypt(src, tmp_path, None, recovery=generate_recovery_key())
    assert os.path.getsize(a) == os.path.getsize(b)          # same layout, same size


# ---------------------------------------------------------------- the conditions are secret ------
def test_conditions_are_not_readable_in_the_file(src, tmp_path):
    out = encrypt(src, tmp_path, {"c": "machine", "in": ["secret-machine-name"]})
    blob = open(out, "rb").read()
    for word in (b"secret-machine-name", b"machine", b"policy", b"windows", b"all"):
        assert word not in blob


def test_editing_the_conditions_breaks_the_file_even_with_the_key(src, tmp_path):
    """An attacker who KNOWS the password re-encrypts only the header with other conditions.
    The data key and every chunk are bound to the policy hash, so nothing opens any more."""
    import struct
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    out = encrypt(src, tmp_path, {"c": "country", "in": ["EG"]})
    blob = bytearray(open(out, "rb").read())
    salt = bytes(blob[:16])
    slots = bytes(blob[16:16 + modern.SLOTS_LEN])
    kek = modern._password_kek(PW, salt, "Scrypt")
    file_key = None
    for position in range(modern.SLOT_COUNT):                # what the attacker can do with the password
        slot = slots[position * modern.SLOT_LEN:(position + 1) * modern.SLOT_LEN]
        try:
            file_key = AESGCM(kek).decrypt(slot[:12], slot[12:], salt + bytes([position]))
            break
        except Exception:
            continue
    assert file_key
    with open(out, "rb") as f:
        header = modern.Decryptor(f, PW).header
    header["policy"] = policy.canonical({"c": "country", "in": ["FR"]})          # new conditions
    hn = 16 + modern.SLOTS_LEN
    new_header = AESGCM(modern._hkdf(file_key, 32, b"EncryptX header v3")).encrypt(
        bytes(blob[hn:hn + 12]), modern.pack_block(header, modern.HEADER_SIZE), salt + slots)
    blob[hn + 12:modern.PREFIX_LEN] = new_header
    forged = tmp_path / "forged.encx"
    forged.write_bytes(bytes(blob))
    with pytest.raises(DecryptionFailed):
        decrypt(forged, tmp_path, env=FakeEnv(country="FR"))


def test_removing_the_conditions_also_fails(src, tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    out = encrypt(src, tmp_path, {"c": "country", "in": ["EG"]})
    blob = bytearray(open(out, "rb").read())
    salt = bytes(blob[:16]); slots = bytes(blob[16:16 + modern.SLOTS_LEN])
    kek = modern._password_kek(PW, salt, "Scrypt")
    for position in range(modern.SLOT_COUNT):
        slot = slots[position * modern.SLOT_LEN:(position + 1) * modern.SLOT_LEN]
        try:
            file_key = AESGCM(kek).decrypt(slot[:12], slot[12:], salt + bytes([position])); break
        except Exception:
            continue
    with open(out, "rb") as f:
        header = modern.Decryptor(f, PW).header
    del header["policy"]
    hn = 16 + modern.SLOTS_LEN
    blob[hn + 12:modern.PREFIX_LEN] = AESGCM(modern._hkdf(file_key, 32, b"EncryptX header v3")).encrypt(
        bytes(blob[hn:hn + 12]), modern.pack_block(header, modern.HEADER_SIZE), salt + slots)
    stripped = tmp_path / "stripped.encx"; stripped.write_bytes(bytes(blob))
    with pytest.raises(DecryptionFailed):
        decrypt(stripped, tmp_path)


# ---------------------------------------------------------------- refusals look identical --------
def test_every_refusal_has_the_same_message_and_duration(src, tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "FAIL_FLOOR", 0.7)
    pol = {"c": "country", "in": ["EG"]}
    out = encrypt(src, tmp_path, pol)
    damaged = tmp_path / "damaged.encx"
    blob = bytearray(open(out, "rb").read()); blob[len(blob) // 2] ^= 1
    damaged.write_bytes(bytes(blob))

    attempts = {"wrong password": (out, "nope", FakeEnv(country="EG")),
                "conditions unmet": (out, PW, FakeEnv(country="FR")),
                "conditions unknown": (out, PW, FakeEnv(country=None)),
                "damaged file": (damaged, PW, FakeEnv(country="EG")),
                "not an encx file": (src, PW, FakeEnv())}
    messages, durations = set(), []
    for label, (path, secret, env) in attempts.items():
        started = time.monotonic()
        with pytest.raises(DecryptionFailed) as info:
            decrypt(path, tmp_path, secret=secret, env=env)
        durations.append(time.monotonic() - started)
        messages.add(str(info.value))
    assert messages == {DecryptionFailed.MESSAGE}
    assert min(durations) >= 0.69
    assert max(durations) - min(durations) < 0.35            # nothing to tell the reasons apart


def test_correct_open_is_not_delayed(src, tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "FAIL_FLOOR", 5.0)
    out = encrypt(src, tmp_path)
    started = time.monotonic()
    decrypt(out, tmp_path)
    assert time.monotonic() - started < 2.5


# ---------------------------------------------------------------- verification -------------------
def test_verification_catches_a_broken_encryption(src, tmp_path, monkeypatch):
    class Broken(ops.StreamEncryptor):
        def write(self, data):                                 # silently loses one byte
            super().write(data[:-1] if len(data) > 100 else data)
    monkeypatch.setattr(ops, "StreamEncryptor", Broken)
    with pytest.raises(ops.VerificationFailed):
        encrypt(src, tmp_path)
    assert not list((tmp_path / "o").glob("*"))              # no .encx and no .part left behind
    assert src.read_bytes() == DATA                          # the original is untouched


def test_verification_for_folders_and_compression(tmp_path):
    folder = tmp_path / "F"
    (folder / "sub").mkdir(parents=True)
    (folder / "a.txt").write_bytes(b"x" * 100000)
    (folder / "sub" / "b.bin").write_bytes(os.urandom(3000))
    seen = []
    out = ops.encrypt_path(folder, tmp_path / "o", PW, stage=lambda *a: seen.append(a))
    assert [s[0] for s in seen] == ["Encrypting", "Verifying"]
    assert ops.decrypt_path(out, tmp_path / "r", PW).checksum == "none"


def test_progress_covers_encrypting_then_verifying(src, tmp_path):
    values = []
    ops.encrypt_path(src, tmp_path / "o", PW, progress=values.append)
    assert values == sorted(values) and values[-1] == 1.0
    assert any(0.55 < v < 0.65 for v in values)               # the hand-over to "Verifying"


def test_verify_can_be_switched_off(src, tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "verify_encrypted", lambda *a, **k: pytest.fail("should not run"))
    ops.encrypt_path(src, tmp_path / "o", PW, verify=False)


# ---------------------------------------------------------------- files made by EncryptX 2.0 -----
@pytest.mark.parametrize("compress", [False, True])
def test_files_from_version_2_0_still_open(tmp_path, compress):
    import zlib
    from legacy_format import LegacyEncryptor
    payload = os.urandom(50000) + DATA
    old = tmp_path / "old.encx"
    with open(old, "wb") as out:
        enc = LegacyEncryptor(out, PW, "AES-256-GCM", "Scrypt",
                              {"name": "old.bin", "kind": "file", "compressed": compress})
        enc.write(zlib.compress(payload) if compress else payload)
        enc.finish({"alg": "SHA-256", "digest": hashlib.sha256(payload).hexdigest()})
    result = decrypt(old, tmp_path)
    assert result.checksum == "verified" and open(result.path, "rb").read() == payload
    with pytest.raises(DecryptionFailed):
        decrypt(old, tmp_path, secret="wrong")
