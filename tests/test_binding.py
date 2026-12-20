"""Values of the computer / a key file go INTO the key (core/binding.py)."""
import hashlib
import os

import pytest

from encryptx.core import binding, policy
from encryptx.core import file_operations as ops
from encryptx.crypto.modern import DecryptionFailed, generate_recovery_key
from encryptx.platform import environment as E
from test_conditions import DATA, FakeEnv

PW = "correct horse"
PC_A = "a" * 64
PC_B = "b" * 64
PC_C = "c" * 64
TENANT = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def src(tmp_path):
    path = tmp_path / "secret.bat"
    path.write_bytes(DATA)
    return path


def encrypt(src, tmp_path, pol, **kw):
    return ops.encrypt_path(src, tmp_path / "o", PW, policy=pol, bind=True, hide_name=False, **kw)


def opens(path, tmp_path, env, check_policy=True, secret=PW, name="r"):
    try:
        return ops.decrypt_path(path, tmp_path / name, secret, env=env, check_policy=check_policy)
    except DecryptionFailed:
        return None


# ---------------------------------------------------------------- the key itself -----------------
def test_a_bound_file_does_not_open_elsewhere_even_without_the_checks(src, tmp_path):
    """check_policy=False = somebody who removed the checks from the program. The key still
    needs the computer's value, so it makes no difference."""
    out = encrypt(src, tmp_path, {"c": "hwid", "in": [PC_A]})
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A), name="a").conditions == "met"
    assert opens(out, tmp_path, FakeEnv(hwid=PC_B), check_policy=False, name="b") is None
    assert opens(out, tmp_path, FakeEnv(hwid=None), check_policy=False, name="c") is None
    assert not (tmp_path / "b").exists()


def test_unbound_files_can_be_opened_without_the_checks(src, tmp_path):
    """The honest comparison: a plain condition (country) is only a check."""
    out = ops.encrypt_path(src, tmp_path / "o", PW, policy={"c": "country", "in": ["EG"]},
                           bind=True)
    assert opens(out, tmp_path, FakeEnv(country="FR")) is None            # the check refuses
    assert opens(out, tmp_path, FakeEnv(country="FR"), check_policy=False, name="x") is not None


def test_bound_and_dynamic_conditions_work_together(src, tmp_path):
    pol = {"all": [{"c": "hwid", "in": [PC_A]}, {"c": "country", "in": ["EG"]}]}
    out = encrypt(src, tmp_path, pol)
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A, country="EG"), name="1") is not None
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A, country="FR"), name="2") is None   # check fails
    assert opens(out, tmp_path, FakeEnv(hwid=PC_B, country="EG"), check_policy=False,
                 name="3") is None                                                     # key fails


def test_several_computers_or(src, tmp_path):
    out = encrypt(src, tmp_path, {"c": "hwid", "in": [PC_A, PC_B]})
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A), name="a") is not None
    assert opens(out, tmp_path, FakeEnv(hwid=PC_B), name="b") is not None
    assert opens(out, tmp_path, FakeEnv(hwid=PC_C), check_policy=False, name="c") is None


def test_and_of_computer_and_tenant(src, tmp_path):
    pol = {"all": [{"c": "hwid", "in": [PC_A]}, {"c": "tenant", "in": [TENANT]}]}
    out = encrypt(src, tmp_path, pol)
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A, tenants=[TENANT.upper(), "other"]), name="a")
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A, tenants=[]), check_policy=False, name="b") is None
    assert opens(out, tmp_path, FakeEnv(hwid=PC_B, tenants=[TENANT]), check_policy=False,
                 name="c") is None


def test_or_of_different_combinations(src, tmp_path):
    pol = {"any": [{"all": [{"c": "hwid", "in": [PC_A]}, {"c": "os", "in": ["windows"]}]},
                   {"c": "tenant", "in": [TENANT]}]}
    out = encrypt(src, tmp_path, pol)
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A), name="a") is not None
    assert opens(out, tmp_path, FakeEnv(hwid=PC_C, tenants=[TENANT]), name="b") is not None
    assert opens(out, tmp_path, FakeEnv(hwid=PC_C), check_policy=False, name="c") is None


def test_not_is_only_a_check(src, tmp_path):
    out = encrypt(src, tmp_path, {"not": {"c": "hwid", "in": [PC_A]}})     # nothing to bind
    assert opens(out, tmp_path, FakeEnv(hwid=PC_B), name="a") is not None
    assert opens(out, tmp_path, FakeEnv(hwid=PC_A), name="b") is None


def test_recovery_key_still_opens_a_bound_file(src, tmp_path):
    key = generate_recovery_key()
    out = encrypt(src, tmp_path, {"c": "hwid", "in": [PC_A]}, recovery_key=key)
    assert opens(out, tmp_path, FakeEnv(hwid=PC_B), secret=key).conditions == "recovery"


def test_verification_works_for_a_file_made_for_another_computer(src, tmp_path):
    """Encrypting here for computer A: the background test must still succeed."""
    out = encrypt(src, tmp_path, {"c": "hwid", "in": [PC_A]})
    assert os.path.exists(out)


def test_bound_file_looks_the_same(src, tmp_path):
    a = ops.encrypt_path(src, tmp_path / "o", PW, hide_name=False)
    b = encrypt(src, tmp_path, {"c": "hwid", "in": [PC_A]})
    assert abs(os.path.getsize(a) - os.path.getsize(b)) < 4200            # only the (bigger) header text


def test_too_many_computers_is_refused(src, tmp_path):
    many = [f"{i:064x}" for i in range(8)]
    with pytest.raises(ValueError, match="Too many"):
        encrypt(src, tmp_path, {"c": "hwid", "in": many})
    assert not (tmp_path / "o").exists() or not list((tmp_path / "o").iterdir())


# ---------------------------------------------------------------- key file -----------------------
def test_key_file_is_required_and_must_be_the_right_one(src, tmp_path):
    keyfile = tmp_path / "usb" / "key.bin"
    keyfile.parent.mkdir()
    keyfile.write_bytes(os.urandom(256))
    file_hash = E.keyfile_hash(str(keyfile))
    fp = binding.keyfile_fingerprint(file_hash)
    out = ops.encrypt_path(src, tmp_path / "o", PW, policy={"c": "keyfile", "in": [fp]},
                           bind=True, keyfile_hashes={fp: file_hash})

    good = ops.decrypt_path(out, tmp_path / "r1", PW, env=E.Environment(keyfile=str(keyfile)))
    assert good.conditions == "met" and open(good.path, "rb").read() == DATA
    other = tmp_path / "other.bin"
    other.write_bytes(os.urandom(256))
    for env in (E.Environment(), E.Environment(keyfile=str(other)),
                E.Environment(keyfile=str(tmp_path / "missing.bin"))):
        with pytest.raises(DecryptionFailed):
            ops.decrypt_path(out, tmp_path / "r2", PW, env=env, check_policy=False)


def test_key_file_needs_its_hash_when_encrypting(src, tmp_path):
    with pytest.raises(ValueError, match="key file"):
        encrypt(src, tmp_path, {"c": "keyfile", "in": ["d" * 64]})


# ---------------------------------------------------------------- the algebra --------------------
def test_dnf_and_alternatives():
    pol = policy.normalize({"any": [
        {"all": [{"c": "hwid", "in": [PC_A, PC_B]}, {"c": "country", "in": ["EG"]}]},
        {"all": [{"c": "tenant", "in": [TENANT]}, {"not": {"c": "ip", "in": ["10.0.0.0/8"]}}]},
        {"c": "os", "in": ["windows"]}]})
    secrets_ = binding.alternatives(pol)
    assert len(secrets_) == 4 and b"" in secrets_                          # A, B, tenant, and "nothing"
    assert len(binding.unbound_groups(pol)) == 1                          # the OS-only group


def test_de_morgan_pushes_not_down():
    node = policy.normalize({"not": {"all": [{"c": "os", "in": ["linux"]}, {"c": "country", "in": ["US"]}]}})
    dnf = binding.to_dnf(node)
    assert sorted((leaf["c"], neg) for conj in dnf for leaf, neg in conj) == [("country", True), ("os", True)]
    assert all(len(conj) == 1 for conj in dnf)                             # NOT(a AND b) = NOT a OR NOT b


def test_negated_computer_is_not_bound():
    pol = policy.normalize({"not": {"c": "hwid", "in": [PC_A]}})
    assert binding.alternatives(pol) == [b""] and binding.unbound_groups(pol) == [1]


def test_candidates_cover_every_subset():
    secrets_ = binding.candidates(PC_A, [TENANT, "second"], "e" * 64)
    assert len(secrets_) == 2 * 3 * 2 - 1                                  # (none|hwid)x(none|t1|t2)x(none|key) - empty
    assert binding.secret_for([("hwid", PC_A)]) in secrets_
    assert binding.secret_for([("tenant", TENANT), ("hwid", PC_A)]) == \
        binding.secret_for([("hwid", PC_A), ("tenant", TENANT)])           # order does not matter
    assert binding.candidates(None, [], None) == []


# ---------------------------------------------------------------- BSSID condition ----------------
@pytest.mark.parametrize("text", [
    "    Name : Wi-Fi\n    SSID : Home\n    BSSID                  : aa:bb:cc:dd:ee:ff\n    Signal : 90%",
    "    SSID : Zuhause\n    BSSID : AA-BB-CC-DD-EE-FF\n",                       # other style / case
    "    SSID : \u0627\u0644\u0645\u0646\u0632\u0644\n    BSSID : aa:bb:cc:dd:ee:ff\n",
])
def test_bssid_is_read_from_netsh_output(text):
    assert E.wifi_bssid(runner=lambda: text) == "aa:bb:cc:dd:ee:ff"


def test_bssid_unknown_when_not_connected_or_hidden():
    assert E.wifi_bssid(runner=lambda: "There is no wireless interface on the system.") is None
    assert E.wifi_bssid(runner=lambda: 1 / 0) is None


def test_bssid_condition():
    leaf = policy.normalize({"c": "bssid", "in": ["AA-BB-CC-DD-EE-FF"]})
    assert leaf == {"c": "bssid", "in": ["aa:bb:cc:dd:ee:ff"]}
    assert policy.evaluate(leaf, FakeEnv(bssid="aa:bb:cc:dd:ee:ff")) is True
    assert policy.evaluate(leaf, FakeEnv(bssid="11:22:33:44:55:66")) is False
    assert policy.evaluate(leaf, FakeEnv(bssid=None)) is None               # unknown: stays closed
    with pytest.raises(ValueError):
        policy.normalize({"c": "bssid", "in": ["not-a-mac"]})
