"""GUI tests: run headless (QT_QPA_PLATFORM=offscreen, see conftest.py)."""
import os
import time

import pytest

pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication

from encryptx.gui import styles
from encryptx.gui.dialogs import ActionDialog, ChecksumDialog
from encryptx.gui.main_window import MAX_SIZE, MIN_SIZE, MainWindow
from encryptx.platform.single_instance import SingleInstance


@pytest.fixture(scope="session")
def app():
    application = QApplication.instance() or QApplication([])
    styles.apply_theme(application)
    return application


def wait_until(app, condition, timeout=30):
    end = time.time() + timeout
    while time.time() < end and not condition():
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()
    return condition()


def dispose(app, window):
    window.close()
    window.deleteLater()
    app.processEvents()


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "secret.bat"
    path.write_bytes(b"@echo off\n" * 20000)
    return str(path)


def test_main_window_limits_and_tabs(app, sample):
    w = MainWindow([sample, sample])                     # duplicate is ignored
    w.show()
    assert w.sources.paths() == [os.path.normpath(sample)]
    assert (w.minimumWidth(), w.minimumHeight()) == MIN_SIZE
    assert (w.maximumWidth(), w.maximumHeight()) == MAX_SIZE
    w.tabs.select(1)
    assert w.stack.currentIndex() == 1 and w.main_button.text() == "Decrypt"
    dispose(app, w)


def test_repeat_password_only_while_hidden(app):
    w = ActionDialog("encrypt", [])
    w.show()
    form = w.form
    assert form.pw2.isVisible()
    form.pw.setText("abc")
    assert form.validate() == "The passwords do not match."
    form.pw.set_revealed(True)                           # eye open -> no repeat needed
    assert not form.pw2.isVisible() and form.validate() is None
    form.pw.set_revealed(False)
    form.pw2.setText("abc")
    assert form.validate() is None
    dispose(app, w)


def test_encrypt_then_decrypt_dialogs(app, sample, tmp_path):
    w = ActionDialog("encrypt", [sample])
    w.show()
    w.form.pw.setText("pw1")
    w.form.pw2.setText("pw1")
    w.main_button.click()
    assert wait_until(app, lambda: not w.controller.running)
    assert w.folder_button.isVisible()
    assert len(w.form.digest.value()) == 64              # SHA-256 shown in the checksum box
    encrypted = w._last_output
    assert encrypted.endswith(".encx")
    dispose(app, w)

    d = ActionDialog("decrypt", [encrypted])
    d.show()
    d.form.pw.setText("WRONG")
    d.main_button.click()
    assert wait_until(app, lambda: not d.controller.running)
    assert d.sources.pending()                           # failed -> can be retried
    d.form.pw.setText("pw1")
    d.form.out.edit.setText(str(tmp_path / "restored"))
    d.main_button.click()
    assert wait_until(app, lambda: not d.controller.running)
    assert not d.sources.pending()
    assert "verified" in d.sources.topLevelItem(0).text(1) or "verified" in d.status._text
    assert (tmp_path / "restored" / "secret.bat").read_bytes() == b"@echo off\n" * 20000
    dispose(app, d)


def test_checksum_dialog_match_and_no_match(app, sample):
    w = ChecksumDialog([sample])
    w.show()
    section = w._sections[os.path.normpath(sample)]
    assert wait_until(app, lambda: bool(section.digests) and w._runner is None)
    w.compare.setText(section.digests["SHA-256"].upper())
    assert "Match" in w.verdict.text() and "SHA-256" in w.verdict.text()
    assert section.fields["SHA-256"]._matched and not section.fields["MD5"]._matched
    w.compare.setText("deadbeef")
    assert w.verdict.text().endswith("No match")
    w.compare.setText("")
    assert w.verdict.text() == ""
    dispose(app, w)


def test_single_instance_forwards_paths(app):
    first, second = SingleInstance("EncryptX-test"), SingleInstance("EncryptX-test")
    received = []
    assert first.claim([])
    first.paths_received.connect(received.extend)
    assert second.claim(["/a/file.txt"]) is False        # handed over to the first one
    assert wait_until(app, lambda: received == ["/a/file.txt"], timeout=5)


# ---------------------------------------------------------------- conditions / recovery / TrueDestroy
from encryptx.core import file_operations as ops
from encryptx.core import policy as policy_mod
from encryptx.gui.conditions_dialog import ConditionsDialog
from encryptx.platform.environment import os_type


def run_dialog(app, dialog):
    dialog.main_button.click()
    assert wait_until(app, lambda: not dialog.controller.running)


def test_conditions_dialog_builds_and_reloads_a_policy(app):
    dlg = ConditionsDialog(None, None, True)
    first = dlg.groups[0]
    row = first.rows[0]
    row.type.setCurrentIndex(2)                                  # Country
    row.editors["country"].edit.setText("eg, SA")
    second = first.add_row()
    second.negate.setChecked(True)
    second.type.setCurrentIndex(4)                               # OS
    second.editors["os"].combo.setCurrentText("linux")
    group2 = dlg.add_group(with_row=False)
    extra = group2.add_row()
    extra.type.setCurrentIndex(5)                                # Computer name
    extra.editors["machine"].edit.setText("Office-PC")

    node = dlg._build()
    assert policy_mod.canonical(node) == policy_mod.canonical(
        {"any": [{"all": [{"c": "country", "in": ["EG", "SA"]}, {"not": {"c": "os", "in": ["linux"]}}]},
                 {"c": "machine", "in": ["office-pc"]}]})
    assert dlg.groups[1].or_label.isHidden() is False             # "- OR -" before the 2nd group

    again = ConditionsDialog(None, node, True)                    # re-open: same conditions
    assert again._build() == node and len(again.groups) == 2


def test_conditions_dialog_rejects_bad_input(app):
    dlg = ConditionsDialog(None, None, True)
    row = dlg.groups[0].rows[0]
    row.type.setCurrentIndex(1)                                  # Public IP
    row.editors["ip"].edit.setText("not-an-ip")
    dlg._accept()
    assert dlg.result() == 0 and dlg.policy is None and "Invalid IP" in dlg.report.text()   # still open
    row.editors["ip"].edit.setText("10.0.0.0/8")
    dlg._accept()
    assert dlg.policy == {"c": "ip", "in": ["10.0.0.0/8"]}


def test_conditions_dialog_test_button_is_detailed(app):
    dlg = ConditionsDialog(None, {"c": "os", "in": ["windows", "linux", "macos"]}, True)
    dlg._test()
    assert wait_until(app, lambda: dlg.test_button.isEnabled())
    assert "met on this PC" in dlg.report.text() and "Operating system" in dlg.report.text()


def test_recovery_key_flow_in_the_dialogs(app, sample, tmp_path):
    here = {"c": "os", "in": [os_type()]}
    w = ActionDialog("encrypt", [sample])
    w.show()
    w.form.policy = policy_mod.normalize(here)
    w.form._refresh_summary()
    assert "1 condition" in w.form.conditions_label.text()
    w.form.pw.set_revealed(True)
    w.form.pw.setText("pw1")
    run_dialog(app, w)
    key = w.form.recovery_field.value()
    assert w.form.recovery_field.isVisible() and len(key) == 39          # 8 groups of 4 + dashes
    encrypted = w._last_output
    dispose(app, w)

    d = ActionDialog("decrypt", [encrypted])
    d.show()
    d.form.pw.setText("wrong")
    run_dialog(app, d)
    assert d.status._text == "Wrong password, conditions not met, or the file is damaged."
    d.form.pw.setText(key.lower())                                # the recovery key opens it
    d.form.out.edit.setText(str(tmp_path / "back"))
    run_dialog(app, d)
    assert "recovery key" in d.sources.topLevelItem(0).text(1)
    assert (tmp_path / "back" / "secret.bat").read_bytes() == b"@echo off\n" * 20000
    dispose(app, d)


def test_truedestroy_removes_the_original_only_after_verification(app, sample, tmp_path):
    w = ActionDialog("encrypt", [sample])
    w.show()
    w.form.pw.set_revealed(True)
    w.form.pw.setText("pw1")
    w.form.originals.setCurrentIndex(2)                           # TrueDestroy
    run_dialog(app, w)
    assert not os.path.exists(sample)
    assert "destroyed" in w.status._text
    assert os.path.exists(w._last_output)
    dispose(app, w)


def test_failed_verification_keeps_the_original(app, sample, monkeypatch):
    def broken(*args, **kwargs):
        raise ops.VerificationFailed("Verification failed: test")
    monkeypatch.setattr(ops, "verify_encrypted", broken)
    w = ActionDialog("encrypt", [sample])
    w.show()
    w.form.pw.set_revealed(True)
    w.form.pw.setText("pw1")
    w.form.originals.setCurrentIndex(2)                           # even TrueDestroy must not run
    run_dialog(app, w)
    assert os.path.exists(sample) and w.status._text.startswith("Verification failed")
    assert w.sources.pending()                                    # can be retried
    dispose(app, w)


def test_progress_text_names_the_running_stage(app, sample):
    w = ActionDialog("encrypt", [sample])
    c = w.controller
    c._form = w.form
    c._on_stage("Verifying", 0.6, 1.0)
    c._on_progress(0, 1, 0.8, 1_000_000)
    assert w.status._text.startswith("Verifying") and "KB" in w.status._text
    dispose(app, w)


# ---------------------------------------------------------------- binding in the windows ---------
from encryptx.core import binding as binding_mod
from encryptx.platform import environment as env_mod


def test_conditions_dialog_key_file_and_binding_report(app, tmp_path):
    dlg = ConditionsDialog(None, None, True, True, {})
    row = dlg.groups[0].rows[0]
    row.type.setCurrentIndex(7)                                      # Key file
    editor = row.editors["keyfile"]
    key = tmp_path / "usb.key"
    key.write_bytes(os.urandom(64))
    editor._use(str(key))
    node = dlg._build()
    fp = node["in"][0]
    assert node["c"] == "keyfile" and dlg.keyfiles[fp] == env_mod.keyfile_hash(str(key))
    dlg._tested_node = node
    assert "Bound to the key: 1 way to open" in dlg._binding_html(node)
    dlg._accept()
    assert dlg.result() == 1 and dlg.bind and dlg.keyfiles == {fp: env_mod.keyfile_hash(str(key))}


def test_conditions_dialog_warns_about_unbound_groups_and_too_many(app):
    dlg = ConditionsDialog(None, {"any": [{"c": "hwid", "in": ["a" * 64]},
                                          {"c": "country", "in": ["EG"]}]}, True, True, {})
    html = dlg._binding_html(dlg._build())
    assert "has nothing to bind" in html
    many = ConditionsDialog(None, {"c": "hwid", "in": [f"{i:064x}" for i in range(8)]}, True, True, {})
    many._accept()
    assert many.result() == 0 and "Too many" in many.report.text()    # stays open


def test_bound_file_in_the_dialogs_needs_the_key_file(app, sample, tmp_path):
    key = tmp_path / "usb.key"
    key.write_bytes(os.urandom(64))
    file_hash = env_mod.keyfile_hash(str(key))
    fp = binding_mod.keyfile_fingerprint(file_hash)

    w = ActionDialog("encrypt", [sample])
    w.show()
    w.form.pw.set_revealed(True)
    w.form.pw.setText("pw1")
    w.form.policy = policy_mod.normalize({"c": "keyfile", "in": [fp]})
    w.form.keyfiles = {fp: file_hash}
    w.form._refresh_summary()
    assert "bound to the key" in w.form.conditions_label.text()
    run_dialog(app, w)
    encrypted = w._last_output
    dispose(app, w)

    d = ActionDialog("decrypt", [encrypted])
    d.show()
    d.form.pw.setText("pw1")
    run_dialog(app, d)                                               # no key file given
    assert d.status._text == "Wrong password, conditions not met, or the file is damaged."
    d.form.keyfile.edit.setText(str(key))
    d.form.out.edit.setText(str(tmp_path / "ok"))
    run_dialog(app, d)
    assert (tmp_path / "ok" / "secret.bat").exists()
    dispose(app, d)
