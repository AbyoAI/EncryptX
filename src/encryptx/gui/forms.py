"""
gui/forms.py - the option panels (Encrypt / Decrypt).

The SAME form class is used by the big window (wide=True, two columns) and by the
right-click dialogs (wide=False, one tall column).

Each form offers:  ACTION / VERB (button + progress text), run (worker function),
validate() -> error text or None, settings() -> plain dataclass.
"""

from PySide6.QtWidgets import (QCheckBox, QComboBox, QGridLayout, QHBoxLayout, QLabel,
                               QVBoxLayout, QWidget)

from ..core import binding as binding_mod
from ..core import policy as policy_mod
from ..core.file_operations import CHECKSUM_ALGOS
from ..crypto.modern import ALGORITHMS, DEFAULT_ALGORITHM, KDFS, generate_recovery_key
from . import jobs
from .widgets import Button, HashField, PasswordField, PathField

CHECKSUM_OFF = "Off"
DELETE_MODES = [("Keep", "off"), ("Delete", "delete"), ("TrueDestroy", "destroy"),
                ("TrueDestroy x3", "destroy3")]
TRUEDESTROY_HELP = ("TrueDestroy overwrites the data with random bytes before deleting it.\n"
                    "Only after the new file was verified. Not guaranteed on SSDs\n"
                    "(see Security notes).")


def _label(text: str) -> QLabel:
    label = QLabel(text)
    label.setMinimumWidth(78)
    return label


def _grid() -> QGridLayout:
    grid = QGridLayout()
    grid.setContentsMargins(0, 0, 0, 0)
    grid.setHorizontalSpacing(10)
    grid.setVerticalSpacing(9)
    return grid


def _delete_combo() -> QComboBox:
    combo = QComboBox()
    for text, mode in DELETE_MODES:
        combo.addItem(text, mode)
    combo.setToolTip(TRUEDESTROY_HELP)
    return combo


class EncryptForm(QWidget):
    ACTION = "Encrypt"
    VERB = "Encrypting"
    run = staticmethod(jobs.run_encrypt)

    def __init__(self, wide: bool = False, parent=None):
        super().__init__(parent)
        self.out = PathField()
        self.algo = QComboBox()
        self.algo.addItems(list(ALGORITHMS))
        self.algo.setCurrentText(DEFAULT_ALGORITHM)
        self.kdf = QComboBox()
        self.kdf.addItems(KDFS)
        self.pw = PasswordField(generate=True)
        self.pw.setPlaceholderText("Password")
        self.pw2 = PasswordField(eye=False)                  # only the main field has the eye
        self.pw2.setPlaceholderText("Repeat the password")
        self.checksum = QComboBox()
        self.checksum.addItems([CHECKSUM_OFF] + list(CHECKSUM_ALGOS))
        self.checksum.setCurrentText("SHA-256")
        self.digest = HashField(placeholder="Shown after encryption")   # tall layout only
        self.compress = QCheckBox("Compress")
        self.hide_name = QCheckBox("Hide file names")
        self.compress.setChecked(True)
        self.hide_name.setChecked(True)
        self.originals = _delete_combo()

        # conditions to open the file (set in the Conditions window)
        self.policy = None                                   # normalised policy dict or None
        self.recovery_on = True
        self.bind = True                                     # bind computer / tenant / key file into the key
        self.keyfiles = {}                                   # fingerprint -> hash of the key file
        self.conditions_button = Button("Set...", tooltip="Conditions to open the file")
        self.conditions_button.setFixedWidth(70)
        self.conditions_button.clicked.connect(self.open_conditions)
        self.conditions_label = QLabel("None")
        self.conditions_label.setObjectName("dim")

        # the recovery key, shown after encrypting (hidden until then)
        self.recovery_label = _label("Recovery key")
        self.recovery_field = HashField()
        self.recovery_note = QLabel("Save it now - it is not stored anywhere and shown only once.")
        self.recovery_note.setObjectName("dim")

        self._repeat_label = _label("Repeat")
        self.pw.revealed_changed.connect(self._sync_repeat)
        self._wide = wide
        self._build_wide() if wide else self._build_tall()
        self._sync_repeat(False)
        self._set_recovery_visible(False)

    # -- layouts ------------------------------------------------------------
    def _conditions_row(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self.conditions_button)
        row.addWidget(self.conditions_label, 1)
        return row

    def _build_wide(self) -> None:
        g = _grid()
        g.setColumnStretch(1, 1)
        g.setColumnStretch(3, 1)
        g.addWidget(_label("Output"), 0, 0)
        g.addWidget(self.out, 0, 1, 1, 3)
        g.addWidget(_label("Algorithm"), 1, 0)
        g.addWidget(self.algo, 1, 1)
        g.addWidget(_label("Key derivation"), 1, 2)
        g.addWidget(self.kdf, 1, 3)
        g.addWidget(_label("Password"), 2, 0)
        g.addWidget(self.pw, 2, 1)
        g.addWidget(_label("Checksum"), 2, 2)
        g.addWidget(self.checksum, 2, 3)
        g.addWidget(self._repeat_label, 3, 0)
        g.addWidget(self.pw2, 3, 1)
        g.addWidget(_label("Conditions"), 3, 2)
        g.addLayout(self._conditions_row(), 3, 3)
        row = QHBoxLayout()
        row.setSpacing(20)
        row.addWidget(self.compress)
        row.addWidget(self.hide_name)
        row.addStretch(1)
        row.addWidget(QLabel("Originals"))
        self.originals.setFixedWidth(150)
        row.addWidget(self.originals)
        g.addLayout(row, 4, 0, 1, 4)
        g.addWidget(self.recovery_label, 5, 0)
        g.addWidget(self.recovery_field, 5, 1, 1, 3)
        g.addWidget(self.recovery_note, 6, 1, 1, 3)
        self.setLayout(g)

    def _build_tall(self) -> None:
        g = _grid()
        g.setColumnStretch(1, 1)
        g.addWidget(_label("Output"), 0, 0)
        g.addWidget(self.out, 0, 1)
        g.addWidget(_label("Algorithm"), 1, 0)
        g.addWidget(self.algo, 1, 1)
        g.addWidget(_label("Key derivation"), 2, 0)
        g.addWidget(self.kdf, 2, 1)
        g.addWidget(_label("Password"), 3, 0)
        g.addWidget(self.pw, 3, 1)
        g.addWidget(self._repeat_label, 4, 0)
        g.addWidget(self.pw2, 4, 1)
        g.addWidget(_label("Checksum"), 5, 0)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.checksum.setFixedWidth(112)
        row.addWidget(self.checksum)
        row.addWidget(self.digest, 1)
        g.addLayout(row, 5, 1)
        g.addWidget(_label("Conditions"), 6, 0)
        g.addLayout(self._conditions_row(), 6, 1)
        g.addWidget(_label("Originals"), 7, 0)
        g.addWidget(self.originals, 7, 1)
        checks = QHBoxLayout()
        checks.setSpacing(20)
        checks.addWidget(self.compress)
        checks.addWidget(self.hide_name)
        checks.addStretch(1)
        g.addLayout(checks, 8, 1)
        g.addWidget(self.recovery_label, 9, 0)
        g.addWidget(self.recovery_field, 9, 1)
        g.addWidget(self.recovery_note, 10, 1)
        self.setLayout(g)

    def _sync_repeat(self, revealed: bool) -> None:
        """The repeat box is only needed while the password is hidden."""
        self.pw2.setVisible(not revealed)
        self._repeat_label.setVisible(not revealed)

    def _set_recovery_visible(self, visible: bool) -> None:
        for widget in (self.recovery_label, self.recovery_field, self.recovery_note):
            widget.setVisible(visible)

    # -- conditions -----------------------------------------------------------
    def open_conditions(self) -> None:
        from .conditions_dialog import ConditionsDialog        # imported late: it is big
        dialog = ConditionsDialog(self.window(), self.policy, self.recovery_on, self.bind,
                                  self.keyfiles)
        if dialog.exec():
            self.policy, self.recovery_on = dialog.policy, dialog.recovery
            self.bind, self.keyfiles = dialog.bind, dialog.keyfiles
            self._refresh_summary()

    def _refresh_summary(self) -> None:
        if not self.policy:
            self.conditions_label.setText("None")
            return
        count = policy_mod.count_leaves(self.policy)
        text = f"{count} condition{'s' if count != 1 else ''}"
        if self.bind and policy_mod.leaf_types(self.policy) & set(binding_mod.BINDABLE):
            text += ", bound to the key"
        self.conditions_label.setText(text + (" + recovery key" if self.recovery_on else ""))

    # -- API ----------------------------------------------------------------
    def set_digest(self, algorithm: str, digest: str) -> None:
        self.digest.set_value(digest)

    def show_recovery(self, key: str) -> None:
        self.recovery_field.set_value(key)
        self._set_recovery_visible(True)

    def validate(self):
        if not self.pw.text():
            return "Enter a password."
        if not self.pw.revealed() and self.pw.text() != self.pw2.text():
            return "The passwords do not match."
        return None

    def settings(self) -> jobs.EncryptSettings:
        self._set_recovery_visible(False)                    # a new run, a new recovery key
        checksum = self.checksum.currentText()
        policy_json = policy_mod.canonical(self.policy) if self.policy else ""
        return jobs.EncryptSettings(
            self.out.text(), self.pw.text(), self.algo.currentText(), self.kdf.currentText(),
            "" if checksum == CHECKSUM_OFF else checksum, self.compress.isChecked(),
            self.hide_name.isChecked(), self.originals.currentData(), policy_json,
            generate_recovery_key() if (policy_json and self.recovery_on) else "",
            self.bind, dict(self.keyfiles))


class DecryptForm(QWidget):
    ACTION = "Decrypt"
    VERB = "Decrypting"
    run = staticmethod(jobs.run_decrypt)

    def __init__(self, wide: bool = False, parent=None):
        super().__init__(parent)
        self.out = PathField()
        self.pw = PasswordField()
        self.pw.setPlaceholderText("Password or recovery key")
        self.keyfile = PathField("Key file (only if the file needs one)", files=True)
        self.originals = _delete_combo()

        g = _grid()
        g.setColumnStretch(1, 1)
        g.addWidget(_label("Output"), 0, 0)
        g.addWidget(self.out, 0, 1)
        g.addWidget(_label("Password"), 1, 0)
        g.addWidget(self.pw, 1, 1)
        g.addWidget(_label("Key file"), 2, 0)
        g.addWidget(self.keyfile, 2, 1)
        g.addWidget(_label("Encrypted file"), 3, 0)
        g.addWidget(self.originals, 3, 1)
        g.setRowStretch(4, 1)            # extra height goes below the rows, not between them
        self.setLayout(g)

    def validate(self):
        return None if self.pw.text() else "Enter the password."

    def settings(self) -> jobs.DecryptSettings:
        return jobs.DecryptSettings(self.out.text(), self.pw.text(), self.originals.currentData(),
                                    self.keyfile.text())
