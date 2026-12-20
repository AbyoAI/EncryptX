"""
gui/conditions_dialog.py - "Open the file only when..." editor.

    Group 1   [NOT] condition   AND   [NOT] condition ...
       OR
    Group 2   [NOT] condition   AND   ...

Rows inside a group are joined by AND, groups are joined by OR, every row can be negated
with NOT. That covers every AND / OR / NOT combination.

"Test on this PC" checks the conditions right now, with a detailed answer. That detail is
only for the person who sets the conditions: when somebody opens the file, a refusal never
says which condition failed.
"""

import os
import re
import secrets
from datetime import datetime, timezone

from PySide6.QtCore import QDate, QDateTime, QThread, QTime, Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDateTimeEdit, QDialog, QFileDialog, QFrame,
                               QHBoxLayout, QLabel, QLineEdit, QScrollArea, QStackedWidget,
                               QVBoxLayout, QWidget)

from ..core import binding, policy
from ..platform.environment import keyfile_hash
from . import styles as ui
from .widgets import Button

TYPE_ORDER = ["time", "ip", "country", "hwid", "os", "machine", "tenant", "keyfile", "bssid"]
HINTS = {
    "ip": ("203.0.113.5, 10.0.0.0/8", "My IP"),
    "country": ("EG, SA, AE", "Mine"),
    "hwid": ("64-character computer id", "This PC"),
    "machine": ("COMPUTER-NAME", "This PC"),
    "tenant": ("Entra ID tenant id", "This PC"),
    "bssid": ("aa:bb:cc:dd:ee:ff", "This Wi-Fi"),
}
TIP = {
    "time": "Uses Google's NTP time, not the clock of this PC.",
    "ip": "Your public IP address. A VPN changes it.",
    "country": "Country of your public IP. Approximate; a VPN changes it.",
    "hwid": "An id made from this computer's machine id. Reinstalling Windows changes it.",
    "os": "Windows, Linux or macOS.",
    "machine": "The computer name (easy to change - weak on its own).",
    "tenant": "Microsoft Entra ID tenant the PC is joined to (work / school PCs).",
    "keyfile": "A file (for example on a USB stick) that must be given when opening the file.",
    "bssid": "MAC address of the Wi-Fi access point. Windows only; it can be faked.",
}
BOUND_KINDS = set(binding.BINDABLE)


def _keyfile_fps(node) -> list:
    """Fingerprints of all key files used in a policy."""
    if "c" in node:
        return list(node["in"]) if node["c"] == "keyfile" else []
    if "not" in node:
        return _keyfile_fps(node["not"])
    return [fp for child in node.get("all", node.get("any", [])) for fp in _keyfile_fps(child)]


# ----------------------------------------------------------------------------
# Detecting values of THIS computer (in a thread: some need the internet)
# ----------------------------------------------------------------------------
class Detector(QThread):
    done = Signal(str)

    def __init__(self, kind: str, parent=None):
        super().__init__(parent)
        self._kind = kind

    def run(self) -> None:
        from ..platform.environment import Environment
        env = Environment(budget=4.0)
        env.prefetch([self._kind])
        value = {"ip": env.ip, "country": env.country, "hwid": env.hwid, "bssid": env.bssid,
                 "machine": env.machine, "tenant": lambda: ", ".join(env.tenants() or [])}[self._kind]()
        self.done.emit(value or "")


class TestRunner(QThread):
    done = Signal(object, list)

    def __init__(self, node, parent=None):
        super().__init__(parent)
        self._node = node

    def run(self) -> None:
        from ..platform.environment import Environment
        env = Environment(budget=4.0)
        env.prefetch(policy.leaf_types(self._node))
        result, lines = policy.explain(self._node, env)
        self.done.emit(result, lines)


# ----------------------------------------------------------------------------
# One editor per condition type:  leaf() -> dict   set_leaf(dict)
# ----------------------------------------------------------------------------
class TimeEditor(QWidget):
    def __init__(self):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.mode = QComboBox()
        self.mode.addItems(["After", "Before", "Between"])
        now = QDateTime.currentDateTime()
        self.first = QDateTimeEdit(now)
        self.second = QDateTimeEdit(now.addDays(7))
        for edit in (self.first, self.second):
            edit.setCalendarPopup(True)
            edit.setDisplayFormat("yyyy-MM-dd  HH:mm")
        self.and_label = QLabel("and")
        self.and_label.setObjectName("dim")
        for widget in (self.mode, self.first, self.and_label, self.second):
            layout.addWidget(widget)
        layout.addStretch(1)
        self.mode.currentIndexChanged.connect(self._sync)
        self._sync()

    def _sync(self) -> None:
        between = self.mode.currentIndex() == 2
        self.and_label.setVisible(between)
        self.second.setVisible(between)

    @staticmethod
    def _utc(edit: QDateTimeEdit) -> str:
        return policy.format_time(edit.dateTime().toPython().astimezone(timezone.utc))

    def leaf(self) -> dict:
        mode = self.mode.currentIndex()
        if mode == 0:
            return {"c": "time", "after": self._utc(self.first)}
        if mode == 1:
            return {"c": "time", "before": self._utc(self.first)}
        return {"c": "time", "after": self._utc(self.first), "before": self._utc(self.second)}

    @staticmethod
    def _to_qt(text: str) -> QDateTime:
        local = policy.parse_time(text).astimezone()
        return QDateTime(QDate(local.year, local.month, local.day), QTime(local.hour, local.minute))

    def set_leaf(self, leaf: dict) -> None:
        after, before = leaf.get("after"), leaf.get("before")
        if after and before:
            self.mode.setCurrentIndex(2)
            self.first.setDateTime(self._to_qt(after))
            self.second.setDateTime(self._to_qt(before))
        elif before:
            self.mode.setCurrentIndex(1)
            self.first.setDateTime(self._to_qt(before))
        elif after:
            self.mode.setCurrentIndex(0)
            self.first.setDateTime(self._to_qt(after))


class ListEditor(QWidget):
    """Comma separated values + an optional 'detect this PC' button."""

    def __init__(self, kind: str):
        super().__init__()
        self.kind = kind
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        placeholder, detect_text = HINTS[kind]
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(placeholder)
        self.detect_button = Button(detect_text, tooltip="Fill in the value of this computer")
        self.detect_button.setFixedWidth(84)
        self.detect_button.clicked.connect(self._detect)
        layout.addWidget(self.edit, 1)
        layout.addWidget(self.detect_button)
        self._detector = None

    def _detect(self) -> None:
        self.detect_button.setText("...")
        self.detect_button.setEnabled(False)
        self._detector = Detector(self.kind, self)
        self._detector.done.connect(self._detected)
        self._detector.start()

    def _detected(self, value: str) -> None:
        self.detect_button.setText(HINTS[self.kind][1])
        self.detect_button.setEnabled(True)
        if value:
            current = [v for v in re.split(r"[,;\s]+", self.edit.text()) if v]
            if value not in current:
                self.edit.setText(", ".join(current + [value]))
        else:
            self.edit.setPlaceholderText("could not be detected")

    def leaf(self) -> dict:
        return {"c": self.kind, "in": [v for v in re.split(r"[,;\s]+", self.edit.text()) if v]}

    def set_leaf(self, leaf: dict) -> None:
        self.edit.setText(", ".join(leaf.get("in", [])))


class KeyFileEditor(QWidget):
    """Choose (or create) a key file. Only its fingerprint goes into the conditions; the hash
    of its content is kept in `hashes` and used to build the key."""

    def __init__(self, hashes: dict):
        super().__init__()
        self._hashes = hashes
        self.fingerprint = None
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.label = QLineEdit()
        self.label.setReadOnly(True)
        self.label.setPlaceholderText("Choose a file, or create a new key file")
        choose = Button("Choose...", tooltip="Use an existing file (any file; it must stay unchanged)")
        choose.setFixedWidth(92)
        choose.clicked.connect(self._choose)
        create = Button("Create...", tooltip="Make a new random key file, e.g. on a USB stick")
        create.setFixedWidth(92)
        create.clicked.connect(self._create)
        layout.addWidget(self.label, 1)
        layout.addWidget(choose)
        layout.addWidget(create)

    def _use(self, path: str) -> None:
        file_hash = keyfile_hash(path)
        if not file_hash:
            return self.label.setPlaceholderText("could not read that file")
        self.fingerprint = binding.keyfile_fingerprint(file_hash)
        self._hashes[self.fingerprint] = file_hash
        self.label.setText(f"{os.path.basename(path)}   ({self.fingerprint[:8]}...)")

    def _choose(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose the key file")
        if path:
            self._use(path)

    def _create(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Create a key file", "encryptx.key")
        if path:
            with open(path, "wb") as f:
                f.write(secrets.token_bytes(1024))
            self._use(path)

    def leaf(self) -> dict:
        if not self.fingerprint:
            raise ValueError("Key file: choose or create the file.")
        return {"c": "keyfile", "in": [self.fingerprint]}

    def set_leaf(self, leaf: dict) -> None:
        values = leaf.get("in", [])
        if values:
            self.fingerprint = values[0]
            known = self.fingerprint in self._hashes
            self.label.setText(f"({self.fingerprint[:8]}...)" + ("" if known else
                               "   - choose the file again to bind it to the key"))


class OsEditor(QWidget):
    def __init__(self):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.combo = QComboBox()
        self.combo.addItems(["windows", "linux", "macos"])
        layout.addWidget(self.combo)
        layout.addStretch(1)

    def leaf(self) -> dict:
        return {"c": "os", "in": [self.combo.currentText()]}

    def set_leaf(self, leaf: dict) -> None:
        values = leaf.get("in", [])
        if values:
            self.combo.setCurrentText(values[0])


# ----------------------------------------------------------------------------
# Rows and groups
# ----------------------------------------------------------------------------
class ConditionRow(QWidget):
    def __init__(self, on_remove, keyfiles: dict):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.negate = QCheckBox("NOT")
        self.negate.setToolTip("The condition must be FALSE")
        self.type = QComboBox()
        for kind in TYPE_ORDER:
            self.type.addItem(policy.LABELS[kind], kind)
        self.type.setFixedWidth(150)
        self.editors = {"time": TimeEditor(), "os": OsEditor(), "keyfile": KeyFileEditor(keyfiles),
                        **{k: ListEditor(k) for k in TYPE_ORDER
                           if k not in ("time", "os", "keyfile")}}
        self.stack = QStackedWidget()
        for kind in TYPE_ORDER:
            self.stack.addWidget(self.editors[kind])
        self.type.currentIndexChanged.connect(self._on_type)
        remove = Button(icon="minus", tooltip="Remove this condition")
        remove.clicked.connect(lambda: on_remove(self))
        for widget, stretch in ((self.negate, 0), (self.type, 0), (self.stack, 1), (remove, 0)):
            layout.addWidget(widget, stretch)
        self._on_type()

    def _on_type(self) -> None:
        self.stack.setCurrentIndex(self.type.currentIndex())
        self.type.setToolTip(TIP[self.type.currentData()])

    def node(self) -> dict:
        leaf = self.editors[self.type.currentData()].leaf()
        return {"not": leaf} if self.negate.isChecked() else leaf

    def set_node(self, node: dict) -> None:
        negated = "not" in node
        leaf = node["not"] if negated else node
        self.negate.setChecked(negated)
        self.type.setCurrentIndex(TYPE_ORDER.index(leaf["c"]))
        self.editors[leaf["c"]].set_leaf(leaf)


class GroupBox(QWidget):
    """One group: an optional '- OR -' label on top and a framed list of rows."""

    def __init__(self, on_remove, keyfiles: dict):
        super().__init__()
        self.rows = []
        self._keyfiles = keyfiles
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(8)
        self.or_label = QLabel("- OR -")
        self.or_label.setObjectName("dim")
        self.or_label.setAlignment(Qt.AlignCenter)
        outer.addWidget(self.or_label)

        frame = QFrame()
        frame.setObjectName("group")
        outer.addWidget(frame)
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 10, 12, 12)
        layout.setSpacing(8)
        head = QHBoxLayout()
        title = QLabel("ALL of these must be true")
        title.setObjectName("dim")
        remove = Button(icon="minus", tooltip="Remove this group")
        remove.clicked.connect(lambda: on_remove(self))
        head.addWidget(title, 1)
        head.addWidget(remove)
        layout.addLayout(head)
        self.rows_layout = QVBoxLayout()
        self.rows_layout.setSpacing(8)
        layout.addLayout(self.rows_layout)
        add = Button("+ Condition")
        add.setFixedWidth(120)
        add.clicked.connect(lambda: self.add_row())
        layout.addWidget(add, 0, Qt.AlignLeft)

    def add_row(self, node=None) -> ConditionRow:
        row = ConditionRow(self._remove_row, self._keyfiles)
        if node:
            row.set_node(node)
        self.rows.append(row)
        self.rows_layout.addWidget(row)
        return row

    def _remove_row(self, row: ConditionRow) -> None:
        self.rows.remove(row)
        row.setParent(None)
        row.deleteLater()

    def node(self):
        nodes = [row.node() for row in self.rows]
        return {"all": nodes} if nodes else None


# ----------------------------------------------------------------------------
# The window
# ----------------------------------------------------------------------------
class ConditionsDialog(QDialog):
    """exec() -> accepted. Then read .policy (normalised dict or None), .recovery (bool),
    .bind (bool) and .keyfiles ({fingerprint: hash of the key file})."""

    def __init__(self, parent=None, current=None, recovery: bool = True, bind: bool = True,
                 keyfiles=None):
        super().__init__(parent, Qt.Dialog | Qt.WindowTitleHint | Qt.WindowCloseButtonHint)
        self.setObjectName("root")
        self.setWindowTitle("Conditions - EncryptX")
        self.setMinimumSize(700, 540)
        self.setMaximumSize(980, 800)
        self.resize(760, 690)
        self.policy = current
        self.recovery = recovery
        self.bind = bind
        self.keyfiles = dict(keyfiles or {})
        self.groups = []
        self._runner = None
        self._tested_node = None

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)
        title = QLabel("Open the file only when...")
        title.setObjectName("title")
        hint = QLabel("A group is satisfied when ALL its rows are true. "
                      "The file opens when ANY group is satisfied.")
        hint.setObjectName("dim")
        hint.setWordWrap(True)
        root.addWidget(title)
        root.addWidget(hint)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        holder = QWidget()
        self.groups_layout = QVBoxLayout(holder)
        self.groups_layout.setContentsMargins(0, 0, 6, 0)
        self.groups_layout.setSpacing(8)
        self.groups_layout.addStretch(1)
        self.scroll.setWidget(holder)
        root.addWidget(self.scroll, 1)

        add_group = Button("+ OR group")
        add_group.setFixedWidth(120)
        add_group.clicked.connect(lambda: self.add_group(with_row=True))
        root.addWidget(add_group, 0, Qt.AlignLeft)

        self.bind_check = QCheckBox("Bind computer, tenant and key-file values into the key (stronger)")
        self.bind_check.setToolTip(
            "With binding, even somebody who knows the password and removes the checks from the\n"
            "program cannot open the file without those values. Time, IP, country, Wi-Fi, OS,\n"
            "computer name and everything under NOT stay ordinary checks.")
        self.bind_check.setChecked(bind)
        root.addWidget(self.bind_check)
        self.recovery_check = QCheckBox("Create a recovery key (opens the file WITHOUT these conditions)")
        self.recovery_check.setChecked(recovery)
        root.addWidget(self.recovery_check)

        self.report = QLabel("")
        self.report.setWordWrap(True)
        self.report.setTextFormat(Qt.RichText)
        self.report.setMinimumHeight(54)
        self.report.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        root.addWidget(self.report)

        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        self.test_button = Button("Test on this PC")
        self.test_button.setFixedWidth(130)
        self.test_button.clicked.connect(self._test)
        clear = Button("Clear")
        clear.clicked.connect(self._clear)
        cancel = Button("Cancel")
        cancel.clicked.connect(self.reject)
        ok = Button("OK", primary=True)
        ok.setFixedWidth(90)
        ok.clicked.connect(self._accept)
        buttons.addWidget(self.test_button)
        buttons.addWidget(clear)
        buttons.addStretch(1)
        buttons.addWidget(cancel)
        buttons.addWidget(ok)
        root.addLayout(buttons)

        self._load(current)

    # -- groups ---------------------------------------------------------------
    def add_group(self, with_row: bool = False) -> GroupBox:
        group = GroupBox(self._remove_group, self.keyfiles)
        self.groups.append(group)
        self.groups_layout.insertWidget(self.groups_layout.count() - 1, group)
        if with_row:
            group.add_row({"c": "time", "after": policy.format_time(datetime.now(timezone.utc))})
        self._refresh_or_labels()
        return group

    def _remove_group(self, group: GroupBox) -> None:
        self.groups.remove(group)
        group.setParent(None)
        group.deleteLater()
        self._refresh_or_labels()

    def _refresh_or_labels(self) -> None:
        for index, group in enumerate(self.groups):
            group.or_label.setVisible(index > 0)

    def _clear_groups(self) -> None:
        for group in list(self.groups):
            self._remove_group(group)

    def _load(self, current) -> None:
        self._clear_groups()
        groups = self._as_groups(current)
        if not groups:
            self.add_group(with_row=True)
            return
        for rows in groups:
            group = self.add_group()
            for node in rows:
                group.add_row(node)

    @staticmethod
    def _as_groups(node):
        """A policy made by this window -> list of groups (list of row nodes). Else []."""
        if not node:
            return []
        parts = node["any"] if "any" in node else [node]
        groups = []
        for part in parts:
            rows = part["all"] if "all" in part else [part]
            for row in rows:
                leaf = row["not"] if "not" in row else row
                if "c" not in leaf:
                    return []                  # shape this window cannot show
            groups.append(rows)
        return groups

    # -- result ----------------------------------------------------------------
    def _build(self):
        """-> normalised policy or None; raises ValueError for invalid input."""
        nodes = [g.node() for g in self.groups if g.node()]
        if not nodes:
            return None
        tree = {"any": nodes} if len(nodes) > 1 else nodes[0]
        policy.canonical(tree)                                   # validates (and checks the size)
        return policy.normalize(tree)

    def _accept(self) -> None:
        try:
            node = self._build()
            if node and self.bind_check.isChecked():
                binding.alternatives(node, self.keyfiles)        # too many computers? key file missing?
        except ValueError as exc:
            return self._show(f'<span style="color:{ui.ERROR}">{exc}</span>')
        self.policy = node
        self._store_options()
        self.accept()

    def _clear(self) -> None:
        self.policy = None
        self._store_options()
        self.accept()

    def _store_options(self) -> None:
        self.recovery = self.recovery_check.isChecked()
        self.bind = self.bind_check.isChecked()
        used = set(_keyfile_fps(self.policy)) if self.policy else set()
        self.keyfiles = {fp: h for fp, h in self.keyfiles.items() if fp in used}

    def _binding_html(self, node) -> str:
        """What binding does for these conditions (shown after 'Test on this PC')."""
        if not self.bind_check.isChecked() or not (policy.leaf_types(node) & BOUND_KINDS):
            return ""
        try:
            ways = [w for w in binding.alternatives(node, self.keyfiles) if w]
        except ValueError as exc:
            return f'<br><span style="color:{ui.ERROR}">{exc}</span>'
        text = f"Bound to the key: {len(ways)} way{'s' if len(ways) != 1 else ''} to open."
        loose = binding.unbound_groups(node)
        if loose:
            text += (f" Group {', '.join(map(str, loose))} has nothing to bind: the password alone "
                     "opens it (the conditions are only checked).")
        return f'<br><span style="color:{ui.FG_DIM}">{text}</span>'

    def _show(self, html: str) -> None:
        self.report.setText(html)

    def _test(self) -> None:
        try:
            node = self._build()
        except ValueError as exc:
            return self._show(f'<span style="color:{ui.ERROR}">{exc}</span>')
        if node is None:
            return self._show("No conditions: the file opens with the password alone.")
        self.test_button.setEnabled(False)
        self._show("Checking...")
        self._tested_node = node
        self._runner = TestRunner(node, self)
        self._runner.done.connect(self._tested)
        self._runner.start()

    def _tested(self, result, lines) -> None:
        self.test_button.setEnabled(True)
        marks = {True: (ui.OK, "✓"), False: (ui.ERROR, "✗"), None: (ui.FG_DIM, "?")}
        rows = "".join(f'<span style="color:{marks[ok][0]}">{marks[ok][1]}</span> {text}<br>'
                       for ok, text in lines)
        verdict = {True: (ui.OK, "The conditions are met on this PC right now."),
                   False: (ui.ERROR, "NOT met on this PC right now - you would lock yourself out "
                                     "(unless you keep the recovery key)."),
                   None: (ui.FG_DIM, "Cannot be checked right now (no internet?). "
                                     "Unknown always means: the file stays closed.")}[result]
        self._show(f'{rows}<b style="color:{verdict[0]}">{verdict[1]}</b>'
                   + self._binding_html(self._tested_node))

    def done(self, code: int) -> None:
        if self._runner is not None and self._runner.isRunning():
            self._runner.wait(5000)
        super().done(code)
