<p align="center">
  <img src="docs/banner.png" alt="EncryptX - encrypt, decrypt and verify files from the Windows right-click menu" width="100%">
</p>

<p align="center">
  <a href="https://github.com/AbyoAI/EncryptX/actions/workflows/tests.yml"><img src="https://github.com/AbyoAI/EncryptX/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-3794FF" alt="Windows 10/11">
  <img src="https://img.shields.io/badge/python-3.9%2B-3794FF" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/license-AGPL--3.0-95C595" alt="AGPL-3.0">
</p>

**EncryptX** encrypts and decrypts files and folders, calculates checksums, and can open a file
only under **conditions** (time, place, computer), from the Windows Explorer right-click menu or
from a small drag & drop window.

```
Right-click a file or folder  >  EncryptX  >  Encrypt | Decrypt | Checksum
```

<p align="center">
  <img src="docs/screenshots/overview.png" alt="EncryptX windows" width="100%">
</p>

## Features

**Encryption**
- 9 authenticated algorithms: AES-256/192/128-GCM, ChaCha20-Poly1305, AES-256-CCM, AES-256-OCB3,
  and AES-256-CBC / AES-256-CTR / Camellia-256-CBC combined with HMAC-SHA256.
- Password-based keys with **Scrypt** or **PBKDF2-SHA256**.
- **Streaming**: files are processed in 1 MiB chunks, so memory stays around 1 MiB for any file size.
  Folders are streamed as well, with no temporary archive on disk.
- The `.encx` file looks like random data. The original name, the algorithm and all settings are
  encrypted, and there are no magic bytes. Optional random output names ("Hide file names").
- Optional compression (already compressed formats such as `.zip`, `.jpg`, `.mp4` are skipped).
- Optional **end-to-end checksum**: the hash of the original data is stored inside the encrypted
  file and compared again after decryption.
- **Always verified**: right after encrypting, the new file is decrypted in the background
  (nothing is written) and compared with the original. A broken result never replaces your data.
- **TrueDestroy**: optionally overwrites the original with random data before deleting it
  (after the verification only).

**Conditions** (open the file only when...)
- Combine conditions with **AND / OR / NOT**: time (after / before / between), public IP or range,
  country, computer (hardware id), operating system, computer name, Microsoft Entra tenant,
  Wi-Fi access point (BSSID) and a **key file** (for example on a USB stick).
- **Bound to the key**: the values of the computer, the tenant and the key file go *into* the
  encryption key. Without them the file cannot be opened at all - even by someone who knows the password
  and removes the checks from the program.
- The time comes from **Google NTP** (`time.google.com`), cross-checked over HTTPS - never from the
  local clock. The country comes from the public IP.
- The conditions are stored **encrypted** and bound into the encryption: editing or removing them breaks the file.
- Every refusal (wrong password, unmet conditions, damaged file) shows the **same message** and takes
  the **same time**, so nothing tells which one it was.
- Optional **recovery key**: opens the file without the conditions. "Test on this PC" shows
  whether you would lock yourself out.

**Checksum**
- 11 algorithms in one pass over the data: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512,
  SHA3-256, SHA3-512, BLAKE2b, BLAKE2s, CRC32.
- Paste a hash to compare: the matching algorithm turns green, otherwise you see "No match".
  Accepts upper or lower case and whole `sha256sum` lines.
- Works on files and folders. A folder checksum covers names, sizes and contents in a fixed order.

**Interface**
- Classic dark, flat design with a soft fade-in and smooth progress.
- A compact window for each right-click action, and a full window with drag & drop.
- Several selected files open in **one** window.
- Per-user installer (no admin rights) that adds the right-click menu and the `.encx` icon.

## Screenshots

| Full window | Decrypt with checksum verification |
|:---:|:---:|
| <img src="docs/screenshots/main-encrypt-done.png" width="440"> | <img src="docs/screenshots/main-decrypt.png" width="440"> |

| Right-click: Encrypt | Right-click: Decrypt | Right-click: Checksum |
|:---:|:---:|:---:|
| <img src="docs/screenshots/context-encrypt-done.png" width="290"> | <img src="docs/screenshots/context-decrypt.png" width="290"> | <img src="docs/screenshots/context-checksum.png" width="290"> |

<p align="center"><img src="docs/screenshots/conditions.png" alt="Conditions window" width="62%"></p>

<sub>Screenshots are rendered from the real interface with the Inter font and a drawn window frame.
On Windows the window uses the system title bar and Segoe UI.</sub>

## Requirements

**To use it**
- Windows 10 or 11 (64-bit). Install with the setup file from the
  [Releases](https://github.com/AbyoAI/EncryptX/releases) page.

**To run or build from source**
- Python 3.9 or newer
- [`PySide6-Essentials`](https://pypi.org/project/PySide6-Essentials/) 6.6+ (the Qt interface)
- [`cryptography`](https://pypi.org/project/cryptography/) 42+
- [Inno Setup](https://jrsoftware.org/isdl.php) 6.3+ and `pyinstaller`, only to build the installer
- `pytest`, only to run the tests

The interface also starts on Linux and macOS, but the Explorer menu and installer are Windows only.

## Build from source

```powershell
git clone https://github.com/AbyoAI/EncryptX.git
cd EncryptX

py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

python run.py                      # start the full window
```

Run the tests (the GUI tests run headless):

```powershell
python -m pip install pytest
pytest
```

Build the program and the installer:

```powershell
build.bat          # PyInstaller -> dist\EncryptX\EncryptX.exe, then Inno Setup -> dist\EncryptX-Setup-2.2.0.exe
```

Run `python -m encryptx` from the `src` folder, never `python src/encryptx/app.py`: the
`encryptx.platform` sub-package would shadow Python's standard `platform` module.

## Usage

**From the right-click menu** (after installing)

| Item | Where it appears | What opens |
|---|---|---|
| EncryptX > Encrypt | any file or folder | compact Encrypt window |
| EncryptX > Decrypt | `.encx` files | compact Decrypt window |
| EncryptX > Checksum | any file or folder | Checksum window, calculating at once |

On Windows 11 the menu is under **Show more options**. Select several files and they all open in the same window.

**Encrypt**
1. Choose the algorithm and key derivation (the defaults are AES-256-GCM and Scrypt).
2. Type a password twice, or open the eye icon to see it, or press the dice icon to generate a strong one.
3. Leave **Checksum** on SHA-256 to verify the files after decryption.
4. Press **Encrypt**. Each file becomes `name.encx` (or a random name) in the output folder, which is
   the source folder when left empty.

**Conditions**: press **Set...** next to *Conditions* in the Encrypt window.
- Rows inside a group are joined by **AND**, groups are joined by **OR**, and **NOT** negates one row.
  Example: *(country = EG AND time after 1 Jan 2026) OR (computer name = OFFICE-PC AND NOT IP 198.51.100.0/24)*.
- Use **This PC / My IP / Mine / This Wi-Fi** to fill in the values of the computer you are on, and
  **Test on this PC** before you encrypt.
- **Key file**: choose any file, or **Create...** a random one (put it on a USB stick). Only a fingerprint is
  stored in the conditions. The file must stay unchanged, and you give it again when opening
  (the *Key file* box of the Decrypt window).
- **Bind computer, tenant and key-file values into the key** (on by default): see *Security notes*.
  A file can be bound to at most 7 computers / combinations.
- Keep **Create a recovery key** ticked unless you are sure. The key is shown once after encrypting.
  Save it: it is the only way in when the conditions can no longer be met (new PC, reinstalled Windows,
  no internet).
- Time conditions need internet. **If the time, the IP or any other value cannot be checked, the file stays closed.**

**Originals**: *Keep*, *Delete*, *TrueDestroy* (one random pass) or *TrueDestroy x3*. It only runs after the
verification succeeded.

**Decrypt**: enter the password (or the recovery key), the key file if the conditions use one, and press **Decrypt**. The original name is restored.
If a checksum was stored you will see "SHA-256 verified ✓". When it fails you only see
"Wrong password, conditions not met, or the file is damaged." after a few seconds - on purpose.

**Checksum**: paste a hash in the box on top (optional). The matching row turns green and scrolls into view.
Click any hash to copy it.

**Full window** (`EncryptX.exe`): drag files or folders into the list, or use **+** and **−**.
Switch between the Encrypt and Decrypt tabs.

**Command line**

```
EncryptX.exe                         full window
EncryptX.exe encrypt  "<path>" ...   compact Encrypt window
EncryptX.exe decrypt  "<file.encx>"  compact Decrypt window
EncryptX.exe checksum "<path>" ...   Checksum window
```

From source use `python run.py` instead of `EncryptX.exe`. `python run.py install-menu` and
`uninstall-menu` register or remove the Explorer menu without the installer (development only).

## Security notes

- **Nothing is custom.** All primitives come from the [`cryptography`](https://cryptography.io) library.
  EncryptX has not had an independent security audit.
- **Which conditions are a lock and which are a barrier.**
  *Bound to the key* (computer, tenant, key file): the values are part of the key, so no program change can
  skip them. Each way of opening needs the password **and** the real values; a wrong value looks exactly like a
  wrong password. Their strength is the secrecy of the value: the computer id comes from the machine id of
  Windows (122 random bits, but anybody who can read that computer's registry has it), a **tenant id is not
  secret** for a known organisation, and a key file is only as safe as the file.
  *Only checked* (time, IP, country, Wi-Fi, operating system, computer name, and everything under NOT): the
  check runs inside EncryptX on the computer that opens the file. Someone who has the password **and**
  modifies the program (it is open source) or writes their own decryptor can skip these. They still stop
  casual or accidental opening, a changed clock (time comes from Google NTP and must agree with an HTTPS answer)
  and editing the conditions (they are encrypted and mixed into the data key and every chunk).
  Time, IP, country and Wi-Fi change and cannot be put in a key; only a server holding the key would make them
  binding. A VPN changes the IP and the country. The access point is read with `netsh` (Windows 11 24H2
  needs the Location permission) and can be faked. A group of conditions with nothing bindable is opened by the
  password alone (the Conditions window tells you which one). Cloned machines share the computer id.
- **Unknown means closed.** If a value cannot be read (no internet, blocked port 123, ...) the check is
  *unknown*, never *true*, so `NOT (IP = X)` cannot be passed by unplugging the network cable.
- **Refusals look identical.** Wrong password, unmet conditions and damaged files give the same message and
  never return faster than 3 seconds, so neither the text nor the timing tells them apart. Without
  the recovery key, a file whose conditions can no longer be met is lost.
- **Your password is the key.** It is stretched with Scrypt (N=2¹⁵, r=8, p=1) or PBKDF2-HMAC-SHA256
  (600,000 iterations) and a random 16-byte salt, then split with HKDF-SHA256 into a header key and a data key.
  A weak password stays weak. Use a long one or the generator. **There is no recovery**: lose the
  password and the data is gone.
- **Tampering is detected.** Data is encrypted in 1 MiB chunks with fresh random nonces. The associated data
  binds each chunk to the file header, its position and a "last chunk" flag, so changed, reordered,
  removed or truncated chunks fail. Decryption writes to a temporary file and deletes it on any error.
- **Metadata is encrypted.** The original name, algorithm, compression flag and checksum are inside the
  encrypted header and trailer (fixed size, so the name length is hidden too).
  **Still visible:** the file size (about the original size plus 1.1 KiB and 28 bytes per MiB), the `.encx`
  extension, timestamps and location. With **Hide file names** off, the output is named `original-name.encx`,
  which reveals the name.
- **Compression leaks a little.** The encrypted size shows how well the data compressed. Turn **Compress** off
  if that matters.
- **The checksum is an extra check, not extra secrecy.** It is stored encrypted and verified after decryption.
  On a mismatch the result is marked as failed and the encrypted file is kept. Folder checksums use
  EncryptX's own format and will not match other tools. File checksums are the standard hashes.
- **Comparing hashes.** MD5, SHA-1 and CRC32 detect accidental damage only; they are not collision resistant.
  A match only proves anything if the reference hash came from a source you trust. Prefer SHA-256 or stronger.
- **TrueDestroy is best effort.** It overwrites the file in place, flushes it to disk, renames and deletes it.
  On an **SSD / NVMe** the drive may keep old copies in cells the operating system cannot reach (EncryptX
  warns when it detects an SSD); for those drives use full-disk encryption and destroy the key, or the drive's
  secure erase. It also cannot reach backups, shadow copies, File History or cloud copies. *Delete* is the
  normal operating-system delete and wipes nothing.
- **Verification** proves the encryption works and the data comes back identical. It reads the file from the
  cache, so it does not detect damage that happens later: keep backups of important data.
- **Out of scope.** The password stays in memory while a window is open and cannot be reliably wiped.
  Encryption does not protect against malware, keyloggers, or anyone who can reach the unlocked files.
- **Folders.** Symbolic links are skipped, owner names are not stored, and extraction rejects any path that
  would leave the destination folder.
- **Compatibility.** Files made by EncryptX 1.x cannot be opened by 2.x. Files made by 2.0 still open;
  files made by 2.1 and later cannot be opened by 2.0.

Found a vulnerability? Please report it privately through **Security > Report a vulnerability** on the
GitHub repository instead of opening a public issue.

## Project layout

```
src/encryptx/
    app.py                          entry point / command line
    crypto/modern.py                streaming authenticated encryption
    core/file_operations.py         encrypt, decrypt, checksum, verification (no GUI)
    core/policy.py                  conditions: AND / OR / NOT, canonical form
    core/binding.py                 puts condition values into the key (key slots)
    core/secure_delete.py           TrueDestroy
    gui/styles.py                   dark flat theme and icons
    gui/widgets.py                  buttons, source list, progress bar, hash boxes
    gui/forms.py                    Encrypt / Decrypt option panels
    gui/conditions_dialog.py        the Conditions window
    gui/jobs.py                     background thread and shared run controller
    gui/main_window.py              the full window
    gui/dialogs.py                  the compact right-click windows
    platform/environment.py             NTP time, public IP, computer id, tenant
    platform/drive_info.py              SSD detection (for the TrueDestroy warning)
    platform/windows_context_menu.py    Explorer menu (development helper)
    platform/single_instance.py         many selected files -> one window
assets/                             logo and .encx file icon
docs/                               banner and screenshots
installer/EncryptX.iss              Inno Setup script (installs and writes the registry keys)
tests/                              pytest (core and headless GUI tests)
```

## License

GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).
