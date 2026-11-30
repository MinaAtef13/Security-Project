# SecureVoice — Offline Windows deployment (Phase 8)

Goal: the **same build** runs on all three lab laptops. Nothing is downloaded at runtime, and no code is changed on the laptops. Endpoint secrets travel separately and **never** reach the relay laptop.

## 1. Build the release (development laptop, once per version)

```powershell
.venv\Scripts\python.exe tools\package_release.py
```

The output goes to `dist\SecureVoice-<version>-<build>\` and the matching `.zip`. The package contains:
- `src\`, `tools\`, `deploy\`, `docs\`, `tests\`;
- the pinned `requirements*.txt`;
- `wheelhouse\` with every pinned wheel for Python 3.12 / Windows x64, about 100 MB;
- `BUILD.json`, holding the version and build ID;
- `SHA256SUMS.txt`, holding a hash of every file.

What the build refuses or skips:
- it **refuses** to run if a `.svkey` file or a `keys\` folder is among the files;
- it never packages WAV audio, recordings, results or caches.

The build ID is a content hash of the code in `src\securevoice`. The secure handshake exchanges it and refuses a peer with a different build ("software build mismatch"). It is also shown in every window title and printed by every command-line tool.

## 2. Copy to the laptops

1. Copy the zip by USB stick to Laptops A, B and C. Record the zip's SHA-256 from the build output.
2. On each laptop, check the hash:

   ```powershell
   Get-FileHash <zip> -Algorithm SHA256
   ```

3. Unzip **close to the drive root**, for example `C:\SecureVoice-0.3.0-<build>\`.
   - PySide6 contains files about 175 characters deep below `.venv\`.
   - Windows' 260-character path limit therefore needs a folder path of **80 characters or fewer**, unless long paths are enabled.
   - The installer checks this and refuses with a message; this was found in Phase 8 testing (PK-03/PK-04).
4. If a laptop has no Python 3.12 64-bit, install `python-3.12.10-amd64.exe` first. The release does not download it; bring the installer on the same USB stick if needed.

## 3. Install and self-test (each laptop)

```powershell
deploy\install.cmd
```
```powershell
deploy\selftest.cmd
```

`install.cmd` does the following, in order:
1. Runs the preflight: Python 3.12 64-bit, folder path length, `wheelhouse\` present.
2. Creates `.venv` and installs with `pip --no-index --find-links wheelhouse`, so no internet is needed.
3. Creates the synthetic WAV fixtures.
4. Runs `tools\diagnose.py --verify`, which checks:
   - every file against `SHA256SUMS.txt`, and the build ID;
   - the pinned package versions;
   - the audio devices;
   - the IPv4 interfaces, network profile, firewall rule and port;
   - which key bundles are present (their names only, never their content).

`selftest.cmd` runs the unit tests offline.

**Compare the printed build (`0.3.0+xxxxxxxxxxxx`) on all three laptops before the lab.**

## 4. Provision the key bundle (endpoints only)

On Laptop C (Destination), create the bundle with GUI → *Create new…*, or:

```powershell
.venv\Scripts\python.exe tools\keygen.py new keys\lab.svkey
```

Copy it by USB **only** to Laptop A (Source), then wipe it from the USB stick. Laptop B (relay) must never receive it:
- `deploy\run_relay.cmd` runs `diagnose.py --role relay`, which reports **FAIL** if any `.svkey` is found in the usual folders (the release folder, `%LOCALAPPDATA%\SecureVoice\keys`, Desktop, Documents, Downloads);
- the relay software has no option to load keys (test RL-04).

Compare the key fingerprint shown on A and C; it is public. Delete the bundles after the lab.

## 5. Network preparation (Destination C and relay B)

1. Set the lab Wi-Fi to **Private**: Settings → Network → the Wi-Fi network → *Private*, or as administrator:

   ```powershell
   Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
   ```

2. Open the lab port for the Private profile only, as administrator:

   ```powershell
   powershell -ExecutionPolicy Bypass -File deploy\firewall_open.ps1
   ```

   - C needs port 50020; B needs 50021. The script opens both by default; use `-Ports 50020` to restrict it.
   - When Windows asks whether to allow Python on networks, allow **Private** only.
3. Before any listener starts, test each hop with `tools\lan_check.py`; see [lab_procedure.md](lab_procedure.md).

## 6. Run

| Laptop | Start | Role |
|---|---|---|
| C | `deploy\run_destination.cmd` | Destination: LAN lab mode, bind C's IP, port 50020, **Listen** first |
| B | `deploy\run_relay.cmd` | Lab relay: listen on B's IP:50021, destination C's IP:50020, **Start relay** |
| A | `deploy\run_source.cmd` | Source: LAN lab mode, remote = **B's** IP:50021, **Connect** |

The relay connects to the Destination at the moment the Source connects, after checking that its first frame is a SecureVoice HELLO.

## 7. After the lab

- Remove the firewall rule, as administrator: `powershell -ExecutionPolicy Bypass -File deploy\firewall_close.ps1`.
- Set the network back to Public if you changed it.
- Delete `.svkey` files from A and C, and recorded WAVs.
- Copy the redacted evidence to the analysis laptop; see the lab procedure.
