"""PK-01..PK-03, DG-01, LC-01, RD-01: Phase 8 offline deployment, diagnostics and lab tools."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import package_release as pr  # noqa: E402
from securevoice.version import build_id  # noqa: E402


@pytest.fixture(scope="module")
def package_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("dist")
    return pr.build(out, wheels=False, wheelhouse=ROOT / "wheelhouse", make_zip=False, python_installer=None)


def test_pk01_release_package_contents_and_integrity(package_dir):
    """PK-01 — Release package: contents, build id and SHA-256 manifest

    Expected: BUILD.json carries the installed build id and keys_included=false; the deploy scripts, tools,
    src and tests are present; no .svkey, .wav, keys\\, results\\ or caches are packaged; the manifest
    verifies, and modifying one file is reported as 'modified'"""
    info = json.loads((package_dir / "BUILD.json").read_text(encoding="utf-8"))
    assert info["build_id"] == build_id() and info["keys_included"] is False
    for rel in ("deploy/install.cmd", "deploy/run_relay.cmd", "deploy/firewall_open.ps1", "tools/diagnose.py",
                "tools/lan_check.py", "src/securevoice/version.py", "tests/unit/crypto/test_codec25.py", "README.md"):
        assert (package_dir / rel).is_file(), rel
    names = [p.relative_to(package_dir).as_posix() for p in package_dir.rglob("*") if p.is_file()]
    assert not [n for n in names if n.endswith((".svkey", ".wav", ".pyc")) or n.startswith(("keys/", "results/"))
                or "__pycache__" in n]
    assert pr.verify_manifest(package_dir) == []
    target = package_dir / "tools" / "lan_check.py"
    original = target.read_bytes()
    target.write_bytes(original + b"\n# tampered\n")
    try:
        assert any(p.startswith("modified: tools/lan_check.py") for p in pr.verify_manifest(package_dir))
    finally:
        target.write_bytes(original)


def test_pk02_packaging_refuses_key_material(tmp_path):
    """PK-02 — The packager refuses to build when a key bundle is among the files

    Expected: a planted tools\\lab.svkey or a keys\\ folder inside an included directory raises PackagingError
    naming the file; nothing is silently skipped"""
    for planted in ("tools/lab.svkey", "docs/keys/readme.txt"):
        root = tmp_path / planted.replace("/", "_")
        (root / "src" / "securevoice").mkdir(parents=True)
        (root / "src" / "securevoice" / "a.py").write_text("x = 1\n")
        p = root / planted
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("secret")
        with pytest.raises(pr.PackagingError, match="refusing to package key material"):
            pr.collect(root)


@pytest.fixture
def short_dir():
    """A short folder (Windows 260-character limit: the install root must be <= 80 characters)."""
    import tempfile
    d = Path(tempfile.mkdtemp(prefix="svpk", dir=tempfile.gettempdir()))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.mark.slow
def test_pk03_offline_install_from_wheelhouse(short_dir):
    """PK-03 — Offline install of the release package into a fresh folder works without any index

    Expected: deploy\\install.cmd passes the preflight, creates .venv using only wheelhouse\\ (pip --no-index),
    installs the pinned versions, generates the fixtures and runs diagnostics; afterwards the package still
    verifies, the installed interpreter imports securevoice with the same build id, and the crypto unit tests
    pass there"""
    if not any((ROOT / "wheelhouse").glob("*.whl")):
        pytest.skip("wheelhouse\\ is empty: run tools\\package_release.py once to fill it")
    pkg = pr.build(short_dir, wheels=True, wheelhouse=ROOT / "wheelhouse", make_zip=False, python_installer=None)
    assert len(str(pkg)) <= 80, pkg
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "PYTHONPATH")}
    env["PIP_NO_INDEX"] = "1"
    r = subprocess.run(["cmd", "/c", str(pkg / "deploy" / "install.cmd")], cwd=pkg, env=env, capture_output=True,
                       text=True, timeout=900)
    print(r.stdout[-3000:], r.stderr[-2000:])
    assert r.returncode == 0, r.stdout[-2000:]
    assert "preflight OK" in r.stdout and "Successfully installed" in r.stdout and "Install finished" in r.stdout
    py = pkg / ".venv" / "Scripts" / "python.exe"
    out = subprocess.run([str(py), "-c", "import securevoice.version as v, cryptography, PySide6; "
                          "print(v.build_id(), cryptography.__version__, PySide6.__version__)"],
                         cwd=pkg / "src", capture_output=True, text=True, timeout=120)
    assert out.stdout.split() == [build_id(), "50.0.2", "6.12.0"], out.stdout + out.stderr
    assert pr.verify_manifest(pkg) == []
    t = subprocess.run([str(py), "-m", "pytest", "tests/unit/crypto", "-q", "-p", "no:cacheprovider"], cwd=pkg,
                       capture_output=True, text=True, timeout=600)
    assert t.returncode == 0 and " passed" in t.stdout, t.stdout[-1500:]


def test_pk04_install_preflight_refuses_too_long_folder(tmp_path):
    """PK-04 — Install preflight refuses a release folder whose path is too long for PySide6 (MAX_PATH)

    Expected: with Windows long paths disabled, a 100-character folder path is refused with a message naming
    the 80-character limit and suggesting C:\\<folder>; a short folder with wheels passes; a missing
    wheelhouse is reported"""
    sys.path.insert(0, str(ROOT / "deploy"))
    import preflight
    deep = tmp_path / ("x" * max(1, 100 - len(str(tmp_path)) - 1))
    (deep / "wheelhouse").mkdir(parents=True)
    (deep / "wheelhouse" / "a.whl").write_bytes(b"")
    problems = preflight.check(deep)
    if preflight.long_paths_enabled():
        assert not [p for p in problems if "characters" in p]
    else:
        assert any("<= 80" in p and "C:\\" in p for p in problems), problems
    assert any("wheelhouse" in p for p in preflight.check(tmp_path))


def test_dg01_diagnose_relay_key_check(tmp_path, package_dir):
    """DG-01 — Diagnostics flag a key bundle on the relay laptop and verify the package

    Expected: with no .svkey in the searched folders, 'diagnose --role relay --quick --verify' reports PASS for
    'no keys on relay' and package integrity and exits 0; after planting a .svkey it reports FAIL and exits 1;
    the JSON evidence lists the results and never contains key content"""
    keydir = tmp_path / "keys_here"
    keydir.mkdir()
    env = dict(os.environ, SV_DIAG_KEY_DIRS=str(keydir))
    cmd = [sys.executable, str(package_dir / "tools" / "diagnose.py"), "--role", "relay", "--quick", "--verify",
           "--json", str(tmp_path / "d.json")]
    ok = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
    assert ok.returncode == 0, ok.stdout
    assert "[PASS] no keys on relay" in ok.stdout and "[PASS] package integrity" in ok.stdout
    (keydir / "lab.svkey").write_text('{"aes_master_key": "SECRETSECRET"}')
    bad = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
    assert bad.returncode == 1 and "[FAIL] no keys on relay" in bad.stdout
    doc = (tmp_path / "d.json").read_text(encoding="utf-8")
    assert "SECRETSECRET" not in doc and '"status": "FAIL"' in doc


def test_lc01_lan_check_serve_probe_and_failure():
    """LC-01 — LAN check tool: serve/probe on loopback, clear failure, scope limits

    Expected: a probe against a running 'serve --once' passes (exit 0) with RTT and throughput lines; a probe
    to a port with no server exits 1 with firewall / client-isolation hints; serving on 0.0.0.0 or a public
    address is refused"""
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    tool = str(ROOT / "tools" / "lan_check.py")
    srv = subprocess.Popen([sys.executable, "-u", tool, "serve", "--bind", "127.0.0.1", "--port", str(port), "--once"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert "LAN-CHECK SERVER" in srv.stdout.readline()
        p = subprocess.run([sys.executable, tool, "probe", "--host", "127.0.0.1", "--port", str(port), "--seconds", "1"],
                           capture_output=True, text=True, timeout=60)
        assert p.returncode == 0 and "RTT over 50 echoes" in p.stdout and "throughput" in p.stdout, p.stdout
        assert srv.wait(timeout=10) == 0
    finally:
        if srv.poll() is None:
            srv.kill()
    f = subprocess.run([sys.executable, tool, "probe", "--host", "127.0.0.1", "--port", str(port), "--timeout", "1"],
                       capture_output=True, text=True, timeout=60)
    assert f.returncode == 1 and "client isolation" in f.stdout
    for bad in ("0.0.0.0", "8.8.8.8"):
        r = subprocess.run([sys.executable, tool, "serve", "--bind", bad, "--port", str(port)],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode != 0 and "ERROR" in (r.stdout + r.stderr)


def test_rd01_redact_evidence(tmp_path):
    """RD-01 — Evidence redaction masks secrets and personal paths, keeps public identifiers, refuses keys

    Expected: a 64-hex key and a base64 run become [redacted]; C:\\Users\\<name>\\ becomes C:\\Users\\<user>\\;
    --mask-ip turns 192.168.137.30 into 192.168.x.x but keeps 127.0.0.1; the fingerprint and 16-hex session
    id stay readable; a .svkey file is refused and not copied"""
    import redact_evidence
    src = tmp_path / "in"
    src.mkdir()
    (src / "log.txt").write_text("key " + "ab" * 32 + " b64 " + "QUJD" * 10 + " path C:\\Users\\Alice\\x.wav "
                                 "peer 192.168.137.30 lo 127.0.0.1 fp 8432-D75A-C535-BE8E session c3c28609e601d406",
                                 encoding="utf-8")
    (src / "lab.svkey").write_text("{}")
    assert redact_evidence.main([str(src), "--out", str(tmp_path / "out"), "--mask-ip"]) == 0
    text = (tmp_path / "out" / "log.txt").read_text(encoding="utf-8")
    assert "ab" * 32 not in text and "QUJD" * 10 not in text and text.count("[redacted]") == 2
    assert "C:\\Users\\<user>\\" in text and "Alice" not in text
    assert "192.168.x.x" in text and "127.0.0.1" in text
    assert "8432-D75A-C535-BE8E" in text and "c3c28609e601d406" in text
    assert not (tmp_path / "out" / "lab.svkey").exists()
