"""NT-11/NT-12: plaintext harness guards and layer independence."""

import ast
from pathlib import Path

import pytest

import securevoice
from securevoice.app.voice_link import InsecureModeError, enforce_insecure_policy
from securevoice.audio import AudioFormat, MemorySource, MicrophoneSource
from securevoice.testing.insecure_plaintext import InsecurePlaintextCodec

SRC = Path(securevoice.__file__).parent


def imports_of(py: Path) -> list[str]:
    tree = ast.parse(py.read_text(encoding="utf-8"))
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level:  # resolve relative import to an absolute package path
                pkg = py.relative_to(SRC.parent).with_suffix("").parts[:-node.level]
                mod = ".".join(pkg + ((mod,) if mod else ()))
            names.append(mod)
    return names


def test_nt11_plaintext_codec_requires_explicit_opt_in():
    """NT-11a — Plaintext test codec requires explicit opt-in

    Expected: PermissionError without the flag; insecure=True with it"""
    with pytest.raises(PermissionError):
        InsecurePlaintextCodec()
    assert InsecurePlaintextCodec(allow_insecure_plaintext=True).insecure is True


def test_nt11_address_and_source_policy():
    """NT-11b — Insecure test mode limited to localhost and synthetic sources

    Expected: InsecureModeError for non-localhost, private LAN and microphone use"""
    fmt = AudioFormat()
    fixture = MemorySource(bytes(640), fmt)
    enforce_insecure_policy(("127.0.0.1", 1), ("127.0.0.1", 2), fixture, allow_lab=False)
    with pytest.raises(InsecureModeError, match="localhost-only"):
        enforce_insecure_policy(("192.168.1.5", 1), ("192.168.1.6", 2), fixture, allow_lab=False)
    enforce_insecure_policy(("192.168.1.5", 1), ("192.168.1.6", 2), fixture, allow_lab=True)
    enforce_insecure_policy(("169.254.3.4", 1), ("169.254.9.9", 2), fixture, allow_lab=True)
    with pytest.raises(InsecureModeError, match="private"):
        enforce_insecure_policy(("192.168.1.5", 1), ("8.8.8.8", 2), fixture, allow_lab=True)
    with pytest.raises(InsecureModeError, match="microphone"):
        enforce_insecure_policy(("127.0.0.1", 1), ("127.0.0.1", 2), MicrophoneSource(fmt, backend=object()), False)


def test_nt11_normal_code_never_imports_the_test_harness():
    """NT-11c — Normal code never imports the insecure test harness

    Expected: No offending imports"""
    offenders = [str(p.relative_to(SRC)) for p in SRC.rglob("*.py")
                 if "testing" not in p.relative_to(SRC).parts
                 and any(n.startswith("securevoice.testing") for n in imports_of(p))]
    assert offenders == []


@pytest.mark.parametrize("package,forbidden", [
    ("protocol", ("securevoice.crypto", "securevoice.audio", "securevoice.net", "securevoice.app",
                  "securevoice.gui", "cryptography", "socket", "PySide6")),
    ("net", ("securevoice.crypto", "securevoice.audio", "securevoice.app", "securevoice.gui",
             "securevoice.testing", "cryptography", "PySide6", "sounddevice")),
])
def test_nt12_layer_independence(package, forbidden):
    """NT-12 — Protocol and network layers do not import higher layers

    Expected: No forbidden imports in each package"""
    bad = []
    for py in (SRC / package).glob("*.py"):
        for name in imports_of(py):
            if any(name == f or name.startswith(f + ".") for f in forbidden):
                bad.append(f"{py.name}: {name}")
    assert bad == []
