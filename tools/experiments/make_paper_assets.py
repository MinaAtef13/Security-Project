"""Generate the IEEE paper's data-driven assets from MEASURED files only.

  .venv\\Scripts\\python.exe tools\\experiments\\make_paper_assets.py [--run results\\localhost\\20261130-phase8]

Writes paper/generated/:
  results_macros.tex  one \\newcommand per number used in the paper (no number is typed into main.tex)
  stage_rows.tex, detection_rows.tex, test_rows.tex, ca_rows.tex   table bodies
and paper/figures/*.pdf (vector, IEEE column width, serif fonts) plus copies of the real GUI screenshots.
Sources: results/localhost/<run>/ (CSV + JSON) and reports/test_report.json (latest tools/run_test_report.py run).
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, read_csv  # noqa: E402

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PAPER = ROOT / "paper"
GEN, FIG = PAPER / "generated", PAPER / "figures"
COL_W = 3.45   # inches, IEEE conference column
BLUE, ORANGE, AQUA, INK, INK2, GRID, AXIS = "#2a78d6", "#eb6834", "#1baf7a", "#0b0b0b", "#52514e", "#e1e0d9", "#c3c2b7"
plt.rcParams.update({"font.family": "STIXGeneral", "mathtext.fontset": "stix", "font.size": 8, "axes.titlesize": 8,
                     "axes.labelsize": 8, "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
                     "pdf.fonttype": 42})


def macro_name(key: str) -> str:
    out = "sv" + "".join(w[:1].upper() + w[1:] for w in key.replace("-", " ").replace("_", " ").split())
    if not out.isalpha():
        raise ValueError(f"macro name must be letters only: {out}")
    return out


def tex_escape(s: str) -> str:
    return str(s).replace("\\", r"\textbackslash{}").replace("&", r"\&").replace("%", r"\%").replace("_", r"\_") \
        .replace("#", r"\#").replace("$", r"\$")


def style(ax, grid="x"):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK2, length=2)
    ax.grid(axis=grid, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)


def save(fig, name):
    fig.tight_layout(pad=0.3)
    fig.savefig(FIG / name)
    plt.close(fig)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", default=str(ROOT / "results" / "localhost" / "20261130-phase8"))
    args = ap.parse_args(argv)
    run = Path(args.run)
    GEN.mkdir(parents=True, exist_ok=True)
    FIG.mkdir(parents=True, exist_ok=True)
    M: dict[str, str] = {}

    # ---------------- environment
    meta = json.loads((run / "bench_pipeline" / "meta.json").read_text(encoding="utf-8"))
    env = meta["environment"]
    M.update(build=env["securevoice"], cpu=env["cpu"].replace(" w/ Radeon 780M Graphics", ""), cores=str(env["logical_cores"]),
             ram=str(env["ram_gb"]), python=env["python"], cryptography=env["packages"]["cryptography"],
             os="Windows 11")

    # ---------------- PM-1..4
    d = run / "bench_pipeline"
    summ = read_csv(d / "stage_summary.csv")
    g = {(r["config"], r["stage"]): r for r in summ}
    full = lambda st, k="mean_us": float(g[("full", st)][k])  # noqa: E731
    M.update(samples=g[("full", "L0_encode")]["n"], frames="3000", runs=str(meta["settings"]["runs"]),
             roundTripMean=f"{full('round_trip_total'):.0f}", roundTripPninetyfive=f"{full('round_trip_total', 'p95_us'):.0f}",
             encMean=f"{full('encrypt_total'):.0f}", decMean=f"{full('decrypt_total'):.0f}",
             playfairEnc=f"{full('L2_playfair_enc'):.0f}", playfairDec=f"{full('L2_playfair_dec'):.0f}",
             aesSeal=f"{full('L3_aes_seal'):.1f}", aesOpen=f"{full('L3_aes_open'):.1f}",
             aesOnlyRoundTrip=f"{float(g[('aes_only', 'round_trip_total')]['mean_us']):.2f}",
             plainRoundTrip=f"{float(g[('plaintext', 'round_trip_total')]['mean_us']):.2f}",
             classicalShare=f"{100 * (full('round_trip_total') - full('L3_aes_seal') - full('L3_aes_open')) / full('round_trip_total'):.1f}")
    thr = read_csv(d / "throughput_cpu.csv")
    M["xRealtime"] = f"{statistics.mean(float(r['x_realtime']) for r in thr if r['config'] == 'full'):.0f}"
    tcp = read_csv(d / "throughput_tcp_localhost.csv")
    for c, name in (("full", "Full"), ("aes_only", "Aes"), ("plaintext", "Plain")):
        v = [float(r["frames_per_s"]) for r in tcp if r["config"] == c]
        M[f"tcp{name}"] = f"{statistics.mean(v):,.0f}".replace(",", "{,}")
        M[f"tcp{name}Sd"] = f"{statistics.stdev(v):,.0f}".replace(",", "{,}")
    M["tcpRuns"] = str(sum(1 for r in tcp if r["config"] == "full"))
    sizes = {r["stage"]: r for r in read_csv(d / "sizes.csv")}
    wire = next(r for k, r in sizes.items() if k.startswith("full: on wire"))
    M.update(wireBytes=wire["bytes_per_frame"], wireRatio=f"{float(wire['ratio_vs_pcm']):.3f}", wireKbps=wire["kbit_per_s"])
    stage_label = [("L0_encode", "L0 encoding"), ("L1_affine_enc", "L1 Affine encryption"),
                   ("L2_playfair_enc", "L2 Playfair encryption"), ("L3_aes_seal", "L3 AES-GCM seal"),
                   ("L3_aes_open", "L3 AES-GCM open"), ("L2_playfair_dec", "L2 Playfair decryption"),
                   ("L1_affine_dec", "L1 Affine decryption"), ("L0_decode", "L0 decoding"),
                   ("encrypt_total", r"\textbf{Encrypt total}"), ("decrypt_total", r"\textbf{Decrypt total}")]
    (GEN / "stage_rows.tex").write_text("\n".join(
        f"{lab} & {full(st):.1f} & {full(st, 'median_us'):.1f} & {full(st, 'p95_us'):.1f} \\\\" for st, lab in stage_label) + "\n",
        encoding="utf-8")

    # ---------------- PM-7 detection
    det = read_csv(run / "detection_rates" / "summary.csv")
    dmeta = json.loads((run / "detection_rates" / "meta.json").read_text(encoding="utf-8"))["settings"]
    M.update(detSeeds=str(dmeta["seeds"]), detCount=str(dmeta["count_per_run"]))
    ac0 = next(r for r in det if r["scenario"] == "AC-0")
    M.update(falsePositives=ac0["false_positives"], framesACzero=f"{int(ac0['frames_observed_ac0']):,}".replace(",", "{,}"),
             safeRuns=str(sum(int(r["safe_runs"]) for r in det)), totalRuns=str(sum(int(r["runs"]) for r in det)))
    names = {"AC-1": "Ciphertext bit flip", "AC-2": "Header (AAD) tamper", "AC-3": "Replay", "AC-4": "Drop",
             "AC-5": "Delay 200 ms", "AC-6": "Forged frame + BYE", "AC-7": "Handshake salt tamper",
             "AC-8": "Corrupt length prefix", "AC-8K": "Kill both links", "AC-9": "Flood (60 forged)",
             "AC-10": "Reorder"}
    signal = {"AC-1": "auth failure", "AC-2": "auth failure", "AC-3": "replay reject", "AC-4": "gap",
              "AC-5": "audio intact", "AC-6": "auth failure", "AC-7": "key confirm.", "AC-8": "safe fail",
              "AC-8K": "link loss", "AC-9": "abort", "AC-10": "late reject"}
    rows = []
    for r in det:
        if r["scenario"] == "AC-0":
            continue
        if r["detection_rate"]:
            rate = f"{r['detected']}/{r['injected']} & [{float(r['wilson95_low']):.2f}, {float(r['wilson95_high']):.2f}]"
        else:
            rate = r"\multicolumn{2}{c}{n/a (delay only)}"
        rows.append(f"{r['scenario']} & {names[r['scenario']]} & {signal[r['scenario']]} & {rate} \\\\")
    (GEN / "detection_rows.tex").write_text("\n".join(rows) + "\n", encoding="utf-8")
    rated = [r for r in det if r["detection_rate"]]
    fig, ax = plt.subplots(figsize=(COL_W, 2.2))
    style(ax)
    ys = list(range(len(rated)))[::-1]
    for y, r in zip(ys, rated):
        lo, hi = float(r["wilson95_low"]), float(r["wilson95_high"])
        ax.plot([lo, hi], [y, y], color=BLUE, linewidth=1.6, solid_capstyle="round")
        ax.scatter([float(r["detection_rate"])], [y], s=16, color=BLUE, zorder=3, edgecolor="white", linewidth=0.8)
        ax.text(1.03, y, f"{r['detected']}/{r['injected']}", va="center", fontsize=6.5, color=INK2)
    ax.set_yticks(ys, [r["scenario"] for r in rated])
    ax.set_xlim(0.6, 1.13)
    ax.set_xlabel("Detection rate (dot) with 95% Wilson interval (line)")
    save(fig, "fig_detection.pdf")

    # ---------------- CA
    ca = run / "classical_cryptanalysis"
    cs = {r["target"]: r for r in read_csv(ca / "summary.csv")}
    aes = read_csv(ca / "aes_contrast.csv")
    aff = read_csv(ca / "affine.csv")
    mean = lambda rows, k: statistics.mean(float(x[k]) for x in rows)  # noqa: E731
    sp, ch = cs["speech_like seed 1"], cs["chirp 300-3400 Hz"]
    M.update(caKeys=sp["keys"], kpMedianSpeech=sp["kp_bytes_needed_median"], kpMaxSpeech=f"{int(sp['kp_bytes_needed_max']):,}".replace(",", "{,}"),
             kpMedianChirp=ch["kp_bytes_needed_median"], coSpeechCorrect=f"{float(sp['co_entries_correct_mean']):.0f}",
             coChirpCorrect=f"{float(ch['co_entries_correct_mean']):.0f}", coChirpCorr=f"{float(ch['co_sample_correlation_mean']):.2f}",
             coChirpByteAcc=f"{100 * float(ch['co_byte_accuracy_mean']):.1f}",
             miClassical=f"{mean(aes, 'mi_plain_nibble_vs_classical_bits'):.3f}", miGcm=f"{mean(aes, 'mi_plain_nibble_vs_gcm_bits'):.4f}",
             miBias=f"{mean(aes, 'mi_expected_bias_bits'):.4f}", gcmEntropy=f"{mean(aes, 'gcm_byte_entropy_bits'):.4f}",
             classicalEntropy=f"{mean(aes, 'classical_symbol_entropy_bits'):.3f}",
             gcmChi=f"{mean(aes, 'gcm_chi_square_255dof'):.0f}", affineSearchMs=f"{mean(aff, 'search_ms'):.1f}",
             affineKeys=aff[0]["keys_tried"])
    fr = read_csv(ca / "frequencies.csv")
    cls = [float(r["fraction"]) for r in fr if r["series"].startswith("classical") and "speech" in r["series"]]
    gcm = [float(r["fraction"]) for r in fr if r["series"].startswith("AES")]
    fig, axes = plt.subplots(1, 2, figsize=(COL_W, 1.7))
    for ax, vals, color, title in ((axes[0], cls, BLUE, "(a) Classical layers alone"), (axes[1], gcm, ORANGE, "(b) Full pipeline (AES-GCM)")):
        style(ax, "y")
        ax.bar(range(1, len(vals) + 1), vals, width=0.85, color=color, linewidth=0)
        ax.set_title(title, loc="left")
        ax.set_xlabel("Symbol rank")
    axes[0].set_ylabel("Fraction of symbols")
    axes[1].set_ylim(0, 0.02)
    save(fig, "fig_ca_freq.pdf")

    # ---------------- PM-8 latency
    lat = run / "latency"
    lmeta = json.loads((lat / "meta.json").read_text(encoding="utf-8"))["settings"]
    ls = {(r["measure"], r["field"]): r for r in read_csv(lat / "summary.csv")}
    v = lmeta["notes"]["validation"]
    M.update(loneMedian=f"{float(ls[('L1 one-way (same machine)', 'oneway_ms')]['median']):.2f}",
             lonePninetyfive=f"{float(ls[('L1 one-way (same machine)', 'oneway_ms')]['p95']):.2f}",
             ltwoNetMedian=f"{float(ls[('L2 echo', 'net_rtt_ms')]['median']):.2f}",
             ltwoOnewayMedian=f"{float(ls[('L2 echo', 'oneway_est_ms')]['median']):.2f}",
             latChunks=ls[("L2 echo", "rtt_ms")]["chunks_matched"], latSeconds=f"{lmeta['seconds']:g}",
             valInjected=str(v["injected_delay_ms"]), valMeasured=f"{v['measured_increase_ms']:.0f}", valError=f"{v['error_ms']:.0f}")
    fig, ax = plt.subplots(figsize=(COL_W, 1.8))
    style(ax, "both")
    for sub, field, label, color in (("L1_oneway", "oneway_ms", "L1: one-way, same machine", BLUE),
                                     ("L2_echo", "oneway_est_ms", "L2: echo, net RTT/2", ORANGE)):
        vals = sorted(float(r[field]) for r in read_csv(lat / sub / "per_chunk.csv") if r.get(field) not in ("", None, "None"))
        ax.plot(vals, [(i + 1) / len(vals) for i in range(len(vals))], color=color, linewidth=1.4, label=label)
    ax.set_xlabel("One-way application latency (ms)")
    ax.set_ylabel("Cumulative fraction")
    ax.legend(frameon=False, loc="lower right")
    save(fig, "fig_latency.pdf")

    # ---------------- stage time figure
    fig, ax = plt.subplots(figsize=(COL_W, 2.0))
    style(ax)
    st = ["L0_encode", "L1_affine_enc", "L2_playfair_enc", "L3_aes_seal", "L3_aes_open", "L2_playfair_dec",
          "L1_affine_dec", "L0_decode"]
    lab = ["L0 encode", "L1 Affine enc.", "L2 Playfair enc.", "L3 AES-GCM seal", "L3 AES-GCM open",
           "L2 Playfair dec.", "L1 Affine dec.", "L0 decode"]
    ys = list(range(len(st)))[::-1]
    means = [full(s) for s in st]
    p95 = [full(s, "p95_us") for s in st]
    ax.barh(ys, means, height=0.6, color=BLUE)
    ax.scatter(p95, ys, marker="|", s=40, color=INK2, zorder=3)
    for y, m_, q in zip(ys, means, p95):
        ax.text(max(m_, q) + 5, y, f"{m_:.1f}", va="center", fontsize=6.5, color=INK2)
    ax.set_yticks(ys, lab)
    ax.set_xlim(0, max(p95) * 1.15)
    ax.set_xlabel(r"Time per 20 ms frame ($\mu$s); bar = mean, tick = p95")
    save(fig, "fig_stage.pdf")

    # ---------------- rehearsal / passive observation
    reh = run / "rehearsal_3proc"
    sums = json.loads((reh / "all_summaries.json").read_text(encoding="utf-8"))
    ac0r = next(s for s in sums if s["scenario"] == "AC-0")
    # 5 decimals for the entropy so that 7.99994 is never shown as a perfect 8
    M.update(relayEntropy=f"{ac0r['relay_entropy_bits_per_byte']:.5f}", rehearsalSeconds=f"{ac0r['seconds_requested']:g}",
             rehearsalScenarios=str(len(sums)))
    cpu = {}
    for role in ("source", "destination", "relay"):
        mr = read_csv(reh / "AC-0" / f"{role}_metrics.csv")[1:]
        cpu[role] = (statistics.mean(float(r["cpu_pct_one_core"]) for r in mr), max(float(r["peak_rss_mb"]) for r in mr))
    M.update(cpuSource=f"{cpu['source'][0]:.1f}", cpuDestination=f"{cpu['destination'][0]:.1f}", cpuRelay=f"{cpu['relay'][0]:.1f}",
             rssEndpoint=f"{max(cpu['source'][1], cpu['destination'][1]):.0f}", rssRelay=f"{cpu['relay'][1]:.0f}")

    # ---------------- tests
    rep = json.loads((ROOT / "reports" / "test_report.json").read_text(encoding="utf-8"))
    rows_t = rep["main"]["rows"]
    passed = [r for r in rows_t if r["status"] == "passed"]
    by = lambda pre: sum(1 for r in passed if r["nodeid"].startswith(pre))  # noqa: E731
    M.update(testsPassed=str(len(passed)), testsFailed=str(sum(r["status"] in ("failed", "error") for r in rows_t)),
             testsNotRun=str(sum(r["status"] == "not run" for r in rows_t)),
             testsUnit=str(by("tests/unit/")), testsIntegration=str(by("tests/integration/")), testsGui=str(by("tests/gui/")))
    groups = [("Audio (capture, playback, PCM, WAV)", "tests/unit/audio/"), ("Network (framing, TCP, channel)", "tests/unit/net/"),
              ("Cryptography (L0--L3, keys, NIST CAVP)", "tests/unit/crypto/"), ("Measurement support", "tests/unit/perf/"),
              ("Secure session, MITM, processes", "tests/integration/"), ("GUI (offscreen Qt)", "tests/gui/")]
    (GEN / "test_rows.tex").write_text("\n".join(f"{n} & {by(p)} \\\\" for n, p in groups) + "\n", encoding="utf-8")

    # ---------------- write macros
    lines = ["% GENERATED by tools/experiments/make_paper_assets.py from measured files. Do not edit.",
             f"% run: {run.relative_to(ROOT).as_posix()}; tests: reports/test_report.json"]
    for k, val in M.items():
        lines.append(f"\\newcommand{{\\{macro_name(k)}}}{{{tex_escape(val) if '{' not in val else val}}}")
    # table bodies as macros (an \input inside a tabular breaks the following \midrule)
    for name, fname in (("stageRows", "stage_rows.tex"), ("detectionRows", "detection_rows.tex"), ("testRows", "test_rows.tex")):
        body = (GEN / fname).read_text(encoding="utf-8").strip()
        lines.append(f"\\newcommand{{\\{macro_name(name)}}}{{%\n{body}}}")
    (GEN / "results_macros.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")

    for src, dst in (("03_destination_full_page.png", "shot_destination.png"), ("05_lab_relay_full_page.png", "shot_relay.png"),
                     ("02_destination_window.png", "shot_destination_window.png"), ("04_lab_relay_window.png", "shot_relay_window.png")):
        shutil.copy2(ROOT / "docs" / "screenshots" / src, FIG / dst)
    print(f"{len(M)} macros, tables and figures written to {PAPER}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
