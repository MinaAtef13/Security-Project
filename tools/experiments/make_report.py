"""Tables and Matplotlib charts from MEASURED CSVs only -> docs/performance_results.md + docs/figures/.

  .venv\\Scripts\\python.exe tools\\experiments\\make_report.py --run results\\localhost\\<run-id>
  ... --physical results\\physical\\<run-id>     (adds a physical-UAT section from supplied evidence)

Nothing is typed in by hand: every number in the generated file is read from the CSV/JSON files of the
given run folder(s). Localhost and physical results are kept in separate sections. Charts use the
validated reference categorical palette (blue / orange / aqua, light surface); values are labelled on
the marks and the same numbers are in the tables (table view).
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, read_csv  # noqa: E402

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

SURFACE, INK, INK2, MUTED, GRID, AXIS = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7"
SERIES = ["#2a78d6", "#eb6834", "#1baf7a"]           # slots 1-3: validated all-pairs (light)
CONFIG_LABEL = {"plaintext": "Plaintext baseline", "aes_only": "AES-256-GCM only", "full": "Full three-layer"}
STAGES = ["L0_encode", "L1_affine_enc", "L2_playfair_enc", "L3_aes_seal", "L3_aes_open", "L2_playfair_dec",
          "L1_affine_dec", "L0_decode"]
STAGE_LABEL = {"L0_encode": "L0 encode (4 letters/B)", "L1_affine_enc": "L1 Affine encrypt",
               "L2_playfair_enc": "L2 Playfair encrypt", "L3_aes_seal": "L3 AES-GCM seal",
               "L3_aes_open": "L3 AES-GCM open", "L2_playfair_dec": "L2 Playfair decrypt",
               "L1_affine_dec": "L1 Affine decrypt", "L0_decode": "L0 decode",
               "encrypt_total": "Encrypt total", "decrypt_total": "Decrypt total", "round_trip_total": "Round trip"}


def style(ax, xgrid=True):
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK2, labelsize=8)
    ax.grid(axis="x" if xgrid else "y", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def fig(w=6.4, h=3.0):
    f, ax = plt.subplots(figsize=(w, h), dpi=200)
    f.patch.set_facecolor(SURFACE)
    return f, ax


def save(f, path: Path, title: str):
    f.axes[0].set_title(title, loc="left", fontsize=10, color=INK)
    f.tight_layout()
    f.savefig(path, facecolor=SURFACE)
    plt.close(f)


def fmt(v, d=2):
    if v in (None, "", "None"):
        return "—"
    try:
        return f"{float(v):.{d}f}"
    except ValueError:
        return str(v)


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return out


def meta_of(d: Path) -> dict:
    p = d / "meta.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def section_env(run: Path) -> list[str]:
    metas = {d.name: meta_of(d) for d in sorted(run.iterdir()) if d.is_dir() and (d / "meta.json").exists()}
    if not metas:
        return []
    env = next(iter(metas.values()))["environment"]
    pw = env.get("power", {})
    L = ["## Test machine and software (localhost)", "",
         *table(["Item", "Value"], [
             ["CPU", env.get("cpu")], ["Logical cores", env.get("logical_cores")], ["RAM", f"{env.get('ram_gb')} GB"],
             ["OS", env.get("os")], ["Python", env.get("python")], ["SecureVoice build", env.get("securevoice")],
             ["cryptography / numpy", f"{env['packages'].get('cryptography')} / {env['packages'].get('numpy')}"],
             ["Power", f"AC={pw.get('ac_power')}, battery {pw.get('battery_pct')} %, scheme {pw.get('power_scheme')}"],
             ["Run folder", f"`{run.relative_to(ROOT).as_posix()}`"],
             ["Experiments", ", ".join(f"{k} ({v['environment']['timestamp']})" for k, v in metas.items())]]), ""]
    return L


def section_bench(run: Path, figs: Path) -> list[str]:
    d = run / "bench_pipeline"
    if not d.exists():
        return []
    m = meta_of(d)["settings"]
    summ = read_csv(d / "stage_summary.csv")
    thr = read_csv(d / "throughput_cpu.csv")
    tcp = read_csv(d / "throughput_tcp_localhost.csv")
    sizes = read_csv(d / "sizes.csv")
    full = {r["stage"]: r for r in summ if r["config"] == "full"}
    L = ["## PM-1 Per-stage processing time (isolated harness)", "",
         f"{m['frames_per_run']} frames × {m['runs']} runs = {int(full['L0_encode']['n'])} samples per stage "
         f"(after {m['warmup']} warm-up frames per run); {m['audio']}; timer {m['timer']}; GC {m['gc']}. "
         "Times in microseconds per 20 ms frame; 95 % CI is for the mean.", "",
         *table(["Stage", "n", "Mean µs", "Median µs", "p95 µs", "p99 µs", "95 % CI µs"],
                [[STAGE_LABEL[s], full[s]["n"], fmt(full[s]["mean_us"]), fmt(full[s]["median_us"]), fmt(full[s]["p95_us"]),
                  fmt(full[s]["p99_us"]), f"{fmt(full[s]['ci95_low_us'])} – {fmt(full[s]['ci95_high_us'])}"]
                 for s in STAGES + ["encrypt_total", "decrypt_total", "round_trip_total"]]), ""]
    f, ax = fig(6.4, 3.4)
    style(ax)
    ys = list(range(len(STAGES)))[::-1]
    means = [float(full[s]["mean_us"]) for s in STAGES]
    p95 = [float(full[s]["p95_us"]) for s in STAGES]
    ax.barh(ys, means, height=0.55, color=SERIES[0])
    ax.scatter(p95, ys, marker="|", s=90, color=INK2, zorder=3, label="p95")
    for y, v, q in zip(ys, means, p95):
        ax.text(max(v, q) + max(p95) * 0.02, y, f"{v:.1f}", va="center", fontsize=7, color=INK2)
    ax.set_xlim(0, max(p95) * 1.12)
    ax.set_yticks(ys, [STAGE_LABEL[s] for s in STAGES], fontsize=8, color=INK)
    ax.set_xlabel("microseconds per 20 ms frame (bar = mean, tick = p95)", fontsize=8, color=INK2)
    save(f, figs / "pm1_stage_time.png", "Full pipeline: time per stage")
    L += ["![Per-stage time](figures/pm1_stage_time.png)", ""]

    L += ["## PM-2 / PM-3 Plaintext baseline vs AES-only vs full three-layer pipeline", "",
          "Plaintext and AES-only are benchmark harnesses only; the application always uses the full pipeline. "
          "CPU throughput = frames processed (encrypt + decrypt) per second of pure processing time; "
          "TCP = one direction over 127.0.0.1, unpaced, lossless policy, byte-exact check.", ""]
    rows = []
    for c in ("plaintext", "aes_only", "full"):
        rt = next(r for r in summ if r["config"] == c and r["stage"] == "round_trip_total")
        enc = next(r for r in summ if r["config"] == c and r["stage"] == "encrypt_total")
        dec = next(r for r in summ if r["config"] == c and r["stage"] == "decrypt_total")
        xr = [float(r["x_realtime"]) for r in thr if r["config"] == c]
        tf = [float(r["frames_per_s"]) for r in tcp if r["config"] == c]
        exact = all(r["byte_exact"] == "True" for r in tcp if r["config"] == c)
        rows.append([CONFIG_LABEL[c], fmt(enc["mean_us"]), fmt(dec["mean_us"]), fmt(rt["mean_us"]), fmt(rt["p95_us"]),
                     f"{statistics.mean(xr):,.0f} ± {statistics.stdev(xr) if len(xr) > 1 else 0:,.0f}",
                     f"{statistics.mean(tf):,.0f} ± {statistics.stdev(tf) if len(tf) > 1 else 0:,.0f} (n={len(tf)})",
                     "yes" if exact else "NO", tcp[[r['config'] for r in tcp].index(c)]["frames"]])
    L += table(["Configuration", "Encrypt µs (mean)", "Decrypt µs (mean)", "Round trip µs (mean)", "Round trip p95 µs",
                "CPU × real time (mean ± SD over runs)", "TCP frames/s (mean ± SD)", "TCP byte-exact", "Frames/TCP run"], rows)
    L += ["", "Real time needs 50 frames/s per direction.", ""]
    f, ax = fig(6.4, 2.6)
    style(ax)
    cfgs = ["plaintext", "aes_only", "full"]
    vals = [float(next(r for r in summ if r["config"] == c and r["stage"] == "round_trip_total")["mean_us"]) for c in cfgs]
    ys = [2, 1, 0]
    ax.scatter(vals, ys, s=60, color=SERIES, edgecolor=SURFACE, linewidth=2, zorder=3)   # dots: log axis has no zero
    ax.set_xscale("log")
    for y, v in zip(ys, vals):
        ax.text(v * 1.25, y, f"{v:.1f} µs", va="center", fontsize=7, color=INK2)
    ax.set_ylim(-0.6, 2.6)
    ax.set_yticks(ys, [CONFIG_LABEL[c] for c in cfgs], fontsize=8, color=INK)
    ax.set_xlabel("mean round-trip processing time per frame, µs (log scale)", fontsize=8, color=INK2)
    ax.set_xlim(min(vals) / 2, max(vals) * 4)
    save(f, figs / "pm2_config_compare.png", "Processing cost per 20 ms frame by configuration")
    f, ax = fig(6.4, 2.6)
    style(ax)
    for i, c in enumerate(cfgs):
        tf = [float(r["frames_per_s"]) for r in tcp if r["config"] == c]
        ax.scatter(tf, [ys[i]] * len(tf), s=14, color=SERIES[i], alpha=0.5, zorder=2)
        ax.scatter([statistics.mean(tf)], [ys[i]], s=60, color=SERIES[i], edgecolor=SURFACE, linewidth=2, zorder=3)
        ax.text(max(tf) * 1.25, ys[i], f"{statistics.mean(tf):,.0f} fps", va="center", fontsize=7, color=INK2)
    ax.axvline(50, color=MUTED, linewidth=1, linestyle="--")
    ax.text(55, 2.35, "real-time need: 50 frames/s", fontsize=7, color=MUTED)
    ax.set_xscale("log")
    ax.set_ylim(-0.6, 2.6)
    ax.set_yticks(ys, [CONFIG_LABEL[c] for c in cfgs], fontsize=8, color=INK)
    ax.set_xlabel("frames per second over localhost TCP (large dot = mean, small dots = runs; log scale)",
                  fontsize=8, color=INK2)
    ax.set_xlim(20, max(float(r["frames_per_s"]) for r in tcp) * 4)
    save(f, figs / "pm3_tcp_throughput.png", "End-to-end throughput, one direction, 127.0.0.1")
    L += ["![Configuration comparison](figures/pm2_config_compare.png)", "",
          "![TCP throughput](figures/pm3_tcp_throughput.png)", ""]

    L += ["## PM-4 Size expansion and frame overhead (measured on real frames)", "",
          *table(["Stage", "Bytes per 20 ms frame", "× PCM", "kbit/s per direction"],
                 [[r["stage"], r["bytes_per_frame"], fmt(r["ratio_vs_pcm"], 3), fmt(r["kbit_per_s"], 1)] for r in sizes]), ""]
    f, ax = fig(6.4, 2.8)
    style(ax)
    sz = sizes[:6]
    ys = list(range(len(sz)))[::-1]
    vals = [int(r["bytes_per_frame"]) for r in sz]
    ax.barh(ys, vals, height=0.55, color=SERIES[0])
    for y, r in zip(ys, sz):
        ax.text(int(r["bytes_per_frame"]) + 30, y, f"{r['bytes_per_frame']} B (×{float(r['ratio_vs_pcm']):.3f})",
                va="center", fontsize=7, color=INK2)
    ax.set_yticks(ys, [r["stage"] for r in sz], fontsize=7, color=INK)
    ax.set_xlim(0, max(vals) * 1.35)
    ax.set_xlabel("bytes per 20 ms frame", fontsize=8, color=INK2)
    save(f, figs / "pm4_sizes.png", "Size after each layer (640 B of PCM per frame)")
    L += ["![Sizes](figures/pm4_sizes.png)", ""]
    return L


def section_detection(run: Path, figs: Path) -> list[str]:
    d = run / "detection_rates"
    if not d.exists():
        return []
    m = meta_of(d)["settings"]
    s = read_csv(d / "summary.csv")
    L = ["## PM-7 Detection of controlled relay scenarios (endpoint evidence only)", "",
         f"{m['seeds']} seeds per scenario, {m['count_per_run']} targeted frames per run where applicable, direction "
         f"{m['direction']}; {m['setting']}. Rate = detected / injected with a 95 % Wilson interval. "
         "'Safe' = no unauthenticated, duplicated or post-fault audio released.", "",
         *table(["Scenario", "Runs", "Injected", "Detected", "Rate", "95 % CI", "Safe runs", "Notes"],
                [[r["scenario"], r["runs"], r["injected"], r["detected"], fmt(r["detection_rate"], 3) if r["detection_rate"] else "n/a",
                  f"{fmt(r['wilson95_low'], 3)} – {fmt(r['wilson95_high'], 3)}" if r["wilson95_low"] else "—",
                  f"{r['safe_runs']}/{r['runs']}",
                  (f"false positives {r['false_positives']} over {r['frames_observed_ac0']} frames" if r["scenario"] == "AC-0"
                   else ("delay only: audio intact" if r["scenario"] == "AC-5" else ""))] for r in s]), ""]
    rated = [r for r in s if r["detection_rate"]]
    f, ax = fig(6.4, 3.2)
    style(ax)
    ys = list(range(len(rated)))[::-1]
    for y, r in zip(ys, rated):
        rate, lo, hi = float(r["detection_rate"]), float(r["wilson95_low"]), float(r["wilson95_high"])
        ax.plot([lo, hi], [y, y], color=SERIES[0], linewidth=2, solid_capstyle="round")
        ax.scatter([rate], [y], s=40, color=SERIES[0], edgecolor=SURFACE, linewidth=1.5, zorder=3)
        ax.text(1.05, y, f"{r['detected']}/{r['injected']}", va="center", fontsize=7, color=INK2)
    ax.set_yticks(ys, [r["scenario"] for r in rated], fontsize=8, color=INK)
    ax.set_xlim(0, 1.16)
    ax.set_xlabel("detection rate (dot) with 95 % Wilson interval (line)", fontsize=8, color=INK2)
    save(f, figs / "pm7_detection.png", "Detection rate per relay scenario")
    L += ["![Detection rates](figures/pm7_detection.png)", ""]
    return L


def section_latency(run: Path, figs: Path) -> list[str]:
    d = run / "latency"
    if not d.exists():
        return []
    m = meta_of(d)["settings"]
    s = read_csv(d / "summary.csv")
    notes = m["notes"]
    L = ["## PM-8 Latency (single-clock methods; localhost)", "",
         f"{m['audio']}; {m['seconds']:g} s per run; relay in path: {m['relay']}. "
         f"L1: {notes['L1']['uncertainty']}. L2: {notes['L2']['uncertainty']}.", "",
         *table(["Method", "Quantity", "Chunks sent / matched", "Median ms", "Mean ms", "p95 ms", "p99 ms", "Max ms"],
                [[r["measure"], r["field"], f"{r['chunks_sent']} / {r['chunks_matched']}", fmt(r["median"]), fmt(r["mean"]),
                  fmt(r["p95"]), fmt(r["p99"]), fmt(r["max"])] for r in s]), ""]
    if "validation" in notes:
        v = notes["validation"]
        L += [f"**Method validation:** the relay delayed one S2D frame by {v['injected_delay_ms']} ms (AC-5); the echo "
              f"measurement showed a peak net round trip of {fmt(v['max_net_rtt_ms'])} ms over a median of "
              f"{fmt(v['median_net_rtt_ms'])} ms, i.e. +{fmt(v['measured_increase_ms'])} ms (error {fmt(v['error_ms'])} ms).", ""]
    f, ax = fig(6.4, 2.8)
    style(ax, xgrid=False)
    ax.grid(axis="both", color=GRID, linewidth=0.6)
    series = [("L1_oneway", "oneway_ms", "L1 one-way (same machine)"),
              ("L2_echo", "oneway_est_ms", "L2 echo: net RTT / 2")]
    for i, (sub, field, label) in enumerate(series):
        p = d / sub / "per_chunk.csv"
        if not p.exists():
            continue
        v = sorted(float(r[field]) for r in read_csv(p) if r.get(field) not in (None, "", "None"))
        ax.plot(v, [(k + 1) / len(v) for k in range(len(v))], color=SERIES[i], linewidth=2, label=label)
    ax.set_xlabel("one-way application latency, ms", fontsize=8, color=INK2)
    ax.set_ylabel("cumulative fraction of chunks", fontsize=8, color=INK2)
    ax.legend(fontsize=7, frameon=False, labelcolor=INK)
    save(f, figs / "pm8_latency_cdf.png", "Localhost one-way latency distribution")
    L += ["![Latency CDF](figures/pm8_latency_cdf.png)", ""]
    return L


def section_cryptanalysis(run: Path, figs: Path) -> list[str]:
    d = run / "classical_cryptanalysis"
    if not d.exists():
        return []
    m = meta_of(d)["settings"]
    s = read_csv(d / "summary.csv")
    aes = read_csv(d / "aes_contrast.csv")
    aff = read_csv(d / "affine.csv")
    mean = lambda rows, k: statistics.mean(float(r[k]) for r in rows)  # noqa: E731
    L = ["## CA Classical-layer cryptanalysis vs AES-256-GCM (offline harness, synthetic audio)", "",
         f"{m['keys']} random key bundles × {m['seconds']:g} s per target; {m['note']}; attacker prior: "
         f"{m['training_signal']}.", "",
         *table(["Target", "Distinct digraphs", "Known-plaintext bytes to full codebook (median / max)",
                 "Decryption after known plaintext", "Ciphertext-only: codebook entries correct (mean / min)",
                 "Ciphertext-only byte accuracy", "Recovered-sample correlation"],
                [[r["target"], f"{r['distinct_digraphs_min']}–{r['distinct_digraphs_max']}",
                  f"{r['kp_bytes_needed_median']} / {r['kp_bytes_needed_max']}",
                  f"{float(r['kp_byte_accuracy_min']) * 100:.1f} % (all {r['kp_complete_runs']} runs)",
                  f"{r['co_entries_correct_mean']} / {r['co_entries_correct_min']} of 16",
                  f"{float(r['co_byte_accuracy_mean']) * 100:.1f} %", fmt(r["co_sample_correlation_mean"], 3)] for r in s]), "",
         *table(["Quantity (mean over keys)", "Classical layers alone", "Full pipeline (AES-256-GCM)"],
                [["Symbol entropy (bits)", f"{mean(aes, 'classical_symbol_entropy_bits'):.3f} per digraph",
                  f"{mean(aes, 'gcm_byte_entropy_bits'):.4f} per byte"],
                 ["Mutual information with the plaintext nibble (bits)",
                  f"{mean(aes, 'mi_plain_nibble_vs_classical_bits'):.3f} (= nibble entropy {mean(aes, 'plain_nibble_entropy_bits'):.3f})",
                  f"{mean(aes, 'mi_plain_nibble_vs_gcm_bits'):.4f} (estimator bias {mean(aes, 'mi_expected_bias_bits'):.4f})"],
                 ["Chi-square vs uniform bytes (255 dof)", "—", f"{mean(aes, 'gcm_chi_square_255dof'):.1f}"]]), "",
         f"Affine alone: exhaustive search over {aff[0]['keys_tried']} keys found exactly the true key in "
         f"{sum(r['true_key_found'] == 'True' for r in aff)}/{len(aff)} runs (mean {mean(aff, 'search_ms'):.1f} ms); "
         f"the two-letter algebraic solve was correct in {sum(r['two_letter_solve_correct'] == 'True' for r in aff)}/{len(aff)}.", ""]
    fr = read_csv(d / "frequencies.csv")
    cls = [float(r["fraction"]) for r in fr if r["series"].startswith("classical") and "speech" in r["series"]]
    gcm = [float(r["fraction"]) for r in fr if r["series"].startswith("AES")]
    f, axes = plt.subplots(1, 2, figsize=(6.4, 2.6), dpi=200)
    f.patch.set_facecolor(SURFACE)
    for ax, vals, color, title, xl in ((axes[0], cls, SERIES[0], "Classical layers alone: 16 symbols", "symbol rank (1-16)"),
                                       (axes[1], gcm, SERIES[1], "Full pipeline: AES-GCM bytes", "byte value rank (1-256)")):
        style(ax, xgrid=False)
        ax.grid(axis="y", color=GRID, linewidth=0.6)
        ax.bar(range(1, len(vals) + 1), vals, width=0.8, color=color)
        ax.set_title(title, fontsize=9, color=INK, loc="left")
        ax.set_xlabel(xl, fontsize=8, color=INK2)
    axes[0].set_ylabel("fraction of symbols", fontsize=8, color=INK2)
    axes[1].set_ylim(0, max(gcm) * 3)
    f.tight_layout()
    f.savefig(figs / "ca_symbol_frequencies.png", facecolor=SURFACE)
    plt.close(f)
    L += ["![Symbol frequencies](figures/ca_symbol_frequencies.png)", ""]
    return L


def _metrics(p: Path) -> list[dict]:
    return read_csv(p) if p.exists() else []


def section_rehearsal(run: Path, figs: Path) -> list[str]:
    d = run / "rehearsal_3proc"
    if not d.exists():
        return []
    m = meta_of(d)["settings"]
    sums = json.loads((d / "all_summaries.json").read_text(encoding="utf-8"))
    L = ["## Localhost three-role rehearsal (3 OS processes, real time, both directions)", "",
         f"{m['topology']}; {m['audio']}; {m['seconds']:g} s per direction per scenario. Attack parameters: "
         f"{json.dumps(m['attack_args'])}.", "",
         *table(["Scenario", "Exit codes S/D/R", "Same build", "S2D byte-exact", "D2S byte-exact", "S2D missing chunks",
                 "Dest auth fail / gaps / replays", "Source auth fail", "Relay wire size", "Wall s"],
                [[s["scenario"], "/".join(str(s["exit_codes"][k]) for k in ("source", "destination", "relay")),
                  "yes" if len(set(s["builds"].values())) == 1 else "NO", s["s2d_byte_exact"], s["d2s_byte_exact"],
                  s["s2d_missing_chunks"], f"{s['destination']['auth_failures']} / {s['destination']['seq_gaps']} / "
                  f"{s['destination']['seq_rejects']}", s["source"]["auth_failures"], s["relay_wire_size"], s["wall_s"]]
                 for s in sums]), ""]
    rows = []
    ac0 = d / "AC-0"
    for role in ("source", "destination", "relay"):
        mr = _metrics(ac0 / f"{role}_metrics.csv")[1:]   # first row includes process start-up
        if not mr:
            continue
        cpu = [float(r["cpu_pct_one_core"]) for r in mr]
        rss = [float(r["rss_mb"]) for r in mr if r["rss_mb"]]
        rows.append([role, len(mr), fmt(statistics.mean(cpu), 1), fmt(max(cpu), 1),
                     fmt(statistics.mean(cpu) / (meta_of(d)["environment"]["logical_cores"] or 1), 2),
                     fmt(statistics.mean(rss), 1), fmt(max(float(r["peak_rss_mb"]) for r in mr), 1)])
    if rows:
        L += ["### PM-5 / PM-6 CPU, memory and interruptions during the AC-0 rehearsal", "",
              *table(["Process", "1 s samples", "CPU % of one core (mean)", "CPU % one core (max)", "CPU % of machine (mean)",
                      "Working set MB (mean)", "Peak working set MB"], rows), ""]
        intr = []
        for role in ("source", "destination"):
            mr = _metrics(ac0 / f"{role}_metrics.csv")
            if mr:
                last = mr[-1]
                gaps = [float(r["rx_max_gap_ms"]) for r in mr[1:] if r.get("rx_max_gap_ms") not in ("", None, "None")]
                intr.append([role, last["seq_gaps"], last["send_dropped"], last["auth_failures"],
                             fmt(max(gaps) if gaps else None, 1), fmt(statistics.median(gaps) if gaps else None, 1)])
        L += table(["Receiver", "Sequence gaps", "Send drops", "Auth failures", "Largest gap between received chunks ms",
                    "Median of per-second largest gap ms"], intr) + [
            "", "Speaker underruns are not applicable here (WAV sinks); they are recorded in the physical runs.", ""]
        f, ax = fig(6.4, 2.8)
        style(ax, xgrid=False)
        ax.grid(axis="y", color=GRID, linewidth=0.6)
        for i, role in enumerate(("source", "destination", "relay")):
            mr = _metrics(ac0 / f"{role}_metrics.csv")[1:]
            ax.plot([float(r["t_s"]) for r in mr], [float(r["cpu_pct_one_core"]) for r in mr], color=SERIES[i],
                    linewidth=2, label=role.title())
        ax.set_xlabel("time, s", fontsize=8, color=INK2)
        ax.set_ylabel("CPU, % of one logical core", fontsize=8, color=INK2)
        ax.legend(fontsize=7, frameon=False, labelcolor=INK, ncol=3)
        save(f, figs / "pm6_cpu_rehearsal.png", "CPU per process during the 60 s AC-0 rehearsal")
        L += ["![CPU during rehearsal](figures/pm6_cpu_rehearsal.png)", ""]
    return L


def section_physical(phys: Path | None) -> list[str]:
    manual = json.loads((ROOT / "tests" / "manual_tests.json").read_text(encoding="utf-8"))
    L = ["## Physical UAT (three laptops) — separate from the localhost results above", ""]
    if phys is None or not phys.exists():
        L += ["**NOT RUN.** No physical evidence has been supplied yet; no physical numbers are reported.", ""]
    else:
        L += [f"Evidence folder: `{phys.relative_to(ROOT).as_posix()}` (supplied by the team).", ""]
        for sub in sorted(p for p in phys.iterdir() if p.is_dir()):
            for csvp in sorted(sub.glob("summary*.csv")):
                rows = read_csv(csvp)
                if rows:
                    L += [f"### {sub.name} / {csvp.name}", "", *table(list(rows[0]), [list(r.values()) for r in rows]), ""]
    L += table(["ID", "Test", "Status", "Evidence"],
               [[m["id"], m["title"], m["status"], m["evidence"] or "—"] for m in manual])
    return L + [""]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", required=True)
    ap.add_argument("--physical")
    ap.add_argument("--out", default=str(ROOT / "docs" / "performance_results.md"))
    args = ap.parse_args(argv)
    run = Path(args.run).resolve()
    figs = Path(args.out).parent / "figures"
    figs.mkdir(parents=True, exist_ok=True)
    L = ["# SecureVoice — Performance results (generated)", "",
         f"Generated by `tools/experiments/make_report.py` from `{run.relative_to(ROOT).as_posix()}`. Do not edit by "
         "hand: rerun the experiments and this script. Methods and limitations: [performance.md](performance.md).", ""]
    for part in (section_env, ):
        L += part(run)
    for part in (section_bench, section_detection, section_cryptanalysis, section_latency, section_rehearsal):
        L += part(run, figs)
    L += section_physical(Path(args.physical).resolve() if args.physical else None)
    Path(args.out).write_text("\n".join(L), encoding="utf-8", newline="\n")
    print(f"report: {args.out}; figures: {figs}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
