# SecureVoice — Requirements-to-rubric evidence checklist (CS 401, 20 marks)

Status as of 2026-11-30:
- **DONE**: complete, with evidence in the repository;
- **PARTIAL**: done but with a stated gap;
- **PENDING**: needs the team's input or the physical lab.

| Rubric item | Marks | Evidence | Status | Missing or unverified |
|---|---|---|---|---|
| Related article(s) | 1 | `docs/references.md` v3: 9 academic + 6 standards; all DOIs checked at Crossref; RFCs, NIST, USENIX and ITU texts read; paper reference list [1]–[15] | DONE | Paywalled papers (A2, A3, A6, A8) are verified as records only (META). The textbook (T1) is not cited because its ISBN is unverified |
| Cryptography models (three algorithms) | 2 | Paper §IV (L0–L3 equations, composite model); `docs/crypto_models.md`; worked example (slide 4); CR-01…CR-09 tests | DONE | — |
| GUI | 2 | PySide6 GUI (Source, Destination, Lab relay); `docs/gui.md`; 7 real screenshots; GT-01…GT-13 | DONE | Hands-on check by the team (MT-04) NOT RUN |
| Unit tests (≥ 5 cases) | 1 | 159 unit tests passing, with IDs, expected and actual results; `docs/test_report.md` | DONE | — |
| Integration tests | 2 | 52 integration tests, including 3 processes in real time for 60 s both ways (IT-08), the MITM scenarios, the offline install and cryptanalysis | DONE | — |
| Final UAT: 3 laptops, ~1 min voice, both directions | 1 | `docs/lab_procedure.md`, release zip, `diagnose`/`lan_check`, MT-05…MT-14; localhost rehearsal of the exact topology passes | **PENDING** | The physical run and its evidence (logs, metrics, screenshots, intelligibility) |
| Cryptanalysis, passive | 2 | Relay passive view (frame sizes, entropy 7.99999 bit/byte, public metadata); classical-layer statistics and codebook recovery vs AES-GCM (CA-1…CA-5); paper §VIII-A/B; slides 5–6 | DONE (localhost) | Physical passive observation (MT-07) |
| Cryptanalysis, active | 4 | 11 relay scenarios × 20 seeds, all detected, 240/240 safe; brute-force and known-plaintext attacks on the classical layers; paper §VIII-B/C | DONE (localhost) | Physical active demonstration (MT-08, MT-10) |
| PowerPoint (5–10 slides) | 2 | `slides/SecureVoice_CS401.pptx`: 10 slides with title, authors, organisation, e-mails, problem, contents, maths and architecture model, tests, results, conclusion, future work, references, acknowledgements, native charts, security graphics, animations and transitions, speaker notes | PARTIAL | Author names and e-mails PENDING; slide 8 physical results PENDING |
| Documentation (IEEE conference format) | 2 | `paper/main.pdf` (IEEEtran conference template, 6 pages: tables, figures, charts, screenshots, statistics); `paper/SecureVoice_IEEE_overleaf.zip` | PARTIAL | Author names, e-mails and city PENDING; §VII-B physical results PENDING; acoustic latency PENDING |
| Submission time | 1 | Target: 2 days before the discussion (rubric "early submission") | **PENDING** | The discussion date is not confirmed (course sheet: weeks 10–13 of Fall 2026). **Ask the instructor** |

## Inputs needed from the team
1. Full names and e-mails of both students (paper author block, slide 1, demo script roles); optionally the city line.
2. The instructor's name, if it should appear in the acknowledgements.
3. The confirmed discussion date and the submission channel (Moodle / e-mail / printed).
4. The physical three-laptop evidence, collected with `docs/lab_procedure.md`.
5. Answers to the open instructor questions (PROJECT_STATUS §7, item 4).

## Submission checklist (do in order)
- [ ] Fill in names, e-mails and city:
  - `paper/main.tex` (author block);
  - `slides/build_slides.py` (slide 1);
  - acknowledgements in both.
- [ ] Run the physical lab and copy the redacted evidence to `results/physical/<date>-lab/`.
- [ ] Update `tests/manual_tests.json` statuses from the evidence.
- [ ] Rerun, in order:
  1. `tools/run_test_report.py`
  2. `tools/experiments/make_report.py --physical …`
  3. `tools/experiments/make_paper_assets.py`
  4. compile the paper
  5. `slides/build_slides.py`
  6. `slides/finish_deck.ps1`
- [ ] Replace the PENDING text in §VII-B and on slide 8 with the physical results. Search for `PENDING`: none may remain at submission.
- [ ] Compile on Overleaf from the zip; check that the page count and figures match the local PDF.
- [ ] Submit the PDF and PPTX at least 2 days before the confirmed discussion date.
