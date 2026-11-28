# archive/crabc-x86-scratch

This orphan branch holds small run records and hand-written scratch files from
`.work/` in the x86-64 Linux clone `threadripper:~/d/crabc`. They were saved on
2026-11-28, before that `.work/` was deleted. Paths mirror `.work/`. The branch
shares no history with `main`, and nothing on `main` reads it. Its conclusions
are in the roadmap **Status** on `main`.

## Restore

```sh
mkdir -p .work && git archive origin/archive/crabc-x86-scratch | tar -x -C .work
```

## D25 M6, x86 side

`wt/d25-m6/` holds the run records of the x86 M6 candidate. It ran in
`.work/wt/d25-m6` with `--work .work/x86_64/feature-complete --profile
correctness --inputs .work/x86_64/inputs.json`. The product source digest was
`dea3c1bcc732d259b2f7d21e7cc63577321d13334f16656c94706fa16d5cd2f2` and the
core image was `sha256:b243d937…`. The run used three revisions, all on
`origin`:

1. `84a8b07b3` (`lane/d25-m6-candidate`): steps 00 to 70 passed. Step 71,
   `abi-runtime-private-facades`, failed because `loader_runtime_probe` had
   undeclared imports. `70ee00219` fixed this.
2. `c976d3d6a` (`lane/d25-m6-candidate2`): a same-product resume. Steps 71 to
   83 passed. Step 84, `qualification-chain`, failed at gate
   `capability.accounting` with "current resolver source Git object is
   unavailable". `858a98552` fixed this.
3. `33534c46b` (`lane/d25-m6-candidate3`): step 84 failed at gate
   `consumer.rust-std-lto` with `GateError: consumer gate product cohort
   changed`. The recorded and recomputed cohorts differ only in
   `/evidence/source/revision` (`c976d3d6a` against `33534c46b`). The
   `parity-ledger` step did not run.

The final summary has `complete: false` and `fresh: false`. Nothing was
accepted.

The run records are:

- `tmp/m6-prep.log`, `tmp/m6-dry.log`, `tmp/m6-run.log`, `tmp/m6-run2.log` and
  `tmp/m6-run3.log`, one per run.
- `tmp/facades.log`, a standalone rerun of `abi-runtime-private-facades`
  after `70ee00219`; it passed.
- `wt/d25-m6/.work/x86_64/feature-complete/`: `candidate.json`,
  `summary.json`, each step's records (including the `.failed-1` attempts) and
  the top-level JSON receipt of each `out/<family>/`. The physical outputs these
  files cite were not kept.
- `wt/d25-m6/.work/x86_64/qualification-receipts/` and
  `qualification-evidence/`: the two step-84 chain receipts and the evidence
  publication records.
- `wt/d25-m6/.work/x86_64/inputs.json`, `owned-static-qualification.json` and
  `owned-dynamic-qualification.json`.

## Other files

- `tmp/d25-x86-int.sh`, `tmp/x86-prep.log`, `tmp/x86-sysroot.log` and
  `tmp/x86-fifo.log`: the x86 D25 M3 and M4 integration checks from
  2026-11-24. The TSD FIFO progress reproducer passed.
- `wt/d25-m3/.work/tmp/*.log`: test logs from the D25 M3 lane. `main` holds
  the same patch as `84add0895`.
- `tmp/image.log` and `tmp/image.exit`: the 2026-11-19 Dockerfile build of the
  superseded image `crabc-core-evidence:x86_64` (`sha256:6610b286…`).
- `tmp/repin.py` and `tmp/roster.json`: an ad hoc probe of the Alpine index
  closure and roster digests, from 2026-11-19.
- `tmp/envtest.c`: a three-line `environ` probe.
- `tmp-ci.log`: a 2026-11-23 CI log. The bounded installed-product smoke
  failed because offline resolution could not find `base64ct`.

## Left out

- `worker-bridge/` and `logs/`: agent harness transcripts. They were left out
  because they may contain credentials or provider account identifiers. The
  results of their lanes are on `main`.
- Large data, and anything a tracked recipe rebuilds. The roadmap **Status** on
  `main` names each rebuild recipe.
