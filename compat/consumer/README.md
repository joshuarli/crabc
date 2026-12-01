# Downstream consumer

Post-F2 proof that a real third-party C project builds against an installed
crabc x86-64 sysroot and runs. The consumer is zlib 1.3.1, pinned in
[manifest.toml](manifest.toml) by source URL and SHA-256. It is a test input,
not a runtime dependency.

The runner compiles zlib's `test/example.c` and `test/minigzip.c` with the
installed static-PIE driver, runs zlib's own example suite, and round-trips a
deterministic 256 KiB payload through `minigzip`. It records the archive,
product, driver and binary digests, every command's raw output and the
resulting report in `.work/x86_64/downstream-consumer/`.

## Run

```sh
./scripts/dev-x86_64.sh downstream-consumer-fetch
P=$PWD/.work/x86_64/feature-complete/out/static/products/primary
./scripts/dev-x86_64.sh downstream-consumer \
  --static-product "$P" \
  --archive "$PWD/.work/x86_64/downstream-consumer/zlib-1.3.1.tar.gz" \
  --work-dir "$PWD/.work/x86_64/downstream-consumer/run-1"
```

`downstream-consumer-fetch` runs on the host because the consumer container has
no network; the runner rechecks the pinned SHA-256 before extraction. The work
directory must be a fresh physical path below `.work`.

## Evidence

Run 2026-12-01 on threadripper against the accepted static product
(`product source sha256 9a45af5c…7ab573a2`): PASS. zlib 1.3.1 archive
`9a93b2b7…b72df23`, installed driver `51f6db0a…103fc7e3`, 256 KiB minigzip
round-trip `2312394b…3a415e9`. The retained report is
`.work/x86_64/downstream-consumer/run-1/report.json` in that checkout.

## Boundary

This proves one real downstream application on the installed static sysroot.
It does not replace the accepted seven-gate qualification, and it makes no
performance, promotion or public-support claim.
