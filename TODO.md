Prefix: CRAB
Next: 80

### CRAB-9 · P2 · Harness tests assert source text instead of behavior

- **Area:** Qualification harness tests
- **Where:** compat/x86_64/tests/test_access_header_abi.py:63–79
- **Problem:** The access header test requires literal phrases in the runner. Such assertions fail on equivalent source edits and can pass even if the runner never executes the intended case. AGENTS.md requires behavioral checks. The example remains after the harness cleanup in `d8387c2bb`.
- **Recommendation:** Audit by module: delete assertions that only mirror source text where a compiled header-profile or runtime case already exercises the behavior, and replace the rest with a behavioral run; do this per family as each is touched, preserving checks that establish ABI or dispatch behavior.
- **Fix with:** test-audit
- **Effort:** L

### CRAB-10 · P2 · Native harnesses still duplicate architecture facts

- **Area:** Qualification harness / AArch64 convergence
- **Where:** compat/x86_64/native_arch.py:17–35, compat/corpus/run_x86.py:35–58 and :1205, compat/lua/run.py:1029 and :1052, compat/x86_64/qualification_candidate.py:56–57
- **Problem:** The candidate already derives its work root from `native_arch`, and the corpus and Lua runners import the same settings. The corpus still assembles the musl interpreter path in several places, and the native ARM Lua runner spells its interpreter path twice. Independent copies can drift when a producer or reader changes.
- **Recommendation:** Reuse the existing architecture settings where retained native producers and readers need the same loader or oracle facts. Migrate consumers as their families are touched. Keep architecture-specific probe data local.
- **Fix with:** single-source-of-truth
- **Effort:** L
- **Design:** docs/rfc/CRAB-8-linux-aarch64-feature-completion.md

### CRAB-43 · P2 · Nested ARM filesystem replay loses the path of a directory permission failure

- **Area:** XSH qualification
- **Where:** .github/scripts/xsh_rust.py, https://github.com/joshuarli/crabc/actions/runs/49694489489/job/153076199868 and control run 49703635476
- **Problem:** Root cause unproven. The ARM musl nested test_fs_tree_metadata_install_and_locking failed with fs-dir EACCES. XSH reports this for opening home and for creating or opening the project directory. The original run kept no path. Both byte-identical provider pairs passed four isolated attempts and one nested replay each. Both reproduce the message with XDG_CACHE_HOME=/root/.cache and pass with a private writable cache. The induced failure does not establish the original path.
- **Recommendation:** Capture the failed directory syscall, effective identity, path and permissions at the point of failure during native nested runs. Keep the original fixture and require the unmodified test to pass on both providers. Coordinate path diagnostics with XSH.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-26 · P3 · Ledger receipt replay depends on .work/<arch>/tmp and fails in promotion-closure

- **Area:** compat · qualification
- **Where:** scripts/dev-x86_64.sh promotion-closure; POSIX admission evidence under .work/<arch>/tmp
- **Problem:** POSIX admission receipts name artifacts under .work/<arch>/tmp (for example the retained companion profile requests). promotion-closure runs the ledger in a read-only container whose private tmp hides them, so its replay fails (missing or unreadable artifact), and any tmp cleanup would invalidate a retained candidate. Found while fixing step 85 (db31816bd). Qualification state: at `0d62e6011` fresh POSIX and text-family producers retain their companion evidence under the candidate. On Lisa the crypt collector passed with global tmp empty and rejected individual mutations to the request, command, compiler identity, product header and raw output. Its native inputs and evidence are retained at `~/qualification-evidence/crabc/0d62e60111dca3c426d73af29d3e634008ffb6d6/crypt-replay.tar`. The installed atomic companion also passed replay after scratch cleanup. Close this issue after read-only `promotion-closure` accepts the complete corrected candidate from a durable copy with global tmp empty.
- **Recommendation:** Have the producers keep admission inputs below the run work root instead of tmp, then make promotion-closure replay them; add a test that replays receipts with tmp empty.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-28 · P3 · Qualification cases with short bounds fail once under host load and do not reproduce

- **Area:** Qualification · asynchronous I/O, package corpus, resolver cancellation
- **Where:** compat/x86_64/owned_aio_evidence.py:71 and :727 (`fresh-signal`), compat/corpus/run_x86.py:51 and :1330 (`sqlite3`), compat/x86_64/owned_resolver_cancellation.py:142 (10 s runner bound)
- **Problem:** On Lisa at load 20–28 on 8 CPUs, the dynamic non-PIE `fresh-signal` AIO case once reported `fresh-signal-handler-close-pending=observed attempt=126`, and `sqlite3` hit its 12 s bound once while the disk was busy. The AIO row currently uses a 180 s hang guard. In the December 5 `combined-sysroot` run, the historical `dynamic-non-pie-direct-query-reuse-cancel-udp` case exited 124 with empty output. Its binary then passed 2,320 reruns and the pinned-musl control passed 1,000. The failed case took about 15 s against its 10 s bound, and a second product's container stalled for about 11 s at the same time. That points to a host stall, while the exact lifecycle failure remains unreproduced. PR #27 records the resolver observation. The current runner reports a subprocess timeout and has no `timeout-state.txt` capture.
- **Recommendation:** On recurrence, capture the blocked process state and correlate it with host stalls before changing any deadline. Check whether the corpus's 12 s limit is a correctness requirement or a hung-process guard. Preserve the AIO observation and the paired resolver control when investigating a possible runtime race.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-30 · P3 · Repeated qualification work that only a contract change can remove

- **Area:** Qualification harness
- **Where:** compat/x86_64/owned_text_math_locale_stdio_family.py:957 and :978, compat/x86_64/owned_regex_component_receipt.py:537, compat/x86_64/crabc_cc_owned_dynamic.py:26, compat/x86_64/crabc_cc_static.py:32, compat/x86_64/run_materialized_dynamic_sysroot.sh:245–246
- **Problem:** The F3 wall-time findings in PR #26 identified repeat work that carries a qualification obligation. The retained text collector still validates the matrix at entry and again before publication. The regex reader still replays the oracle, the compiler drivers suppress bytecode writes, and the dynamic comparison still builds serially. The old call counts and timings describe the F3 candidate. Current costs for the retained paths are unmeasured here.
- **Recommendation:** Measure retained steps that affect native consumer acceptance. Before removing any work, identify the receipt, oracle, or publication guarantee it provides and preserve its evidence. The second dynamic build must keep its private compiler cache.
- **Fix with:** architect
- **Effort:** M

### CRAB-41 · P3 · Paired trace observations outlast the ARM background workload

- **Area:** XSH qualification
- **Where:** .github/scripts/xsh_observe.py observe, https://github.com/joshuarli/crabc/actions/runs/49694489489/job/153086236526
- **Problem:** Both ARM diagnostic jobs stopped at the live-load guard after shard 1 finished with explicit skips. The two jobs together completed only 72 Crabc and 73 musl trace attempts out of 200 each. This leaves the stress comparison incomplete even when all four scored native shards finish.
- **Recommendation:** Run a sufficiently long bounded workload covering shard 1 on both sides. Retain every terminal event and nonzero exit. Test early load completion and verify 100 alternating pairs per job under continuous load on native ARM.
- **Fix with:** none
- **Effort:** M

### CRAB-69 · P3 · The compile cache dies of a bus error now and then

- **Area:** Tooling · kache 1.0.0
- **Where:** docker/image/lock.xsh:328 (the pinned `kache`), scripts/lanes/rust-check.sh, .github/workflows/lint.yml
- **Problem:** 9 of 418 hosted lint runs stopped at "could not compile" for some `crabc-mimalloc` test. Run 52008205489 names the signal, SIGBUS. `kache` itself died: when the compiler dies of a signal, `kache` exits with status 1 instead. The only file it maps that can change is the shared part of its SQLite index, `index.db-shm`, and the first process that opens the index cuts that file to 3 bytes. Hosted lint now runs without `kache`. Other hosted jobs and local builds still use it.
- **Recommendation:** Reproduce it in the `kache` repository with many processes that open one new index at once. Look for a second open of `index.db-shm` in one process, which drops the POSIX locks that keep the file from being cut while others map it.
- **Fix with:** lifecycle-concurrency
- **Effort:** M

### CRAB-72 · P2 · An ordinary `LANG` turns UTF-8 off

- **Area:** Scope decision · locale
- **Where:** libc/src/c_abi/x86_64/locale_multibyte.rs (`named_locale_mode`), libc/src/c_abi/x86_64/locale_objects.rs (`newlocale`), compat/x86_64/owned-locale-environment.md
- **Problem:** With `LANG=en_US.UTF-8`, `setlocale(LC_ALL, "")` returns null and the program stays in the ASCII C locale: `MB_CUR_MAX` is 1, `nl_langinfo(CODESET)` is `ASCII`, and `é` reads as one byte at a time. In pinned musl the same call returns `en_US.UTF-8` with `MB_CUR_MAX` 4 and `UTF-8`. `de_DE`, `en_US.utf8` and `LC_CTYPE=en_US.UTF-8` behave the same way. Only an unset `LANG`, `C`, `POSIX` and `C.UTF-8` work. The documents call this the fixed locale profile, so it is on purpose, but most systems set such a `LANG`. In a comparison of 760 answers from system calls, limits, names and error paths, this was the only difference from musl.
- **Recommendation:** Owner scope decision: `decision:CRAB-72/locale`.
- **Fix with:** none
- **Effort:** M

### CRAB-70 · P2 · Many common Alpine programs can't start with Crabc

- **Area:** Scope decision · package compatibility
- **Where:** compat/x86_64/public-surface.toml (exclusions), docs/roadmap.md, COMPATIBILITY-PROFILE.md
- **Problem:** The scope cut of 2026-12-13 removed functions that 204 of 5,342 programs and libraries from Alpine 3.24 need. A program that misses one ends before `main`. By group, with the number of files:
  - `random`, `srandom`, `initstate`, `setstate` (85): nginx, HAProxy, lighttpd, Redis, Valkey, PostgreSQL, wget, socat, bc, Emacs, fontconfig, libuuid, libGL, .NET, CUPS, Exim, OpenVPN, Varnish, chrony, wpa_supplicant, Asterisk, Kamailio, Transmission
  - `crypt`, `crypt_r` (35): Perl, Ruby, nginx, HAProxy, MariaDB, doas, sshd, OpenLDAP, Squid, PAM, BusyBox, Exim, CUPS, Samba, Asterisk, Apache's `htpasswd`
  - `getpass` (19): MariaDB's commands, rsync, `ip`, msmtp, Apache
  - `shmctl`, the message queue calls, `semget`, `semop`, `semtimedop` (35): Qt 5 and 6, SDL 2, Apache, mpv, JACK, Java, PostgreSQL, Perl, Cairo, ImageMagick, FFmpeg, ALSA, BusyBox, libGL, libEGL, Xvfb, NSS, Berkeley DB, Unbound
  - login records, `getutxent` and relatives (13): Java, coreutils, sudo, Emacs, PAM, xterm, Samba
  - `ether_*` (9): `ip`, tcpdump, iptables, BusyBox
  - `drand48` and relatives (25): libuuid, libfdisk, Graphviz, SASL, zsh, .NET, Varnish, mutt, `mkfs.btrfs`
  - `name_to_handle_at`, `open_by_handle_at`, `iopl`, `adjtimex`, `fanotify_*` (10): `ip`, `ss`, nsenter, hwclock, libmount, BusyBox, chrony
  - `ns_initparse`, `ns_parserr`, `ns_name_uncompress` (4): Kerberos, BusyBox, msmtp
  - `getusershell` and relatives (3): sudo, BusyBox, xterm
  - `hsearch_r` and relatives, `gcvt`, `cuserid`, `l64a`, `lfind` (6): Java's debugger, crun, Perl, libsubid
  - `strfmon_l` (1): Boost's locale library, and through it all of LibreOffice

  The first three groups alone complete 106 of the 204. tig and Sway also need `wordexp`, which stays out. With all of them supplied by a test library, the programs that were run gave the same results as with musl, apart from CRAB-72 and CRAB-77.
- **Recommendation:** Owner scope decision: `decision:CRAB-70/alpine-api`. If `crypt` returns, RustCrypto's `sha-crypt` did the work before the cut and no cryptography was written here. It covered `$5$` and `$6$`, not MD5, bcrypt or DES, which musl has. It also always wrote `rounds=5000` into its answer, so it could not check an ordinary password from `/etc/shadow`, and it refused salts that aren't canonical base64. A returning `crypt` must check such a password, with a test against musl.
- **Fix with:** none
- **Effort:** L

### CRAB-77 · P2 · iconv doesn't know Latin-1 or any other older text encoding

- **Area:** Scope decision · text encodings
- **Where:** libc/src/c_abi/x86_64/iconv.rs, docs/scope.md (the encoding profile)
- **Problem:** `iconv_open` takes ASCII, UTF-8, UTF-16LE/BE, UTF-32LE/BE and `WCHAR_T`. musl also takes `ISO-8859-1` to `-16`, the Windows and DOS code pages, KOI8, the Chinese, Japanese and Korean encodings, and plain `UTF-16`, `UTF-32` and `UCS-2`. `docs/scope.md` leaves them out on purpose. Programs that read older text then fail or show it wrong: git prints a commit message that is stored as Latin-1 as broken bytes, GLib's `g_convert` from `ISO-8859-1` fails, and Samba reports that the DOS charset `CP850` is unavailable. 93 of 3,474 programs and libraries from Alpine 3.24 call `iconv_open`, among them mutt, Vim, wget, tar, libarchive, FFmpeg, libxml2 and GnuPG. In a comparison of about 40 servers and tools this was the only new difference from musl.
- **Recommendation:** Owner scope decision: `decision:CRAB-77/encodings`. The one-byte and plain Unicode tables take 5 KB in musl; its full set takes about 140 KB.
- **Fix with:** none
- **Effort:** M

### CRAB-75 · P2 · A program that frees much memory keeps it until its next allocation

- **Area:** Allocator defaults
- **Where:** pinned mimalloc 3.5.0, `src/options.c:140,149` (`purge_delay` 1000, `arena_purge_mult` 4) and `src/arena.c:2389`; `scripts/build_x86_64_owned_sysroot.py` (`c_allocator_compile_command`)
- **Problem:** mimalloc returns freed memory to the kernel four seconds after it was freed, and only when the program calls the allocator again. A program that frees 400 MB and then waits keeps all of it for as long as it waits; musl keeps at most 39 MB. Under constant load it settles far above the live amount: about 700 MB where musl holds 30 to 115 MB, and about 160 MB where musl holds 12 MB. It is no leak: the amount stays level over 150 rounds, and it is the same on x86-64 and arm64. With `MIMALLOC_PURGE_DELAY=0` these become 33 MB or less, 35 to 127 MB, and 31 to 39 MB. A delay of 100 ms helps little under load: about 500 MB instead of 700. After two hours of steady requests, a small Node server held 55 MB where musl held 27, and a small Java server 139 MB where musl held 89, both level by then; six other servers were less than 4 MB apart.
- **Recommendation:** Owner's choice: `decision:CRAB-75/purge`. Returning memory at once made four of the five loads 1.5 to 2.5 times as slow. That is still as fast as musl or faster, except with 400 MB of 100-byte blocks (1.8 s, musl 1.5 s). `purge_delay` has no configuration macro, so the builder would need another way to set it.
- **Fix with:** none
- **Effort:** S

### CRAB-78 · P3 · A large block that grows is copied, where musl moves its pages

- **Area:** Allocator
- **Where:** `realloc` in `libc/src/allocator_mimalloc.rs`; pinned mimalloc 3.5.0, `src/alloc.c` and `src/arena.c`
- **Problem:** `realloc` reserves a quarter of spare room when a block of 1 MiB or more grows, and copies the block when the room is used up. musl moves the pages with `mremap` and copies nothing. Growing a block to 500 MB in 4 MB steps takes 1.2 s against 0.24, to 100 MB in 1 MB steps 160 ms against 46, and to 10 MB in 64 KB steps 27 ms against 5.
- **Recommendation:** Build nothing until the points below are shown. A trial that allocated the new block with the same reserve and moved the old pages into it with `mremap(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP)` took 251 ms, 51 and 14, with a reserve of an eighth 260 ms, 44 and 6. It takes pages away from under the allocator, whose record of what is mapped, committed and zero must stay true, and a mistake there corrupts memory without a sign. Show first:
  - the freed block's pages read as zero or are never counted as zero, and its commit and purge bits still hold, in an arena and in a mapping of its own;
  - memory locked with `mlock` or `mlockall`, huge pages, guard pages and a kernel older than 5.7, which has no `MREMAP_DONTUNMAP` for private memory, all fall back to the copy;
  - the shadow memory of the address and thread checkers follows the move, or those programs copy;
  - a failed move leaves both blocks whole, also when the process has reached its limit of mappings;
  - a check fails if an allocator update changes any record that the move relies on.
- **Fix with:** none
- **Effort:** L

### CRAB-76 · P3 · Every program that allocates starts later than with musl

- **Area:** Allocator startup
- **Where:** pinned mimalloc 3.5.0, `src/init.c`, `src/arena.c` and `src/prim/unix/prim.c`; `libc/src/c_abi/x86_64/allocator_mimalloc_lifecycle.rs`
- **Problem:** The first `malloc` of a process takes about 140 microseconds, against less than one with musl. It touches 55 new pages and makes about 20 system calls: three opens, five NUMA probes, two calls to `getrandom` and the first arena. Without an allocation a program starts 20 to 40 microseconds later than with musl. A shell script that runs `echo a | sed s/a/b/` 300 times takes 209 ms instead of 122, and `/usr/bin/env true` 300 times 447 instead of 327. A `configure` script takes 4 percent longer.
- **Recommendation:** Find out which of the 55 pages a small program needs. A smaller first arena (`MIMALLOC_ARENA_RESERVE=65536`) saves 30 of them and about 30 microseconds, but changed none of the scripts above by more than the noise. Weigh any change together with CRAB-75.
- **Fix with:** none
- **Effort:** M

### CRAB-79 · P3 · Remove the deliberately failing ARM test branch

- **Area:** Repository maintenance
- **Where:** `test/arm67-broken-shmget`, docs/roadmap.md
- **Problem:** The branch was a deliberate failure used to prove the ARM job. GitHub refused the agent's deletion, so the handoff left its removal to the owner. The branch still exists at `afa66b274c4a03ebadf1ba37f15d7ed51b7a5bce`.
- **Recommendation:** Owner action: `decision:CRAB-79/branch-cleanup`.
- **Fix with:** none
- **Effort:** S
