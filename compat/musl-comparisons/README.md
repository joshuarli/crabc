# Comparisons with musl (unfinished, unreviewed)

The programs behind the Crabc fixes of 26 and 27 December 2026, saved as they were. Nothing builds or runs them, nobody has reviewed them, and they are not meant for `main`.

Each C file prints the same lines on every run. Build it once against musl, run that one binary with both libraries, and compare the output. A line that differs is a lead, not a fault: read musl's source first.

- `edges/`: one program per area, such as signals in waiting calls (`sigm.c`), cancellation (`can.c`), fork beside busy threads (`fkm.c`, `fws.c`), spawn (`spf.c`), DNS (`dns*.c`), time zones (`tz*.c`), a full disk (`fulld.c`), math (`mt.c`, `fm.c`, `we.c`), printing and reading numbers (`pr.c`, `r5.c`), files over 2 GB (`big.c`), thread attributes and C11 threads (`at.c`), and the time of single calls (`mb.c`, `lk.c`).
- `w.sh` to `w8.sh`, `py.sh`, `soak.py`: everyday Alpine programs, among them Git, Python, nginx, PostgreSQL, Java, Node and GCC.
- `rr.sh`: runs a command in one of two Alpine roots, `musl` or `crabc`. In the second one, Crabc's loader and library take the place of musl's.
- `in.sh`: runs a command in the pinned x86-64 image without a network.

`rr.sh`, `in.sh` and `edges/pin.sh` hold the folder names of the machine that they ran on, and need the two roots that `fetch.py` filled from Alpine 3.24. Run them only in the container. Some programs start servers on 127.0.0.1 or fill a small disk.
