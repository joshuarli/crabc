cd ~/d/crabc/.work/wt/d25-x86-int
export TMPDIR=$PWD/.work/tmp
scripts/lanes/prepare-worktree.sh > ../../tmp/x86-prep.log 2>&1; echo prep=$?
for f in "" alloc runtime-thread runtime-thread-alloc runtime-stdio; do scripts/lanes/rust-check.sh cargo check --locked -q -p crabc-rs --no-default-features ${f:+--features $f} >/dev/null 2>&1; echo "nostd[$f]=$?"; done
scripts/lanes/rust-check.sh cargo test --locked -p crabc-rs --test signal_process --test process_system 2>&1 | grep -E "^test result" ; echo m3tests=${PIPESTATUS[0]}
for m in test_source_image_toolchain_check test_owned_classic_netdb_component_receipt; do scripts/lanes/rust-check.sh python3 -B scripts/test_python.py --module compat/x86_64/tests/$m.py 2>&1 | tail -1; done
python3 -B compat/x86_64/source_image_toolchain_check.py; echo toolcheck=$?
scripts/lanes/rust-check.sh python3 -B scripts/build_x86_64_owned_sysroot.py --output /workspace/.work/x86_64/m4-static-sysroot >../../tmp/x86-sysroot.log 2>&1; echo sysroot=$?
compat/pthread-stress/run_tsd_fifo_progress.sh --sysroot .work/x86_64/m4-static-sysroot --include-registry > ../../tmp/x86-fifo.log 2>&1; echo fifo=$?
grep -c "crabc.*verdict=completed exit=0" ../../tmp/x86-fifo.log; tail -1 ../../tmp/x86-fifo.log
echo ALLDONE
