from pathlib import Path
import subprocess
import shutil

repo=Path.home()/"repos/crabc"
previous=repo/".work/wt/f3-current-check"
dest=repo/".work/wt/f3-final-qualified"
subprocess.run(["git","-C",repo,"worktree","add","--detach",dest,"1e70c368b"],check=True)
subprocess.run(["git","-C",dest,"check-ignore","-q",".work/tmp"],check=True)
for relative in [
    "compat/allocator/.cache","compat/lua/.cache","compat/corpus/.cache",
    ".work/x86_64/cargo",".work/x86_64/source-oracles",
    ".work/x86_64/rust-std-lto",".work/x86_64/lua-source-build-seed",
    ".work/x86_64/native-facade-inputs",".work/x86_64/native-facade-x86-cargo-home",
    ".work/allocator-x86_64/allocator-cache",".work/allocator-x86_64/cargo",
]:
    source=previous/relative
    if source.is_dir():
        target=dest/relative
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copytree(source,target,symlinks=True)
scratch=dest/".work/tmp"
scratch.mkdir(exist_ok=True)
for name in ("f3-plan-after-correctness.py","f3-run-admitted-full.py"):
    shutil.copy2(previous/".work/tmp"/name,scratch/name)
with (scratch/"prepare.log").open("x") as out:
    proc=subprocess.Popen(["scripts/lanes/prepare-worktree.sh"],cwd=dest,stdout=out,
                          stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,start_new_session=True)
print(proc.pid)
