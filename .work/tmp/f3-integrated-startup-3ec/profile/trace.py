import os, sys, ctypes, signal, collections, json, resource

root, output = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long

def trace(req, pid, address=0, data=0):
    result = libc.ptrace(req, pid, ctypes.c_void_p(address), data)
    if result == -1 and ctypes.get_errno():
        raise OSError(ctypes.get_errno(), 'ptrace')
    return result

pid = os.fork()
if pid == 0:
    try:
        os.chroot(root)
        os.chdir('/')
        trace(0, 0)
        os.execve('/app/bin/workload', ['/app/bin/workload', 'startup', '1'], {
            'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TZ': 'UTC',
            'LD_LIBRARY_PATH': '/app/lib:/usr/lib:/lib'})
    finally:
        os._exit(127)

_, status = os.waitpid(pid, 0)
if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGTRAP:
    raise RuntimeError(f'exec stop {status}')
with open(f'/proc/{pid}/maps') as f:
    maps = f.read()
counts = collections.Counter()
repeat = collections.Counter()
regs = (ctypes.c_ulonglong * 27)()
prev = None
while True:
    ctypes.set_errno(0)
    trace(12, pid, 0, ctypes.byref(regs))
    rip = regs[16]
    counts[rip] += 1
    if rip == prev:
        repeat[rip] += 1
    prev = rip
    ctypes.set_errno(0)
    trace(9, pid)
    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status):
        if os.WEXITSTATUS(status): raise RuntimeError(f'client exit {status}')
        break
    if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGTRAP:
        raise RuntimeError(f'unexpected stop {status}')
with open(output, 'w') as f:
    json.dump({'maps':maps, 'counts':counts, 'repeats':repeat, 'status':status}, f)
