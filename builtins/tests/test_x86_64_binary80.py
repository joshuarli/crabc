"""Ordinary compiler-emitted binary80 calls through the owned helper archive."""
from pathlib import Path
import importlib.util
import subprocess
import sys
import tempfile
import unittest

TEST_ENVIRONMENT = "image"

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.rust_toolchain import pinned_toolchain

ROOT = Path(__file__).resolve().parents[2]
PINNED = Path(f'/opt/rustup/toolchains/{pinned_toolchain()}-x86_64-unknown-linux-musl')
HELPERS = {'__floattixf', '__floatuntixf', '__fixxfti', '__fixunsxfti', '__mulxc3', '__divxc3'}

@unittest.skipUnless((PINNED/'bin/rustc').is_file(), 'requires pinned native x86 environment')
class Binary80CompilerCalls(unittest.TestCase):
    def test_defined_conversions_and_complex_arithmetic_link_without_foreign_providers(self):
        parent = ROOT/'.work/x86_64/binary80-test'
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            work = Path(directory)
            spec = importlib.util.spec_from_file_location('owned_builder_binary80', ROOT/'builtins/build_x86_64.py')
            builder = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(builder)
            archive = work/'libcrabc-builtins.a'
            subprocess.run(['python3', '-B', str(ROOT/'builtins/build_x86_64.py'), '--output', str(archive)],
                           check=True, capture_output=True)
            cc = '/usr/local/bin/crabc-x86_64-musl-gcc'
            obj = work/'consumer.o'
            subprocess.run([cc, '-O0', '-ffreestanding', '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
                            '-c', str(ROOT/'builtins/fixtures/x86_64_binary80_probe.c'), '-o', str(obj)],
                           check=True, capture_output=True)
            imports = subprocess.check_output(['nm', '--undefined-only', str(obj)], text=True)
            self.assertEqual({line.split()[-1] for line in imports.splitlines()}, HELPERS)
            start = work/'start.S'
            start.write_text('.text\n.globl _start\n_start:\nandq $-16,%rsp\ncall main\nmovl %eax,%edi\nmovl $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
            subprocess.run([cc, '-c', str(start), '-o', str(work/'start.o')], check=True, capture_output=True)
            linker = builder.native_build_tools.MOLD
            for mode in ('static', 'pie'):
                output = work/mode
                map_path = work/(mode+'.map')
                trace_path = work/(mode+'.trace')
                result = subprocess.run([str(linker), '-static', *(['-pie'] if mode=='pie' else []),
                                         '--no-dynamic-linker', '--no-undefined', '--gc-sections', '-Map', str(map_path), '--trace',
                                         str(work/'start.o'), str(obj), str(archive), '-o', str(output)], capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                subprocess.run([str(output)], check=True, capture_output=True)
                trace_path.write_bytes(result.stdout)
                import sys
                sys.path.insert(0, str(ROOT/'compat/x86_64'))
                import compiler_helper_evidence as evidence
                observed = evidence._compiler_helper_transfers(root=ROOT, archive=archive, workload=obj,
                    executable=output, map_path=map_path, trace_path=trace_path, names=sorted(HELPERS),
                    source_mount=str(ROOT))
                self.assertEqual(set(observed['transfers']), HELPERS)

    def test_pinned_kernels_match_defined_conversions_complex_results_and_fenv(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('binary80_codegen', ROOT/'builtins/generate_x86_64_binary80.py')
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        parent = ROOT/'.work/x86_64/binary80-differential-test'
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as directory:
            work = Path(directory)
            archive = work/'libcrabc-builtins.a'
            subprocess.run(['python3', '-B', str(ROOT/'builtins/build_x86_64.py'), '--output', str(archive)],
                           check=True, capture_output=True)
            cc = '/usr/local/bin/crabc-x86_64-musl-gcc'
            renames = ['-D'+name+'=reference_'+name[2:] for name in sorted(HELPERS)]
            oracles = []
            for source in generator.KERNELS:
                obj = work/(source+'.o')
                subprocess.run([cc, *generator.FLAGS, '-I'+str(generator.HEADERS), *renames,
                                '-c', str(generator.LLVM/source), '-o', str(obj)], check=True, capture_output=True)
                oracles.append(str(obj))
            output = work/'differential'
            # Pinned musl hosts this numerical comparison only. The ordinary
            # compiler consumer above links without any target runtime input.
            subprocess.run([cc, *generator.FLAGS, str(ROOT/'builtins/fixtures/x86_64_binary80_differential.c'),
                            *oracles, str(archive), '-lm', '-o', str(output)], check=True, capture_output=True)
            result = subprocess.run([str(output)], check=True, capture_output=True)
            self.assertEqual(result.stdout, b'binary80 differential: PASS (524288 complex cases; four rounding modes; defined conversions)\n')
            self.assertEqual(result.stderr, b'')
