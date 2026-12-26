from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compat.x86_64.native_arch import native_arch


KACHE = Path("/usr/local/bin/kache")
MOLD = Path("/usr/bin/mold")
ARCHITECTURE = native_arch()
CARGO_LINKER = Path(ARCHITECTURE["linker"])
WORK = Path("/workspace/.work")
# Names a private cache directory for one product build. A gate that compares
# two builds gives the second one an empty cache, so its compiler runs instead
# of returning the first build's output. Turning kache off would not do: it
# normalizes the paths it passes to rustc, and that changes libc's bytes.
PRIVATE_CACHE = "CRABC_PRIVATE_KACHE_DIR"


def cache_environment() -> dict[str, str]:
    private = os.environ.get(PRIVATE_CACHE)
    if private is None:
        return {"KACHE_CACHE_DIR": str(WORK / ARCHITECTURE["work_name"] / "kache")}
    path = Path(private)
    if not path.is_absolute() or not path.is_dir() or path.resolve() != path or not path.is_relative_to(WORK):
        raise ValueError(f"{PRIVATE_CACHE} must be a physical directory below {WORK}")
    # Producers start one another with this environment, so they pass it on.
    return {"KACHE_CACHE_DIR": private, PRIVATE_CACHE: private}


@contextmanager
def fresh_cache() -> Iterator[Path]:
    """Compile with an empty private cache, for the second of two compared builds.

    The cache stays beside the shared one, because a builder's own output may
    be outside WORK, where a private cache is refused.
    """
    parent = WORK / ARCHITECTURE["work_name"]
    parent.mkdir(parents=True, exist_ok=True)
    previous = os.environ.get(PRIVATE_CACHE)
    with tempfile.TemporaryDirectory(prefix="second-build.", suffix=".kache", dir=parent) as directory:
        os.environ[PRIVATE_CACHE] = directory
        try:
            yield Path(directory)
        finally:
            if previous is None:
                del os.environ[PRIVATE_CACHE]
            else:
                os.environ[PRIVATE_CACHE] = previous


def environment() -> dict[str, str]:
    return {
        "RUSTC_WRAPPER": str(KACHE),
        "KACHE_CONFIG": "/dev/null",
        "KACHE_HOST_CONFIG": "",
        "KACHE_LOCAL_ONLY": "1",
        **cache_environment(),
        # Use rustc dep-info for cache keys instead of scanning the workspace.
        "KACHE_INPUT_PREDICTIONS": "0",
        "KACHE_AUTO_CLEAN_ORPHANED_TARGETS": "0",
        "KACHE_AUTO_CLEAN_UNUSED_UNITS_DAYS": "0",
        "KACHE_AUTO_SHARE_TARGET_FILES": "0",
        "KACHE_SEED_NEW_TARGETS": "0",
        ARCHITECTURE["linker_variable"]: str(CARGO_LINKER),
    }


def compile_command(compiler: Path) -> list[str]:
    if not compiler.is_absolute() or compiler.name != "rustc" or compiler.parent.name != "bin" or compiler.parent.parent.parent != Path("/opt/rustup/toolchains"):
        raise ValueError("native compilation requires the physical image-owned pinned rustc")
    return [str(KACHE), str(compiler)]
