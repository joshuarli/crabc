#!/usr/bin/env python3
"""Run the complete native x86 qualification on one clean candidate checkout.

One command builds the product cohort once, runs every family aggregate in
dependency order, runs every qualification-gate producer and publishes its
receipt, checks that each family row which names a receipt names the one this
run produces, runs the ordered qualification chain and the parity ledger, and
writes one summary. Every step is an existing dispatcher command or reader;
this module only fixes their order, inputs, and output paths.

State lives below `--work` (a physical child of `.work/x86_64`). The run is
bound to the product source digest (`source_seal`), the core image and the
sealed inputs, never to the revision. A restart on any clean revision with the
same product source skips every step whose recorded outputs still hash
identically and resumes from the first incomplete one; a failed attempt's
output is renamed aside, so each producer still receives a fresh output. Each
step record keeps the revision it ran at, and the summary is `fresh` only when
every step ran at the final revision; acceptance requires a complete, fresh
run. A different product source, a dirty tree, or a changed completed output
fails closed. `--dry-run` resolves the whole plan, names every preflight
blocker, and runs nothing.

The order follows the installed POSIX admission sequence and the complete
dynamic-product preflight. Steps run sequentially: the only
independence the sequence allows (products; the independent behavior probes)
is not worth the contention it adds to timing-limited leaves.
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import tomllib
from typing import Callable, Mapping, Sequence

import source_seal
from native_arch import native_arch


ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "crabc.x86_64-qualification-candidate/v4"
DISPATCHER = "./scripts/dev-x86_64.sh"
MOUNT = "/workspace"
ARCH = native_arch()
WORK_PARENT = Path(".work") / ARCH["work_name"]
PAIRS = {"primary": "installed", "reproduction": "second", "extracted": "extracted"}
# Each static/dynamic product pair supplies all text, math, locale, and stdio
# component reports before their aggregate can be admitted.
TEXT_PRODUCERS = (
    ("locale", "owned-locale", "owned-locale-products.json"),
    ("numeric", "owned-numeric-calendar", "owned-numeric-calendar-products.json"),
    ("text-locale-numeric", "owned-text-locale-numeric-component", "owned-text-locale-numeric.json"),
    ("math", "owned-math-fenv-all-entry", "owned-math-fenv-all-entry.json"),
    ("wordexp", "owned-wordexp", "owned-wordexp-products.json"),
    ("stdio", "owned-stdio", "owned-stdio-products.json"),
    ("stdio-engine", "owned-stdio-file-engine", "owned-stdio-file-engine.json"),
    ("regex", "owned-regex", "owned-regex-products.json"),
    ("calendar", "owned-calendar-component", "owned-calendar-products.json"),
)
SOURCE_ORACLES = (
    f"{WORK_PARENT}/source-oracles/os-test-5e9456d510612f83b6ec8b1a0c06d6b1303a2512",
    f"{WORK_PARENT}/source-oracles/laputa-libc-test-68edb8bd73dab8147ee54c8bec638f4d2b3cff37",
)
PACKAGE_CORPUS_INPUT = f"{WORK_PARENT}/owned-package-corpus-input/apks"
PACKAGE_CORPUS_INDEX = f"{WORK_PARENT}/owned-package-corpus-input/index/main-{ARCH['work_name']}.APKINDEX.tar.gz"
INPUT_KEYS = {
    "lua_source_build": ("archive_seed",),
    "rust_std_lto": ("provider_vendor", "dependency_vendor"),
    "performance_release": ("runtime_c_collector", "native_facade_report", "rustybench_source",
                            "rustix_source"),
}


class CandidateError(RuntimeError):
    """The candidate run cannot proceed or its retained state is inconsistent."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CandidateError(message)


# ---------------------------------------------------------------------------
# Plan


@dataclass(frozen=True)
class Output:
    """One file a step produces, found either at a fixed path or in stdout."""

    name: str
    fixed: str | None = None      # checkout-relative path template
    printed: str | None = None    # basename to find among the step's printed paths
    glob: str | None = None       # checkout-relative glob that must match exactly once


@dataclass(frozen=True)
class Step:
    id: str
    family: str
    argv: Callable[["Context"], list[str]] | None
    outputs: tuple[Output, ...] = ()
    # Fresh producer outputs (checkout-relative templates, or functions of the
    # context for paths a producer derives). A failed attempt's are renamed
    # aside before a retry. None means the directory holding the first fixed
    # output; an empty tuple preserves atomic pointers.
    fresh: tuple[str | Callable[["Context"], str], ...] | None = None
    # Internal steps write their outputs without running a command.
    internal: Callable[["Context"], None] | None = None
    # Candidate inputs this step needs (keys of `--inputs`).
    needs_input: str | None = None
    retain_evidence: bool = False
    # Ledger row (family, native_evidence command) whose `receipt` this
    # step's first output is.
    attaches: tuple[str, str] | None = None
    # `qualification-manifest --publish GATE PUBLICATION` of the first output.
    publishes: tuple[str, str] | None = None


@dataclass
class Context:
    """Paths known before a step runs; unknown step outputs render as placeholders."""

    root: Path
    work: Path
    inputs: Mapping[str, Mapping[str, object]]
    outputs: dict[str, dict[str, str]] = field(default_factory=dict)
    dry_run: bool = False
    allocator_backend: str = "accepted-c"

    def allocator_arguments(self) -> list[str]:
        require(self.allocator_backend in ("accepted-c", "mallocng"), "unsupported candidate allocator backend")
        if self.allocator_backend == "accepted-c":
            return []
        return ["--allocator-backend", self.allocator_backend]

    def rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def out(self, step: str, name: str) -> str:
        value = self.outputs.get(step, {}).get(name)
        if value is None:
            require(self.dry_run, f"step output {step}:{name} is not recorded")
            return f"<{step}:{name}>"
        return value

    def template(self, value: str) -> str:
        return value.format(work=self.rel(self.work), name=self.work.name, work_parent=WORK_PARENT.as_posix())

    def static_pair(self, label: str) -> str:
        preparation = self.out("static-products", "preparation")
        if preparation.startswith("<"):
            return f"<static-products:{label}>"
        import owned_posix_static_products as static

        return self.rel(static.product_paths(self.root / Path(preparation).parent)[label])

    def dynamic_pair(self, label: str) -> str:
        qualification = self.out("dynamic-products", "qualification")
        if qualification.startswith("<"):
            return f"<dynamic-products:{PAIRS[label]}>"
        return (Path(qualification).parent / PAIRS[label]).as_posix()

    def cohort(self) -> list[str]:
        return ["--static-preparation", self.out("static-products", "preparation"),
                "--dynamic-qualification", self.out("dynamic-products", "qualification")]

    def products(self) -> list[str]:
        return ["--static-product", self.static_pair("primary"), "--dynamic-product", self.dynamic_pair("primary"),
                "--static-preparation", self.out("static-products", "preparation")]

    def given(self, group: str, key: str) -> object:
        value = self.inputs.get(group, {}).get(key)
        if value is None:
            require(self.dry_run, f"candidate input {group}.{key} is not supplied")
            return f"<input:{group}.{key}>"
        return value


def _d(*words: str) -> list[str]:
    return [DISPATCHER, *words]


def _pair_steps() -> list[Step]:
    steps = []
    for pair in PAIRS:
        for key, command, report in TEXT_PRODUCERS:
            if pair == "primary" and key == "wordexp":
                continue  # the POSIX wordexp companion is this report
            steps.append(Step(
                f"text-{pair}-{key}", "libc.text-math-locale-stdio",
                lambda c, command=command, pair=pair: _d(command, "--static-sysroot", c.static_pair(pair),
                                                         c.dynamic_pair(pair)),
                (Output("report", printed=report),), retain_evidence=True))
        if pair != "primary":
            steps.append(Step(
                f"text-{pair}-wordexp-inputs", "libc.text-math-locale-stdio",
                lambda c, pair=pair: _d("owned-wordexp-expected-inputs", "--static-sysroot", c.static_pair(pair),
                                        c.dynamic_pair(pair)),
                (Output("seal", printed="expected-native-inputs.json"),), retain_evidence=True))
    return steps


def _text_assemble(c: Context) -> list[str]:
    argv = _d("owned-text-math-locale-stdio-family", "assemble",
              "--family-execution", c.out("posix-family", "execution"),
              "--pthread-family", c.out("pthread-family", "receipt"))
    for pair in PAIRS:
        for key, _command, _report in TEXT_PRODUCERS:
            source = ("wordexp-profile", "report") if pair == "primary" and key == "wordexp" else (
                f"text-{pair}-{key}", "report")
            argv += ["--report", f"{key}:{pair}={c.out(*source)}"]
        seal = ("wordexp-inputs", "seal") if pair == "primary" else (f"text-{pair}-wordexp-inputs", "seal")
        argv += ["--wordexp-expected-input", f"{pair}={c.out(*seal)}"]
    return argv + ["--output", c.template("{work}/out/text-family")]


def _loader_request(c: Context) -> None:
    directory = c.root / c.template("{work}/out/loader-family")
    request = {
        "schema": "crabc.x86_64-owned-loader-family/v1",
        "qualification": c.out("dynamic-products", "qualification"),
        "inventories": {
            label: {"receipt": c.out(f"loader-inventory-{label}", "inventory"),
                    "oracle_capture": c.out(f"loader-inventory-{label}", "inventory") + ".inputs/oracle-capture.json",
                    "readelf_capture": c.out(f"loader-inventory-{label}", "inventory") + ".inputs/readelf-capture.json"}
            for label in PAIRS.values()
        },
    }
    directory.mkdir(parents=True)
    with (directory / "request.json").open("x", encoding="utf-8") as stream:
        json.dump(request, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.chmod(directory / "request.json", 0o444)


POSIX_NATIVE_COMMAND = (
    "./scripts/dev-x86_64.sh owned-posix-native --family-execution FILE --crypt-profile FILE "
    "--atomic-addressable-profile FILE --wordexp-profile FILE --wordexp-expected-native-inputs FILE --output NEW_DIR"
)


def _resolver_network_report(context: Context) -> str:
    import owned_resolver_family

    return owned_resolver_family.execution_layout(Path(context.template("{work}/out/resolver-family")))["network_report"]


def plan(through: str | None = None, profile: str = "correctness") -> tuple[Step, ...]:
    """Return the fixed candidate sequence in dependency order.

    ``through`` selects the prefix ending at one step, for staged runs; the
    summary of a prefix is never complete qualification.
    """
    require(profile in {"correctness", "full"}, f"unknown qualification profile: {profile}")
    steps = _plan(profile)
    if through is None:
        return steps
    identifiers = [step.id for step in steps]
    require(through in identifiers, f"unknown candidate step: {through}")
    return steps[: identifiers.index(through) + 1]


def _plan(profile: str = "correctness") -> tuple[Step, ...]:
    primary = lambda c: ["--static-sysroot", c.static_pair("primary"), c.dynamic_pair("primary")]  # noqa: E731
    steps: list[Step] = [
        # One product cohort for every family and gate.
        Step("static-products", "cohort",
             lambda c: _d("owned-posix-static-products", c.template("{work}/out/static"), *c.allocator_arguments()),
             (Output("preparation", fixed="{work}/out/static/preparation.json"),),
             fresh=("{work}/out/static",)),
        Step("dynamic-products", "cohort",
             lambda c: _d("materialized-dynamic-sysroot", "--work", c.template("{work}/out/dynamic"), *c.allocator_arguments()),
             (Output("qualification", fixed="{work}/out/dynamic/qualification.json"),),
             fresh=("{work}/out/dynamic",)),
        Step("publish-dynamic-product", "cohort",
             lambda c: ["python3", "-B", "compat/x86_64/owned_dynamic_qualification.py", "publish", "--receipt",
                        c.out("dynamic-products", "qualification")],
             (Output("publication", fixed=f"{WORK_PARENT}/owned-dynamic-qualification.json"),), fresh=()),
        # libc.posix-runtime: matrix, four companions, native aggregate, admission.
        Step("posix-family", "libc.posix-runtime",
             lambda c: _d("owned-posix-family", *c.cohort(), "--output", c.template("{work}/out/posix-family")),
             (Output("execution", fixed="{work}/out/posix-family/execution.json"),)),
        Step("crypt-profile", "libc.posix-runtime", lambda c: _d("owned-crypt-runtime", *primary(c)),
             (Output("profile", printed="crypt-profile.json"),), retain_evidence=True),
        Step("atomic-profile", "libc.posix-runtime",
             lambda c: _d("owned-atomic-addressable-profile", c.dynamic_pair("primary")),
             (Output("profile", printed="atomic-addressable-profile.json"),), retain_evidence=True),
        Step("wordexp-profile", "libc.posix-runtime", lambda c: _d("owned-wordexp", *primary(c)),
             (Output("report", printed="owned-wordexp-products.json"),), retain_evidence=True),
        Step("wordexp-inputs", "libc.posix-runtime", lambda c: _d("owned-wordexp-expected-inputs", *primary(c)),
             (Output("seal", printed="expected-native-inputs.json"),), retain_evidence=True),
        Step("posix-native", "libc.posix-runtime",
             lambda c: _d("owned-posix-native", "--family-execution", c.out("posix-family", "execution"),
                          "--crypt-profile", c.out("crypt-profile", "profile"),
                          "--atomic-addressable-profile", c.out("atomic-profile", "profile"),
                          "--wordexp-profile", c.out("wordexp-profile", "report"),
                          "--wordexp-expected-native-inputs", c.out("wordexp-inputs", "seal"),
                          "--output", c.template("{work}/out/posix-native")),
             (Output("receipt", fixed="{work}/out/posix-native/native-execution.json"),),
             publishes=("compat.posix-process", "posix-native")),
        Step("posix-admission", "libc.posix-runtime",
             lambda c: ["python3", "-B", "compat/x86_64/owned_posix_native_execution.py", "admit",
                        "--native-execution", c.out("posix-native", "receipt"),
                        "--output", c.template("{work}/out/posix-admission")],
             (Output("receipt", fixed="{work}/out/posix-admission/family-admission.json"),),
             fresh=("{work}/out/posix-admission",),
             attaches=("libc.posix-runtime", POSIX_NATIVE_COMMAND)),
        # libc.pthread-tls.
        Step("pthread-family", "libc.pthread-tls",
             lambda c: _d("owned-pthread-family", "--family-execution", c.out("posix-family", "execution"),
                          "--output", c.template("{work}/out/pthread-family")),
             (Output("receipt", fixed="{work}/out/pthread-family/receipt.json"),),
             attaches=("libc.pthread-tls",
                       "./scripts/dev-x86_64.sh owned-pthread-family --family-execution FILE --output NEW_DIR")),
        # libc.text-math-locale-stdio: nine producers on each pair, then assembly.
        *_pair_steps(),
        Step("text-family", "libc.text-math-locale-stdio", _text_assemble,
             (Output("receipt", fixed="{work}/out/text-family/receipt.json"),)),
        # libc.resolver; its network step is the compat.resolver-network receipt.
        Step("resolver-family", "libc.resolver",
             lambda c: _d("owned-resolver-family", *c.cohort(), "--output", c.template("{work}/out/resolver-family")),
             (Output("assessment", fixed="{work}/out/resolver-family/assessment.json"),
              Output("network", glob="{work}/out/resolver-family/network/run-*/report.json")),
             fresh=("{work}/out/resolver-family", _resolver_network_report),
             attaches=("libc.resolver", "./scripts/dev-x86_64.sh owned-resolver-family --static-preparation FILE "
                                        "--dynamic-qualification FILE --output NEW_DIR")),
        # libc.c-abi-compat.
        Step("c-abi-compat-family", "libc.c-abi-compat",
             lambda c: _d("owned-c-abi-compat-family", *c.cohort(),
                          "--output", c.template("{work}/out/c-abi-compat-family")),
             (Output("assessment", fixed="{work}/out/c-abi-compat-family/assessment.json"),),
             attaches=("libc.c-abi-compat", "./scripts/dev-x86_64.sh owned-c-abi-compat-family --static-preparation "
                                            "FILE --dynamic-qualification FILE --output NEW_DIR")),
        # ldso.dynamic-runtime: one inventory per qualified dynamic product.
        *(Step(f"loader-inventory-{label}", "ldso.dynamic-runtime",
               lambda c, label=label, pair=pair: _d("owned-loader-inventory", c.dynamic_pair(pair),
                                                    c.template("{work}/out/loader-inventory/") + label + ".json"),
               (Output("inventory", fixed="{work}/out/loader-inventory/" + label + ".json"),),
               fresh=tuple("{work}/out/loader-inventory/" + label + suffix
                           for suffix in (".json", ".json.inputs", ".json.raw")))
          for pair, label in PAIRS.items()),
        Step("loader-request", "ldso.dynamic-runtime", None,
             (Output("request", fixed="{work}/out/loader-family/request.json"),),
             fresh=("{work}/out/loader-family",), internal=_loader_request),
        Step("loader-family", "ldso.dynamic-runtime",
             lambda c: _d("owned-loader-family", "--work", c.template("{work}/out/loader-family")),
             (Output("receipt", fixed="{work}/out/loader-family/receipt.json"),),
             fresh=("{work}/out/loader-family/receipt.json",),
             publishes=("compat.loader-corpus", "loader-family")),
        # crt and sysroot families, in dependency order.
        Step("crt-dynamic-startup", "crt.dynamic-startup",
             lambda c: _d("owned-crt-dynamic-startup", c.dynamic_pair("primary"))),
        Step("static-sysroot", "sysroot.static-tls", lambda c: _d("owned-static-sysroot"),
             (Output("receipt", printed="receipt.json"),)),
        Step("publish-static-product", "sysroot.static-tls",
             lambda c: ["python3", "-B", "compat/x86_64/static_product_contract.py", "publish", "--receipt",
                        c.out("static-sysroot", "receipt")],
             (Output("publication", fixed=f"{WORK_PARENT}/owned-static-qualification.json"),), fresh=()),
        Step("combined-sysroot", "sysroot.owned-artifact", lambda c: _d("owned-combined-sysroot")),
        # compat.abi-differential: one current-source evidence set.
        Step("abi-inventory", "compat.abi-differential",
             lambda c: _d("native-abi-inventory", "collect", *c.products(),
                          "--output", c.template(f"{WORK_PARENT}/native-abi-inventory/candidate-{{name}}")),
             (Output("report", fixed=f"{WORK_PARENT}/native-abi-inventory/candidate-{{name}}/report.json"),),
             fresh=(f"{WORK_PARENT}/native-abi-inventory/candidate-{{name}}",)),
        Step("abi-elf-facts", "compat.abi-differential",
             lambda c: _d("native-abi-elf-facts", "collect", "--base-inventory", c.out("abi-inventory", "report"),
                          *c.products(), "--output", c.template("{work}/out/abi-elf-facts")),
             (Output("report", fixed="{work}/out/abi-elf-facts/report.json"),)),
        Step("abi-declarations", "compat.abi-differential",
             lambda c: _d("header-declaration-inventory", "collect", "--output",
                          c.template(f"{WORK_PARENT}/header-declaration-inventory/candidate-{{name}}"), "--workers", "8"),
             (Output("report", fixed=f"{WORK_PARENT}/header-declaration-inventory/candidate-{{name}}/report.json"),),
             fresh=(f"{WORK_PARENT}/header-declaration-inventory/candidate-{{name}}",)),
        Step("abi-public-data", "compat.abi-differential",
             lambda c: _d("public-data-ordinary-link", "collect", *c.products(),
                          "--output", c.template(f"{WORK_PARENT}/public-data-ordinary-link/candidate-{{name}}")),
             (Output("report", fixed=f"{WORK_PARENT}/public-data-ordinary-link/candidate-{{name}}/report.json"),),
             fresh=(f"{WORK_PARENT}/public-data-ordinary-link/candidate-{{name}}",)),
        Step("abi-evidence", "compat.abi-differential",
             lambda c: _d("abi-differential-evidence", "assemble", *c.products(),
                          "--native-abi-inventory", c.out("abi-inventory", "report"),
                          "--native-abi-elf-facts", c.out("abi-elf-facts", "report"),
                          "--header-declaration-inventory", c.out("abi-declarations", "report"),
                          "--public-data-ordinary-link", c.out("abi-public-data", "report"),
                          "--output", c.template(f"{WORK_PARENT}/abi-differential/candidate-{{name}}")),
             (Output("receipt", fixed=f"{WORK_PARENT}/abi-differential/candidate-{{name}}/abi-evidence.json"),),
             fresh=(f"{WORK_PARENT}/abi-differential/candidate-{{name}}",),
             publishes=("compat.abi-differential", "abi-evidence")),
        # Caller-visible behavior probes on the selected products.
        Step("abi-bootstrap-primitives", "compat.abi-differential",
             lambda c: _d("abi-behavior", "bootstrap-primitives", "--static-product", c.static_pair("primary"),
                          "--dynamic-product", c.dynamic_pair("primary"))),
        Step("abi-binary80-math", "compat.abi-differential", lambda c: _d("libc-math-long-double-completion")),
        Step("abi-compiler-helper-aggregate", "compat.abi-differential",
             lambda c: _d("abi-behavior", "compiler-helper-aggregate",
                          c.template("{work}/out/abi-behavior/compiler-helper")),
             fresh=("{work}/out/abi-behavior/compiler-helper",)),
        Step("abi-errno-storage", "compat.abi-differential",
             lambda c: _d("abi-behavior", "errno-storage", *primary(c))),
        Step("abi-bsd-random", "compat.abi-differential",
             lambda c: _d("owned-bsd-random", "--static-sysroot", c.static_pair("primary"),
                          c.dynamic_pair("primary"))),
        Step("abi-pthread-timed-feature", "compat.abi-differential",
             lambda c: _d("abi-behavior", "pthread-timed", c.static_pair("primary"), c.dynamic_pair("primary"))),
        Step("abi-public-data-runtime", "compat.abi-differential",
             lambda c: _d("abi-behavior", "public-data-runtime", "collect",
                          "--static-preparation", c.out("static-products", "preparation"),
                          "--static-product", c.static_pair("primary"),
                          "--dynamic-product", c.dynamic_pair("primary"),
                          "--header-report", c.out("abi-declarations", "report"),
                          "--ordinary-link-report", c.out("abi-public-data", "report"),
                          "--output", c.template("{work}/out/abi-behavior/public-data-runtime")),
             fresh=("{work}/out/abi-behavior/public-data-runtime",)),
        Step("abi-feature-alias-passwd", "compat.abi-differential",
             lambda c: _d("owned-passwd", c.dynamic_pair("primary"))),
        Step("abi-feature-alias-exec", "compat.abi-differential",
             lambda c: _d("owned-process-control", *primary(c))),
        Step("abi-feature-alias-temporary", "compat.abi-differential",
             lambda c: _d("abi-behavior", "string-temporary-alias", c.static_pair("primary"),
                          c.dynamic_pair("primary"))),
        Step("abi-feature-alias-signal", "compat.abi-differential",
             lambda c: _d("abi-behavior", "signal-legacy-aliases")),
        Step("abi-feature-alias-netdb", "compat.abi-differential",
             lambda c: _d("abi-behavior", "sethostent")),
        Step("abi-runtime-private-facades", "compat.abi-differential",
             lambda c: _d("runtime-private-facades", c.dynamic_pair("primary"))),
        Step("abi-utmpx", "compat.abi-differential",
             lambda c: _d("owned-utmpx", "--static-sysroot", c.static_pair("primary"),
                          c.dynamic_pair("primary"))),
        Step("abi-pthread-alias", "compat.abi-differential",
             lambda c: _d("abi-behavior", "pthread-alias", c.static_pair("primary"), c.dynamic_pair("primary"))),
        Step("abi-stdio-alias", "compat.abi-differential",
             lambda c: _d("abi-behavior", "stdio-alias", c.static_pair("primary"), c.dynamic_pair("primary"))),
        Step("abi-syscall-alias", "compat.abi-differential",
             lambda c: _d("abi-behavior", "syscall-alias", c.static_pair("primary"), c.dynamic_pair("primary"))),
        Step("abi-locale-alias", "compat.abi-differential",
             lambda c: _d("abi-behavior", "locale-alias", "--static-sysroot", c.static_pair("primary"),
                          c.dynamic_pair("primary"))),
        # consumer gates.
        Step("rust-std-lto", "consumer.rust-std-lto",
             lambda c: _d("consumer-rust-std-lto", "run", *c.cohort(),
                          "--provider-vendor", str(c.given("rust_std_lto", "provider_vendor")),
                          "--dependency-vendor", str(c.given("rust_std_lto", "dependency_vendor")),
                          "--output", c.template("{work}/out/rust-std-lto")),
             (Output("receipt", fixed="{work}/out/rust-std-lto/receipt.json"),),
             needs_input="rust_std_lto", publishes=("consumer.rust-std-lto", "rust-std-lto")),
        Step("lua-static", "consumer.source-build",
             lambda c: _d("lua-static-source-build", "--cohort-checkout", str(c.root),
                          "--static-preparation", c.out("static-products", "preparation"),
                          "--installed-sysroot", c.static_pair("primary"),
                          "--rebuilt-sysroot", c.static_pair("reproduction"),
                          "--extracted-sysroot", c.static_pair("extracted"),
                          "--archive-seed", str(c.given("lua_source_build", "archive_seed")),
                          "--work-root", c.template("{work}/out/lua-static"), "--timeout", "300"),
             (Output("report", printed="report.json"),), fresh=("{work}/out/lua-static",),
             needs_input="lua_source_build"),
        Step("lua-dynamic", "consumer.source-build",
             lambda c: _d("lua-dynamic-source-build", "--cohort-checkout", str(c.root),
                          "--cohort-receipt", c.out("dynamic-products", "qualification"),
                          "--installed-sysroot", c.dynamic_pair("primary"),
                          "--extracted-sysroot", c.dynamic_pair("extracted"),
                          "--archive-seed", str(c.given("lua_source_build", "archive_seed")),
                          "--work-root", c.template("{work}/out/lua-dynamic"), "--timeout", "300"),
             (Output("report", printed="report.json"),), fresh=("{work}/out/lua-dynamic",),
             needs_input="lua_source_build"),
        Step("lua-admission", "consumer.source-build",
             lambda c: _d("lua-source-build-admission", "--static-report", c.out("lua-static", "report"),
                          "--dynamic-report", c.out("lua-dynamic", "report"),
                          "--output", c.template("{work}/out/lua-admission")),
             (Output("receipt", fixed="{work}/out/lua-admission/admission.json"),),
             publishes=("consumer.source-build", "lua-source-build")),
        # performance.release reads measurements taken on an uncontended host.
        *([] if profile == "correctness" else [
            Step("performance-release", "performance.release",
                 lambda c: ["python3", "compat/x86_64/performance_release_gate.py", "evaluate",
                            "--runtime-c-collector", str(c.given("performance_release", "runtime_c_collector")),
                            "--native-facade-report", str(c.given("performance_release", "native_facade_report")),
                            "--rustybench-source", str(c.given("performance_release", "rustybench_source")),
                            "--rustix-source", str(c.given("performance_release", "rustix_source")),
                            "--output", c.template("{work}/out/performance-release")],
                 (Output("receipt", fixed="{work}/out/performance-release/receipt.json"),),
                 needs_input="performance_release", publishes=("performance.release", "performance-release")),
        ]),
    ]
    # The resolver family's network run is the compat.resolver-network receipt.
    steps.append(Step("publish-resolver-network", "compat.resolver-network",
                      lambda c: _d("qualification-manifest", "--publish", "compat.resolver-network",
                                   "resolver-network", c.out("resolver-family", "network"))))
    steps.append(Step("qualification-chain", "qualification",
                      lambda c: _d("qualification-manifest", "--profile", profile),
                      (Output("receipt", printed="receipt.json"),)))
    steps.append(Step("parity-ledger", "capability.accounting", lambda c: _d("parity-ledger")))
    return tuple(_with_publications(steps))


def _with_publications(steps: list[Step]) -> list[Step]:
    """Follow each publishing producer with its `--publish` step."""

    result: list[Step] = []
    for step in steps:
        result.append(step)
        if step.publishes is not None:
            gate, publication = step.publishes
            name = step.outputs[0].name
            result.append(Step(f"publish-{publication}", gate,
                               lambda c, step=step.id, name=name, gate=gate, publication=publication:
                               _d("qualification-manifest", "--publish", gate, publication, c.out(step, name))))
    return result


# ---------------------------------------------------------------------------
# Preflight


def _load_inputs(root: Path, path: Path | None) -> dict[str, dict[str, object]]:
    if path is None:
        return {}
    try:
        value = json.loads((root / path if not path.is_absolute() else path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CandidateError(f"candidate inputs are unreadable: {error}") from error
    require(isinstance(value, dict) and set(value) <= set(INPUT_KEYS), "candidate inputs name an unknown group")
    for group, fields in value.items():
        require(isinstance(fields, dict) and set(fields) == set(INPUT_KEYS[group]),
                f"candidate input {group} fields differ")
    return value


def _ledger_rows(root: Path) -> dict[str, Mapping[str, object]]:
    with (root / "compat/x86_64/parity.toml").open("rb") as stream:
        document = tomllib.load(stream)
    return {row["id"]: row for row in document.get("family", []) if isinstance(row, dict)}


def attachments(root: Path, context: Context, steps: Sequence[Step]) -> list[dict[str, object]]:
    """Check each receipt-bearing family row against the path this run produces.

    A candidate row names its receipt before the run (the path is fixed by
    `--work`); a row that names another path is a blocker. A row without a
    receipt is reported as unattached: the family stays planned.
    """

    rows = _ledger_rows(root)
    result = []
    for step in steps:
        if step.attaches is None:
            continue
        family, command = step.attaches
        produced = context.template(step.outputs[0].fixed or "")
        entries = [entry for entry in rows.get(family, {}).get("native_evidence", [])
                   if isinstance(entry, dict) and entry.get("command") == command]
        require(len(entries) == 1, f"{family} has no single native evidence row for {command}")
        named = entries[0].get("receipt")
        comparable = named
        if ARCH["arch"] == "aarch64" and isinstance(named, str) and named.startswith(".work/x86_64/"):
            comparable = f"{WORK_PARENT}/" + named.removeprefix(".work/x86_64/")
        result.append({"family": family, "step": step.id, "receipt": produced,
                       "row_receipt": named,
                       "state": "unattached" if named is None else "attached" if comparable == produced else "mismatch"})
    return result


def preflight(root: Path, context: Context, steps: Sequence[Step]) -> list[str]:
    """Name every condition that would stop the run before its first step."""

    blockers = []
    if context.allocator_backend == "mallocng":
        if ARCH["arch"] != "x86_64":
            blockers.append("mallocng qualification requires native x86-64")
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from compat.allocator.mallocng_prototype import source as mallocng
        archive = mallocng.pinned_archive(root)
        if not archive.is_file() or archive.resolve() != archive or _digest(archive) != mallocng.musl_pin(root)["sha256"]:
            blockers.append(f"pinned mallocng source is missing or changed: {archive.relative_to(root)}")
    selected_image = os.environ.get("CRABC_X86_64_CORE_IMAGE", ARCH["image"])
    if selected_image != ARCH["image"]:
        blockers.append("qualification requires the pinned core image; development image override is selected")
    try:
        inspected = subprocess.run(["docker", "image", "inspect", "--format",
                                    ARCH["image_inspect_format"] + " {{.Os}}/{{.Architecture}}",
                                    ARCH["image"]], capture_output=True, text=True, check=False)
        if inspected.returncode != 0 or inspected.stdout.strip() != ARCH["image"] + " " + ARCH["platform"]:
            blockers.append(f"pinned native {ARCH['platform']} core image is absent or has a different identity")
    except OSError as error:
        blockers.append(f"pinned native core image cannot be inspected: {error}")
    try:
        source_seal.seal(root)
    except source_seal.SourceSealError as error:
        blockers.append(f"clean committed source: {error}")
    for relative in SOURCE_ORACLES:
        if not (root / relative).is_dir():
            blockers.append(f"pinned source oracle is not seeded (the native container has no network): {relative}")
    try:
        _validate_package_corpus(root)
    except Exception as error:  # noqa: BLE001 - any corpus mismatch blocks native qualification
        blockers.append(f"package corpus input does not match its manifest: {error}")
    for group in {step.needs_input for step in steps if step.needs_input is not None}:
        for key, value in context.inputs.get(group, {}).items():
            for item in value if isinstance(value, list) else [value]:
                if not isinstance(item, str) or not (root / item).exists():
                    blockers.append(f"candidate input {group}.{key} is absent: {item}")
    for step in steps:
        if step.needs_input is not None and step.needs_input not in context.inputs:
            blockers.append(f"{step.id}: candidate input {step.needs_input} is not supplied (--inputs)")
    for record in attachments(root, context, steps):
        if record["state"] == "mismatch":
            blockers.append(f"{record['family']} row names receipt {record['row_receipt']}, "
                            f"but this run produces {record['receipt']}")
    return blockers


# ---------------------------------------------------------------------------
# Execution and restart


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _input_identity(root: Path, inputs: Mapping[str, Mapping[str, object]]) -> dict[str, object]:
    """Bind supplied reports and vendor trees to bytes, names and file modes."""

    seals = {}
    for group, fields in inputs.items():
        for key, value in fields.items():
            for item in value if isinstance(value, list) else [value]:
                require(isinstance(item, str), f"candidate input {group}.{key} must name paths")
                path = root / item
                if not path.exists():
                    # Preflight reports absent inputs before executing any producer.
                    seals[item] = None
                    continue
                require(path.resolve() == path.absolute(), f"candidate input crosses a symlink: {item}")
                digest = hashlib.sha256()
                entries = [path] if path.is_file() else sorted(path.rglob("*"))
                for entry in entries:
                    require(not entry.is_symlink(), f"candidate input contains a symlink: {entry}")
                    name = entry.relative_to(path).as_posix() if path.is_dir() else path.name
                    digest.update(name.encode() + b"\0" + str(entry.stat().st_mode).encode() + b"\0")
                    if entry.is_file():
                        digest.update(bytes.fromhex(_digest(entry)))
                    else:
                        require(entry.is_dir(), f"candidate input contains a special file: {entry}")
                seals[item] = digest.hexdigest()
    return {"paths": inputs, "sha256": seals}


def _input_group_identity(root: Path, inputs: Mapping[str, Mapping[str, object]], group: str) -> dict[str, object]:
    require(group in inputs, f"candidate input {group} is not supplied (--inputs)")
    identity = _input_identity(root, {group: inputs[group]})
    return identity


def _validate_package_corpus(root: Path) -> None:
    """Check the exact pinned APK roster and bytes before starting the cohort."""

    path = root / "compat/corpus/run_x86.py"
    spec = importlib.util.spec_from_file_location("qualification_candidate_package_corpus", path)
    require(spec is not None and spec.loader is not None, f"cannot load package corpus reader: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        manifest = module.load_manifest()
        module.input_identity(manifest, root / PACKAGE_CORPUS_INPUT, root / PACKAGE_CORPUS_INDEX)
    finally:
        sys.modules.pop(spec.name, None)


def _write(path: Path, value: object) -> None:
    staged = path.with_name(path.name + ".tmp")
    staged.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(staged, path)


def _host(root: Path, value: str) -> Path:
    if value.startswith(MOUNT + "/"):
        return root / value[len(MOUNT) + 1:]
    return root / value


def _discover(root: Path, context: Context, step: Step, stdout: str) -> dict[str, str]:
    found: dict[str, str] = {}
    # Receipt readers also print JSON diagnostics. A quoted path ends at its
    # string delimiter, rather than including the following JSON fields.
    printed = set()
    for token in re.findall(r"(?:/workspace/)?\.work/[^\s\"']+", stdout):
        path = token.rstrip(".,;:)")
        printed.add(root / path if path.startswith(".work/") else _host(root, path))
    for output in step.outputs:
        if output.fixed is not None:
            path = root / context.template(output.fixed)
            require(path.is_file(), f"{step.id} did not produce {context.rel(path)}")
            matches = [path]
        elif output.glob is not None:
            matches = sorted(root.glob(context.template(output.glob)))
        else:
            assert output.printed is not None
            matches = sorted({path for path in printed if path.name == output.printed and path.is_file()}
                             | {path / output.printed for path in printed if (path / output.printed).is_file()})
        require(len(matches) == 1, f"{step.id} must produce exactly one {output.name}; found "
                                   f"{[context.rel(path) for path in matches]}")
        path = matches[0]
        require(path.resolve() == path and path.is_relative_to(root / ".work"),
                f"{step.id} {output.name} is not a physical checkout .work file")
        require(not step.retain_evidence or path.is_relative_to(context.work),
                f"{step.id} {output.name} must be retained inside the candidate work directory")
        found[output.name] = context.rel(path)
    return found


def _completed(root: Path, record_path: Path, source: Mapping[str, str],
               argv: list[str], retained_root: Path | None) -> tuple[dict[str, str], str] | None:
    """Return a completed step's outputs and revision only when every output is unchanged."""

    if not record_path.is_file():
        return None
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if record.get("status") != "complete":
        return None
    require(source_seal.same_product(record.get("source"), source),
            f"{record_path.parent.name} completed on another product source")
    revision = record["source"].get("revision")
    require(isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision) is not None,
            f"{record_path.parent.name} record has no revision")
    require(record.get("argv") == argv, f"{record_path.parent.name} invocation changed after completion")
    for name, identity in record["outputs"].items():
        path = root / identity["path"]
        require(path.resolve() == path and path.is_relative_to(root / ".work") and not path.is_symlink(),
                f"{record_path.parent.name} output {name} is not a physical checkout .work file")
        require(retained_root is None or path.is_relative_to(retained_root),
                f"{record_path.parent.name} evidence is outside the candidate; "
                "generate a fresh candidate in a separate checkout")
        require(path.is_file() and _digest(path) == identity["sha256"],
                f"{record_path.parent.name} output {name} changed after completion: {identity['path']}")
    return {name: identity["path"] for name, identity in record["outputs"].items()}, revision


def _validate_products(root: Path, step: Step, found: Mapping[str, str], context: Context) -> None:
    """Replay the existing product and companion readers before reuse."""

    try:
        if step.id == "static-products":
            import owned_posix_static_products as static

            receipt = root / found["preparation"]
            static.validate_receipt(root, receipt)
            primary = static.product_paths(receipt.parent)["primary"]
            manifest = json.loads((primary / static.package.MANIFEST_RELATIVE_PATH).read_bytes())
            require(manifest["allocator_backend"] == context.allocator_backend,
                    "static cohort uses a different allocator backend")
        elif step.id == "dynamic-products":
            import owned_dynamic_qualification as dynamic

            receipt = root / found["qualification"]
            dynamic.validate_receipt(receipt)
            state = dynamic.read(receipt.parent / "installed/share/crabc/dynamic-product-state.json")
            require(state["allocator_backend"] == context.allocator_backend,
                    "dynamic cohort uses a different allocator backend")
    except Exception as error:
        raise CandidateError(f"{step.id} retained product validation failed: {error}") from error


def fresh_paths(context: Context, step: Step) -> list[Path]:
    templates = step.fresh if step.fresh is not None else tuple(
        str(Path(output.fixed).parent) for output in step.outputs[:1] if output.fixed is not None)
    return [context.root / (context.template(template) if isinstance(template, str) else template(context))
            for template in templates]


def _set_aside(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    attempt = 1
    while path.with_name(f"{path.name}.failed-{attempt}").exists():
        attempt += 1
    path.rename(path.with_name(f"{path.name}.failed-{attempt}"))


Runner = Callable[[list[str], Path, Path, Mapping[str, str]], int]
Source = Callable[[Path], Mapping[str, str]]


STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT)
STOP_GRACE = 30.0


def _checkout_containers() -> set[str]:
    """Running containers with a bind mount of this checkout; the dispatcher labels none."""

    try:
        listed = subprocess.run(["docker", "ps", "--quiet", "--no-trunc"],
                                capture_output=True, text=True, check=False)
        if listed.returncode != 0 or not listed.stdout.split():
            return set()
        inspected = subprocess.run(["docker", "inspect", *listed.stdout.split()],
                                   capture_output=True, text=True, check=False)
        records = json.loads(inspected.stdout or "[]")
    except (OSError, json.JSONDecodeError):
        return set()
    return {record["Id"] for record in records
            if any(Path(mount.get("Source", "/")).is_relative_to(ROOT) for mount in record.get("Mounts") or ())}


def _group_alive(group: int) -> bool:
    """Whether the group holds a member this user can still signal (macOS reports exiting members as EPERM)."""

    try:
        os.killpg(group, 0)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def _signal_group(group: int, signum: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(group, signum)


def _end_group(process: subprocess.Popen[bytes]) -> None:
    """Wait for the signalled dispatcher group to exit, then kill what remains."""

    for final in (False, True):
        deadline = time.monotonic() + STOP_GRACE
        while time.monotonic() < deadline:
            process.poll()
            if process.returncode is not None and not _group_alive(process.pid):
                return
            time.sleep(0.05)
        if not final:
            _signal_group(process.pid, signal.SIGKILL)
    raise CandidateError(f"dispatcher process group {process.pid} survived SIGKILL")


def _run(argv: list[str], stdout: Path, stderr: Path, environment: Mapping[str, str]) -> int:
    """Run one dispatcher in its own process group; a stop signal ends the group and its containers."""

    stopping: list[int] = []
    group: list[int] = []

    def stop(signum: int, _frame: object) -> None:
        if not stopping:
            stopping.append(signum)
            if group:
                _signal_group(group[0], signum)

    previous = {signum: signal.signal(signum, stop) for signum in STOP_SIGNALS}
    try:
        before = _checkout_containers()
        if stopping:
            return 128 + stopping[0]
        with stdout.open("wb") as out, stderr.open("wb") as err:
            process = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       process_group=0, env=environment)
        group.append(process.pid)
        if stopping:
            _signal_group(process.pid, stopping[0])
        while not stopping and process.returncode is None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=0.5)
        if stopping:
            _end_group(process)
            started = _checkout_containers() - before
            if started:
                subprocess.run(["docker", "stop", *sorted(started)], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, check=False)
            remaining = _checkout_containers() & started
            require(not remaining, f"containers {sorted(remaining)} survived the stopped dispatcher")
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return 128 + stopping[0] if stopping else process.returncode


def _sealed(root: Path, source: Source) -> dict[str, str]:
    try:
        sealed = dict(source(root))
    except source_seal.SourceSealError as error:
        raise CandidateError(str(error)) from error
    require(set(sealed) == {"revision", "content_sha256"}
            and all(isinstance(sealed[key], str) for key in sealed)
            and re.fullmatch(r"[0-9a-f]{40}", sealed["revision"]) is not None
            and re.fullmatch(r"[0-9a-f]{64}", sealed["content_sha256"]) is not None,
            "candidate source seal is malformed")
    return sealed


def execute(root: Path, work: Path, inputs: Mapping[str, Mapping[str, object]], *,
            runner: Runner = _run, source: Source = source_seal.seal,
            through: str | None = None, profile: str = "correctness",
            allocator_backend: str = "accepted-c") -> dict[str, object]:
    """Run or resume the candidate sequence; always write `summary.json`."""

    context = Context(root, work, inputs, allocator_backend=allocator_backend)
    steps = plan(through, profile)
    blockers = preflight(root, context, steps)
    sealed = _sealed(root, source)
    work.mkdir(parents=True, exist_ok=True)
    candidate = work / "candidate.json"
    identity = {"schema": SCHEMA, "product_sha256": sealed["content_sha256"],
                "core_image": os.environ.get("CRABC_X86_64_CORE_IMAGE", ARCH["image"])}
    if allocator_backend != "accepted-c":
        identity["allocator_backend"] = allocator_backend
    if candidate.exists():
        retained = json.loads(candidate.read_text(encoding="utf-8"))
        require(isinstance(retained, dict) and set(retained) == {*identity, "input_seals"},
                "candidate state fields drifted; use a fresh --work")
        input_seals = retained["input_seals"]
        require(isinstance(input_seals, dict) and set(input_seals) <= set(INPUT_KEYS),
                "candidate input seals are malformed; use a fresh --work")
        require({key: retained[key] for key in identity} == identity,
                "candidate work belongs to another product source, candidate inputs or environment; use a fresh --work")
        for group, group_seal in input_seals.items():
            try:
                current_group = _input_group_identity(root, inputs, group)
            except CandidateError as error:
                raise CandidateError(f"candidate input group {group} changed after sealing: {error}") from error
            require(current_group == group_seal, f"candidate input group {group} changed after sealing")
    else:
        input_seals = {}
        retained = {**identity, "input_seals": input_seals}
        _write(candidate, retained)
    records: list[dict[str, object]] = []
    summary: dict[str, object] = {"schema": SCHEMA, "source": sealed, "work": context.rel(work),
                                  "through": through, "profile": profile,
                                  "preflight_blockers": blockers, "steps": records,
                                  "attachments": attachments(root, context, steps), "complete": False,
                                  "fresh": False}
    try:
        require(not blockers, "preflight blockers: " + "; ".join(blockers))
        for index, step in enumerate(steps):
            require(_sealed(root, source) == sealed, "candidate source changed during execution")
            directory = work / "steps" / f"{index:02d}-{step.id}"
            argv = ["internal", step.id] if step.internal is not None else step.argv(context)
            if step.needs_input is not None:
                group = step.needs_input
                current_group = _input_group_identity(root, inputs, group)
                if group in input_seals:
                    require(input_seals[group] == current_group,
                            f"candidate input group {group} changed after sealing")
                else:
                    require(not (directory / "record.json").exists(),
                            f"completed step {step.id} has no {group} input seal")
                    require(all(value is not None for value in current_group["sha256"].values()),
                            f"candidate input group {group} is absent")
                    input_seals[group] = current_group
                    retained["input_seals"] = input_seals
                    _write(candidate, retained)
            done = _completed(root, directory / "record.json", sealed, argv,
                              work if step.retain_evidence else None)
            if done is not None:
                outputs, revision = done
                _validate_products(root, step, outputs, context)
                context.outputs[step.id] = outputs
                records.append({"step": step.id, "family": step.family, "status": "complete", "resumed": True,
                                "revision": revision, "outputs": outputs})
                continue
            _set_aside(directory)
            for fresh in fresh_paths(context, step):
                _set_aside(fresh)
                fresh.parent.mkdir(parents=True, exist_ok=True)
            directory.mkdir(parents=True)
            print(f"qualification candidate {step.id}: running", flush=True)
            if step.internal is not None:
                argv, status = ["internal", step.id], 0
                _write(directory / "invocation.json", {"argv": argv})
                step.internal(context)
                (directory / "stdout").write_bytes(b"")
                (directory / "stderr").write_bytes(b"")
            else:
                assert step.argv is not None
                argv = step.argv(context)
                _write(directory / "invocation.json", {"argv": argv})
                evidence_key = "CRABC_QUALIFICATION_EVIDENCE_PARENT"
                environment = os.environ.copy()
                if step.retain_evidence:
                    evidence = directory / "evidence"
                    evidence.mkdir()
                    environment[evidence_key] = str(evidence)
                else:
                    environment.pop(evidence_key, None)
                status = runner(argv, directory / "stdout", directory / "stderr", environment)
            (directory / "status").write_text(f"{status}\n", encoding="ascii")
            if status != 0:
                records.append({"step": step.id, "family": step.family, "status": "failed", "exit_status": status,
                                "log": context.rel(directory)})
                raise CandidateError(f"step {step.id} failed with status {status}; see {context.rel(directory)}")
            found = _discover(root, context, step, (directory / "stdout").read_text(errors="replace"))
            require(_sealed(root, source) == sealed, "candidate source changed during execution")
            if step.needs_input is not None:
                group = step.needs_input
                try:
                    current_group = _input_group_identity(root, inputs, group)
                except CandidateError as error:
                    raise CandidateError(f"candidate input group {group} changed while {step.id} ran: {error}") from error
                require(current_group == input_seals[group],
                        f"candidate input group {group} changed while {step.id} ran")
            _validate_products(root, step, found, context)
            context.outputs[step.id] = found
            _write(directory / "record.json", {
                "schema": SCHEMA, "step": step.id, "status": "complete", "source": sealed, "argv": argv,
                "outputs": {name: {"path": path, "sha256": _digest(root / path)} for name, path in found.items()},
            })
            records.append({"step": step.id, "family": step.family, "status": "complete",
                            "revision": sealed["revision"], "outputs": found})
            print(f"qualification candidate {step.id}: PASS", flush=True)
        summary["complete"] = through is None
    except CandidateError as error:
        summary["error"] = str(error)
        done = {record["step"] for record in records}
        summary["not_run"] = [step.id for step in steps if step.id not in done]
    finally:
        summary["fresh"] = all(record["revision"] == sealed["revision"] for record in records
                               if record["status"] == "complete")
        _write(work / "summary.json", summary)
    return summary


def dry_run(root: Path, work: Path, inputs: Mapping[str, Mapping[str, object]],
            through: str | None = None, profile: str = "correctness",
            allocator_backend: str = "accepted-c") -> dict[str, object]:
    """Resolve every step's command with placeholders; run and write nothing."""

    context = Context(root, work, inputs, dry_run=True, allocator_backend=allocator_backend)
    steps = plan(through, profile)
    rendered = []
    for step in steps:
        rendered.append({"step": step.id, "family": step.family,
                         "argv": ["internal", step.id] if step.internal is not None else step.argv(context),
                         "outputs": [context.template(output.fixed or output.glob or "") or f"printed {output.printed}"
                                     for output in step.outputs]})
    return {"schema": SCHEMA, "dry_run": True, "work": context.rel(work), "profile": profile,
            "preflight_blockers": preflight(root, context, steps),
            "attachments": attachments(root, context, steps), "steps": rendered}


def _work(root: Path, value: Path) -> Path:
    path = Path(os.path.abspath(value if value.is_absolute() else root / value))
    require(path.is_relative_to(root / WORK_PARENT) and path != root / WORK_PARENT,
            f"candidate --work must be below this checkout's {WORK_PARENT}")
    require(path.parent.is_dir() and path.parent.resolve() == path.parent, "candidate --work parent is not physical")
    require(path.resolve() == path, "candidate --work must be physical")
    require(not path.is_relative_to(root / WORK_PARENT / "tmp"),
            "candidate --work must not be inside disposable native tmp")
    return path


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, help="JSON naming pre-seeded vendors and performance measurements")
    parser.add_argument("--through", help="run only the prefix ending at this step")
    parser.add_argument("--profile", choices=("correctness", "full"), default="correctness",
                        help="default: correctness; full includes performance for post-completion qualification")
    parser.add_argument("--allocator-backend", choices=("accepted-c", "mallocng"), default="accepted-c",
                        help="Select the allocator for both candidate products (default: %(default)s). mallocng qualifies the pinned musl allocator on x86-64.")
    parser.add_argument("--dry-run", action="store_true")
    values = parser.parse_args(arguments)
    try:
        work = _work(ROOT, values.work)
        inputs = _load_inputs(ROOT, values.inputs)
        if values.dry_run:
            print(json.dumps(dry_run(ROOT, work, inputs, values.through, values.profile, values.allocator_backend), indent=2, sort_keys=True))
            return 0
        summary = execute(ROOT, work, inputs, through=values.through, profile=values.profile,
                          allocator_backend=values.allocator_backend)
    except CandidateError as error:
        print(f"x86 qualification candidate: ERROR: {error}", file=sys.stderr)
        return 2
    if summary["complete"] and summary["fresh"]:
        print(f"x86 qualification candidate: PASS; summary: {work / 'summary.json'}")
        return 0
    if summary["complete"]:
        reused = sorted({record["revision"] for record in summary["steps"]} - {summary["source"]["revision"]})
        print(f"x86 qualification candidate: COMPLETE, NOT FRESH (steps reused from {', '.join(reused)}); "
              f"acceptance requires one fresh run in a new --work; summary: {work / 'summary.json'}", file=sys.stderr)
        return 1
    if values.through is not None and "error" not in summary:
        print(f"x86 qualification candidate: prefix through {values.through} complete (not qualification); "
              f"summary: {work / 'summary.json'}")
        return 0
    print(f"x86 qualification candidate: INCOMPLETE ({summary.get('error')}); summary: {work / 'summary.json'}",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
