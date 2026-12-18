"""Run a hidden testbench against a solver's RTL with Icarus Verilog.

The testbench is trusted (it comes from the funder). The RTL is not, so before
simulating we check it statically and run the simulator in a scratch directory
with CPU, memory, file-size and wall-clock limits.

The verdict is PASS only if the simulation prints exactly
``PASSGATE_RESULT <nonce> PASS``, where the nonce is fresh for every run and
passed as a plusarg. The RTL may not read plusargs or call other system tasks,
so it cannot print a fake result line.
"""

from __future__ import annotations

import re
import secrets
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAX_SOURCE_BYTES = 256 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
COMPILE_TIMEOUT_S = 30
RUN_TIMEOUT_S = 60
CPU_LIMIT_S = 60
MEMORY_LIMIT_BYTES = 1024 * 1024 * 1024
FILE_LIMIT_BYTES = 16 * 1024 * 1024

# System functions a synthesizable design may use. Everything else
# ($display, $fopen, $system, $value$plusargs, $finish, ...) is rejected.
ALLOWED_SYSTEM_FUNCTIONS = {"clog2", "signed", "unsigned", "bits"}
ALLOWED_DIRECTIVES = {"timescale", "default_nettype"}

_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
_SYSCALL_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_$]*)")
_DIRECTIVE_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*)")


class RtlRejected(ValueError):
    """The submitted RTL uses something the sandbox does not allow."""


@dataclass
class SimResult:
    verdict: bool
    reason: str
    log: str
    simulator: str


def check_rtl(source: str) -> None:
    """Raise RtlRejected if the RTL uses disallowed constructs."""
    if len(source.encode()) > MAX_SOURCE_BYTES:
        raise RtlRejected(f"RTL larger than {MAX_SOURCE_BYTES} bytes")
    code = _COMMENT_RE.sub(" ", source)
    if '"' in code:
        raise RtlRejected("string literals are not allowed in RTL")
    for name in _SYSCALL_RE.findall(code):
        if name not in ALLOWED_SYSTEM_FUNCTIONS:
            raise RtlRejected(f"system task/function ${name} is not allowed in RTL")
    for name in _DIRECTIVE_RE.findall(code):
        if name not in ALLOWED_DIRECTIVES:
            raise RtlRejected(f"compiler directive `{name} is not allowed in RTL")


def simulator_version() -> str:
    exe = shutil.which("iverilog")
    if not exe:
        raise RuntimeError("iverilog not found on PATH (apt-get install iverilog)")
    out = subprocess.run([exe, "-V"], capture_output=True, text=True, check=False)
    first = (out.stdout or out.stderr).splitlines()[0] if (out.stdout or out.stderr) else ""
    return first.split("(")[0].strip() or "Icarus Verilog"


def _limits() -> None:  # pragma: no cover - runs in the child process
    import resource

    resource.setrlimit(resource.RLIMIT_CPU, (CPU_LIMIT_S, CPU_LIMIT_S))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT_BYTES, MEMORY_LIMIT_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_LIMIT_BYTES, FILE_LIMIT_BYTES))


def _run(cmd: list[str], cwd: Path, timeout: int) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        timeout=timeout,
        preexec_fn=_limits,
        check=False,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    out = (proc.stdout + proc.stderr)[:MAX_OUTPUT_BYTES].decode(errors="replace")
    return proc.returncode, out


def run_testbench(
    rtl: bytes,
    testbench: bytes,
    nonce: str | None = None,
    run_timeout: int = RUN_TIMEOUT_S,
) -> SimResult:
    """Compile and run `testbench` against `rtl`. Never raises for a bad design;
    a design that cannot be checked, compiled or simulated gets verdict False."""
    sim = simulator_version()
    nonce = nonce or secrets.token_hex(8)
    try:
        check_rtl(rtl.decode("utf-8"))
    except (UnicodeDecodeError, RtlRejected) as exc:
        return SimResult(False, f"rejected: {exc}", "", sim)

    with tempfile.TemporaryDirectory(prefix="passgate-") as tmp:
        work = Path(tmp)
        (work / "dut.v").write_bytes(rtl)
        (work / "tb.v").write_bytes(testbench)
        try:
            rc, log = _run(
                ["iverilog", "-g2012", "-o", "sim.vvp", "tb.v", "dut.v"],
                work,
                COMPILE_TIMEOUT_S,
            )
            if rc != 0:
                return SimResult(False, "compile error", log, sim)
            rc, log = _run(["vvp", "-n", "sim.vvp", f"+nonce={nonce}"], work, run_timeout)
        except subprocess.TimeoutExpired:
            return SimResult(False, "timeout", "", sim)

    lines = [ln.strip() for ln in log.splitlines()]
    pass_line = f"PASSGATE_RESULT {nonce} PASS"
    fail_prefix = f"PASSGATE_RESULT {nonce} FAIL"
    if any(ln.startswith(fail_prefix) for ln in lines):
        return SimResult(False, "testbench reported FAIL", log, sim)
    if pass_line in lines:
        return SimResult(True, "testbench reported PASS", log, sim)
    return SimResult(False, "no result line from testbench", log, sim)
