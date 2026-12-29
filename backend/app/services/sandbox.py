"""Process-level sandbox limits (address space + CPU) with optional Docker.

On hosts without Docker, workers still run in isolated per-run directories and are bounded by
RLIMIT_AS / RLIMIT_CPU / timeout. Set CG_USE_DOCKER=1 and CG_DOCKER_IMAGE to wrap tool commands.
"""
from __future__ import annotations

import os
import resource
import subprocess

from .. import config


def _limits(mem_mb: int, cpu_seconds: int):
    def _apply():
        if mem_mb:
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_mb * 1024 * 1024, mem_mb * 1024 * 1024))
            except Exception:
                pass
        if cpu_seconds:
            try:
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
            except Exception:
                pass
    return _apply


def run(cmd: list[str], cwd: str, timeout: int, env: dict | None = None,
        mem_mb: int | None = None, cpu_seconds: int | None = None,
        capture_output: bool = True) -> subprocess.CompletedProcess:
    mem_mb = config.SANDBOX_MEM_MB if mem_mb is None else mem_mb
    cpu_seconds = timeout if cpu_seconds is None else cpu_seconds
    docker = os.environ.get("CG_USE_DOCKER", "") == "1" and os.environ.get("CG_DOCKER_IMAGE")
    if docker:
        image = os.environ["CG_DOCKER_IMAGE"]
        # mount the per-run directory at the same path and keep cwd
        cmd = ["docker", "run", "--rm", "--memory", f"{mem_mb}m", "--cpus", "1",
               "-v", f"{cwd}:{cwd}", "-w", cwd, image, *cmd]
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env=env, preexec_fn=_limits(mem_mb, cpu_seconds))
