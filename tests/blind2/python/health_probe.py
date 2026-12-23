"""Probe a fixed set of services and summarise. All commands are constant."""
import asyncio
import subprocess
from dataclasses import dataclass, field

CHECKS = {
    "disk": ("df", "-P", "/"),
    "load": ("uptime",),
}


@dataclass
class Result:
    name: str
    code: int
    lines: list = field(default_factory=list)


def run_check(name: str) -> Result:
    argv = CHECKS[name]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=5)
    return Result(name, done.returncode, done.stdout.splitlines())


def sockets() -> str:
    return subprocess.check_output("ss -s | head -n 3", shell=True, text=True)


async def ping_gateway() -> int:
    proc = await asyncio.create_subprocess_exec("ping", "-c", "1", "192.0.2.1")
    return await proc.wait()


def summarise(results):
    for result in results:
        status = "ok" if result.code == 0 else "fail"
        yield f"{result.name}: {status}"


if __name__ == "__main__":
    print("\n".join(summarise(run_check(n) for n in CHECKS)))
