import asyncio
import base64
import dill
import sys


async def sh(line: str) -> int:
    proc = await asyncio.create_subprocess_shell(line)
    return await proc.wait()


async def restart(unit: str):
    command = "systemctl restart " + unit
    return await sh(command)


async def tail_unit():
    unit = input("unit> ")
    proc = await asyncio.create_subprocess_shell("journalctl -n 20 -u %s" % unit)
    await proc.wait()


async def memory():
    proc = await asyncio.create_subprocess_shell("free -h")
    await proc.wait()


def load_snapshot(encoded: str):
    return dill.loads(base64.b85decode(encoded))


async def main():
    match sys.argv[1:]:
        case ["restart", unit]:
            await restart(unit)
        case ["tail"]:
            await tail_unit()
        case ["snapshot", blob]:
            print(load_snapshot(blob))
        case _:
            await memory()


if __name__ == "__main__":
    asyncio.run(main())
