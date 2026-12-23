import asyncio
import json
import marshal
import pickle
import shelve
from dataclasses import dataclass

import yaml


@dataclass
class Envelope:
    kind: str
    body: bytes


async def receive(reader: asyncio.StreamReader) -> Envelope:
    header = await reader.readline()
    body = await reader.read(65536)
    return Envelope(header.decode().strip(), body)


def decode(envelope: Envelope):
    match envelope.kind:
        case "pickle":
            return pickle.loads(envelope.body)
        case "marshal":
            return marshal.loads(envelope.body)
        case "yaml":
            return yaml.load(envelope.body, Loader=yaml.UnsafeLoader)
        case "json":
            return json.loads(envelope.body)
        case _:
            raise ValueError(envelope.kind)


def seed_state():
    blank = pickle.dumps({"done": 0})
    return pickle.loads(blank)


def read_limits(document: str):
    return yaml.load(document, Loader=yaml.CSafeLoader)


async def handle(reader, writer):
    message = await receive(reader)
    result = decode(message)
    writer.write(repr(result).encode())
    await writer.drain()
    writer.close()
