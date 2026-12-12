import hashlib

import pabtc.ripemd160


def hash160(data: bytearray) -> bytearray:
    return bytearray(pabtc.ripemd160.ripemd160(sha256(data)).digest())


def hash256(data: bytearray) -> bytearray:
    return sha256(sha256(data))


def sha256(data: bytearray) -> bytearray:
    return bytearray(hashlib.sha256(data).digest())


def tagged(name: str, data: bytearray) -> bytearray:
    tag = sha256(bytearray(name.encode()))
    out = sha256(tag + tag + data)
    return out
