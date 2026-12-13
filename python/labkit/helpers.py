"""Shared byte helpers available in browser and native Challenge programs."""

__all__ = ["hex", "xor", "blocks", "concat", "equal", "complement", "fill"]


def hex(text):
    if not isinstance(text, str):
        raise TypeError("hex expects hexadecimal text")
    return bytes.fromhex(text)


def _bytes(value, name):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)) and all(type(item) is int and 0 <= item <= 255 for item in value):
        return bytes(value)
    raise TypeError(f"{name} must be bytes or numbers from 0 to 255")


def xor(*parts):
    if len(parts) < 2:
        raise TypeError("xor needs at least two byte strings")
    values = [_bytes(part, f"argument {index + 1}") for index, part in enumerate(parts)]
    if any(len(value) != len(values[0]) for value in values):
        raise ValueError("xor inputs must have equal lengths")
    return bytes([value for column in zip(*values) for value in [__import__("functools").reduce(int.__xor__, column)]])


def blocks(data, size=16):
    value = _bytes(data, "data")
    if type(size) is not int or size < 1 or len(value) % size:
        raise ValueError("blocks needs a positive size that divides the input length")
    return [value[start:start + size] for start in range(0, len(value), size)]


def concat(*parts):
    return b"".join(_bytes(part, "part") for part in parts)


def equal(left, right):
    return _bytes(left, "left") == _bytes(right, "right")


def complement(data):
    return bytes(value ^ 0xFF for value in _bytes(data, "data"))


def fill(length, value=0):
    if type(length) is not int or not 0 <= length <= 4096:
        raise ValueError("fill length must be from 0 to 4096")
    if type(value) is not int or not 0 <= value <= 255:
        raise ValueError("fill value must be one byte")
    return bytes([value]) * length
