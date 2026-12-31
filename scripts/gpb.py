"""Минимальный protobuf-кодек (varint + length-delimited) без зависимостей.

Хватает для формата geoip.dat / geosite.dat (v2fly / Xray routercommon).
"""

from __future__ import annotations


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative varint is not supported")
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            return bytes(out)


def decode_varint(buf: bytes, pos: int = 0) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated varint")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint is too long")


def encode_tag(field: int, wire: int) -> bytes:
    return encode_varint((field << 3) | wire)


def field_varint(field: int, value: int) -> bytes:
    """Varint-поле. Нулевое значение не пишем (proto3 default)."""
    if value == 0:
        return b""
    return encode_tag(field, 0) + encode_varint(value)


def field_bytes(field: int, value: bytes) -> bytes:
    return encode_tag(field, 2) + encode_varint(len(value)) + value


def field_string(field: int, value: str) -> bytes:
    return field_bytes(field, value.encode("utf-8"))


def parse_fields(buf: bytes) -> list[tuple[int, bytes | int]]:
    """Разбирает сообщение в список (field_number, value).

    length-delimited -> bytes, varint -> int.
    """
    out: list[tuple[int, bytes | int]] = []
    pos = 0
    size = len(buf)
    while pos < size:
        key, pos = decode_varint(buf, pos)
        field = key >> 3
        wire = key & 7
        if wire == 0:
            value, pos = decode_varint(buf, pos)
            out.append((field, value))
        elif wire == 2:
            length, pos = decode_varint(buf, pos)
            out.append((field, buf[pos:pos + length]))
            pos += length
        elif wire == 1:
            out.append((field, buf[pos:pos + 8]))
            pos += 8
        elif wire == 5:
            out.append((field, buf[pos:pos + 4]))
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire}")
    return out
