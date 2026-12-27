# -*- coding: utf-8 -*-
"""Zero-dependency streaming stored-ZIP generator (constant memory, CRC32 + Data Descriptor)."""
import struct
import time
import zlib


def _dos_time_date(ts=None):
    lt = time.localtime(ts or time.time())
    year = max(1980, min(2107, lt.tm_year))
    dos_time = (lt.tm_hour << 11) | (lt.tm_min << 5) | (lt.tm_sec // 2)
    dos_date = ((year - 1980) << 9) | (lt.tm_mon << 5) | lt.tm_mday
    return dos_time, dos_date


def _dedupe_name(name, seen):
    raw = str(name or "file").replace("\\", "/")
    # Strip path traversal segments & control characters (defense-in-depth against Zip Slip)
    parts = [
        "".join(ch for ch in seg if ord(ch) >= 32).strip()
        for seg in raw.split("/")
    ]
    safe_parts = [p for p in parts if p and p not in (".", "..")]
    base = "/".join(safe_parts) or "file"
    if base not in seen:
        seen.add(base)
        return base
    dot = base.rfind(".")
    slash = base.rfind("/")
    has_ext = dot > slash + 1
    stem = base[:dot] if has_ext else base
    ext = base[dot:] if has_ext else ""
    count = 1
    while True:
        cand = f"{stem} ({count}){ext}"
        if cand not in seen:
            seen.add(cand)
            return cand
        count += 1


def stream_zip_entries(entries):
    """Yield bytes of a valid stored (method=0) ZIP archive from (name, iterable_of_bytes) pairs.

    Uses General Purpose Bit 3 (Data Descriptor) + Bit 11 (UTF-8 filenames), so each entry
    streams chunk-by-chunk without buffering the full file in RAM.
    """
    central_records = []
    offset = 0
    seen = set()
    dos_time, dos_date = _dos_time_date()

    for raw_name, chunk_iter in entries:
        arcname = _dedupe_name(raw_name, seen)
        name_bytes = arcname.encode("utf-8")
        flags = 0x0800 | 0x0008  # UTF-8 + Data Descriptor
        local_offset = offset

        local_header = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,  # Local file header signature
            20,          # Version needed (2.0)
            flags,
            0,           # Compression method: stored
            dos_time,
            dos_date,
            0,           # CRC32 (in data descriptor)
            0,           # Compressed size (in data descriptor)
            0,           # Uncompressed size (in data descriptor)
            len(name_bytes),
            0,           # Extra field length
        ) + name_bytes
        yield local_header
        offset += len(local_header)

        crc = 0
        size = 0
        for chunk in chunk_iter:
            if not chunk:
                continue
            crc = zlib.crc32(chunk, crc) & 0xFFFFFFFF
            size += len(chunk)
            offset += len(chunk)
            yield chunk

        # Data Descriptor (with optional signature 0x08074b50)
        descriptor = struct.pack("<IIII", 0x08074B50, crc, size, size)
        yield descriptor
        offset += len(descriptor)

        central = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,  # Central directory signature
            20,          # Version made by
            20,          # Version needed
            flags,
            0,           # Method: stored
            dos_time,
            dos_date,
            crc,
            size,
            size,
            len(name_bytes),
            0,           # Extra len
            0,           # Comment len
            0,           # Disk start
            0,           # Internal attrs
            0,           # External attrs
            local_offset,
        ) + name_bytes
        central_records.append(central)

    cd_offset = offset
    cd_size = 0
    for rec in central_records:
        yield rec
        cd_size += len(rec)

    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(central_records),
        len(central_records),
        cd_size,
        cd_offset,
        0,
    )
    yield eocd
