# -*- coding: utf-8 -*-
"""Zero-dependency streaming stored-ZIP generator (constant memory, CRC32 +
Data Descriptor), with ZIP64 support (H4).

Entries are (name, iterable_of_bytes) pairs, optionally
(name, iterable_of_bytes, size_hint). Because sizes are not known until an
entry has streamed, an entry with no size hint (or a hint/offset at or
past the ZIP64 threshold) is written with a ZIP64 local header (version
45, saturated size fields, ZIP64 extra field) and an 8-byte data
descriptor; the central directory carries the real sizes, using a ZIP64
extra field whenever a size/offset does not fit in 32 bits. A ZIP64
end-of-central-directory record + locator is emitted whenever any entry
needed ZIP64 or the entry count / central-directory size / offset
overflow the classic fields. Small entries with a trustworthy size hint
keep the classic version-20 layout.
"""
import re
import struct
import time
import zlib

# Classic ZIP fields saturate at these values; at or past them ZIP64
# structures are required. Module-level so tests can force the ZIP64 path
# without writing 4 GiB (or pass zip64_threshold= to stream_zip_entries).
ZIP64_THRESHOLD = 0xFFFFFFFF
ZIP64_COUNT_THRESHOLD = 0xFFFF
_MAX_NAME_BYTES = 0xFFFF


def _dos_time_date(ts=None):
    lt = time.localtime(ts or time.time())
    year = max(1980, min(2107, lt.tm_year))
    dos_time = (lt.tm_hour << 11) | (lt.tm_min << 5) | (lt.tm_sec // 2)
    dos_date = ((year - 1980) << 9) | (lt.tm_mon << 5) | lt.tm_mday
    return dos_time, dos_date


def _truncate_name_bytes(name, limit=_MAX_NAME_BYTES):
    """Truncate a filename to at most `limit` UTF-8 bytes (the ZIP name
    length field is 16-bit, H4), preserving a short extension and never
    splitting a multi-byte character."""
    raw = name.encode("utf-8")
    if len(raw) <= limit:
        return name
    slash = name.rfind("/")
    dot = name.rfind(".")
    ext = ""
    stem = name
    if dot > slash + 1 and len(name[dot:].encode("utf-8")) <= 32:
        ext = name[dot:]
        stem = name[:dot]
    budget = limit - len(ext.encode("utf-8"))
    stem_bytes = stem.encode("utf-8")[:budget]
    stem = stem_bytes.decode("utf-8", "ignore").rstrip(" .") or "file"
    return stem + ext


def _dedupe_name(name, seen):
    """Sanitize an archive name and make it unique case-insensitively
    (L17: 'A.txt' and 'a.txt' collide on Windows/macOS extraction).
    `seen` holds casefolded names."""
    raw = str(name or "file").replace("\\", "/")
    # Strip path traversal segments, drive letters, Windows-illegal
    # characters, DEL and reserved device names (Zip Slip / extraction
    # safety on Windows/macOS).
    parts = []
    for seg in raw.split("/"):
        seg = "".join(ch for ch in seg if 32 <= ord(ch) != 127)
        if re.fullmatch(r"[A-Za-z]:", seg.strip()):
            continue
        seg = re.sub(r"^[A-Za-z]:", "", seg)
        seg = re.sub(r'[<>:"|?*]', "_", seg).strip().rstrip(". ")
        if seg.split(".")[0].upper() in (
            "CON", "PRN", "AUX", "NUL",
            *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10)),
        ):
            seg = "_" + seg
        parts.append(seg)
    safe_parts = [p for p in parts if p and p not in (".", "..")]
    base = _truncate_name_bytes("/".join(safe_parts) or "file")
    if base.casefold() not in seen:
        seen.add(base.casefold())
        return base
    dot = base.rfind(".")
    slash = base.rfind("/")
    has_ext = dot > slash + 1
    stem = base[:dot] if has_ext else base
    ext = base[dot:] if has_ext else ""
    count = 1
    while True:
        suffix = f" ({count})"
        # Reserve room for suffix+ext when truncating, otherwise a
        # max-length stem truncates the suffix away and loops forever.
        budget = _MAX_NAME_BYTES - len((suffix + ext).encode("utf-8"))
        cand = _truncate_name_bytes(stem, max(1, budget)) + suffix + ext
        if cand.casefold() not in seen:
            seen.add(cand.casefold())
            return cand
        count += 1


def _zip64_extra(values):
    """ZIP64 extra field (0x0001) holding the given 8-byte values."""
    return struct.pack("<HH", 0x0001, 8 * len(values)) + b"".join(
        struct.pack("<Q", v) for v in values
    )


def stream_zip_entries(entries, zip64_threshold=None):
    """Yield bytes of a valid stored (method=0) ZIP archive.

    Uses General Purpose Bit 3 (Data Descriptor) + Bit 11 (UTF-8
    filenames), so each entry streams chunk-by-chunk without buffering
    the full file in RAM. ZIP64 structures are emitted whenever sizes,
    offsets, or the entry count require them (H4); `zip64_threshold`
    overrides the 4 GiB threshold (tests only).
    """
    threshold = ZIP64_THRESHOLD if zip64_threshold is None else int(zip64_threshold)
    count_threshold = min(ZIP64_COUNT_THRESHOLD, threshold)
    central_records = []
    offset = 0
    seen = set()
    dos_time, dos_date = _dos_time_date()
    any_zip64 = False

    for entry in entries:
        raw_name, chunk_iter = entry[0], entry[1]
        size_hint = entry[2] if len(entry) > 2 else None
        arcname = _dedupe_name(raw_name, seen)
        name_bytes = arcname.encode("utf-8")
        flags = 0x0800 | 0x0008  # UTF-8 + Data Descriptor
        local_offset = offset
        # The local header is written before the entry streams, so ZIP64
        # must be chosen up front: unknown size, a large hint, or an
        # offset already past the threshold all require it.
        entry_zip64 = (
            size_hint is None
            or size_hint >= threshold
            or local_offset >= threshold
            or local_offset + (size_hint or 0) >= threshold
        )
        if entry_zip64:
            any_zip64 = True
            extra = _zip64_extra([0, 0])  # real sizes live in descriptor/central
            local_header = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                45,          # Version needed (4.5 = ZIP64)
                flags,
                0,           # Compression method: stored
                dos_time,
                dos_date,
                0,           # CRC32 (in data descriptor)
                0xFFFFFFFF,  # Compressed size (ZIP64 extra / descriptor)
                0xFFFFFFFF,  # Uncompressed size (ZIP64 extra / descriptor)
                len(name_bytes),
                len(extra),
            ) + name_bytes + extra
        else:
            local_header = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                20,          # Version needed (2.0)
                flags,
                0,
                dos_time,
                dos_date,
                0,
                0,
                0,
                len(name_bytes),
                0,
            ) + name_bytes
        yield local_header
        offset += len(local_header)

        crc = 0
        size = 0
        try:
            for chunk in chunk_iter:
                if not chunk:
                    continue
                crc = zlib.crc32(chunk, crc) & 0xFFFFFFFF
                size += len(chunk)
                offset += len(chunk)
                yield chunk
        finally:
            close = getattr(chunk_iter, "close", None)
            if close is not None:
                try:
                    close()
                except Exception:
                    pass

        # Data descriptor: 8-byte size fields for ZIP64 entries (or if a
        # classic entry unexpectedly grew past the threshold despite its
        # size hint -- central-directory readers still get exact sizes).
        if entry_zip64 or size >= threshold or local_offset >= threshold:
            any_zip64 = True
            descriptor = struct.pack("<IIQQ", 0x08074B50, crc, size, size)
        else:
            descriptor = struct.pack("<IIII", 0x08074B50, crc, size, size)
        yield descriptor
        offset += len(descriptor)

        # Central directory: saturate any field that does not fit and put
        # the real value in the ZIP64 extra, in spec order (uncompressed,
        # compressed, local-header offset).
        # Only saturated fields appear in the extra, in spec order.
        extra_values = []
        if size >= threshold:
            extra_values.extend([size, size])
        if local_offset >= threshold:
            extra_values.append(local_offset)
        central_zip64 = bool(extra_values)
        if central_zip64:
            any_zip64 = True
        extra = _zip64_extra(extra_values) if central_zip64 else b""
        version = 45 if (entry_zip64 or central_zip64) else 20
        central = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            version,     # Version made by
            version,     # Version needed
            flags,
            0,           # Method: stored
            dos_time,
            dos_date,
            crc,
            0xFFFFFFFF if size >= threshold else size,
            0xFFFFFFFF if size >= threshold else size,
            len(name_bytes),
            len(extra),
            0,           # Comment len
            0,           # Disk start
            0,           # Internal attrs
            0,           # External attrs
            0xFFFFFFFF if local_offset >= threshold else local_offset,
        ) + name_bytes + extra
        central_records.append(central)

    cd_offset = offset
    cd_size = 0
    for rec in central_records:
        yield rec
        cd_size += len(rec)
    count = len(central_records)

    needs_zip64_eocd = (
        any_zip64
        or count >= count_threshold
        or cd_size >= threshold
        or cd_offset >= threshold
    )
    if needs_zip64_eocd:
        zip64_eocd_offset = cd_offset + cd_size
        yield struct.pack(
            "<IQHHIIQQQQ",
            0x06064B50,        # ZIP64 EOCD signature
            44,                # Size of record after this field
            45,                # Version made by
            45,                # Version needed
            0,                 # Disk number
            0,                 # Disk with central directory
            count,
            count,
            cd_size,
            cd_offset,
        )
        yield struct.pack(
            "<IIQI",
            0x07064B50,        # ZIP64 EOCD locator signature
            0,                 # Disk with ZIP64 EOCD
            zip64_eocd_offset,
            1,                 # Total disks
        )

    yield struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        min(count, 0xFFFF),
        min(count, 0xFFFF),
        min(cd_size, 0xFFFFFFFF),
        min(cd_offset, 0xFFFFFFFF),
        0,
    )
