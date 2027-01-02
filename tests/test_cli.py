import bz2, codecs, gzip, hashlib, io, pathlib, sqlite3, struct, subprocess, sys, tempfile, wave, zipfile, zlib
exe = sys.argv[1]
def run(*args):
    return subprocess.run([exe, *map(str, args)], capture_output=True, text=True)

def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

def png_header(width, height, depth=8, color_type=0):
    fields = struct.pack(">IIBBBBB", width, height, depth, color_type, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", fields)

def wave_file(chunks):
    return b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks

def riff_chunk(kind, data):
    return kind + struct.pack("<I", len(data)) + data + bytes(len(data) % 2)

with tempfile.TemporaryDirectory() as d:
    p = pathlib.Path(d) / "sample.bin"
    for data, expected in [(b"\x89PNG\r\n\x1a\nhello world", "PNG image"), (b"PK\x05\x06", "ZIP archive"), (b"", "unknown"), (b"hello world", "unknown")]:
        p.write_bytes(data)
        result = run(p)
        assert result.returncode == 0, result.stderr
        assert expected in result.stdout, result.stdout
        assert f"Size: {len(data)} bytes" in result.stdout
    for marker, encoding in [
        (codecs.BOM_UTF8, "UTF-8"),
        (codecs.BOM_UTF16_LE, "UTF-16LE"),
        (codecs.BOM_UTF16_BE, "UTF-16BE"),
        (codecs.BOM_UTF32_LE, "UTF-32LE"),
        (codecs.BOM_UTF32_BE, "UTF-32BE"),
    ]:
        for data in (marker, marker + "MISC".encode(encoding)):
            p.write_bytes(data)
            result = run(p)
            assert result.returncode == 0, result.stderr
            assert f"Possible type: text (BOM suggests {encoding})" in result.stdout.splitlines(), result.stdout
            assert f"Next: Try opening a copy as {encoding} in a text editor." in result.stdout, result.stdout
            assert p.read_bytes() == data
        p.write_bytes(b"X" + marker)
        out = run(p).stdout
        assert "Possible type: unknown" in out and "Embedded signature at offset" not in out, out
    for data in (b"\xef\xbb", b"\xff", b"\xfe", b"\x00\x00\xfe", "MISC".encode("utf-16-le")):
        p.write_bytes(data)
        out = run(p).stdout
        assert "Possible type: unknown" in out and "BOM" not in out, out
    # A 1 x 1 image on a larger logical screen, with black and white palette entries.
    screen = struct.pack("<HHBBB", 300, 2, 0x80, 0, 0)
    palette = bytes.fromhex("00 00 00 FF FF FF")
    frame = bytes.fromhex("2C 00 00 00 00 01 00 01 00 00 02 02 44 01 00 3B")
    for magic in (b"GIF87a", b"GIF89a"):
        gif = magic + screen + palette + frame
        p.write_bytes(gif)
        result = run(p)
        assert result.returncode == 0 and "Possible type: GIF image" in result.stdout, result.stdout
        assert "GIF logical screen (declared): 300 x 2 pixels" in result.stdout.splitlines(), result.stdout
        assert "GIF global color table: 2 entries declared (6 bytes)" in result.stdout.splitlines(), result.stdout
        assert p.read_bytes() == gif
    for length in (6, 10, 12):
        p.write_bytes(gif[:length])
        out = run(p).stdout
        assert "GIF logical screen: unavailable (incomplete descriptor)" in out, out
        assert "GIF global color table:" not in out, out
    for w, h in [(0, 1), (1, 0)]:
        p.write_bytes(b"GIF89a" + struct.pack("<HHBBB", w, h, 0, 0, 0))
        assert "GIF logical screen: unavailable (zero width or height)" in run(p).stdout
    for flags, available, expected in [
        (0x77, 0, "none declared"),
        (0x80, 5, "2 entries declared (6 bytes), 1 byte short"),
        (0xf1, 12, "4 entries declared (12 bytes)"),
        (0x87, 0, "256 entries declared (768 bytes), 768 bytes short"),
        (0xff, 768, "256 entries declared (768 bytes)"),
    ]:
        p.write_bytes(b"GIF89a" + struct.pack("<HHBBB", 1, 1, flags, 0, 0) + bytes(available))
        out = run(p).stdout
        assert f"GIF global color table: {expected}" in out.splitlines(), out
    p.write_bytes(b"\0" + gif)
    out = run(p).stdout
    assert "Embedded signature at offset 1 (0x1): GIF image" in out, out
    assert "GIF logical screen" not in out and "GIF global color table" not in out, out
    # PNG permits 15 combinations of color type and bit depth.
    for color_type, name, depths in [
        (0, "grayscale", (1, 2, 4, 8, 16)),
        (2, "RGB", (8, 16)),
        (3, "indexed", (1, 2, 4, 8)),
        (4, "grayscale with alpha", (8, 16)),
        (6, "RGB with alpha", (8, 16)),
    ]:
        unit = "palette index" if color_type == 3 else "channel"
        for depth in depths:
            data = png_header(1, 1, depth, color_type)
            p.write_bytes(data)
            result = run(p)
            assert result.returncode == 0, result.stderr
            bits = "bit" if depth == 1 else "bits"
            expected = f"PNG color (declared in IHDR): {name} (type {color_type}), {depth} {bits} per {unit}"
            assert expected in result.stdout.splitlines(), result.stdout
            assert ("Inspect the alpha channel" in result.stdout) == (color_type in (4, 6)), result.stdout
            assert ("Inspect the PLTE palette" in result.stdout) == (color_type == 3), result.stdout
            assert p.read_bytes() == data
    for color_type, depth in [(0, 0), (0, 3), (2, 4), (3, 16), (4, 1), (6, 2), (6, 255)]:
        p.write_bytes(png_header(1, 1, depth, color_type))
        out = run(p).stdout
        assert f"invalid bit depth {depth} for color type {color_type}" in out, out
        assert "PNG IHDR CRC: match" in out and "PNG color (declared" not in out, out
    for color_type in (1, 5, 7, 255):
        p.write_bytes(png_header(1, 1, 8, color_type))
        assert f"unknown color type {color_type}" in run(p).stdout
    # A legal field value can still be unreliable if the header was modified.
    modified = bytearray(png_header(1, 1))
    modified[25] = 6
    p.write_bytes(modified)
    out = run(p).stdout
    assert "PNG IHDR CRC: mismatch" in out and "color information may be unreliable" in out, out
    assert "Inspect the alpha channel" not in out, out
    # Two grayscale rows, each with one filter byte and 300 pixels.
    header = png_header(300, 2)
    body = header + png_chunk(b"IDAT", zlib.compress(b"\0" * (301 * 2)))
    iend = png_chunk(b"IEND", b"")
    image = body + iend
    p.write_bytes(image)
    result = run(p)
    assert result.returncode == 0, result.stderr
    assert "PNG dimensions (declared in IHDR): 300 x 2 pixels" in result.stdout.splitlines(), result.stdout
    crc = zlib.crc32(header[12:29])
    assert f"PNG IHDR CRC: match (0x{crc:08X})" in result.stdout.splitlines(), result.stdout
    assert "Warning: The declared PNG dimensions" not in result.stdout, result.stdout
    preview = " ".join(f"{byte:02X}" for byte in image[:16])
    assert "Header: " + preview in result.stdout.splitlines(), result.stdout
    assert p.read_bytes() == image
    assert "PNG data after IEND: none" in result.stdout.splitlines(), result.stdout
    # Place an IEND lookalike inside a chunk and split the real IEND across reads.
    iend_start = 8192 - len(iend) // 2
    padding = iend.ljust(iend_start - len(body) - 12, b"\0")
    split_image = body + png_chunk(b"teSt", padding) + iend
    for original, tail in [(image, b"\0"), (image, bytes(range(4))), (split_image, b"extra" + iend)]:
        p.write_bytes(original + tail)
        result = run(p)
        assert result.returncode == 0, result.stderr
        offset = len(original)
        unit = "byte" if len(tail) == 1 else "bytes"
        expected = f"PNG data after IEND: {len(tail)} {unit} at offset {offset} (0x{offset:X})"
        assert expected in result.stdout.splitlines(), result.stdout
        assert p.read_bytes() == original + tail
    bad_end_crc = image[:-1] + bytes([image[-1] ^ 1])
    for data in (body, image[:-1], bad_end_crc, bad_end_crc + iend, header + iend,
                 body + png_chunk(b"IEND", b"x") + iend,
                 body + struct.pack(">I", 0x80000000) + b"teSt" + bytes(4) + iend):
        p.write_bytes(data)
        result = run(p)
        assert result.returncode == 0, result.stderr
        assert "PNG data after IEND: unavailable (IEND not confirmed)" in result.stdout.splitlines(), result.stdout
    # Change a field or the checksum itself without altering the rest of the PNG.
    changed_width = image[:16] + struct.pack(">I", 301) + image[20:]
    changed_crc = image[:29] + bytes(4) + image[33:]
    for data, width in [(changed_width, 301), (changed_crc, 300)]:
        p.write_bytes(data)
        result = run(p)
        assert result.returncode == 0, result.stderr
        stored = int.from_bytes(data[29:33], "big")
        computed = zlib.crc32(data[12:29])
        assert stored != computed
        expected = f"PNG IHDR CRC: mismatch (stored 0x{stored:08X}, computed 0x{computed:08X})"
        assert expected in result.stdout.splitlines(), result.stdout
        assert "Warning: The declared PNG dimensions" in result.stdout, result.stdout
        assert f"PNG dimensions (declared in IHDR): {width} x 2 pixels" in result.stdout, result.stdout
        assert p.read_bytes() == data
    p.write_bytes(png_header(1, 0x7fffffff))
    assert "PNG dimensions (declared in IHDR): 1 x 2147483647 pixels" in run(p).stdout
    bad_length = header[:8] + struct.pack(">I", 12) + header[12:]
    bad_type = header[:12] + b"IDAT" + header[16:]
    for reason, crc_status, cases in [
        ("incomplete header", "not checked", [header[:8], header[:24], header[:-1]]),
        ("expected a 13-byte IHDR first", "not checked", [bad_length, bad_type]),
        ("width or height out of range", "match", [png_header(0, 2), png_header(1, 0),
                                                   png_header(0x80000000, 2), png_header(1, 0xffffffff)]),
    ]:
        for data in cases:
            p.write_bytes(data)
            result = run(p)
            assert result.returncode == 0 and "Possible type: PNG image" in result.stdout, result.stdout
            assert f"PNG dimensions: unavailable ({reason})" in result.stdout, result.stdout
            assert f"PNG IHDR CRC: {crc_status}" in result.stdout, result.stdout
            assert "PNG dimensions (declared in IHDR)" not in result.stdout, result.stdout
            if crc_status == "not checked":
                assert "PNG color" not in result.stdout, result.stdout
    p.write_bytes(b"\0" + image)
    out = run(p).stdout
    assert "Embedded signature at offset 1 (0x1): PNG image" in out, out
    assert "PNG dimensions" not in out, out
    assert "PNG color" not in out, out
    assert "PNG IHDR CRC:" not in out, out
    assert "PNG data after IEND:" not in out, out
    p.write_bytes(b"A" * 8190 + b"\x89PNG\r\n\x1a\n")
    out = run(p).stdout
    assert "Embedded signature at offset 8190 (0x1FFE): PNG image" in out, out
    p.write_bytes(b"\x89PNG\r\n\x1a\n")
    assert "Embedded signature at offset" not in run(p).stdout
    # Starts in the last 16 bytes must appear exactly once, even across a read.
    suffix = b"MZGIF87aGIF89aMZ"
    for start in (0, 1, 8176, 8191):
        p.write_bytes(b"\0" * start + suffix)
        out = run(p).stdout
        hits = [line for line in out.splitlines() if line.startswith("  Embedded signature at offset")]
        expected = []
        for delta, name in [(0, "Possible DOS/PE executable"), (2, "GIF image"),
                            (8, "GIF image"), (14, "Possible DOS/PE executable")]:
            off = start + delta
            if off:
                expected.append(f"  Embedded signature at offset {off} (0x{off:X}): {name}")
        assert hits == expected, out
    # A truncated longer signature can still contain a complete shorter one.
    p.write_bytes(b"\0\x1f\x8b\x08\0MZ")
    out = run(p).stdout
    assert "gzip stream" not in out and "offset 5 (0x5): Possible DOS/PE executable" in out, out
    p.write_bytes(b"hello world\0" + b"\x89PNG\r\n\x1a\n" + b"another string")
    out = run(p).stdout
    assert out.index("hello world") < out.index("another string") < out.index("Embedded signatures (first 10):") < out.index("Embedded signature at offset"), out
    same_end = b"\x1f\x8b\x08\x00\0\0fLaC"
    p.write_bytes(b"\0" + same_end)
    out = run(p).stdout
    assert "offset 1 (0x1): gzip stream" in out and "offset 7 (0x7): FLAC audio" in out, out
    assert out.index("offset 1 (0x1): gzip stream") < out.index("offset 7 (0x7): FLAC audio"), out
    p.write_bytes(b"\0" + b"MZ\0" * 9 + same_end)
    out = run(p).stdout
    assert "offset 28 (0x1C): gzip stream" in out and "offset 34 (0x22): FLAC audio" not in out, out
    assert "Additional signatures omitted" in out
    gzip_nested = b"\x1f\x8b\x08\x00MZ\0\0\0\0"
    p.write_bytes(b"\0" + gzip_nested)
    out = run(p).stdout
    assert out.index("offset 1 (0x1): gzip stream") < out.index("offset 5 (0x5): Possible DOS/PE executable"), out
    p.write_bytes(b"\0" + b"MZ\0" * 9 + gzip_nested)
    out = run(p).stdout
    assert "offset 28 (0x1C): gzip stream" in out and "offset 32 (0x20): Possible DOS/PE executable" not in out, out
    assert "Additional signatures omitted" in out
    for count in (9, 10, 11):
        p.write_bytes(b"\0" + b"PK\x03\x04\0" * count)
        out = run(p).stdout
        assert out.count("Embedded signature at offset") == min(count, 10), out
        assert ("Additional signatures omitted" in out) == (count > 10), out
    # A non-seekable writer makes zipfile emit data descriptors after entries.
    class StreamingBuffer(io.BytesIO):
        def seek(self, *args):
            raise io.UnsupportedOperation("non-seekable stream")

    for buf in (io.BytesIO(), StreamingBuffer()):
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("one.txt", b"one")
            archive.writestr("two.txt", b"two")
            archive.comment = b"example"
        data = buf.getvalue()
        p.write_bytes(data)
        result = run(p)
        out = result.stdout
        assert result.returncode == 0 and "Possible type: ZIP archive" in out.splitlines(), out
        assert "): ZIP archive" not in out, out
        records = [(data.index(b"PK\x03\x04", 4), "ZIP local file header"),
                   (data.rindex(b"PK\x05\x06"), "ZIP end of central directory")]
        if isinstance(buf, StreamingBuffer):
            records.append((data.index(b"PK\x07\x08"), "ZIP data descriptor or spanning marker"))
        for offset, label in records:
            assert f"Embedded signature at offset {offset} (0x{offset:X}): {label}" in out, out
        assert p.read_bytes() == data
    with zipfile.ZipFile(p, "w"):
        pass
    empty_zip = p.read_bytes()
    assert "Possible type: ZIP archive (empty signature)" in run(p).stdout
    p.write_bytes(b"\0" * 8190 + empty_zip)
    assert "Embedded signature at offset 8190 (0x1FFE): ZIP end of central directory" in run(p).stdout
    for count in (9, 10, 11):
        for ending in (b"", b"\0"):
            p.write_bytes(b"\0".join([b"abcd"] * count) + ending)
            out = run(p).stdout
            assert out.count("[offset ") == min(count, 10), out
            assert ("Additional strings omitted" in out) == (count > 10), out
    # Start just before a read boundary and finish at a delimiter or EOF.
    for length in (79, 80, 81, 17000):
        for ending in (b"", b"\0"):
            payload = b"A" * min(length, 80) + b"Z" * max(0, length - 80)
            data = b"\0" * 8190 + payload + ending
            p.write_bytes(data)
            result = run(p)
            assert result.returncode == 0, result.stderr
            expected = "  [offset 8190 (0x1FFE)] " + payload[:80].decode("ascii")
            if length > 80:
                expected += f"... [{length} bytes total, {length - 80} omitted]"
            lines = [line for line in result.stdout.splitlines() if "[offset " in line]
            assert lines == [expected], lines
            assert p.read_bytes() == data
    p.write_bytes(b"abc\0" + b"B" * 81 + b"\0done")
    out = run(p).stdout
    assert out.count("[offset ") == 2, out
    assert "  [offset 86 (0x56)] done" in out.splitlines(), out
    p.write_bytes(b"")
    out = run(p).stdout
    assert "ASCII printable bytes: unavailable (empty file)" in out
    assert "Entropy: unavailable (empty file)" in out
    p.write_bytes(b"AAAA")
    out = run(p).stdout
    assert "ASCII printable bytes: 100.0%" in out and "Entropy: 0.000 bits/byte" in out
    for data, expected in [(b"BZh1", True), (b"BZh9", True), (b"BZh0", False), (b"BZh", False), (b"BZha", False)]:
        p.write_bytes(data)
        assert ("Possible type: bzip2 stream" in run(p).stdout) == expected
        p.write_bytes(b"X" * 8190 + data)
        assert ("Embedded signature at offset 8190 (0x1FFE): bzip2 stream" in run(p).stdout) == expected
    for order, bom in [("big", b"\x1a\x2b\x3c\x4d"), ("little", b"\x4d\x3c\x2b\x1a")]:
        for length, expected in [(0, False), (24, False), (28, True), (29, False), (32, True)]:
            capture = b"\x0a\x0d\x0d\x0a" + length.to_bytes(4, order) + bom
            p.write_bytes(capture)
            assert ("Possible type: PCAPNG capture" in run(p).stdout) == expected
            p.write_bytes(b"X" * 8190 + capture)
            assert ("Embedded signature at offset 8190 (0x1FFE): PCAPNG capture" in run(p).stdout) == expected
        p.write_bytes(b"\x0a\x0d\x0d\x0a" + (28).to_bytes(4, order) + bom[:-1])
        assert "PCAPNG capture" not in run(p).stdout
    p.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 4 + b"\0" * 4)
    assert "PCAPNG capture" not in run(p).stdout
    for pcap in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        p.write_bytes(pcap)
        assert "Possible type: PCAP capture" in run(p).stdout
        p.write_bytes(b"X" * 8190 + pcap)
        assert "Embedded signature at offset 8190 (0x1FFE): PCAP capture" in run(p).stdout
        p.write_bytes(pcap[:-1])
        assert "PCAP capture" not in run(p).stdout
    zstd = b"\x28\xb5\x2f\xfd"
    p.write_bytes(zstd)
    assert "Possible type: Zstandard stream" in run(p).stdout
    p.write_bytes(b"X" * 8190 + zstd)
    assert "Embedded signature at offset 8190 (0x1FFE): Zstandard stream" in run(p).stdout
    p.write_bytes(zstd[:-1])
    assert "Zstandard stream" not in run(p).stdout
    flac = b"fLaC"
    p.write_bytes(flac)
    assert "Possible type: FLAC audio" in run(p).stdout
    p.write_bytes(b"X" * 8190 + flac)
    assert "Embedded signature at offset 8190 (0x1FFE): FLAC audio" in run(p).stdout
    p.write_bytes(flac[:-1])
    assert "FLAC audio" not in run(p).stdout
    ogg = b"OggS\0"
    p.write_bytes(ogg)
    assert "Possible type: Ogg container" in run(p).stdout
    p.write_bytes(b"X" * 8190 + ogg)
    assert "Embedded signature at offset 8190 (0x1FFE): Ogg container" in run(p).stdout
    for data in (ogg[:-1], b"OggS\x01"):
        p.write_bytes(data)
        assert "Ogg container" not in run(p).stdout
    sqlite = b"SQLite format 3\0"
    for length in (16, 17, 18, 99):
        p.write_bytes((sqlite + b"\x10\0")[:length].ljust(length, b"\0"))
        out = run(p).stdout
        assert "Possible type: SQLite database" in out, out
        assert "SQLite page size: unavailable (incomplete header)" in out and "SQLite page alignment" not in out, out
    for field in (0, 256, 513, 1536, 65535):
        p.write_bytes((sqlite + struct.pack(">H", field)).ljust(512, b"\0"))
        out = run(p).stdout
        assert "SQLite page size: unavailable (invalid page size)" in out and "SQLite page alignment" not in out, out
    for field, page_size in [(512, 512), (32768, 32768), (1, 65536)]:
        page = (sqlite + struct.pack(">H", field)).ljust(page_size, b"\0")
        p.write_bytes(page)
        out = run(p).stdout
        assert f"SQLite page size (declared): {page_size} bytes" in out.splitlines(), out
        assert "SQLite page alignment: exact (1 page)" in out.splitlines(), out
        p.write_bytes(page[:-1])
        assert "SQLite page alignment: 1 byte short of the first page" in run(p).stdout
    p.write_bytes((sqlite + b"\x02\0").ljust(100, b"\0"))
    assert "SQLite page alignment: 412 bytes short of the first page" in run(p).stdout
    for embedded in (sqlite, (sqlite + b"\x02\0").ljust(512, b"\0")):
        p.write_bytes(b"X" * 8190 + embedded)
        out = run(p).stdout
        assert "Embedded signature at offset 8190 (0x1FFE): SQLite database" in out, out
        assert "SQLite page size" not in out and "SQLite page alignment" not in out, out
    p.write_bytes(sqlite[:-1])
    assert "SQLite database" not in run(p).stdout
    # Exercise complete files produced by independent standard-library encoders.
    db = pathlib.Path(d) / "evidence.sqlite"
    with sqlite3.connect(db) as conn:
        conn.execute("PRAGMA page_size = 4096")
        conn.execute("CREATE TABLE clue (value TEXT)")
        conn.execute("INSERT INTO clue VALUES (?)", ("example",))
    conn.close()
    database = db.read_bytes()
    pages = len(database) // 4096
    assert f"SQLite page alignment: exact ({pages} pages)" in run(db).stdout.splitlines()
    for data, offset, remainder, missing in [
        (database + b"TAIL", len(database), "4 bytes", "4092 bytes"),
        (database + b"X", len(database), "1 byte", "4095 bytes"),
        (database[:-1], len(database) - 4096, "4095 bytes", "1 byte"),
    ]:
        p.write_bytes(data)
        result = run(p)
        assert result.returncode == 0, result.stderr
        assert f"SQLite page alignment: {remainder} from offset {offset} (0x{offset:X}) to EOF" in result.stdout.splitlines(), result.stdout
        assert f"{missing} short of the next page boundary" in result.stdout, result.stdout
        assert p.read_bytes() == data
    for path, expected in [(db, "SQLite database"), (pathlib.Path(d) / "sample.gz", "gzip stream"), (pathlib.Path(d) / "sample.bz2", "bzip2 stream")]:
        if path.suffix == ".gz":
            path.write_bytes(gzip.compress(b"CTF example payload"))
        elif path.suffix == ".bz2":
            path.write_bytes(bz2.compress(b"CTF example payload"))
        before = hashlib.sha256(path.read_bytes()).digest()
        result = run(path)
        assert result.returncode == 0 and "Possible type: " + expected in result.stdout, result.stdout
        assert hashlib.sha256(path.read_bytes()).digest() == before
    sig7z = b"\x37\x7a\xbc\xaf\x27\x1c"
    p.write_bytes(sig7z)
    assert "Possible type: 7z archive" in run(p).stdout
    p.write_bytes(b"x" * 8190 + sig7z)
    assert "Embedded signature at offset 8190 (0x1FFE): 7z archive" in run(p).stdout
    p.write_bytes(sig7z[:-1])
    assert "Possible type: 7z archive" not in run(p).stdout
    sigxz = b"\xfd7zXZ\x00"
    p.write_bytes(sigxz)
    assert "Possible type: XZ stream" in run(p).stdout
    p.write_bytes(b"x" * 8190 + sigxz)
    assert "Embedded signature at offset 8190 (0x1FFE): XZ stream" in run(p).stdout
    p.write_bytes(sigxz[:-1])
    assert "Possible type: XZ stream" not in run(p).stdout
    p.write_bytes(b"\0" * 8190 + b"hello world")
    out = run(p).stdout
    assert "[offset 8190 (0x1FFE)] hello world" in out, out
    p.write_bytes(b"hello\0world\0")
    out = run(p).stdout
    assert "[offset 0 (0x0)] hello" in out and "[offset 6 (0x6)] world" in out, out
    # A real WAV with a length field spanning more than one byte.
    audio = io.BytesIO()
    with wave.open(audio, "wb") as writer:
        writer.setnchannels(1)
        writer.setsampwidth(1)
        writer.setframerate(8000)
        writer.writeframes(b"\x80" * 256)
    wav = audio.getvalue()
    p.write_bytes(wav)
    assert "WAVE format (declared): PCM, 1 channel, 8000 Hz, 8 bits/sample" in run(p).stdout.splitlines()
    stereo = struct.pack("<HHIIHH", 1, 2, 44100, 176400, 4, 16)
    fmt = riff_chunk(b"fmt ", stereo)
    # Skip a false fmt inside an odd-sized chunk, including its pad byte.
    # Put the real chunk header or its fields across the 8192-byte read boundary.
    for length in (25, 8167, 8155):
        junk = riff_chunk(b"JUNK", wav[12:36].ljust(length, b"\0"))
        data = wave_file(junk + fmt + riff_chunk(b"data", bytes(8)))
        p.write_bytes(data)
        result = run(p)
        assert result.returncode == 0, result.stderr
        assert "WAVE format (declared): PCM, 2 channels, 44100 Hz, 16 bits/sample" in result.stdout.splitlines(), result.stdout
        assert p.read_bytes() == data
    for data in (
        wave_file(riff_chunk(b"data", fmt)),  # fmt inside a payload
        wave_file(b"") + fmt,                 # fmt outside RIFF
        b"RIFF" + b"\xff" * 4 + b"WAVE" + fmt,  # placeholder RIFF size
        wave_file(fmt[:-1]),                  # crosses the declared end
        wave_file(fmt)[:-1],                  # truncated file
        wave_file(riff_chunk(b"fmt ", stereo + b"\0\0"))[:-1],
        wave_file(riff_chunk(b"fmt ", stereo[:-1])),
        wave_file(b"JUNK" + b"\xff" * 4 + fmt),
    ):
        p.write_bytes(data)
        out = run(p).stdout
        assert "WAVE format: unavailable" in out and "bits/sample" not in out, out
    for offset, width in [(2, 2), (4, 4), (14, 2)]:
        fields = bytearray(stereo)
        fields[offset:offset+width] = bytes(width)
        p.write_bytes(wave_file(riff_chunk(b"fmt ", fields)))
        assert "WAVE format: unavailable (zero channel count, sample rate or bit depth)" in run(p).stdout
    p.write_bytes(wave_file(riff_chunk(b"fmt ", b"\x03\0" + stereo[2:] + b"\0\0")))
    out = run(p).stdout
    assert "tag 0x0003" in out and "bits/sample" not in out, out
    for data in (b"X" + wav, wav[:8] + b"WEBP" + wav[12:], wav[:8] + b"AVI " + wav[12:]):
        p.write_bytes(data)
        assert "WAVE format" not in run(p).stdout
    end = f"offset {len(wav)} (0x{len(wav):X})"
    for data, expected in [
        (wav, f"match ({len(wav)} bytes including header)"),
        (wav[:-7], f"7 bytes short of declared end at {end}"),
        (wav + b"\0", f"1 byte after declared end at {end}"),
        (wav + b"PK\x03\x04", f"4 bytes after declared end at {end}"),
        (wav[:11], "unavailable (incomplete header)"),
        (b"RIFF" + struct.pack("<I", 3) + b"WAVE", "unavailable (size field below 4)"),
        (b"RIFF" + b"\xff" * 4 + b"WAVE", "unavailable (0xFFFFFFFF may be a placeholder)"),
        (b"RIFF" + struct.pack("<I", 0xfffffffe) + b"WEBP",
         "4294967290 bytes short of declared end at offset 4294967302 (0x100000006)"),
    ]:
        p.write_bytes(data)
        result = run(p)
        assert result.returncode == 0, result.stderr
        assert f"RIFF size: {expected}" in result.stdout.splitlines(), result.stdout
        assert p.read_bytes() == data
    p.write_bytes(b"RIFF" + struct.pack("<I", 5) + b"WAVEa\0")
    assert "alignment padding" in run(p).stdout
    p.write_bytes(b"RIFF" + struct.pack("<I", 4) + b"AVI " + b"RIFF" + struct.pack("<I", 4) + b"AVIX")
    assert "another RIFF chunk" in run(p).stdout
    p.write_bytes(b"\0" + wav)
    out = run(p).stdout
    assert "Embedded signature at offset 1 (0x1): RIFF container" in out and "RIFF size:" not in out, out
    for subtype, expected in [(b"WAVE", "RIFF/WAVE audio"), (b"WEBP", "RIFF/WEBP image"), (b"AVI ", "RIFF/AVI video"), (b"????", "RIFF container")]:
        p.write_bytes(b"RIFF" + b"\0" * 4 + subtype)
        assert "Possible type: " + expected in run(p).stdout
    p.write_bytes(b"RIFF")
    assert "Possible type: RIFF container" in run(p).stdout
    for subtype, hint in [(b"WAVE", "waveform or spectrogram"), (b"WEBP", "animation frames"), (b"AVI ", "video metadata and streams"), (b"????", "container subtype")]:
        p.write_bytes(b"RIFF" + b"\0" * 4 + subtype)
        assert hint in run(p).stdout
    for data, expected in [(b"\x1f\x8b\x08\x00" + b"\0" * 6, True), (b"\x1f\x8b\x08\x1f" + b"\0" * 6, True), (b"\x1f\x8b\x08\x20" + b"\0" * 6, False), (b"\x1f\x8b\x08\x00" + b"\0" * 5, False), (b"\x1f\x8b\x08\x00", False), (b"\x1f\x8b\x08", False), (b"\x1f\x8b", False), (b"\x1f\x8b\x00", False)]:
        p.write_bytes(data)
        assert ("Possible type: gzip stream" in run(p).stdout) == expected
        p.write_bytes(b"X" * 8190 + data)
        assert ("Embedded signature at offset 8190 (0x1FFE): gzip stream" in run(p).stdout) == expected
    # A three-byte filename is shorter than the generic ASCII string threshold.
    named = io.BytesIO()
    with gzip.GzipFile(filename="a.c", mode="wb", fileobj=named, mtime=0) as writer:
        writer.write(b"hello\n")
    member = named.getvalue()
    p.write_bytes(member)
    result = run(p)
    assert result.returncode == 0, result.stderr
    assert 'gzip original name at offset 10 (0xA): "a.c"' in result.stdout.splitlines(), result.stdout
    assert p.read_bytes() == member
    # FEXTRA precedes FNAME. Its contents may include zeros or apparent filenames.
    extra_header = member[:3] + b"\x0c" + member[4:10]
    for length in (0, 10, 8178, 8180, 65535):
        extra = b""
        if length:
            extra = b"AB" + struct.pack("<H", length - 4) + b"decoy\0".ljust(length - 4, b"\0")
        data = extra_header + struct.pack("<H", length) + extra + member[10:]
        p.write_bytes(data)
        offset = 12 + length
        expected = f'gzip original name at offset {offset} (0x{offset:X}): "a.c"'
        assert expected in run(p).stdout.splitlines()
        assert p.read_bytes() == data
    for data in (extra_header, extra_header + b"\x01", extra_header + b"\x04\0xx\0"):
        p.write_bytes(data)
        assert "gzip original name: unavailable (truncated extra field)" in run(p).stdout
    p.write_bytes(member[:10] + b"unfinished")
    assert "gzip original name: unavailable (missing NUL terminator)" in run(p).stdout
    p.write_bytes(member[:10] + b'a"\\\n\x1b\x7f\xe9\0')
    assert r'gzip original name at offset 10 (0xA): "a\x22\x5C\x0A\x1B\x7F\xE9"' in run(p).stdout.splitlines()
    for length in (0, 80, 81, 8193):
        p.write_bytes(member[:10] + b"N" * length + b"\0")
        expected = 'gzip original name at offset 10 (0xA): "' + 'N' * min(length, 80) + '"'
        if length > 80:
            expected += f" ... [{length} bytes total, {length-80} omitted]"
        assert expected in run(p).stdout.splitlines()
    # A comment or a later member must not supply the first member's name.
    comment_only = member[:3] + b"\x10" + member[4:10] + b"comment.txt\0" + member[14:]
    for data in (comment_only, gzip.compress(b"first") + member):
        p.write_bytes(data)
        out = run(p).stdout
        assert "gzip original name: not declared" in out and "gzip original name at offset" not in out, out
    for data in (b"X" + member, member[:3] + b"\x28" + member[4:], member[:9]):
        p.write_bytes(data)
        assert "gzip original name" not in run(p).stdout
    (pathlib.Path(d) / "--").write_bytes(b"abc")
    missing = subprocess.run([exe, "--"], cwd=d, capture_output=True, text=True)
    assert missing.returncode == 2 and "Usage:" in missing.stdout
    escaped_dash = subprocess.run([exe, "--", "--"], cwd=d, capture_output=True, text=True)
    assert escaped_dash.returncode == 0 and "Size: 3 bytes" in escaped_dash.stdout
    (pathlib.Path(d) / "--version").write_bytes(b"hello")
    escaped = subprocess.run([exe, "--", "--version"], cwd=d, capture_output=True, text=True)
    assert escaped.returncode == 0 and "Size: 5 bytes" in escaped.stdout
    assert run("--", p).returncode == 0
    assert run("--", p, p).returncode == 2
    p.write_bytes(b"sample")
    with p.open("rb") as readonly_output:
        failed = subprocess.run([exe, str(p)], stdout=readonly_output, stderr=subprocess.PIPE)
    assert failed.returncode != 0 and b"Error writing output" in failed.stderr, failed.stderr
    for option in ("--help", "-h", "--version"):
        with p.open("rb") as readonly_output:
            failed = subprocess.run([exe, option], stdout=readonly_output, stderr=subprocess.PIPE)
        assert failed.returncode != 0 and b"Error writing output" in failed.stderr, failed.stderr
    assert run().returncode == 2
    assert run("--help").returncode == 0
    version = run("--version")
    assert version.returncode == 0 and version.stdout.strip() == "MISC-Compass 0.2.41"
    assert run(pathlib.Path(d) / "missing").returncode == 1
print("CLI checks passed")
