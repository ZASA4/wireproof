"""Minimal pure-Python Byte-mode QR Code SVG generator (Versions 1-6, ECC-L).

Why this exists:
  Pairing iPhone 15 Pro Max and iPad Pro M5 over LAN should work offline with
  zero third-party QR packages or external APIs. This generates a standard ISO/IEC
  18004 QR SVG scannable by the iOS Camera app.
"""

from __future__ import annotations

import html

# Capacity (bytes in Byte mode, ECC Level L) and ECC block parameters for Versions 1..6
_VERSIONS: list[tuple[int, int, int, int, tuple[int, ...]]] = [
    # (version, size, data_codewords, ec_per_block, alignment_centers)
    (1, 21, 19, 7, ()),
    (2, 25, 34, 10, (6, 18)),
    (3, 29, 55, 15, (6, 22)),
    (4, 33, 80, 20, (6, 26)),
    (5, 37, 108, 26, (6, 30)),
    (6, 41, 136, 18, (6, 34)),  # 2 blocks of (68 data, 18 ec)
]


def _gf_init() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _gf_init()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, factor)
        poly = nxt
    return poly


def _rs_encode(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_gen_poly(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data) :]


def _build_codewords(payload: bytes) -> tuple[int, int, list[int]]:
    n = len(payload)
    for ver, size, data_cw, ec_cw, align in _VERSIONS:
        # 4-bit mode + 8-bit count + payload*8 + 4-bit terminator fits in data_cw*8
        if (12 + n * 8) <= data_cw * 8:
            bits: list[int] = []

            def push(val: int, width: int) -> None:
                for shift in range(width - 1, -1, -1):
                    bits.append((val >> shift) & 1)

            push(0b0100, 4)  # Byte mode
            push(n, 8)
            for b in payload:
                push(b, 8)
            rem = data_cw * 8 - len(bits)
            push(0, min(4, rem))
            while len(bits) % 8 != 0:
                bits.append(0)
            codewords: list[int] = []
            for i in range(0, len(bits), 8):
                byte = 0
                for b in bits[i : i + 8]:
                    byte = (byte << 1) | b
                codewords.append(byte)
            pad_bytes = (0xEC, 0x11)
            pi = 0
            while len(codewords) < data_cw:
                codewords.append(pad_bytes[pi & 1])
                pi += 1

            if ver == 6:
                b1, b2 = codewords[:68], codewords[68:]
                e1, e2 = _rs_encode(b1, ec_cw), _rs_encode(b2, ec_cw)
                inter = [x for pair in zip(b1, b2) for x in pair]
                inter_ec = [x for pair in zip(e1, e2) for x in pair]
                return ver, size, inter + inter_ec
            ecc = _rs_encode(codewords, ec_cw)
            return ver, size, codewords + ecc
    raise ValueError("QR payload exceeds Version 6 capacity")


def _draw_matrix(ver: int, size: int, codewords: list[int]) -> list[list[int]]:
    grid: list[list[int | None]] = [[None] * size for _ in range(size)]
    func: list[list[bool]] = [[False] * size for _ in range(size)]

    def set_mod(r: int, c: int, val: int, is_func: bool = True) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            func[r][c] = is_func

    def finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_mod(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_mod(r, c, 1)
                else:
                    set_mod(r, c, 0)

    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)

    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        set_mod(6, i, bit)
        set_mod(i, 6, bit)

    align = _VERSIONS[ver - 1][4]
    for r in align:
        for c in align:
            if (r == 6 and c == 6) or (r == 6 and c > size - 10) or (r > size - 10 and c == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if max(abs(dr), abs(dc)) in (0, 2) else 0
                    set_mod(r + dr, c + dc, val)

    set_mod(size - 8, 8, 1)

    # Reserve format info cells
    for i in range(9):
        if i != 6:
            func[8][i] = True
            func[i][8] = True
    for i in range(8):
        func[8][size - 1 - i] = True
        func[size - 1 - i][8] = True

    # Place data bits with mask 0 ((r + c) % 2 == 0)
    all_bits: list[int] = []
    for cw in codewords:
        for s in range(7, -1, -1):
            all_bits.append((cw >> s) & 1)

    bit_idx = 0
    col = size - 1
    up = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not func[r][c]:
                    b = all_bits[bit_idx] if bit_idx < len(all_bits) else 0
                    bit_idx += 1
                    grid[r][c] = b ^ (1 if (r + c) % 2 == 0 else 0)
        col -= 2
        up = not up

    # Format bits for ECC-L (01) + Mask 0 (000) -> 01000, BCH + mask 0x5412 -> 0x77C4 (111011111000100)
    fmt = 0b111011111000100
    for i in range(15):
        bit = (fmt >> i) & 1
        # Horizontal / top-left vertical placement
        if i < 6:
            grid[8][i] = bit
        elif i < 8:
            grid[8][i + 1] = bit
        else:
            grid[8][size - 15 + i] = bit

        if i < 8:
            grid[size - 1 - i][8] = bit
        elif i == 8:
            grid[7][8] = bit
        else:
            grid[14 - i][8] = bit

    return [[int(cell or 0) for cell in row] for row in grid]


def render_qr_svg(text: str, module_px: int = 5) -> str:
    """Render a crisp inline SVG QR code for the given pairing URL."""
    ver, size, codewords = _build_codewords(text.encode("utf-8"))
    matrix = _draw_matrix(ver, size, codewords)
    quiet = 2
    total = (size + quiet * 2) * module_px
    rects: list[str] = []
    for r, row in enumerate(matrix):
        for c, val in enumerate(row):
            if val:
                x = (c + quiet) * module_px
                y = (r + quiet) * module_px
                rects.append(f'<rect x="{x}" y="{y}" width="{module_px}" height="{module_px}"/>')
    safe_title = html.escape(text)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{total}" height="{total}" role="img" aria-label="QR {safe_title}">'
        f'<rect width="100%" height="100%" fill="#FFFFFF"/>'
        f'<g fill="#121417">{"".join(rects)}</g></svg>'
    )
