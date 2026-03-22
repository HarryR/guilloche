#!/usr/bin/env python3
"""
Guilloche pattern generator — visual 'stamp' derived from key-value pairs + secret.

Zero external dependencies — stdlib only.

CLI usage:
    python guilloche.py -s secret -k income=85000 -k tax=21250 -o stamp.eps
    python guilloche.py -d 0123456789abcdef... -o stamp.eps
    python guilloche.py -r -o stamp.eps
    python guilloche.py -s secret -k income=85000 -q -o stamp.eps

Library usage:
    from guilloche import stamp, digest_from_kv
    eps = stamp({"income": "85000", "tax": "21250"}, secret="key")
    eps = stamp(digest=bytes.fromhex("abcd..."))
"""

import argparse
import hashlib
import hmac
import math
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlencode, quote


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Layer:
    R: float
    r: float
    d: float
    phase: float


@dataclass(frozen=True)
class Params:
    layers: tuple[Layer, ...]
    hues: tuple[float, ...]
    revolutions: int
    border_waves: int
    border_amp: float


# ---------------------------------------------------------------------------
# Library API
# ---------------------------------------------------------------------------

def canonicalise(pairs: dict[str, str]) -> str:
    """Sorted URL-encoded query string from a key-value dict."""
    return urlencode(sorted(pairs.items()), quote_via=quote)


def digest_from_kv(pairs: dict[str, str], secret: str = "") -> bytes:
    """HMAC-SHA256 of the canonical query string."""
    msg = canonicalise(pairs)
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).digest()


def params_from_digest(digest: bytes) -> Params:
    """
    Sequential byte consumption from 32-byte digest:
      bytes  0-19: 4 layers x 5 bytes (R, r, d, phase, hue)
      byte  20:    revolutions
      byte  21:    border_waves
      byte  22:    border_amp
      bytes 23-31: unused (future)
    """
    def b(offset: int) -> float:
        return digest[offset] / 255.0

    layers: list[Layer] = []
    hues: list[float] = []
    for i in range(4):
        off = i * 5
        R = 40 + b(off) * 80
        r = 10 + b(off + 1) * (R * 0.8 - 10)
        d = r * 0.3 + b(off + 2) * r * 1.2
        phase = b(off + 3) * 2 * math.pi
        layers.append(Layer(R=R, r=r, d=d, phase=phase))
        hues.append(b(off + 4))

    return Params(
        layers=tuple(layers),
        hues=tuple(hues),
        revolutions=8 + int(b(20) * 32),
        border_waves=3 + (digest[21] % 16),
        border_amp=0.01 + b(22) * 0.04,
    )


def hue_to_rgb(h: float, saturation: float = 0.7,
               lightness: float = 0.35) -> tuple[float, float, float]:
    def hue2rgb(p: float, q: float, t: float) -> float:
        if t < 0: t += 1
        if t > 1: t -= 1
        if t < 1/6: return p + (q - p) * 6 * t
        if t < 1/2: return q
        if t < 2/3: return p + (q - p) * (2/3 - t) * 6
        return p

    if saturation == 0:
        return (lightness, lightness, lightness)
    q = lightness * (1 + saturation) if lightness < 0.5 else lightness + saturation - lightness * saturation
    p = 2 * lightness - q
    return (hue2rgb(p, q, h + 1/3), hue2rgb(p, q, h), hue2rgb(p, q, h - 1/3))


def render_eps(params: Params, digest_hex: str, size: int = 400,
               quadrant: int = 0) -> str:
    """Render guilloche pattern as an EPS string.
    quadrant=0: full circle. 1=TR, 2=TL, 3=BL, 4=BR.
    """
    cx = size / 2
    cy = size / 2
    radius = size / 2 * 0.95
    half = size / 2
    max_extent = max(
        abs(l.R - l.r) + l.d for l in params.layers
    )
    scale = (radius * 0.95) / max_extent if max_extent > 0 else 1

    colours = [hue_to_rgb(h) for h in params.hues]

    layer_blocks: list[str] = []
    for i, layer in enumerate(params.layers):
        r, g, b = colours[i]
        ratio = (layer.R - layer.r) / layer.r if layer.r != 0 else 0
        diff = layer.R - layer.r
        lw = 0.4 + 0.15 * i
        layer_blocks.append(
            f"  {r:.4f} {g:.4f} {b:.4f} setrgbcolor\n"
            f"  {lw:.2f} setlinewidth\n"
            f"  /lR {layer.R:.6f} def /lr {layer.r:.6f} def /ld {layer.d:.6f} def\n"
            f"  /lphase {layer.phase:.6f} def\n"
            f"  /ldiff {diff:.6f} def /lratio {ratio:.6f} def\n"
            f"  newpath\n"
            f"  0 1 steps {{\n"
            f"    /i exch def\n"
            f"    /t lphase 6.283185307 revs mul i mul steps div add def\n"
            f"    /td t rad2deg def /trd lratio t mul rad2deg def\n"
            f"    /px cx ldiff td cos mul ld trd cos mul add sc mul add def\n"
            f"    /py cy ldiff td sin mul ld trd sin mul sub sc mul add def\n"
            f"    i 0 eq {{ px py moveto }} {{ px py lineto }} ifelse\n"
            f"  }} for\n"
            f"  stroke"
        )

    layers_ps = "\n".join(layer_blocks)

    bw = params.border_waves
    ba = params.border_amp
    outer_r = radius
    inner_r = radius * 0.25

    h = int(half)
    if quadrant == 1:
        bb = f"{h} {h} {size} {size}"
    elif quadrant == 2:
        bb = f"0 {h} {h} {size}"
    elif quadrant == 3:
        bb = f"0 0 {h} {h}"
    elif quadrant == 4:
        bb = f"{h} 0 {size} {h}"
    else:
        bb = f"0 0 {size} {size}"

    return f"""%!PS-Adobe-3.0 EPSF-3.0
%%BoundingBox: {bb}
%%EndComments

% --- Guilloche stamp ---
% Digest: {digest_hex}

gsave

/cx {cx:.1f} def
/cy {cy:.1f} def
/sc {scale:.6f} def
/revs {params.revolutions} def
/steps revs 360 mul def
/rad2deg {{ 57.29577951 mul }} def

% Modulated border: r(theta) = base_r + amp * sin(waves * theta)
/waveborder {{ % base_r amp waves
  /bwaves exch def /bamp exch def /bbase exch def
  newpath
  0 1 360 {{
    /a exch def
    /br bbase bamp a bwaves mul sin mul add def
    /bx cx br a cos mul add def
    /by cy br a sin mul add def
    a 0 eq {{ bx by moveto }} {{ bx by lineto }} ifelse
  }} for
  closepath
}} def

% Background fill
{outer_r:.4f} {outer_r * ba:.4f} {bw} waveborder
1 1 1 setrgbcolor fill

% Outer ring stroke
{outer_r * 0.98:.4f} {outer_r * 0.98 * ba:.4f} {bw} waveborder
0.3 0.3 0.3 setrgbcolor 1.5 setlinewidth stroke

% Guilloche layers
{layers_ps}

% Inner ring stroke
{inner_r:.4f} {inner_r * ba:.4f} {bw} waveborder
0.3 0.3 0.3 setrgbcolor 1.0 setlinewidth stroke

grestore
showpage
%%EOF
"""


def stamp(pairs: Optional[dict[str, str]] = None, secret: str = "",
          digest: Optional[bytes] = None, size: int = 400,
          quadrant: int = 0) -> str:
    """Generate a guilloche EPS string from key-value pairs or a raw digest."""
    if digest is None:
        if pairs is None:
            raise ValueError("Provide either pairs or digest")
        digest = digest_from_kv(pairs, secret)
    return render_eps(params_from_digest(digest), digest.hex(), size, quadrant)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Generate a guilloche stamp EPS."
    )
    ap.add_argument("-s", default="", help="HMAC secret key")
    ap.add_argument("-k", action="append", metavar="key=value",
                    help="Key-value pair (repeatable)")
    ap.add_argument("-d", help="Raw 64-char hex digest")
    ap.add_argument("-o", default="stamp.eps", help="Output EPS path (default: stamp.eps)")
    ap.add_argument("-S", type=int, default=400, help="Canvas size in points (default: 400)")
    ap.add_argument("-r", action="store_true", help="Random digest")
    ap.add_argument("-q", action="store_true", help="Emit 4 quadrant files (_q1.._q4)")
    ap.add_argument("-p", action="store_true", help="Print parameters")
    args = ap.parse_args()

    if args.r:
        import os
        digest = os.urandom(32)
        info_str = "(random)"
    elif args.d:
        digest = bytes.fromhex(args.d.ljust(64, "0")[:64])
        info_str = f"(raw hex digest: {args.d[:16]}...)"
    elif args.k:
        pairs: dict[str, str] = {}
        for item in args.k:
            if "=" not in item:
                ap.error(f"Invalid key=value pair: {item}")
            k, v = item.split("=", 1)
            pairs[k] = v
        info_str = canonicalise(pairs)
        digest = digest_from_kv(pairs, args.s)
    else:
        ap.error("Provide -k pairs, -d hex digest, or -r")
        return

    print(f"Input:         {info_str}")
    print(f"HMAC-SHA256:   {digest.hex()}")

    params = params_from_digest(digest)

    if args.p:
        import json
        print(f"Parameters:    {json.dumps(asdict(params), indent=2)}")

    if args.q:
        stem = Path(args.o).stem
        suffix = Path(args.o).suffix or ".eps"
        parent = Path(args.o).parent
        for q in range(1, 5):
            qpath = str(parent / f"{stem}_q{q}{suffix}")
            with open(qpath, "w") as f:
                f.write(render_eps(params, digest.hex(), size=args.S, quadrant=q))
            print(f"Written:       {qpath}")
    else:
        with open(args.o, "w") as f:
            f.write(render_eps(params, digest.hex(), size=args.S))
        print(f"Written:       {args.o}")


if __name__ == "__main__":
    main()
