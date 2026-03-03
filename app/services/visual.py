"""
Visual Branding Analysis Service
─────────────────────────────────
Placeholder computer-vision pipeline that inspects embedded images
for potential brand-impersonation signals.

Phase 2:  basic heuristics using Pillow (size, aspect ratio, colour).
Future:   plug in a real model (e.g. CLIP-based logo similarity).
"""

from __future__ import annotations

import base64
import io
from typing import Any

from PIL import Image


# ---------------------------------------------------------------------------
# Known-brand colour ranges (placeholder reference palette)
# ---------------------------------------------------------------------------

_BRAND_PALETTES: dict[str, list[tuple[int, int, int]]] = {
    "paypal":   [(0, 48, 135), (0, 112, 186), (253, 210, 43)],
    "google":   [(66, 133, 244), (234, 67, 53), (251, 188, 4), (52, 168, 83)],
    "apple":    [(0, 0, 0), (255, 255, 255), (163, 163, 163)],
    "microsoft":[(243, 83, 37), (127, 186, 0), (0, 164, 239), (255, 185, 0)],
    "amazon":   [(255, 153, 0), (35, 47, 62)],
}

# Suspicious image traits
_MIN_LOGO_DIM = 20       # px – too small is suspicious
_MAX_LOGO_DIM = 3000     # px – unreasonably large
_SUSPICIOUS_RATIOS = (5.0, 0.2)  # width/height extremes


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _dominant_colours(img: Image.Image, n: int = 5) -> list[tuple[int, ...]]:
    """Return the top-N most common colours from a quantised image."""
    small = img.copy()
    small.thumbnail((150, 150))
    small = small.convert("RGB")
    quantised = small.quantize(colors=n, method=Image.Quantize.MEDIANCUT)
    palette = quantised.getpalette()
    if not palette:
        return []
    colours = [tuple(palette[i * 3: i * 3 + 3]) for i in range(n)]
    return colours


def _check_brand_similarity(colours: list[tuple[int, ...]] ) -> list[dict[str, Any]]:
    """
    Naive colour-distance check against known brand palettes.
    In production this would be replaced by a learned embedding.
    """
    flags: list[dict[str, Any]] = []
    for brand, palette in _BRAND_PALETTES.items():
        for bc in palette:
            for ic in colours:
                dist = sum((a - b) ** 2 for a, b in zip(bc, ic[:3])) ** 0.5
                if dist < 60:  # close colour match
                    flags.append({
                        "description": f"Image colours resemble {brand.title()} branding",
                        "severity": "medium",
                        "confidence": round(max(0.4, 1 - dist / 200), 2),
                        "details": (
                            f"Dominant colour {ic[:3]} is close to "
                            f"{brand.title()} reference {bc} (dist={dist:.1f})"
                        ),
                    })
                    break  # one match per brand colour is enough
    return flags


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def analyze(images_b64: list[str]) -> list[dict[str, Any]]:
    """
    Analyse a list of base64-encoded images for brand-impersonation signals.

    Returns a list of flag dicts matching the VisualFlag schema shape.
    """
    if not images_b64:
        return []

    flags: list[dict[str, Any]] = []

    for idx, img_b64 in enumerate(images_b64):
        try:
            raw = base64.b64decode(img_b64)
            img = Image.open(io.BytesIO(raw))
        except Exception:
            flags.append({
                "description": f"Image #{idx + 1}: unable to decode",
                "severity": "low",
                "confidence": 0.5,
                "details": "The image data could not be decoded — may be corrupted or invalid.",
            })
            continue

        w, h = img.size

        # --- Dimension checks ----------------------------------------------
        if w < _MIN_LOGO_DIM or h < _MIN_LOGO_DIM:
            flags.append({
                "description": f"Image #{idx + 1}: suspiciously small ({w}×{h})",
                "severity": "low",
                "confidence": 0.6,
                "details": "Tracking pixel or hidden image element.",
            })

        if w > _MAX_LOGO_DIM or h > _MAX_LOGO_DIM:
            flags.append({
                "description": f"Image #{idx + 1}: unusually large ({w}×{h})",
                "severity": "low",
                "confidence": 0.4,
                "details": "Oversized images are uncommon in legitimate emails.",
            })

        # --- Aspect-ratio check --------------------------------------------
        ratio = w / max(h, 1)
        if ratio > _SUSPICIOUS_RATIOS[0] or ratio < _SUSPICIOUS_RATIOS[1]:
            flags.append({
                "description": f"Image #{idx + 1}: extreme aspect ratio ({ratio:.2f})",
                "severity": "low",
                "confidence": 0.5,
                "details": "May be a spacer or obfuscation element.",
            })

        # --- Colour-based brand impersonation check -------------------------
        dominant = _dominant_colours(img)
        brand_flags = _check_brand_similarity(dominant)
        flags.extend(brand_flags)

    # De-duplicate
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for f in flags:
        key = f["description"]
        if key not in seen:
            seen.add(key)
            unique.append(f)

    return unique
