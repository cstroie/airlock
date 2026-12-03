"""Mobile preview rendering: reduced 8-bit WebP frames, "not for diagnosis" (ADR 0012).

Grey-scale: Modality LUT → window from the dataset (or a robust automatic window) →
MONOCHROME1 inverted. Colour: pydicom returns RGB. Long side ≤ ``max_size`` pixels.
"""

from __future__ import annotations

import io
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from numpy.typing import NDArray
from PIL import Image
from pydicom import Dataset, dcmread
from pydicom.pixels.processing import apply_color_lut, apply_modality_lut, apply_voi_lut

MAX_SIZE = 768
MAX_FRAMES = 300  # per series; longer stacks are sampled evenly
WEBP_QUALITY = 80


@dataclass(frozen=True, slots=True)
class RenderedSeries:
    frames: int
    width: int
    height: int


def frames(ds: Dataset, max_size: int = MAX_SIZE) -> list[Image.Image]:
    """All frames of one instance as 8-bit PIL images."""
    pixels = ds.pixel_array
    samples = int(ds.get("SamplesPerPixel", 1))
    n_frames = int(ds.get("NumberOfFrames", 1) or 1)
    stack = pixels if n_frames > 1 else pixels[np.newaxis, ...]
    images = []
    palette = ds.get("PhotometricInterpretation") == "PALETTE COLOR"
    for frame in stack:
        if palette:
            image = _colour(apply_color_lut(frame, ds))
        else:
            image = _colour(frame) if samples > 1 else _grey(frame, ds)
        image.thumbnail((max_size, max_size), Image.Resampling.LANCZOS)
        images.append(image)
    return images


def _grey(frame: NDArray[np.generic], ds: Dataset) -> Image.Image:
    values = np.asarray(apply_modality_lut(frame, ds), dtype=np.float64)
    center, width = _window(ds)
    if center is not None and width is not None and width >= 1:
        # DICOM PS3.3 C.11.2.1.2 linear window
        low = center - 0.5 - (width - 1) / 2
        out = np.clip((values - low) / (width - 1), 0.0, 1.0)
    else:
        if "VOILUTSequence" in ds:
            values = np.asarray(apply_voi_lut(values, ds, index=0), dtype=np.float64)
        lo, hi = np.percentile(values, (0.5, 99.5))
        out = np.clip((values - lo) / (hi - lo), 0.0, 1.0) if hi > lo else np.zeros_like(values)
    if ds.get("PhotometricInterpretation") == "MONOCHROME1":
        out = 1.0 - out
    return Image.fromarray(np.round(out * 255).astype(np.uint8), mode="L")


def _window(ds: Dataset) -> tuple[float | None, float | None]:
    center, width = ds.get("WindowCenter"), ds.get("WindowWidth")
    if center is None or width is None:
        return None, None
    return _first(center), _first(width)


def _first(value: object) -> float:
    """Window values may be multi-valued (several presets); the first is the default."""
    if isinstance(value, Sequence) and not isinstance(value, str):
        value = value[0]
    return float(value)  # type: ignore[arg-type]


def _colour(frame: NDArray[np.generic]) -> Image.Image:
    rgb = np.asarray(frame)
    if rgb.dtype != np.uint8:  # e.g. 16-bit palette output
        rgb = np.round(rgb / max(1, int(rgb.max())) * 255).astype(np.uint8)
    return Image.fromarray(rgb, mode="RGB")


def webp(image: Image.Image, quality: int = WEBP_QUALITY) -> bytes:
    buf = io.BytesIO()
    image.save(buf, format="WEBP", quality=quality, method=4)
    return buf.getvalue()


def slice_key(ds: Dataset) -> tuple[int, float]:
    """Sort key: position along the slice normal when geometry is present, else InstanceNumber."""
    try:
        iop = np.array(ds.ImageOrientationPatient, dtype=float)
        ipp = np.array(ds.ImagePositionPatient, dtype=float)
        return (0, float(np.dot(np.cross(iop[:3], iop[3:]), ipp)))
    except (AttributeError, ValueError):
        return (1, float(ds.get("InstanceNumber", 0) or 0))


def render_series(files: Sequence[Path], out_dir: Path, *, max_frames: int = MAX_FRAMES) -> RenderedSeries:
    """Render one series to ``out_dir/0000.webp …`` in display order.

    Headers are read first to order the slices; pixel data is then read one instance at a
    time, so memory stays flat for a 1000-slice CT (small hosts, HARDWARE § 4).
    """
    headers = [(f, dcmread(f, stop_before_pixels=True)) for f in files]
    if all(slice_key(h)[0] == 0 for _, h in headers):
        headers.sort(key=lambda fh: slice_key(fh[1]))
    else:
        headers.sort(key=lambda fh: float(fh[1].get("InstanceNumber", 0) or 0))
    counts = [int(h.get("NumberOfFrames", 1) or 1) for _, h in headers]
    total = sum(counts)
    keep = (
        set(np.linspace(0, total - 1, min(total, max_frames)).round().astype(int).tolist())
        if total
        else set()
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    index = written = width = height = 0
    for (path, _), n in zip(headers, counts, strict=True):
        if not any(i in keep for i in range(index, index + n)):
            index += n
            continue
        for image in frames(dcmread(path)):
            if index in keep:
                (out_dir / f"{written:04d}.webp").write_bytes(webp(image))
                written += 1
                width, height = max(width, image.width), max(height, image.height)
            index += 1
    return RenderedSeries(frames=written, width=width, height=height)
