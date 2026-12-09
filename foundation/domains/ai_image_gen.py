# -*- coding: utf-8 -*-
"""SHAH GROUP AI OS — AI Image Generation Module.

Supports:
  1. Official Google Gemini Image API (Nano Banana Pro `gemini-3-pro-image`,
     Nano Banana 2 `gemini-3.1-flash-image`, `gemini-3.1-flash-lite-image`)
     via `google-genai` SDK or direct Gemini REST API when `GEMINI_API_KEY` is present.
     Also supports image-to-image / editing with a reference asset.
  2. Free Provider Fallback: Pollinations.ai (`https://image.pollinations.ai/prompt/...`)
  3. Local Offline Fallback: Branded vector SVG renderer.
  4. Media Library Integration:
     - Saves PNG/JPEG/SVG to `data/m19_output/`
     - Inserts record into `social_media_assets` with checksum and metadata.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from ..config import project_root
from ..store import Store

KOLKATA_TZ = timezone(timedelta(hours=5, minutes=30))
MEDIA_OUTPUT_DIR = os.path.join(os.getcwd(), "data", "m19_output")

GEMINI_IMAGE_MODELS = [
    {"id": "gemini-3-pro-image", "label": "Gemini 3 Pro Image (Nano Banana Pro — Highest Quality)"},
    {"id": "gemini-3.1-flash-image", "label": "Gemini 3.1 Flash Image (Nano Banana 2 — Fast)"},
    {"id": "gemini-3.1-flash-lite-image", "label": "Gemini 3.1 Flash-Lite Image (Ultra Fast)"},
]
DEFAULT_GEMINI_IMAGE_MODEL = os.getenv("GEMINI_IMAGE_MODEL", "gemini-3-pro-image").strip() or "gemini-3-pro-image"

STYLE_PRESETS = {
    "surveying_dgps": {
        "label": "DGPS & Land Surveying",
        "keywords": "high-precision DGPS GNSS receiver antenna mounted on carbon fiber tripod, Survey of India benchmark pillar, professional civil surveyor in safety neon jacket looking at handheld controller, open topography landscape, vivid colors, photorealistic 8k, architectural digest photography"
    },
    "drone_lidar": {
        "label": "Aerial Drone & LiDAR",
        "keywords": "advanced industrial hexacopter drone equipped with LiDAR scanner surveying a large highway infrastructure corridor, point cloud laser beams, 3D elevation contour mapping overlay, golden hour atmospheric sunlight, hyper-detailed"
    },
    "civil_infra": {
        "label": "Civil Infrastructure & Earthworks",
        "keywords": "large infrastructure construction site, hydraulic crawler excavator digging foundation embankment, heavy compaction road roller, MoRTH compliant highway sub-base, civil engineers reviewing engineering blueprints"
    },
    "highway_paving": {
        "label": "Highway Paving & Geometric Alignment",
        "keywords": "modern multi-lane national expressway under construction, sensor-guided asphalt paving machine, pristine geometric curves, fresh blacktop bitumen, road marking demarcation, scenic central India backdrop"
    },
    "corporate_branding": {
        "label": "Corporate Tech & Brand Graphic",
        "keywords": "modern corporate engineering graphic, sleek geometric lines, deep navy blue and cyan holographic accents, high-end business presentation aesthetic, sharp typography, minimalist layout"
    }
}

ASPECT_RATIOS = {
    "1:1": (1080, 1080),
    "9:16": (1080, 1920),
    "16:9": (1920, 1080)
}


def enhance_prompt(prompt: str, style_key: str = "surveying_dgps", workspace_id: str = "SSC") -> str:
    """Enhances a user brief with domain-specific engineering and artistic parameters."""
    style = STYLE_PRESETS.get(style_key, STYLE_PRESETS["surveying_dgps"])
    company_name = "Shah Surveyors & Consultancy" if workspace_id == "SSC" else "Shah Infra Developers"
    
    clean_p = prompt.strip()
    enhanced = f"{clean_p}, {style['keywords']}, professional quality for {company_name}, masterwork composition, hyperrealistic, 4k sharp focus"
    return enhanced


def generate_offline_svg_image(prompt: str, style_key: str, width: int, height: int, workspace_id: str) -> bytes:
    """Generates an offline SVG/PNG fallback image when external internet is unreachable."""
    bg_gradient_start = "#0b1120"
    bg_gradient_end = "#1e293b"
    accent = "#38bdf8" if workspace_id == "SSC" else "#14b8a6"
    title_text = prompt[:45] + ("..." if len(prompt) > 45 else "")
    brand = "SHAH SURVEYORS & CONSULTANCY" if workspace_id == "SSC" else "SHAH INFRA DEVELOPERS"

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
      <defs>
        <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="{bg_gradient_start}"/>
          <stop offset="100%" stop-color="{bg_gradient_end}"/>
        </linearGradient>
        <linearGradient id="accentGrad" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="{accent}"/>
          <stop offset="100%" stop-color="#818cf8"/>
        </linearGradient>
      </defs>
      <rect width="{width}" height="{height}" fill="url(#bg)"/>
      <circle cx="{width*0.8}" cy="{height*0.2}" r="{min(width, height)*0.25}" fill="{accent}" opacity="0.08"/>
      <circle cx="{width*0.2}" cy="{height*0.8}" r="{min(width, height)*0.35}" fill="{accent}" opacity="0.05"/>
      <rect x="0" y="0" width="{width}" height="14" fill="url(#accentGrad)"/>
      
      <rect x="60" y="60" width="220" height="34" rx="17" fill="{accent}" fill-opacity="0.15" stroke="{accent}" stroke-width="1.5"/>
      <text x="170" y="82" fill="{accent}" font-family="Arial, sans-serif" font-size="13" font-weight="bold" text-anchor="middle">{brand}</text>
      
      <g transform="translate({width/2}, {height*0.45})">
        <circle cx="0" cy="0" r="70" fill="none" stroke="{accent}" stroke-width="3" stroke-dasharray="8 6"/>
        <line x1="-90" y1="0" x2="90" y2="0" stroke="{accent}" stroke-width="2" opacity="0.7"/>
        <line x1="0" y1="-90" x2="0" y2="90" stroke="{accent}" stroke-width="2" opacity="0.7"/>
        <circle cx="0" cy="0" r="12" fill="{accent}"/>
      </g>
      
      <text x="{width/2}" y="{height*0.65}" fill="#f8fafc" font-family="Arial, sans-serif" font-size="{int(min(width, height)*0.038)}" font-weight="bold" text-anchor="middle">
        {title_text}
      </text>
      
      <text x="{width/2}" y="{height*0.72}" fill="#94a3b8" font-family="Arial, sans-serif" font-size="{int(min(width, height)*0.024)}" text-anchor="middle">
        Precision Engineering Visual &bull; {STYLE_PRESETS.get(style_key, {}).get('label', 'Engineering')}
      </text>
      
      <rect x="60" y="{height-80}" width="{width-120}" height="1" fill="#334155"/>
      <text x="60" y="{height-45}" fill="#64748b" font-family="Arial, sans-serif" font-size="14">SHAH Group AI OS &bull; Social Creative Studio</text>
      <text x="{width-60}" y="{height-45}" fill="{accent}" font-family="Arial, sans-serif" font-size="14" font-weight="bold" text-anchor="end">Verified Local Generation</text>
    </svg>"""
    return svg.encode("utf-8")


def _generate_via_gemini(
    api_key: str,
    prompt: str,
    model: str = DEFAULT_GEMINI_IMAGE_MODEL,
    aspect_ratio: str = "1:1",
    reference_image_bytes: Optional[bytes] = None,
    reference_mime: str = "image/png",
) -> Tuple[Optional[bytes], str, Optional[str]]:
    """Generate an image via google-genai SDK or Gemini REST API.

    Returns `(image_bytes, mime_type, error_message)`.
    """
    target_model = (model or DEFAULT_GEMINI_IMAGE_MODEL).strip()
    valid_ratios = {"1:1", "3:4", "4:3", "9:16", "16:9"}
    ratio = aspect_ratio if aspect_ratio in valid_ratios else "1:1"

    # Attempt 1: Official google-genai SDK
    try:
        from google import genai  # type: ignore
        from google.genai import types  # type: ignore

        client = genai.Client(api_key=api_key)
        contents: Any = prompt
        if reference_image_bytes:
            contents = [
                types.Part.from_bytes(data=reference_image_bytes, mime_type=reference_mime),
                prompt,
            ]
        cfg = types.GenerateContentConfig(
            response_modalities=["TEXT", "IMAGE"],
            image_config=types.ImageConfig(aspect_ratio=ratio),
        )
        resp = client.models.generate_content(model=target_model, contents=contents, config=cfg)
        for cand in getattr(resp, "candidates", None) or []:
            content = getattr(cand, "content", None)
            for part in getattr(content, "parts", None) or []:
                inline = getattr(part, "inline_data", None)
                if inline and getattr(inline, "data", None):
                    raw_data = inline.data
                    if isinstance(raw_data, str):
                        raw_data = base64.b64decode(raw_data)
                    mime = getattr(inline, "mime_type", None) or "image/png"
                    return bytes(raw_data), mime, None
        return None, "image/png", f"Gemini model {target_model} returned no image bytes."
    except ImportError:
        pass
    except Exception as sdk_err:
        return None, "image/png", f"Gemini SDK error ({target_model}): {sdk_err}"

    # Attempt 2: Direct Gemini API REST fallback (zero external dependencies)
    try:
        endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(target_model)}:generateContent"
        parts_payload: List[Dict[str, Any]] = []
        if reference_image_bytes:
            parts_payload.append({
                "inlineData": {
                    "mimeType": reference_mime,
                    "data": base64.b64encode(reference_image_bytes).decode("ascii"),
                }
            })
        parts_payload.append({"text": prompt})
        body = {
            "contents": [{"parts": parts_payload}],
            "generationConfig": {
                "responseModalities": ["TEXT", "IMAGE"],
                "imageConfig": {"aspectRatio": ratio},
            },
        }
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        for cand in payload.get("candidates") or []:
            for part in (cand.get("content") or {}).get("parts") or []:
                inline = part.get("inlineData") or part.get("inline_data")
                if inline and inline.get("data"):
                    raw_bytes = base64.b64decode(inline["data"])
                    mime = inline.get("mimeType") or inline.get("mime_type") or "image/png"
                    return raw_bytes, mime, None
        return None, "image/png", f"Gemini API returned no image output: {json.dumps(payload)[:250]}"
    except urllib.error.HTTPError as http_err:
        err_body = http_err.read().decode("utf-8", errors="replace")[:350]
        return None, "image/png", f"Gemini API HTTP {http_err.code}: {err_body}"
    except Exception as rest_err:
        return None, "image/png", f"Gemini REST request failed: {rest_err}"


def generate_ai_image(
    store: Store,
    prompt: str,
    workspace_id: str = "SSC",
    aspect_ratio: str = "1:1",
    style_key: str = "surveying_dgps",
    save_to_library: bool = True,
    engine: str = "auto",
    model: Optional[str] = None,
    reference_asset_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Generates an AI image using Gemini API (`gemini-3-pro-image` / `3.1-flash-image`),
    Pollinations.ai, or local branded SVG fallback.
    """
    from .token_vault import resolve_gemini_api_key

    os.makedirs(MEDIA_OUTPUT_DIR, exist_ok=True)
    t0 = time.time()

    width, height = ASPECT_RATIOS.get(aspect_ratio, (1080, 1080))
    enhanced = enhance_prompt(prompt, style_key, workspace_id)

    ts = int(time.time())
    seed = random.randint(100000, 999999)
    req_engine = (engine or "auto").strip().lower()
    target_model = (model or DEFAULT_GEMINI_IMAGE_MODEL).strip()
    if req_engine.startswith("gemini-"):
        target_model = req_engine
        req_engine = "gemini"

    api_key = resolve_gemini_api_key(store.conn if store else None, workspace_id)
    ref_bytes: Optional[bytes] = None
    ref_mime = "image/png"
    if reference_asset_id and store:
        ref_row = store.fetchone("SELECT filename, content_type FROM social_media_assets WHERE id=?", (int(reference_asset_id),))
        if ref_row and ref_row.get("filename"):
            rp = os.path.join(project_root(), ref_row["filename"])
            if os.path.exists(rp):
                with open(rp, "rb") as rf:
                    ref_bytes = rf.read()
                ref_mime = ref_row.get("content_type") or "image/png"

    provider_used = "pollinations_free"
    image_bytes: Optional[bytes] = None
    mime = "image/png"
    is_fallback = False
    fallback_reason = None

    if req_engine == "gemini" and not api_key:
        return {
            "ok": False,
            "requires_api_key": True,
            "provider": "gemini_unconfigured",
            "error": "GEMINI_API_KEY is required for Gemini Image generation. Add it in Owner Setup / API Token Vault.",
        }

    # 1. Try Gemini Image Generation when requested or in auto mode with valid key
    if req_engine in ("gemini", "auto") and api_key:
        g_bytes, g_mime, g_err = _generate_via_gemini(
            api_key,
            enhanced,
            model=target_model,
            aspect_ratio=aspect_ratio,
            reference_image_bytes=ref_bytes,
            reference_mime=ref_mime,
        )
        if g_bytes:
            image_bytes = g_bytes
            mime = g_mime or "image/png"
            provider_used = f"gemini:{target_model}"
        else:
            fallback_reason = g_err
            if req_engine == "gemini":
                return {
                    "ok": False,
                    "provider": f"gemini:{target_model}",
                    "error": g_err or "Gemini Image API generation failed.",
                }
            is_fallback = True

    # 2. Attempt Pollinations.ai free text-to-image API
    if not image_bytes and req_engine in ("auto", "pollinations"):
        try:
            encoded_prompt = urllib.parse.quote(enhanced)
            url = f"https://image.pollinations.ai/prompt/{encoded_prompt}?width={width}&height={height}&seed={seed}&nologo=true"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SHAH-AI-OS/2.0"
                }
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                if resp.status == 200:
                    data = resp.read()
                    if len(data) > 1000 and (data.startswith(b"\x89PNG") or data.startswith(b"\xff\xd8")):
                        image_bytes = data
                        mime = "image/jpeg" if data.startswith(b"\xff\xd8") else "image/png"
                        provider_used = "pollinations_free"
        except Exception as e:
            fallback_reason = fallback_reason or str(e)
            is_fallback = True

    ext = "svg" if not image_bytes else ("jpg" if mime == "image/jpeg" else ("webp" if mime == "image/webp" else "png"))
    filename = f"ai_img_{workspace_id}_{seed}_{ts}.{ext}"
    out_path = os.path.join(MEDIA_OUTPUT_DIR, filename)

    # 3. Local fallback if external call fails or offline
    if not image_bytes:
        image_bytes = generate_offline_svg_image(prompt, style_key, width, height, workspace_id)
        mime = "image/svg+xml"
        provider_used = "local_vector_canvas"
        is_fallback = True

    # Write file to disk
    with open(out_path, "wb") as f:
        f.write(image_bytes)

    latency_ms = int((time.time() - t0) * 1000)
    b64_str = base64.b64encode(image_bytes).decode("ascii")
    thumb_url = f"data:{mime};base64,{b64_str}"

    asset_id = None
    if save_to_library and store:
        rel_path = os.path.relpath(out_path, project_root()).replace("\\", "/")
        checksum = hashlib.sha256(image_bytes).hexdigest()[:16]
        cur = store.conn.execute(
            "INSERT INTO social_media_assets (workspace_id, filename, file_type, content_type, "
            "duration_seconds, resolution, frame_rate, has_audio, checksum, status, thumb_url) "
            "VALUES (?, ?, 'image', ?, 0, ?, '0', 0, ?, 'ready', ?)",
            (workspace_id, rel_path, mime, f"{width}x{height}", checksum, thumb_url)
        )
        store.conn.commit()
        asset_id = cur.lastrowid

    return {
        "ok": True,
        "filename": filename,
        "output_path": out_path,
        "asset_id": asset_id,
        "width": width,
        "height": height,
        "aspect_ratio": aspect_ratio,
        "style_applied": style_key,
        "original_prompt": prompt,
        "enhanced_prompt": enhanced,
        "provider": provider_used,
        "model": target_model if provider_used.startswith("gemini:") else None,
        "gemini_configured": bool(api_key),
        "is_fallback": is_fallback,
        "fallback_reason": fallback_reason,
        "latency_ms": latency_ms,
        "image_url": thumb_url,
        "download_url": f"/api/media/download/{asset_id}" if asset_id else None
    }


def get_image_generation_styles() -> Dict[str, Any]:
    """Returns available styles, Gemini models, and aspect ratios."""
    from .token_vault import resolve_gemini_api_key
    return {
        "styles": STYLE_PRESETS,
        "aspect_ratios": list(ASPECT_RATIOS.keys()),
        "gemini_models": GEMINI_IMAGE_MODELS,
        "gemini_configured": bool(resolve_gemini_api_key()),
        "free_tier": True,
        "zero_paid_billing_enforced": True
    }
