# -*- coding: utf-8 -*-
"""Regression suite for Token Vault, Gemini Native Image, Veo 3 Video, Signed Media, and Social Publisher."""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from foundation.api import make_server, set_store
from foundation.domains import ai_image_gen, ai_video_gen, social_publisher, token_vault
from foundation.store import Store

TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII="
)
FAKE_MP4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + b"\x00" * 64


class _MockResp:
    def __init__(self, data: bytes, status: int = 200, headers: dict | None = None):
        self._data = data
        self.status = status
        self.headers = headers or {}

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _mock_urlopen(req, timeout=30):
    url = req.full_url if hasattr(req, "full_url") else str(req)
    if "generativelanguage.googleapis.com" in url and ":generateContent" in url:
        return _MockResp(json.dumps({
            "candidates": [{
                "content": {
                    "parts": [{"inlineData": {"mimeType": "image/png", "data": base64.b64encode(TINY_PNG).decode("ascii")}}]
                }
            }]
        }).encode("utf-8"))
    if "generativelanguage.googleapis.com" in url and ":predictLongRunning" in url:
        return _MockResp(json.dumps({"name": "operations/veo3-ci-op-1"}).encode("utf-8"))
    if "operations/veo3-ci-op-1" in url:
        return _MockResp(json.dumps({
            "done": True,
            "response": {"generateVideoResponse": {"generatedSamples": [{"video": {"uri": "https://generativelanguage.googleapis.com/v1beta/files/veo-ci-1:download"}}]}},
        }).encode("utf-8"))
    if "files/veo-ci-1:download" in url:
        return _MockResp(FAKE_MP4)
    if "graph.facebook.com" in url or "graph-video.facebook.com" in url:
        return _MockResp(json.dumps({"id": "fb_123", "post_id": "6159_123"}).encode("utf-8"))
    if "upload/youtube/v3/videos" in url:
        if hasattr(req, "get_method") and req.get_method() == "POST":
            return _MockResp(b"", headers={"Location": "https://www.googleapis.com/upload/youtube/v3/videos?upload_id=ci"})
        return _MockResp(json.dumps({"id": "yt_123"}).encode("utf-8"))
    if "api.linkedin.com/v2/assets" in url:
        return _MockResp(json.dumps({
            "value": {
                "asset": "urn:li:digitalmediaAsset:CI1",
                "uploadMechanism": {"com.linkedin.digitalmedia.uploading.MediaUploadHttpRequest": {"uploadUrl": "https://api.linkedin.com/mediaUpload/ci"}},
            }
        }).encode("utf-8"))
    if "api.linkedin.com/mediaUpload" in url:
        return _MockResp(b"")
    if "api.linkedin.com/v2/ugcPosts" in url:
        return _MockResp(b"{}", headers={"x-restli-id": "urn:li:share:CI1"})
    if "api.twitter.com/2/tweets" in url:
        return _MockResp(json.dumps({"data": {"id": "1900001"}}).encode("utf-8"))
    raise RuntimeError(f"Unmocked external request: {url}")


class TestGeminiVeoSocialPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._old_gkey = os.environ.pop("GEMINI_API_KEY", None)
        cls._old_gkey2 = os.environ.pop("GOOGLE_API_KEY", None)
        cls._tmp = tempfile.mkdtemp(prefix="shah_ci_veo_")
        cls._db_path = os.path.join(cls._tmp, "ci_veo.sqlite")
        cls.store = Store(db_path=cls._db_path)
        set_store(cls.store)
        cls.srv = make_server(host="127.0.0.1", port=8911)
        cls._th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls._th.start()
        cls.base = "http://127.0.0.1:8911"
        _, login = cls._req("/api/auth/login", "POST", {"username": "owner", "password": "ShahGroup_Owner_Secured_2026!#"})
        cls.token = login["token"]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        if cls._old_gkey is not None:
            os.environ["GEMINI_API_KEY"] = cls._old_gkey
        else:
            os.environ.pop("GEMINI_API_KEY", None)
        if cls._old_gkey2 is not None:
            os.environ["GOOGLE_API_KEY"] = cls._old_gkey2
        mdir = os.path.join(ROOT, "data", "m19_output")
        if os.path.exists(mdir):
            for fn in os.listdir(mdir):
                if fn.startswith(("ai_img_", "veo3_", "thumb_veo3_")):
                    try:
                        os.remove(os.path.join(mdir, fn))
                    except Exception:
                        pass

    @classmethod
    def _req(cls, path, method="GET", body=None, token=None):
        hdrs = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"{cls.base}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read()
                try:
                    return resp.status, json.loads(raw.decode("utf-8"))
                except Exception:
                    return resp.status, raw
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, raw

    def test_01_encrypted_vault_gemini_image_veo3_and_publish(self):
        st_no_key, r_no_key = self._req(
            "/api/studio/ai-image/generate",
            "POST",
            {"prompt": "Survey crew", "engine": "gemini", "model": "gemini-3-pro-image"},
            token=self.token,
        )
        self.assertEqual(st_no_key, 400)
        self.assertTrue(r_no_key.get("requires_api_key"))

        st_fake, _ = self._req(
            "/api/integrations/tokens/save",
            "POST",
            {"provider": "gemini_api", "token": "G_VERIFIED_ACCESS_TOKEN_2026"},
            token=self.token,
        )
        self.assertEqual(st_fake, 400)

        api_key = "test_gem_unit_credential_9988"
        st_save, r_save = self._req(
            "/api/integrations/tokens/save",
            "POST",
            {"provider": "gemini_api", "token": api_key},
            token=self.token,
        )
        self.assertEqual(st_save, 200)
        self.assertNotIn(api_key, json.dumps(r_save))

        db_row = self.store.fetchone("SELECT access_token_enc FROM oauth_tokens WHERE provider='gemini_api'")
        self.assertIsNotNone(db_row)
        self.assertTrue(str(db_row["access_token_enc"]).startswith("aesgcm$"))

        with patch("urllib.request.urlopen", side_effect=_mock_urlopen):
            img_res = ai_image_gen.generate_ai_image(
                self.store, "DGPS crew", workspace_id="SSC", aspect_ratio="9:16", engine="gemini", model="gemini-3-pro-image"
            )
        self.assertTrue(img_res.get("ok"))
        self.assertEqual(img_res.get("provider"), "gemini:gemini-3-pro-image")
        aid = img_res["asset_id"]

        bad_st, _ = self._req(f"/api/media/public/{aid}?exp=9999999999&sig=invalid")
        self.assertEqual(bad_st, 403)
        signed = token_vault.sign_public_media_url(aid, base_url=self.base)
        ok_st, raw_out = self._req(signed.replace(self.base, ""))
        self.assertEqual(ok_st, 200)
        self.assertEqual(raw_out, TINY_PNG)

        with patch("urllib.request.urlopen", side_effect=_mock_urlopen):
            veo_res = ai_video_gen.start_veo3_job(
                self.store, "SSC", 1, "Animate survey", model="veo-3.1-generate-001", first_frame_asset_id=aid, sync=True
            )
        self.assertTrue(veo_res.get("ok"))
        veo_aid = veo_res["job"]["asset_id"]

        st_draft, r_draft = self._req(
            "/api/publish/social",
            "POST",
            {"platforms": ["facebook", "youtube"], "caption": "Draft check", "asset_id": veo_aid, "publish_now": False},
            token=self.token,
        )
        self.assertEqual(st_draft, 200)
        self.assertEqual(r_draft.get("mode"), "staged_for_approval")

        token_vault.save_provider_token(self.store, "SSC", "facebook", "EAAB_CI_FB_TOKEN_123456", account_identifier="61593669391620")
        token_vault.save_provider_token(self.store, "SSC", "youtube", "yt_unit_access_cred_123456", account_identifier="@ShahGroupOfficial")
        token_vault.save_provider_token(self.store, "SSC", "linkedin", "AQX_CI_LI_TOKEN_123456", account_identifier="123456")
        token_vault.save_provider_token(self.store, "SSC", "twitter", "AAAA_CI_X_TOKEN_123456", account_identifier="@ShahGroupHQ")

        with patch("urllib.request.urlopen", side_effect=_mock_urlopen):
            pub = social_publisher.publish_media_to_platforms(
                self.store,
                "SSC",
                1,
                platforms=["facebook", "youtube", "linkedin", "twitter"],
                caption="Live Veo 3 Showcase",
                title="Veo 3 Showcase",
                asset_id=veo_aid,
                publish_now=True,
                base_url=self.base,
            )
        res_map = {r["platform"]: r for r in pub["results"]}
        for plat in ("facebook", "youtube", "linkedin", "twitter"):
            self.assertEqual(res_map[plat]["status"], "published")


if __name__ == "__main__":
    unittest.main()
