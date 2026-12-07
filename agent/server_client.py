from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import platform
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_LAN_SERVER_URL = os.getenv("OGK_SERVER_URL", "http://192.168.52.74:8000")
DEFAULT_AUTH_FILE = Path(os.getenv("OGK_DEVICE_AUTH_FILE", "agent/device_auth.json"))
DEFAULT_CACHE_FILE = Path(os.getenv("OGK_POLICY_CACHE_FILE", "agent/policy_cache.json"))


class ServerClient:
    def __init__(
        self,
        base_url: str = DEFAULT_LAN_SERVER_URL,
        auth_file: Path = DEFAULT_AUTH_FILE,
        cache_file: Path = DEFAULT_CACHE_FILE,
        timeout: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth_file = Path(auth_file)
        self.cache_file = Path(cache_file)
        self.timeout = timeout
        self.state: dict[str, Any] = self._load_auth_state()

    def _load_auth_state(self) -> dict[str, Any]:
        if not self.auth_file.exists():
            return {}
        try:
            data = json.loads(self.auth_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_auth_state(self) -> None:
        self.auth_file.parent.mkdir(parents=True, exist_ok=True)
        self.auth_file.write_text(
            json.dumps(self.state, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    @property
    def device_id(self) -> str | None:
        val = self.state.get("device_id")
        return str(val).strip() if val else None

    @property
    def device_token(self) -> str | None:
        val = self.state.get("device_token")
        return str(val).strip() if val else None

    @property
    def policy_version(self) -> int:
        try:
            return int(self.state.get("policy_version", 0))
        except (ValueError, TypeError):
            return 0

    def set_policy_version(self, version: int) -> None:
        self.state["policy_version"] = int(version)
        self._save_auth_state()

    def _request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/json",
            "User-Agent": "OGK-Agent-Client/1.0",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw) if raw else {}
                return parsed if isinstance(parsed, dict) else {"data": parsed}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} on {method} {path}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Connection failed on {method} {path}: {exc.reason}") from exc

    def enroll(
        self,
        enroll_code: str,
        hostname: str | None = None,
        os_version: str | None = None,
        agent_version: str = "1.0.0",
    ) -> dict[str, Any]:
        body = {
            "enroll_code": enroll_code.strip().upper(),
            "hostname": hostname or socket.gethostname() or "win11-client",
            "os_version": os_version or platform.platform(),
            "agent_version": agent_version,
        }
        resp = self._request_json("POST", "/enroll", payload=body)
        dev_id = resp.get("device_id")
        token = resp.get("device_token")
        if not dev_id or not token:
            raise RuntimeError(f"Enroll response missing device_id/device_token: {resp}")

        self.state["device_id"] = str(dev_id)
        self.state["device_token"] = str(token)
        if "policy_version" in resp and resp["policy_version"] is not None:
            self.state["policy_version"] = int(resp["policy_version"])
        self._save_auth_state()
        return resp

    def ensure_enrolled(self, enroll_code: str | None = None) -> None:
        if self.device_id and self.device_token:
            return
        code = (enroll_code or os.getenv("OGK_ENROLL_CODE", "")).strip()
        if not code:
            raise RuntimeError("Device chưa enroll và thiếu enroll_code / OGK_ENROLL_CODE")
        self.enroll(code)

    def _require_auth(self) -> tuple[str, str]:
        if not self.device_id or not self.device_token:
            raise RuntimeError("Missing device_id or device_token; hãy enroll trước")
        return self.device_id, self.device_token

    def heartbeat(
        self,
        uptime_sec: int = 0,
        agent_status: str = "running",
        policy_version: int | None = None,
    ) -> dict[str, Any]:
        dev_id, token = self._require_auth()
        ver = self.policy_version if policy_version is None else int(policy_version)
        payload = {
            "device_id": dev_id,
            "policy_version": ver,
            "uptime_sec": int(uptime_sec),
            "agent_status": agent_status,
        }
        return self._request_json("POST", "/heartbeat", payload=payload, bearer_token=token)

    def get_policy(self, device_id: str | None = None) -> dict[str, Any]:
        dev_id = device_id or self.device_id
        if not dev_id:
            raise RuntimeError("Missing device_id")
        encoded_id = urllib.parse.quote(dev_id, safe="")
        return self._request_json("GET", f"/policy/{encoded_id}")

    def save_policy_cache(self, policy_data: dict[str, Any]) -> dict[str, Any]:
        existing: dict[str, Any] = {}
        if self.cache_file.exists():
            try:
                loaded = json.loads(self.cache_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except Exception:
                existing = {}

        blocked_domains = list(policy_data.get("blocked_domains") or [])
        blocked_apps = list(policy_data.get("blocked_apps") or [])
        daily_limit = int(policy_data.get("daily_limit_minutes", 120))
        schedule_7x48 = policy_data.get("schedule_7x48") or {}
        safesearch_enabled = bool(policy_data.get("safesearch_enabled", True))
        ver = policy_data.get("policy_version", existing.get("policy_version", 1))

        merged = {
            **existing,
            "device_id": policy_data.get("device_id", self.device_id),
            "policy_version": str(ver) if isinstance(ver, int) else ver,
            "daily_limit_minutes": daily_limit,
            "schedule_7x48": schedule_7x48,
            "blocked_domains": blocked_domains,
            "blocked_apps": blocked_apps,
            "blocked_processes": blocked_apps or list(existing.get("blocked_processes") or []),
            "safesearch_enabled": safesearch_enabled,
            "signature": policy_data.get("signature"),
            "time_policy": {
                **(existing.get("time_policy") if isinstance(existing.get("time_policy"), dict) else {}),
                "daily_limit_minutes": daily_limit,
            },
        }
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.cache_file.write_text(
            json.dumps(merged, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        try:
            self.set_policy_version(int(ver))
        except (ValueError, TypeError):
            pass
        return merged

    def heartbeat_and_sync(self, uptime_sec: int = 0, agent_status: str = "running") -> dict[str, Any]:
        hb = self.heartbeat(uptime_sec=uptime_sec, agent_status=agent_status)
        need_sync = bool(hb.get("need_sync"))
        synced_policy: dict[str, Any] | None = None
        if need_sync:
            synced_policy = self.get_policy()
            self.save_policy_cache(synced_policy)
        return {"heartbeat": hb, "need_sync": need_sync, "policy": synced_policy}

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        dev_id, token = self._require_auth()
        now_iso = datetime.now(timezone.utc).isoformat()
        normalized_events: list[dict[str, Any]] = []
        for ev in events:
            item = dict(ev)
            item.setdefault("occurred_at", now_iso)
            normalized_events.append(item)
        payload = {"device_id": dev_id, "events": normalized_events}
        return self._request_json("POST", "/events", payload=payload, bearer_token=token)

    def create_access_request(
        self,
        request_type: str,
        target: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        dev_id, token = self._require_auth()
        payload = {
            "device_id": dev_id,
            "request_type": request_type,
            "target": target,
            "reason": reason,
        }
        return self._request_json("POST", "/requests", payload=payload, bearer_token=token)
