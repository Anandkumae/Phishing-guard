"""Redis caching layer for repeated offline URL scan predictions.

Key format:
- Active model namespace: `scan:{model_version}:{sha256(normalized_url)}`
- Domain index set:       `scan_domain:{normalized_hostname}` -> set of scan keys
- Active version pointer: `scan:active_model_version`

When Redis is unavailable, operations fail open cleanly so scanning stays online.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional

from app.core.config import Settings
from app.core.security import hash_url_sha256

logger = logging.getLogger(__name__)


def build_scan_cache_key(normalized_url: str, model_version: str = "default") -> str:
    """Return deterministic Redis cache key derived from normalized URL and model version."""
    digest = hash_url_sha256(normalized_url)
    return f"scan:{model_version}:{digest}"


def build_domain_index_key(hostname: str) -> str:
    """Return Redis set key tracking cached scan keys for a specific hostname."""
    return f"scan_domain:{hostname.strip().lower().rstrip('.')}"


class ScanCacheService:
    """Thin Redis cache wrapper with TTL, domain-level invalidation, and model invalidation."""

    def __init__(self, settings: Settings, client: Any = None) -> None:
        self.settings = settings
        self.ttl_seconds = settings.cache_ttl_seconds
        self.enabled = settings.enable_redis_cache
        self._client = client
        self._connection_failed = False

    def _get_client(self) -> Any:
        if not self.enabled:
            return None
        if self._client is not None:
            return self._client
        if self._connection_failed:
            return None
        try:
            import redis

            client = redis.Redis.from_url(
                self.settings.redis_url,
                decode_responses=True,
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
            )
            client.ping()
            self._client = client
            return client
        except Exception as exc:  # noqa: BLE001
            self._connection_failed = True
            logger.warning("Redis cache unavailable (%s); continuing without cache.", exc)
            return None

    def status(self) -> str:
        """Report Redis cache health status for /health."""
        if not self.enabled:
            return "disabled"
        client = self._get_client()
        if client is None:
            return "unavailable"
        try:
            client.ping()
            return "ok"
        except Exception:  # noqa: BLE001
            return "unavailable"

    def get_scan(self, normalized_url: str, model_version: str) -> Optional[Dict[str, Any]]:
        """Fetch cached scan payload if present and valid."""
        client = self._get_client()
        if client is None:
            return None
        key = build_scan_cache_key(normalized_url, model_version=model_version)
        try:
            raw = client.get(key)
            if not raw:
                return None
            return json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis GET failed for %s: %s", key, exc)
            return None

    def set_scan(
        self,
        normalized_url: str,
        hostname: str,
        model_version: str,
        payload: Dict[str, Any],
        ttl_seconds: Optional[int] = None,
    ) -> bool:
        """Cache scan response with expiration and register hostname index for invalidation."""
        client = self._get_client()
        if client is None:
            return False
        ttl = ttl_seconds or self.ttl_seconds
        key = build_scan_cache_key(normalized_url, model_version=model_version)
        domain_key = build_domain_index_key(hostname)
        try:
            client.set(key, json.dumps(payload), ex=ttl)
            if hostname:
                client.sadd(domain_key, key)
                client.expire(domain_key, ttl)
                # Track all domain index keys so model/subdomain invalidations work cleanly.
                client.sadd("scan:domain_registry", hostname.strip().lower().rstrip("."))
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis SET failed for %s: %s", key, exc)
            return False

    def delete_scan(self, normalized_url: str, model_version: str) -> int:
        """Delete a single cached scan entry."""
        client = self._get_client()
        if client is None:
            return 0
        key = build_scan_cache_key(normalized_url, model_version=model_version)
        try:
            return int(client.delete(key))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis DEL failed for %s: %s", key, exc)
            return 0

    def invalidate_domain(self, domain: str, include_subdomains: bool = False) -> int:
        """Invalidate cached predictions for an exact domain (and optionally its subdomains)."""
        client = self._get_client()
        if client is None:
            return 0
        norm = domain.strip().lower().rstrip(".")
        if not norm:
            return 0

        deleted = 0
        target_hosts = {norm}
        try:
            if include_subdomains:
                registered = client.smembers("scan:domain_registry") or set()
                suffix = f".{norm}"
                for host in registered:
                    h = str(host).lower().rstrip(".")
                    if h == norm or h.endswith(suffix):
                        target_hosts.add(h)

            for host in target_hosts:
                d_key = build_domain_index_key(host)
                members = client.smembers(d_key) or set()
                for cache_key in members:
                    deleted += int(client.delete(cache_key))
                client.delete(d_key)
                client.srem("scan:domain_registry", host)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis domain invalidation failed for %s: %s", norm, exc)
        return deleted

    def invalidate_all_for_model(self, model_version: Optional[str] = None) -> int:
        """Invalidate cached scan entries when a model version is activated or rolled back."""
        client = self._get_client()
        if client is None:
            return 0
        deleted = 0
        try:
            registered = list(client.smembers("scan:domain_registry") or set())
            for host in registered:
                d_key = build_domain_index_key(str(host))
                members = list(client.smembers(d_key) or set())
                for cache_key in members:
                    ck_str = str(cache_key)
                    if model_version is None or ck_str.startswith(f"scan:{model_version}:"):
                        deleted += int(client.delete(ck_str))
                        client.srem(d_key, cache_key)
                if not client.smembers(d_key):
                    client.delete(d_key)
                    client.srem("scan:domain_registry", host)
            if model_version is None:
                client.delete("scan:domain_registry")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis model invalidation failed: %s", exc)
        return deleted
