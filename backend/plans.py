from __future__ import annotations

import json
import os
from dataclasses import dataclass

import keystore

VALID_TIERS = ("free", "pro", "team")


def _free_scans_per_day() -> int:
    raw = os.getenv("VIBEGUARD_FREE_SCANS_PER_DAY", "10").strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return 10


def tier_limits(tier: str) -> dict:
    free_scan_cap = _free_scans_per_day()
    catalog = {
        "free": {
            "tier": "free",
            "label": "Free",
            "price_usd": 0,
            "scans_per_day": free_scan_cap,
            "features": {
                "code_scan": True,
                "project_scan": False,
                "url_scan": False,
                "dependency_scan": False,
                "llm_review": False,
            },
        },
        "pro": {
            "tier": "pro",
            "label": "Pro",
            "price_usd": 19,
            "scans_per_day": 0,
            "features": {
                "code_scan": True,
                "project_scan": True,
                "url_scan": True,
                "dependency_scan": True,
                "llm_review": True,
            },
        },
        "team": {
            "tier": "team",
            "label": "Team",
            "price_usd": 79,
            "scans_per_day": 0,
            "features": {
                "code_scan": True,
                "project_scan": True,
                "url_scan": True,
                "dependency_scan": True,
                "llm_review": True,
            },
        },
    }
    return catalog.get(tier, catalog["free"])


def upgrade_url() -> str:
    return os.getenv("VIBEGUARD_UPGRADE_URL", "/pricing")


def pricing_catalog() -> dict:
    return {
        "currency": "usd",
        "plans": [tier_limits(tier) for tier in VALID_TIERS],
        "checkout": {
            "pro": os.getenv("VIBEGUARD_CHECKOUT_PRO", ""),
            "team": os.getenv("VIBEGUARD_CHECKOUT_TEAM", ""),
        },
        "upgrade_url": upgrade_url(),
        "note": (
            "Checkout links come from STRIPE payment links (VIBEGUARD_CHECKOUT_PRO / "
            "VIBEGUARD_CHECKOUT_TEAM). Issue API keys after payment, or wire a Stripe "
            "webhook to provision them automatically."
        ),
    }


def _load_api_keys() -> dict[str, str]:
    raw = os.getenv("VIBEGUARD_API_KEYS", "").strip()
    if not raw:
        return {}
    keys: dict[str, str] = {}
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        for key, value in data.items():
            tier = value.get("tier") if isinstance(value, dict) else value
            tier = str(tier or "pro").lower()
            keys[str(key)] = tier if tier in ("pro", "team") else "pro"
        return keys
    for pair in raw.split(","):
        if ":" not in pair:
            continue
        key, tier = pair.split(":", 1)
        tier = tier.strip().lower()
        keys[key.strip()] = tier if tier in ("pro", "team") else "pro"
    return {key: tier for key, tier in keys.items() if key}


@dataclass(frozen=True)
class Access:
    plan: str
    identity: str
    via: str

    def public(self) -> dict:
        limits = tier_limits(self.plan)
        return {
            "tier": self.plan,
            "label": limits["label"],
            "scans_per_day": limits["scans_per_day"],
            "features": limits["features"],
            "via": self.via,
        }


class UsageStore:
    def consume(self, identity: str, limit: int) -> tuple[bool, int]:
        return keystore.consume_usage(identity, limit)

    def snapshot(self, identity: str, limit: int) -> dict:
        return keystore.usage_snapshot(identity, limit)


USAGE = UsageStore()


def resolve_access(api_key: str | None, client_ip: str) -> Access:
    if api_key:
        tier = _load_api_keys().get(api_key) or keystore.lookup_key(api_key)
        if not tier:
            return Access(plan="invalid", identity=f"key:{api_key[:12]}", via="api_key")
        return Access(plan=tier, identity=f"key:{api_key}", via="api_key")
    return Access(plan="free", identity=f"ip:{client_ip}", via="anonymous")


def quota_error(access: Access, limit: int) -> dict:
    return {
        "error": "quota_exceeded",
        "message": (
            f"You have used all {limit} free scans for today. Upgrade to Pro for "
            "unlimited snippets, project scans, URL scans, and the LLM review."
        ),
        "upgrade_url": upgrade_url(),
    }


def feature_error(feature: str) -> dict:
    labels = {
        "project_scan": "Project scans",
        "url_scan": "Live URL scans",
        "dependency_scan": "Dependency audits",
    }
    return {
        "error": "upgrade_required",
        "message": (
            f"{labels.get(feature, 'This feature')} are part of Pro. Upgrade to unlock "
            "them alongside unlimited scans."
        ),
        "upgrade_url": upgrade_url(),
    }


def invalid_key_error() -> dict:
    return {
        "error": "invalid_api_key",
        "message": "That API key is not valid or was revoked. Check the key or upgrade.",
        "upgrade_url": upgrade_url(),
    }
