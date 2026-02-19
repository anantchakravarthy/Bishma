"""MITRE ATT&CK STIX/TAXII Feed — Free, no API key needed.

Pulls latest techniques, threat groups, and software from the
official MITRE ATT&CK TAXII server at cti-taxii.mitre.org.
"""

from __future__ import annotations

import json
import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from bishma.utils import agent_log, info, warning

# MITRE ATT&CK STIX/TAXII endpoints (public, free, no key)
TAXII_BASE = "https://cti-taxii.mitre.org"
ENTERPRISE_COLLECTION = "95ecc380-afe9-11e4-9b6c-751b66dd541e"
STIX_URL = f"{TAXII_BASE}/stix/collections/{ENTERPRISE_COLLECTION}/objects"

# Local cache
CACHE_DIR = Path.home() / ".bishma" / "mitre_cache"
CACHE_TTL_HOURS = 24


def _cache_path(name: str) -> Path:
    """Get cache file path."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / f"{name}.json"


def _is_cache_fresh(path: Path) -> bool:
    """Check if cache file is fresh (within TTL)."""
    if not path.exists():
        return False
    mtime = datetime.fromtimestamp(path.stat().st_mtime)
    return datetime.now() - mtime < timedelta(hours=CACHE_TTL_HOURS)


def _fetch_stix_objects(obj_type: str) -> list[dict[str, Any]]:
    """Fetch STIX objects from MITRE TAXII server.

    Args:
        obj_type: STIX object type (e.g., 'attack-pattern', 'intrusion-set').

    Returns:
        List of STIX objects.
    """
    cache = _cache_path(obj_type)

    if _is_cache_fresh(cache):
        agent_log("vyasa", f"Using cached MITRE {obj_type} data")
        with cache.open() as f:
            return json.load(f)

    agent_log("vyasa", f"Fetching {obj_type} from MITRE ATT&CK TAXII server...")

    try:
        headers = {
            "Accept": "application/stix+json;version=2.1",
            "Content-Type": "application/taxii+json;version=2.1",
        }
        params = {"match[type]": obj_type}

        with httpx.Client(timeout=30) as client:
            response = client.get(STIX_URL, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

        objects = data.get("objects", [])

        # Cache results
        with cache.open("w") as f:
            json.dump(objects, f, indent=2, default=str)

        agent_log("vyasa", f"Fetched {len(objects)} {obj_type} objects from MITRE")
        return objects

    except Exception as e:
        warning(f"MITRE TAXII fetch failed: {e}")
        # Try stale cache
        if cache.exists():
            agent_log("vyasa", "Falling back to stale cache")
            with cache.open() as f:
                return json.load(f)
        return []


def fetch_attack_techniques() -> list[dict[str, Any]]:
    """Fetch all ATT&CK techniques (attack-patterns).

    Returns:
        List of technique dicts with keys: technique_id, name, description,
        tactics, platforms, detection, data_sources.
    """
    raw = _fetch_stix_objects("attack-pattern")
    techniques = []

    for obj in raw:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        # Extract technique ID from external references
        technique_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                break

        if not technique_id:
            continue

        # Extract tactics from kill chain phases
        tactics = [
            phase.get("phase_name", "")
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        ]

        techniques.append({
            "technique_id": technique_id,
            "name": obj.get("name", ""),
            "description": (obj.get("description", "") or "")[:300],
            "tactics": tactics,
            "platforms": obj.get("x_mitre_platforms", []),
            "detection": (obj.get("x_mitre_detection", "") or "")[:200],
            "data_sources": obj.get("x_mitre_data_sources", []),
            "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
            "created": obj.get("created", ""),
            "modified": obj.get("modified", ""),
        })

    return techniques


def fetch_threat_groups() -> list[dict[str, Any]]:
    """Fetch all ATT&CK threat groups (intrusion-sets).

    Returns:
        List of group dicts with keys: group_id, name, aliases,
        description, techniques.
    """
    raw = _fetch_stix_objects("intrusion-set")
    groups = []

    for obj in raw:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        group_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                group_id = ref.get("external_id", "")
                break

        groups.append({
            "group_id": group_id,
            "name": obj.get("name", ""),
            "aliases": obj.get("aliases", []),
            "description": (obj.get("description", "") or "")[:500],
            "created": obj.get("created", ""),
            "modified": obj.get("modified", ""),
        })

    return groups


def fetch_software() -> list[dict[str, Any]]:
    """Fetch all ATT&CK software (malware + tools).

    Returns:
        List of software dicts with keys: software_id, name, type,
        description, platforms.
    """
    malware = _fetch_stix_objects("malware")
    tools = _fetch_stix_objects("tool")
    software = []

    for obj in malware + tools:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        software_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                software_id = ref.get("external_id", "")
                break

        software.append({
            "software_id": software_id,
            "name": obj.get("name", ""),
            "type": obj.get("type", ""),
            "description": (obj.get("description", "") or "")[:300],
            "platforms": obj.get("x_mitre_platforms", []),
        })

    return software


def get_techniques_for_group(group_name: str) -> list[str]:
    """Get technique IDs associated with a threat group.

    This requires fetching relationships, which maps groups to techniques.
    """
    relationships = _fetch_stix_objects("relationship")
    groups = _fetch_stix_objects("intrusion-set")

    # Find the group's STIX ID
    group_stix_id = ""
    for g in groups:
        if g.get("name", "").lower() == group_name.lower():
            group_stix_id = g.get("id", "")
            break
        if group_name.lower() in [a.lower() for a in g.get("aliases", [])]:
            group_stix_id = g.get("id", "")
            break

    if not group_stix_id:
        return []

    # Find techniques used by this group
    technique_stix_ids = []
    for rel in relationships:
        if (
            rel.get("relationship_type") == "uses"
            and rel.get("source_ref") == group_stix_id
            and rel.get("target_ref", "").startswith("attack-pattern--")
        ):
            technique_stix_ids.append(rel["target_ref"])

    # Map STIX IDs to technique IDs
    techniques = _fetch_stix_objects("attack-pattern")
    technique_ids = []
    for t in techniques:
        if t.get("id") in technique_stix_ids:
            for ref in t.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    technique_ids.append(ref["external_id"])
                    break

    return technique_ids


def get_newly_added_techniques(days: int = 90) -> list[dict[str, Any]]:
    """Get techniques added or modified within the last N days."""
    all_techniques = fetch_attack_techniques()
    cutoff = datetime.utcnow() - timedelta(days=days)

    new_techniques = []
    for t in all_techniques:
        modified = t.get("modified", "")
        if modified:
            try:
                mod_date = datetime.fromisoformat(modified.replace("Z", "+00:00"))
                if mod_date.replace(tzinfo=None) > cutoff:
                    new_techniques.append(t)
            except (ValueError, TypeError):
                continue

    return new_techniques
