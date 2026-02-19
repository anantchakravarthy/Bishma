"""APT Actor Profile Loader — loads YAML profiles with Mandiant IDs."""

from __future__ import annotations

from pathlib import Path

import yaml

from bishma.state.models import ActorBehavior, ActorProfile

PROFILES_DIR = Path(__file__).resolve().parent / "profiles"


def load_actor_profile(actor_name: str) -> ActorProfile:
    """Load an APT actor profile from YAML.

    Args:
        actor_name: Actor key name (e.g., 'apt29_cozy_bear').

    Returns:
        ActorProfile loaded from YAML, or a default profile.
    """
    profile_path = PROFILES_DIR / f"{actor_name}.yaml"

    if not profile_path.exists():
        # Try to find by partial match
        for p in PROFILES_DIR.glob("*.yaml"):
            if actor_name.lower() in p.stem.lower():
                profile_path = p
                break

    if not profile_path.exists():
        return ActorProfile(
            name=actor_name,
            aliases=[],
            description=f"Custom actor: {actor_name}",
        )

    with profile_path.open() as f:
        data = yaml.safe_load(f) or {}

    actor_data = data.get("actor", data)
    behavior_data = actor_data.get("behavior", {})

    return ActorProfile(
        name=actor_data.get("name", actor_name),
        aliases=actor_data.get("aliases", []),
        origin=actor_data.get("origin", ""),
        sophistication=actor_data.get("sophistication", "medium"),
        mandiant_id=actor_data.get("mandiant_id", ""),
        behavior=ActorBehavior(
            noise_level=behavior_data.get("noise_level", "medium"),
            dwell_time=behavior_data.get("dwell_time", "medium"),
            preferred_hours=behavior_data.get("preferred_hours", "any"),
        ),
        preferred_techniques=actor_data.get("preferred_techniques", {}),
        tool_preferences=actor_data.get("tool_preferences", []),
        crowdstrike_signatures=actor_data.get("crowdstrike_signatures", []),
        description=actor_data.get("description", ""),
    )


def list_available_actors() -> list[str]:
    """List all available actor profile names."""
    if not PROFILES_DIR.exists():
        return []
    return [p.stem for p in PROFILES_DIR.glob("*.yaml")]
