"""Mandiant Threat Intelligence Feed.

Supports two modes:
  1. Mandiant Advantage API (if BISHMA_MANDIANT_API_KEY is set)
  2. Public blog scraping fallback (no key needed)

Also scrapes Google Threat Analysis Group (TAG) public posts.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from bs4 import BeautifulSoup

from bishma.utils import agent_log, info, warning

# Public Mandiant blog
MANDIANT_BLOG_URL = "https://cloud.google.com/blog/topics/threat-intelligence"
GOOGLE_TAG_URL = "https://blog.google/threat-analysis-group/"

# Mandiant Advantage API (requires key)
MANDIANT_API_BASE = "https://api.intelligence.mandiant.com/v4"

# Local cache
CACHE_DIR = Path.home() / ".bishma" / "mandiant_cache"


def _cache_path(name: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / f"{name}.json"


def _scrape_mandiant_blog() -> list[dict[str, Any]]:
    """Scrape public Mandiant threat intelligence blog posts.

    Returns:
        List of dicts with: title, url, summary, date.
    """
    cache = _cache_path("mandiant_blog")

    agent_log("vyasa", "Scraping public Mandiant threat intelligence blog...")

    try:
        with httpx.Client(timeout=20, follow_redirects=True) as client:
            response = client.get(
                MANDIANT_BLOG_URL,
                headers={"User-Agent": "Bishma-TI/1.0"},
            )
            response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")
        articles = []

        # Parse blog post cards
        for article in soup.find_all("article", limit=20):
            title_el = article.find(["h2", "h3", "a"])
            title = title_el.get_text(strip=True) if title_el else ""

            link_el = article.find("a", href=True)
            url = link_el["href"] if link_el else ""
            if url and not url.startswith("http"):
                url = f"https://cloud.google.com{url}"

            summary_el = article.find("p")
            summary = summary_el.get_text(strip=True)[:300] if summary_el else ""

            if title:
                articles.append({
                    "title": title,
                    "url": url,
                    "summary": summary,
                    "source": "Mandiant Blog",
                    "date": datetime.utcnow().isoformat(),
                })

        if articles:
            with cache.open("w") as f:
                json.dump(articles, f, indent=2)
            agent_log("vyasa", f"Scraped {len(articles)} Mandiant blog posts")

        return articles

    except Exception as e:
        warning(f"Mandiant blog scrape failed: {e}")
        if cache.exists():
            with cache.open() as f:
                return json.load(f)
        return []


def _query_mandiant_api(api_key: str, endpoint: str) -> dict[str, Any]:
    """Query the Mandiant Advantage Threat Intelligence API.

    Args:
        api_key: Mandiant API key.
        endpoint: API endpoint path.

    Returns:
        JSON response dict.
    """
    try:
        with httpx.Client(timeout=30) as client:
            response = client.get(
                f"{MANDIANT_API_BASE}/{endpoint}",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Accept": "application/json",
                    "X-App-Name": "Bishma-Pitamaha",
                },
            )
            response.raise_for_status()
            return response.json()
    except Exception as e:
        warning(f"Mandiant API call failed: {e}")
        return {}


def fetch_actor_report(actor_name: str, api_key: str = "") -> dict[str, Any]:
    """Fetch intelligence on a specific threat actor.

    Uses Mandiant API if key is available, otherwise scrapes public sources.

    Args:
        actor_name: Actor name (e.g., 'APT29', 'Cozy Bear').
        api_key: Optional Mandiant API key.

    Returns:
        Dict with actor intelligence.
    """
    if api_key:
        agent_log("vyasa", f"Querying Mandiant API for {actor_name}...")
        data = _query_mandiant_api(api_key, f"threat-actor/{actor_name}")
        if data:
            return {
                "source": "Mandiant API",
                "actor": actor_name,
                "data": data,
                "timestamp": datetime.utcnow().isoformat(),
            }

    # Fallback: scrape public blog for mentions
    agent_log("vyasa", f"Searching public sources for {actor_name} intelligence...")
    articles = _scrape_mandiant_blog()

    relevant = [
        a for a in articles
        if actor_name.lower() in a.get("title", "").lower()
        or actor_name.lower() in a.get("summary", "").lower()
    ]

    return {
        "source": "Mandiant Blog (public)",
        "actor": actor_name,
        "articles": relevant,
        "total_articles": len(articles),
        "timestamp": datetime.utcnow().isoformat(),
    }


def fetch_latest_threats(api_key: str = "", limit: int = 10) -> list[dict[str, Any]]:
    """Fetch the latest threat reports.

    Args:
        api_key: Optional Mandiant API key.
        limit: Maximum number of reports.

    Returns:
        List of threat report summaries.
    """
    if api_key:
        agent_log("vyasa", "Fetching latest threats from Mandiant API...")
        data = _query_mandiant_api(api_key, f"reports?limit={limit}&sort_by=published_date")
        if data and "reports" in data:
            return data["reports"][:limit]

    # Fallback to public blog
    return _scrape_mandiant_blog()[:limit]


def enrich_actor_profile(
    actor_name: str,
    current_techniques: list[str],
    api_key: str = "",
) -> dict[str, Any]:
    """Enrich an actor profile with latest intelligence.

    Combines Mandiant data with current profile to find new TTPs.

    Args:
        actor_name: Actor name.
        current_techniques: Currently known technique IDs.
        api_key: Optional Mandiant API key.

    Returns:
        Dict with new_techniques, updated_description, sources.
    """
    report = fetch_actor_report(actor_name, api_key)

    enrichment = {
        "actor": actor_name,
        "source": report.get("source", "unknown"),
        "new_articles": len(report.get("articles", [])),
        "timestamp": datetime.utcnow().isoformat(),
        "suggestions": [],
    }

    # Extract technique IDs mentioned in articles
    for article in report.get("articles", []):
        text = f"{article.get('title', '')} {article.get('summary', '')}"
        # Find MITRE technique IDs (T####.###)
        found_techniques = re.findall(r"T\d{4}(?:\.\d{3})?", text)
        for t in found_techniques:
            if t not in current_techniques:
                enrichment["suggestions"].append({
                    "technique_id": t,
                    "source": article.get("url", ""),
                    "context": article.get("title", ""),
                })

    if enrichment["suggestions"]:
        agent_log(
            "vyasa",
            f"Found {len(enrichment['suggestions'])} new techniques for {actor_name}",
        )

    return enrichment
