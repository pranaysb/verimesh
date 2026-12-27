"""Offline K-12 science reference corpus (aligned with Dumroo.ai's EdTech domain).

Zero external API calls or real user data — every claim carries a verifiable
source ID so the independent verifier agent (`Aegis`) can ground outputs cleanly.
"""

from __future__ import annotations

from typing import Dict, List

SOURCES: List[Dict[str, str]] = [
    {
        "source_id": "SRC-BIO-01",
        "topic": "photosynthesis",
        "title": "Photosynthesis Overview",
        "fact": "Photosynthesis converts light energy, water, and carbon dioxide into glucose and oxygen.",
        "keyword": "glucose",
    },
    {
        "source_id": "SRC-BIO-02",
        "topic": "photosynthesis",
        "title": "Site of Photosynthesis",
        "fact": "In plant cells, photosynthesis takes place inside chloroplasts containing the green pigment chlorophyll.",
        "keyword": "chloroplasts",
    },
    {
        "source_id": "SRC-BIO-03",
        "topic": "photosynthesis",
        "title": "Light-Dependent Reactions",
        "fact": "Light-dependent reactions occur in the thylakoid membranes, splitting water to release oxygen and generating ATP and NADPH.",
        "keyword": "thylakoid",
    },
    {
        "source_id": "SRC-BIO-04",
        "topic": "photosynthesis",
        "title": "Calvin Cycle",
        "fact": "The Calvin cycle occurs in the stroma and uses ATP and NADPH to fix carbon dioxide into glucose.",
        "keyword": "stroma",
    },
    {
        "source_id": "SRC-BIO-05",
        "topic": "photosynthesis",
        "title": "Stomata & Gas Exchange",
        "fact": "Leaves absorb carbon dioxide and release oxygen mainly through tiny pores called stomata.",
        "keyword": "stomata",
    },
]

SOURCE_BY_ID: Dict[str, Dict[str, str]] = {s["source_id"]: s for s in SOURCES}
VALID_SOURCE_IDS = set(SOURCE_BY_ID.keys())
