"""Offline K-12 science reference corpus (aligned with Dumroo.ai's EdTech domain).

3 topics x 5 source-cited facts = 15 verifiable reference facts.
Zero external API calls or real user data — every claim carries a stable source_id
so the independent verifier (`Aegis`) can ground outputs deterministically.
"""

from __future__ import annotations

from typing import Dict, List

SOURCES: List[Dict[str, str]] = [
    # Topic 1: Photosynthesis
    {"source_id": "SRC-BIO-01", "topic": "photosynthesis", "title": "Overview", "keyword": "glucose",
     "fact": "Photosynthesis converts light energy, water, and carbon dioxide into glucose and oxygen."},
    {"source_id": "SRC-BIO-02", "topic": "photosynthesis", "title": "Chloroplasts", "keyword": "chloroplasts",
     "fact": "In plant cells, photosynthesis takes place inside chloroplasts containing the green pigment chlorophyll."},
    {"source_id": "SRC-BIO-03", "topic": "photosynthesis", "title": "Light Reactions", "keyword": "thylakoid",
     "fact": "Light-dependent reactions occur in the thylakoid membranes, splitting water to release oxygen and generating ATP and NADPH."},
    {"source_id": "SRC-BIO-04", "topic": "photosynthesis", "title": "Calvin Cycle", "keyword": "stroma",
     "fact": "The Calvin cycle occurs in the stroma and uses ATP and NADPH to fix carbon dioxide into glucose."},
    {"source_id": "SRC-BIO-05", "topic": "photosynthesis", "title": "Stomata", "keyword": "stomata",
     "fact": "Leaves absorb carbon dioxide and release oxygen mainly through tiny pores called stomata."},

    # Topic 2: States of Matter
    {"source_id": "SRC-PHY-01", "topic": "states_of_matter", "title": "Solids", "keyword": "fixed",
     "fact": "Solids have a fixed shape and volume because particles are tightly packed and vibrate in place."},
    {"source_id": "SRC-PHY-02", "topic": "states_of_matter", "title": "Liquids", "keyword": "container",
     "fact": "Liquids keep a definite volume while taking the shape of their container as particles slide past each other."},
    {"source_id": "SRC-PHY-03", "topic": "states_of_matter", "title": "Gases", "keyword": "expand",
     "fact": "Gases expand to fill any available space because particles move rapidly with weak intermolecular forces."},
    {"source_id": "SRC-PHY-04", "topic": "states_of_matter", "title": "Evaporation", "keyword": "evaporation",
     "fact": "Evaporation turns a liquid into a gas below its boiling point when fast surface particles escape."},
    {"source_id": "SRC-PHY-05", "topic": "states_of_matter", "title": "Condensation", "keyword": "condensation",
     "fact": "Condensation occurs when gas particles lose thermal energy and form liquid droplets."},

    # Topic 3: Simple Circuits
    {"source_id": "SRC-ELC-01", "topic": "simple_circuits", "title": "Closed Loop", "keyword": "closed",
     "fact": "Electric current flows continuously only when a circuit forms a complete closed loop."},
    {"source_id": "SRC-ELC-02", "topic": "simple_circuits", "title": "Ohms Law", "keyword": "resistance",
     "fact": "Ohm's law relates voltage, current, and resistance as V equals I times R."},
    {"source_id": "SRC-ELC-03", "topic": "simple_circuits", "title": "Series Circuit", "keyword": "series",
     "fact": "In a series circuit, the same current passes through every component along a single path."},
    {"source_id": "SRC-ELC-04", "topic": "simple_circuits", "title": "Parallel Circuit", "keyword": "parallel",
     "fact": "In a parallel circuit, each branch receives the full source voltage across independent paths."},
    {"source_id": "SRC-ELC-05", "topic": "simple_circuits", "title": "Conductors", "keyword": "copper",
     "fact": "Metals like copper conduct electricity well because they contain freely moving electrons."},
]

TOPICS: List[str] = ["photosynthesis", "states_of_matter", "simple_circuits"]
SOURCE_BY_ID: Dict[str, Dict[str, str]] = {s["source_id"]: s for s in SOURCES}
VALID_SOURCE_IDS = set(SOURCE_BY_ID.keys())
