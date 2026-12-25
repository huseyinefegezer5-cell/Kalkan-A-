"""Deterministic incident relationship graph builder for interactive visualization (PAKET 3I).

Security & Performance Invariants:
- 100% offline & deterministic radial/layered coordinates (zero randomness).
- Strictly bounded (`MAX_GRAPH_NODES = 40`, `MAX_GRAPH_EDGES = 80`) to prevent UI freezes on large incidents.
- All IOC labels and node details are defanged and stripped of BiDi/zero-width/control characters.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

from kalkan_ai.engines.mitre_mapper import MitreMatch

MAX_GRAPH_NODES = 40
MAX_GRAPH_EDGES = 80

_ZERO_WIDTH_BIDI_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_SCHEME_RE = re.compile(r"(?i)\bhttps?://")


def _clean_text(raw: Any, *, max_len: int = 220, defang: bool = False) -> str:
    text = str(raw or "")
    if not text:
        return ""
    text = _ZERO_WIDTH_BIDI_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = " ".join(text.split())
    if defang:
        text = _SCHEME_RE.sub(lambda m: "hxxps://" if m.group(0).lower().startswith("https") else "hxxp://", text)
        text = re.sub(r"(?<!\[)\.(?!\])", "[.]", text)
    if max_len > 0 and len(text) > max_len:
        return text[: max_len - 1].rstrip() + "…"
    return text


def _short_label(text: str, max_len: int = 26) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 1].rstrip() + "…"


@dataclass(frozen=True)
class GraphNode:
    """Single positioned node in the incident relationship graph."""

    id: str
    node_type: str  # "incident" | "ioc" | "mitre" | "related_incident"
    label: str
    full_detail: str
    x: float
    y: float
    risk_level: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "node_type": self.node_type,
            "label": self.label,
            "full_detail": self.full_detail,
            "x": self.x,
            "y": self.y,
            "risk_level": self.risk_level,
        }


@dataclass(frozen=True)
class GraphEdge:
    """Directed relationship edge between two graph nodes."""

    source_id: str
    target_id: str
    label: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "label": self.label,
        }


@dataclass(frozen=True)
class GraphData:
    """Bounded, deterministically positioned relationship graph for a single incident."""

    incident_id: str
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    truncated: bool = False
    total_candidates: int = 0

    def counts_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {"incident": 0, "ioc": 0, "mitre": 0, "related_incident": 0}
        for n in self.nodes:
            counts[n.node_type] = counts.get(n.node_type, 0) + 1
        return counts


class IncidentGraphBuilder:
    """Builds a bounded, deterministic, defanged node/edge graph for an incident."""

    def __init__(
        self,
        *,
        max_nodes: int = MAX_GRAPH_NODES,
        max_edges: int = MAX_GRAPH_EDGES,
    ):
        self.max_nodes = max(4, int(max_nodes))
        self.max_edges = max(4, int(max_edges))

    @staticmethod
    def _distribute_arc(
        count: int,
        *,
        radius: float,
        start_deg: float,
        end_deg: float,
    ) -> list[tuple[float, float]]:
        if count <= 0:
            return []
        if count == 1:
            mid = math.radians((start_deg + end_deg) / 2.0)
            return [(round(radius * math.cos(mid), 1), round(radius * math.sin(mid), 1))]
        step = (end_deg - start_deg) / float(count - 1)
        coords: list[tuple[float, float]] = []
        for idx in range(count):
            rad = math.radians(start_deg + idx * step)
            coords.append((round(radius * math.cos(rad), 1), round(radius * math.sin(rad), 1)))
        return coords

    def build(
        self,
        record: dict[str, Any] | None,
        *,
        ioc_links: list[dict[str, Any]] | None = None,
        mitre_matches: list[MitreMatch] | None = None,
        related_incidents: list[Any] | None = None,
        lang: str = "tr",
    ) -> GraphData:
        """Build a bounded, deterministic graph from incident + IOCs + MITRE + related incidents."""
        if not isinstance(record, dict):
            return GraphData(incident_id="", nodes=(), edges=(), truncated=False, total_candidates=0)

        inc_id = _clean_text(record.get("id") or "INC-UNKNOWN", max_len=48)
        inc_risk = _clean_text(record.get("risk_level") or "", max_len=16).upper()
        inc_source = _clean_text(record.get("source") or "", max_len=64)
        inc_summary = _clean_text(record.get("summary") or "", max_len=180, defang=True)
        center_node_id = f"incident:{inc_id}"

        # Collect candidate IOCs, MITRE techniques, and neighbor incidents deterministically
        ioc_entries: list[tuple[str, str, str, list[str]]] = []  # (node_id, short_lbl, detail, neighbor_ids)
        seen_ioc_keys: set[str] = set()
        for lnk in ioc_links or []:
            if not isinstance(lnk, dict):
                continue
            ioc_type = _clean_text(lnk.get("ioc_type") or "ioc", max_len=16).lower()
            raw_val = str(lnk.get("value_norm") or "").strip()
            if not raw_val:
                continue
            key = f"{ioc_type}:{raw_val.lower()}"
            if key in seen_ioc_keys:
                continue
            seen_ioc_keys.add(key)
            defanged_val = _clean_text(raw_val, max_len=140, defang=True)
            rel = _clean_text(lnk.get("relation_type") or "", max_len=32)
            neighbors = [
                _clean_text(oid, max_len=48)
                for oid in (lnk.get("other_incident_ids") or [])
                if _clean_text(oid, max_len=48) and _clean_text(oid, max_len=48) != inc_id
            ]
            node_id = f"ioc:{key}"
            detail = f"{ioc_type.upper()}: {defanged_val}" + (f" ({rel})" if rel else "")
            ioc_entries.append((node_id, _short_label(f"{ioc_type.upper()}: {defanged_val}", 26), detail, neighbors))

        mitre_entries: list[tuple[str, str, str]] = []  # (node_id, short_lbl, detail)
        seen_mitre: set[str] = set()
        for m in mitre_matches or []:
            tid = _clean_text(m.technique_id, max_len=24).upper()
            if not tid or tid in seen_mitre:
                continue
            seen_mitre.add(tid)
            tname = _clean_text(m.technique.name_for(lang), max_len=90)
            ttactic = _clean_text(m.technique.tactic_for(lang), max_len=60)
            mitre_entries.append((f"mitre:{tid}", _short_label(f"{tid} · {tname}", 26), f"{tid} · {tname} ({ttactic})"))

        # Related incidents from both shared IOC links and explicit related_incidents / record.related_ids
        rel_map: dict[str, tuple[str, list[str]]] = {}  # other_id -> (detail, via_node_ids)
        for ioc_nid, _lbl, _det, neighbors in ioc_entries:
            for other_id in neighbors:
                det, via = rel_map.setdefault(other_id, (other_id, []))
                if ioc_nid not in via:
                    via.append(ioc_nid)

        extra_related = list(related_incidents or []) + list(record.get("related_ids") or [])
        for item in extra_related:
            if isinstance(item, dict):
                oid = _clean_text(item.get("id") or "", max_len=48)
                osumm = _clean_text(item.get("summary") or "", max_len=120, defang=True)
                odet = f"{oid} · {osumm}" if osumm else oid
            else:
                oid = _clean_text(item, max_len=48)
                odet = oid
            if not oid or oid == inc_id:
                continue
            prev_det, via = rel_map.setdefault(oid, (odet, []))
            if len(odet) > len(prev_det):
                rel_map[oid] = (odet, via)
            if not via:
                via.append(center_node_id)

        total_candidates = 1 + len(ioc_entries) + len(mitre_entries) + len(rel_map)
        truncated = False

        # Budget allocation under max_nodes: center (1) + IOCs + MITRE + related incidents
        remaining = self.max_nodes - 1
        mitre_cap = min(len(mitre_entries), max(4, remaining // 3))
        ioc_cap = min(len(ioc_entries), max(6, remaining - mitre_cap))
        sel_mitre = mitre_entries[:mitre_cap]
        sel_iocs = ioc_entries[:ioc_cap]
        leftover = max(0, remaining - len(sel_mitre) - len(sel_iocs))
        # Give any unused budget back to IOCs or MITRE before related incidents
        if leftover > 0 and len(sel_iocs) < len(ioc_entries):
            extra = min(leftover, len(ioc_entries) - len(sel_iocs))
            sel_iocs = ioc_entries[: len(sel_iocs) + extra]
            leftover -= extra
        if leftover > 0 and len(sel_mitre) < len(mitre_entries):
            extra = min(leftover, len(mitre_entries) - len(sel_mitre))
            sel_mitre = mitre_entries[: len(sel_mitre) + extra]
            leftover -= extra

        rel_items = sorted(rel_map.items(), key=lambda kv: kv[0])
        sel_rel = rel_items[:leftover]
        if (
            len(sel_iocs) < len(ioc_entries)
            or len(sel_mitre) < len(mitre_entries)
            or len(sel_rel) < len(rel_items)
        ):
            truncated = True

        nodes: list[GraphNode] = [
            GraphNode(
                id=center_node_id,
                node_type="incident",
                label=_short_label(inc_id, 22),
                full_detail=f"{inc_id} ({inc_risk or 'INCIDENT'}) · {inc_source} · {inc_summary}".strip(" ·"),
                x=0.0,
                y=0.0,
                risk_level=inc_risk,
            )
        ]

        # Deterministic spatial arcs:
        # - IOCs on upper/left-to-right arc (-160° to -20°, radius 195)
        # - MITRE on lower arc (30° to 150°, radius 195)
        # - Related incidents on outer upper/side ring (-170° to -10°, radius 345)
        ioc_coords = self._distribute_arc(len(sel_iocs), radius=195.0, start_deg=-160.0, end_deg=-20.0)
        for (nid, lbl, det, _nbrs), (x, y) in zip(sel_iocs, ioc_coords):
            nodes.append(GraphNode(id=nid, node_type="ioc", label=lbl, full_detail=det, x=x, y=y))

        mitre_coords = self._distribute_arc(len(sel_mitre), radius=195.0, start_deg=30.0, end_deg=150.0)
        for (nid, lbl, det), (x, y) in zip(sel_mitre, mitre_coords):
            nodes.append(GraphNode(id=nid, node_type="mitre", label=lbl, full_detail=det, x=x, y=y))

        rel_coords = self._distribute_arc(len(sel_rel), radius=345.0, start_deg=-170.0, end_deg=-10.0)
        for (oid, (odet, _via)), (x, y) in zip(sel_rel, rel_coords):
            nodes.append(
                GraphNode(
                    id=f"related:{oid}",
                    node_type="related_incident",
                    label=_short_label(oid, 22),
                    full_detail=odet,
                    x=x,
                    y=y,
                )
            )

        node_ids = {n.id for n in nodes}
        raw_edges: list[GraphEdge] = []
        seen_edges: set[tuple[str, str]] = set()

        def push_edge(src: str, dst: str, label: str) -> None:
            if src not in node_ids or dst not in node_ids or src == dst:
                return
            pair = (src, dst)
            if pair in seen_edges:
                return
            seen_edges.add(pair)
            raw_edges.append(GraphEdge(source_id=src, target_id=dst, label=label))

        for nid, _lbl, _det, _nbrs in sel_iocs:
            push_edge(center_node_id, nid, "IOC")
        for nid, _lbl, _det in sel_mitre:
            push_edge(center_node_id, nid, "MITRE")
        for oid, (_odet, via_list) in sel_rel:
            target = f"related:{oid}"
            connected = False
            for src in via_list:
                if src in node_ids:
                    push_edge(src, target, "shared" if src.startswith("ioc:") else "related")
                    connected = True
            if not connected:
                push_edge(center_node_id, target, "related")

        if len(raw_edges) > self.max_edges:
            truncated = True
            raw_edges = raw_edges[: self.max_edges]

        return GraphData(
            incident_id=inc_id,
            nodes=tuple(nodes),
            edges=tuple(raw_edges),
            truncated=truncated,
            total_candidates=total_candidates,
        )


__all__ = [
    "GraphData",
    "GraphEdge",
    "GraphNode",
    "IncidentGraphBuilder",
    "MAX_GRAPH_EDGES",
    "MAX_GRAPH_NODES",
]
