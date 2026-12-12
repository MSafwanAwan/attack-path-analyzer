"""
graph.py - Network model for the Attack Path Analyzer.

The network is a DIRECTED, WEIGHTED graph stored as an adjacency list:
    host -> list of Edge objects leaving that host

An edge A -> B means: an attacker who controls host A can compromise host B.
Its CVSS score (0-10) is converted to:
    probability  p = CVSS / 10        (assumption: simplified exploit likelihood)
    weight       w = -ln(p)           (w >= 0 because 0 < p <= 1)

Why -ln(p)?  An attack path succeeds only if every hop succeeds:
    P(path) = p1 * p2 * ... * pk   =>   -ln P(path) = w1 + w2 + ... + wk
So the shortest path (minimum sum of weights) is the most likely attack path,
and Dijkstra can be used because no weight is negative.
"""

import csv
import io
import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    cvss: float
    attack: str = ""

    @property
    def probability(self) -> float:
        return self.cvss / 10.0

    @property
    def weight(self) -> float:
        return -math.log(self.probability)


class AttackGraph:
    """Directed weighted graph (adjacency list). Building it costs O(V + E)."""

    def __init__(self) -> None:
        self.adj: dict[str, list[Edge]] = {}                  # host -> outgoing links
        self.index: dict[tuple[str, str], Edge] = {}          # (source, target) -> link, O(1) lookup

    # ---------- building ----------
    def add_node(self, name: str) -> str:
        name = str(name).strip()
        if not name:
            raise ValueError("Host name cannot be empty.")
        self.adj.setdefault(name, [])
        return name

    def add_edge(self, source: str, target: str, cvss: float, attack: str = "") -> None:
        source, target = self.add_node(source), self.add_node(target)
        try:
            cvss = float(cvss)
        except (TypeError, ValueError):
            raise ValueError(f"CVSS for {source} -> {target} must be a number, got '{cvss}'.")
        if not 0 < cvss <= 10:
            raise ValueError(f"CVSS for {source} -> {target} must be in (0, 10], got {cvss}.")
        if source == target:
            raise ValueError(f"Self-loop {source} -> {target} is not allowed.")
        if (source, target) in self.index:                    # O(1) duplicate check
            raise ValueError(f"Duplicate link {source} -> {target}.")
        self._link(Edge(source, target, cvss, str(attack or "").strip()))

    def _link(self, e: Edge) -> None:
        self.adj[e.source].append(e)
        self.index[(e.source, e.target)] = e

    # ---------- queries ----------
    @property
    def nodes(self) -> list[str]:
        return sorted(self.adj)

    @property
    def edges(self) -> list[Edge]:
        return [e for out in self.adj.values() for e in out]

    def neighbors(self, node: str) -> list[Edge]:
        return self.adj[node]

    def edge(self, source: str, target: str) -> Edge | None:
        return self.index.get((source, target))               # O(1)

    def __contains__(self, node: str) -> bool:
        return node in self.adj

    def __len__(self) -> int:
        return len(self.adj)

    # ---------- patch simulation: copy without one link, O(V + E) ----------
    def without_edge(self, source: str, target: str) -> "AttackGraph":
        g = AttackGraph()
        for node in self.adj:
            g.add_node(node)
        for e in self.edges:
            if (e.source, e.target) != (source, target):
                g.add_edge(e.source, e.target, e.cvss, e.attack)
        return g

    # ---------- random network for the performance benchmark ----------
    @classmethod
    def random(cls, n_hosts: int, links_per_host: int, seed: int = 0) -> "AttackGraph":
        """n_hosts hosts H0..H(n-1); each gets links_per_host distinct random targets."""
        rng = random.Random(seed)
        g = cls()
        names = [f"H{i}" for i in range(n_hosts)]
        for u in names:
            g.adj[u] = []
        for i, u in enumerate(names):
            for j in rng.sample(range(n_hosts - 1), links_per_host):
                v = names[j if j < i else j + 1]                    # skip self-loop
                g._link(Edge(u, v, round(rng.uniform(1.0, 10.0), 1)))
        return g

    # ---------- input: CSV with columns source,target,cvss[,attack] ----------
    @classmethod
    def from_rows(cls, rows) -> "AttackGraph":
        g = cls()
        for i, row in enumerate(rows, start=2):           # row 1 is the header
            row = {str(k).strip().lower(): v for k, v in row.items() if k}
            missing = {"source", "target", "cvss"} - row.keys()
            if missing:
                raise ValueError(f"Missing column(s): {', '.join(sorted(missing))}.")
            try:
                g.add_edge(row["source"], row["target"], row["cvss"], row.get("attack", ""))
            except ValueError as err:
                raise ValueError(f"Row {i}: {err}") from None
        if not g.adj:
            raise ValueError("The network has no links.")
        return g

    @classmethod
    def from_csv_text(cls, text: str) -> "AttackGraph":
        return cls.from_rows(csv.DictReader(io.StringIO(text.lstrip("﻿"))))

    @classmethod
    def from_csv_file(cls, path: str) -> "AttackGraph":
        with open(path, newline="", encoding="utf-8-sig") as f:   # utf-8-sig: Excel CSVs
            return cls.from_rows(csv.DictReader(f))