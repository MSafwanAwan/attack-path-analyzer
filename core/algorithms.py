"""
algorithms.py - Dijkstra (most likely attack path) and BFS (fewest hops, blast radius).

Complexity notation: V = number of hosts, E = number of links.
"""

import heapq
import math
from collections import deque
from dataclasses import dataclass, field

from core.graph import AttackGraph


# ======================================================================
#  Result containers
# ======================================================================
@dataclass
class DijkstraResult:
    path: list[str]                       # [] if target is unreachable
    cost: float                           # sum of -ln(p) along the path
    probability: float                    # e^(-cost) = product of edge probabilities
    dist: dict[str, float]
    prev: dict[str, str | None]
    trace: list[dict] = field(default_factory=list)   # step-by-step dry run
    stats: dict[str, int] = field(default_factory=dict)  # operation counts of this run

    @property
    def reachable(self) -> bool:
        return bool(self.path)

    @property
    def hops(self) -> int:
        return max(len(self.path) - 1, 0)


@dataclass
class BFSResult:
    order: list[str]                      # visiting order
    parent: dict[str, str | None]
    level: dict[str, int]                 # hop distance from source
    stats: dict[str, int] = field(default_factory=dict)  # operation counts of this run


# ======================================================================
#  Helpers
# ======================================================================
def _check(graph: AttackGraph, *hosts: str) -> None:
    for h in hosts:
        if h not in graph:
            raise KeyError(f"Host '{h}' is not in the network.")


def _fmt(x: float) -> str:
    return "inf" if math.isinf(x) else f"{x:.4f}"


def reconstruct_path(prev: dict, source: str, target: str) -> list[str]:
    """Follow predecessor links back from target to source. O(V)."""
    if target not in prev or (target != source and prev[target] is None):
        return []
    path, node = [], target
    while node is not None:
        path.append(node)
        node = prev[node]
    path.reverse()
    return path if path[0] == source else []


def path_probability(graph: AttackGraph, path: list[str]) -> float:
    """Product of edge probabilities along a path. O(path length), O(1) per link lookup."""
    if not path:
        return 0.0
    p = 1.0
    for u, v in zip(path, path[1:]):
        p *= graph.edge(u, v).probability
    return p


# ======================================================================
#  DIJKSTRA  -  O((V + E) log V) time, O(V + E) space
# ======================================================================
def dijkstra(graph: AttackGraph, source: str, target: str | None = None,
             record_trace: bool = False) -> DijkstraResult:
    _check(graph, source)
    if target is not None:
        _check(graph, target)

    # 1. Initialise - O(V)
    dist = {v: math.inf for v in graph.adj}
    prev: dict[str, str | None] = {v: None for v in graph.adj}
    dist[source] = 0.0
    pq = [(0.0, source)]                  # binary min-heap of (distance, host)
    done: set[str] = set()
    trace: list[dict] = []
    stats = {"pushes": 1, "pops": 0, "stale": 0, "edges_scanned": 0, "relaxations": 0, "max_heap": 1}

    # 2. Main loop - at most E pushes and E pops, each O(log V)
    while pq:
        d, u = heapq.heappop(pq)          # EXTRACT-MIN
        stats["pops"] += 1
        if u in done:                     # stale entry (lazy deletion)
            stats["stale"] += 1
            continue
        done.add(u)

        relaxed = []
        if u != target:                   # the target never needs expanding
            for e in graph.neighbors(u):
                stats["edges_scanned"] += 1
                v, nd = e.target, d + e.weight
                if nd < dist[v]:          # RELAXATION
                    relaxed.append(f"{v}: {_fmt(dist[v])} -> {nd:.4f}")
                    dist[v], prev[v] = nd, u
                    heapq.heappush(pq, (nd, v))
                    stats["relaxations"] += 1
                    stats["pushes"] += 1
            stats["max_heap"] = max(stats["max_heap"], len(pq))

        if record_trace:
            trace.append({
                "step": len(trace) + 1,
                "extracted": u,
                "dist": round(d, 4),
                "P(reach)": round(math.exp(-d), 4),
                "relaxed": "; ".join(relaxed) or "-",
                "heap_size": len(pq),
            })

        if u == target:                   # early exit: dist[target] is final
            break

    # 3. Build the answer - O(V)
    path = reconstruct_path(prev, source, target) if target is not None else []
    cost = dist[target] if path else math.inf
    stats["finalised"] = len(done)
    return DijkstraResult(path, cost, math.exp(-cost) if path else 0.0, dist, prev, trace, stats)


# ======================================================================
#  BFS  -  O(V + E) time, O(V) space
# ======================================================================
def bfs(graph: AttackGraph, source: str) -> BFSResult:
    _check(graph, source)
    parent: dict[str, str | None] = {source: None}
    level = {source: 0}
    order = []
    q = deque([source])
    stats = {"enqueued": 1, "edges_scanned": 0}
    while q:
        u = q.popleft()                   # O(1)
        order.append(u)
        for e in graph.neighbors(u):      # every edge is examined once
            stats["edges_scanned"] += 1
            if e.target not in parent:    # first visit = fewest hops
                parent[e.target] = u
                level[e.target] = level[u] + 1
                q.append(e.target)
                stats["enqueued"] += 1
    return BFSResult(order, parent, level, stats)


def bfs_path(graph: AttackGraph, source: str, target: str) -> list[str]:
    """Fewest-hops path (ignores CVSS). [] if unreachable."""
    _check(graph, target)
    return reconstruct_path(bfs(graph, source).parent, source, target)


def blast_radius(graph: AttackGraph, compromised: str) -> dict[str, int]:
    """Every host reachable from a compromised host, with its hop distance.
    BFS O(V + E) + sorting the result by hops O(V log V)."""
    level = bfs(graph, compromised).level
    return {h: d for h, d in sorted(level.items(), key=lambda x: (x[1], x[0])) if h != compromised}


# ======================================================================
#  Patch simulation - effect of fixing each link on the most likely path
#  O(k (V + E) log V), k = number of links on that path
# ======================================================================
def patch_impact(graph: AttackGraph, source: str, target: str) -> list[dict]:
    base = dijkstra(graph, source, target)
    results = []
    for u, v in zip(base.path, base.path[1:]):
        after = dijkstra(graph.without_edge(u, v), source, target)
        results.append({
            "patched_link": f"{u} -> {v}",
            "risk_before": base.probability,
            "risk_after": after.probability,
            "reduction_%": 100 * (base.probability - after.probability) / base.probability,
            "new_path": " -> ".join(after.path) if after.path else "No path (target secured)",
        })
    return sorted(results, key=lambda r: r["risk_after"])