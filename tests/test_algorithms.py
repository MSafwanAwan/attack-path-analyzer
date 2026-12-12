"""
Tests for the Attack Path Analyzer.   Run from the project folder:  python -m pytest -v

Test inputs
  1. Sample network   (15 hosts, 27 links)  - exact expected paths and probabilities
  2. Complex network  (41 hosts, 106 links) - realistic enterprise network
  3. Unreachable target                     - algorithms must report "no path"
  4. Cycles and ties                        - algorithms must terminate with correct answers
  5. Random networks                        - Dijkstra and BFS checked against brute force
"""

import math
import random
from pathlib import Path

import pytest

from core.algorithms import (bfs_path, blast_radius, dijkstra, patch_impact,
                             path_probability)
from core.graph import AttackGraph

DATA = Path(__file__).resolve().parent.parent / "data"


@pytest.fixture(scope="module")
def sample():
    return AttackGraph.from_csv_file(DATA / "sample_network.csv")


@pytest.fixture(scope="module")
def complex_net():
    return AttackGraph.from_csv_file(DATA / "complex_network.csv")


def brute_force(graph, source, target):
    """Try every simple path. Returns (best probability, fewest hops). Exponential - small graphs only."""
    best_p, min_hops = 0.0, math.inf

    def walk(node, path):
        nonlocal best_p, min_hops
        if node == target:
            best_p = max(best_p, path_probability(graph, path))
            min_hops = min(min_hops, len(path) - 1)
            return
        for e in graph.neighbors(node):
            if e.target not in path:
                walk(e.target, path + [e.target])

    walk(source, [source])
    return best_p, min_hops


# ----------------------------------------------------------------------
#  Test input 1: sample network
# ----------------------------------------------------------------------
def test_sample_network_size(sample):
    assert len(sample) == 15
    assert len(sample.edges) == 27


def test_sample_dijkstra_most_likely_path(sample):
    res = dijkstra(sample, "Internet", "Payroll_DB")
    assert res.path == ["Internet", "Web_Server", "App_Server", "Domain_Controller", "Payroll_DB"]
    assert res.hops == 4
    assert res.probability == pytest.approx(0.98 * 0.72 * 0.75 * 0.98)      # 51.86%


def test_sample_bfs_fewest_hops_path(sample):
    path = bfs_path(sample, "Internet", "Payroll_DB")
    assert path == ["Internet", "Mail_Server", "CEO_Laptop", "Payroll_DB"]
    assert path_probability(sample, path) == pytest.approx(0.81 * 0.88 * 0.55)   # 39.20%


def test_sample_dijkstra_beats_bfs(sample):
    d = dijkstra(sample, "Internet", "Payroll_DB")
    b = bfs_path(sample, "Internet", "Payroll_DB")
    assert d.hops > len(b) - 1                                   # longer path ...
    assert d.probability > path_probability(sample, b)           # ... but more likely


def test_sample_trace_is_in_increasing_distance_order(sample):
    trace = dijkstra(sample, "Internet", "Payroll_DB", record_trace=True).trace
    dists = [step["dist"] for step in trace]
    assert dists == sorted(dists)                                # greedy property of Dijkstra
    assert trace[-1]["extracted"] == "Payroll_DB"                # early exit at the target


def test_sample_blast_radius(sample):
    assert blast_radius(sample, "HR_Workstation") == {
        "File_Server": 1, "IT_Admin_Workstation": 1, "Payroll_DB": 1,
        "Domain_Controller": 2, "Customer_DB": 3,
    }


def test_sample_patch_impact(sample):
    for row in patch_impact(sample, "Internet", "Payroll_DB"):
        # attacker falls back to Mail_Server -> Finance_Workstation -> Payroll_DB
        assert row["risk_after"] == pytest.approx(0.81 * 0.78 * 0.81)
        assert row["risk_after"] < row["risk_before"]


# ----------------------------------------------------------------------
#  Test input 2: complex network
# ----------------------------------------------------------------------
def test_complex_network_size(complex_net):
    assert len(complex_net) == 41
    assert len(complex_net.edges) == 106


@pytest.mark.parametrize("target, expected_path", [
    ("Customer_DB", ["Internet", "Web_Server", "API_Server", "Customer_DB"]),
    ("Finance_ERP", ["Internet", "Mail_Server", "CFO_Laptop", "Finance_ERP"]),
    ("Card_Payment_DB", ["Internet", "Web_Server", "API_Server", "Card_Payment_DB"]),
])
def test_complex_most_likely_paths(complex_net, target, expected_path):
    res = dijkstra(complex_net, "Internet", target)
    assert res.path == expected_path
    assert res.probability == pytest.approx(brute_force(complex_net, "Internet", target)[0])


# ----------------------------------------------------------------------
#  Test input 3: unreachable target
# ----------------------------------------------------------------------
def test_unreachable_target_sample(sample):
    res = dijkstra(sample, "Customer_DB", "Internet")            # Customer_DB has no outgoing links
    assert res.path == [] and not res.reachable
    assert res.probability == 0.0 and math.isinf(res.cost)
    assert bfs_path(sample, "Customer_DB", "Internet") == []


def test_unreachable_target_complex(complex_net):
    assert dijkstra(complex_net, "Internet", "Offline_Backup_Vault").path == []
    assert "Offline_Backup_Vault" not in blast_radius(complex_net, "Internet")


# ----------------------------------------------------------------------
#  Test input 4: cycles and ties
# ----------------------------------------------------------------------
def test_cycles_terminate_correctly():
    g = AttackGraph.from_csv_text(
        "source,target,cvss\nA,B,9\nB,A,9\nB,C,5\nC,A,9\nC,D,8\n")
    res = dijkstra(g, "A", "D")
    assert res.path == ["A", "B", "C", "D"]
    assert res.probability == pytest.approx(0.9 * 0.5 * 0.8)
    assert bfs_path(g, "A", "D") == ["A", "B", "C", "D"]


def test_tied_paths_give_correct_probability():
    g = AttackGraph.from_csv_text(
        "source,target,cvss\nS,X,8\nX,T,5\nS,Y,5\nY,T,8\n")    # both paths: 0.8 * 0.5 = 0.40
    res = dijkstra(g, "S", "T")
    assert res.path in (["S", "X", "T"], ["S", "Y", "T"])
    assert res.probability == pytest.approx(0.40)


def test_source_equals_target():
    g = AttackGraph.from_csv_text("source,target,cvss\nA,B,5\n")
    assert dijkstra(g, "A", "A").path == ["A"]
    assert dijkstra(g, "A", "A").probability == 1.0


# ----------------------------------------------------------------------
#  Test input 5: random networks vs brute force
# ----------------------------------------------------------------------
@pytest.mark.parametrize("seed", range(30))
def test_random_networks_match_brute_force(seed):
    rng = random.Random(seed)
    hosts = [f"H{i}" for i in range(8)]
    g = AttackGraph()
    for u in hosts:
        g.add_node(u)
        for v in hosts:
            if u != v and rng.random() < 0.3:
                g.add_edge(u, v, round(rng.uniform(1, 10), 1))

    for target in hosts[1:]:
        best_p, min_hops = brute_force(g, "H0", target)
        res = dijkstra(g, "H0", target)
        hop_path = bfs_path(g, "H0", target)
        if best_p == 0.0:
            assert res.path == [] and hop_path == []
        else:
            assert res.probability == pytest.approx(best_p)
            assert len(hop_path) - 1 == min_hops


# ----------------------------------------------------------------------
#  Input validation
# ----------------------------------------------------------------------
@pytest.mark.parametrize("csv_text, message", [
    ("source,target,cvss\nA,B,0\n", "must be in (0, 10]"),
    ("source,target,cvss\nA,B,11\n", "must be in (0, 10]"),
    ("source,target,cvss\nA,B,high\n", "must be a number"),
    ("source,target,cvss\nA,A,5\n", "Self-loop"),
    ("source,target,cvss\nA,B,5\nA,B,6\n", "Duplicate link"),
    ("source,cvss\nA,5\n", "Missing column"),
    ("source,target,cvss\n", "no links"),
])
def test_invalid_input_is_rejected(csv_text, message):
    with pytest.raises(ValueError, match=message.replace("(", r"\(").replace("]", r"\]")):
        AttackGraph.from_csv_text(csv_text)


def test_unknown_host_is_rejected(sample):
    with pytest.raises(KeyError):
        dijkstra(sample, "Internet", "Not_A_Host")