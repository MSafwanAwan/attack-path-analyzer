"""Terminal check of the core algorithms.  Run:  python demo.py"""
from core.graph import AttackGraph
from core.algorithms import dijkstra, bfs_path, blast_radius, patch_impact, path_probability

SOURCE, TARGET = "Internet", "Payroll_DB"

g = AttackGraph.from_csv_file("data/sample_network.csv")
print(f"Network: {len(g)} hosts, {len(g.edges)} links")
print(f"Attack:  {SOURCE} -> {TARGET}\n")

res = dijkstra(g, SOURCE, TARGET, record_trace=True)
print("Dijkstra trace (dry run):")
for s in res.trace:
    print(f"  {s['step']:>2}. extract {s['extracted']:<21} dist={s['dist']:<7} relaxed: {s['relaxed']}")

hop = bfs_path(g, SOURCE, TARGET)
print(f"\nMost likely path (Dijkstra): {' -> '.join(res.path)}")
print(f"  hops = {res.hops}, success probability = {res.probability:.2%}")
print(f"Fewest-hops path (BFS):      {' -> '.join(hop)}")
print(f"  hops = {len(hop) - 1}, success probability = {path_probability(g, hop):.2%}")

print("\nBlast radius if HR_Workstation is compromised:")
for host, d in blast_radius(g, "HR_Workstation").items():
    print(f"  {host:<21} {d} hop(s)")

print("\nPatch impact (fix one link on the most likely path):")
for r in patch_impact(g, SOURCE, TARGET):
    print(f"  {r['patched_link']:<34} {r['risk_before']:.2%} -> {r['risk_after']:.2%} "
          f"(-{r['reduction_%']:.1f}%)")
