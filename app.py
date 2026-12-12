"""
app.py - Streamlit user interface for the Attack Path Analyzer.
Run:  streamlit run app.py
"""

import gc
import hashlib
import math
import time

import altair as alt
import pandas as pd
import streamlit as st

from core.algorithms import bfs, bfs_path, blast_radius, dijkstra, patch_impact, path_probability
from core.graph import AttackGraph

SAMPLE_CSV = "data/sample_network.csv"

# Security zone of each host in the sample network (hosts not listed -> "Other")
ZONES = {
    "Internet": "External",
    "Web_Server": "DMZ", "Mail_Server": "DMZ", "VPN_Gateway": "DMZ",
    "CEO_Laptop": "Endpoints", "HR_Workstation": "Endpoints",
    "Finance_Workstation": "Endpoints", "Dev_Workstation": "Endpoints",
    "IT_Admin_Workstation": "Endpoints", "Remote_Laptop": "Endpoints",
    "App_Server": "Servers", "File_Server": "Servers",
    "Domain_Controller": "Identity",
    "Customer_DB": "Crown Jewels", "Payroll_DB": "Crown Jewels",
}
ZONE_COLORS = {
    "External": "#E8EAED", "DMZ": "#FFE8CC", "Endpoints": "#D7E9FF",
    "Servers": "#DCF5E3", "Identity": "#EADCF8", "Crown Jewels": "#FAD4D4", "Other": "#F1F3F4",
}
RED, BLUE = "#D93025", "#1A73E8"
BENCH_SIZES = (1_000, 2_000, 5_000, 10_000, 20_000)   # hosts; each host has 4 outgoing links


# ----------------------------------------------------------------------
#  Helpers
# ----------------------------------------------------------------------
@st.cache_data(show_spinner=False)
def parse_network(csv_text: str) -> AttackGraph:
    return AttackGraph.from_csv_text(csv_text)


def zone(host: str) -> str:
    return ZONES.get(host, "Other")


def arrow(path: list[str]) -> str:
    return " → ".join(path) if path else "No path"


def build_dot(graph: AttackGraph, d_path: list[str], b_path: list[str],
              source: str | None, target: str | None) -> str:
    """Graphviz DOT text: hosts grouped by zone, Dijkstra path red, BFS path blue."""
    q = lambda s: '"' + s.replace('"', '\\"') + '"'
    d_edges, b_edges = set(zip(d_path, d_path[1:])), set(zip(b_path, b_path[1:]))

    lines = [
        "digraph G {",
        'rankdir=LR; bgcolor="transparent"; nodesep=0.35; ranksep=0.9;',
        'node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=12, '
        'color="#9AA0A6", penwidth=1];',
        'edge [fontname="Helvetica", fontsize=9, color="#BDC1C6", fontcolor="#5F6368", arrowsize=0.7];',
    ]
    for i, z in enumerate(ZONE_COLORS):
        hosts = [h for h in graph.nodes if zone(h) == z]
        if not hosts:
            continue
        lines.append(f'subgraph cluster_{i} {{ label={q(z)}; style="rounded,dashed"; '
                     f'color="#BDC1C6"; fontname="Helvetica"; fontsize=10; fontcolor="#5F6368";')
        for h in hosts:
            extra = ""
            if h == source:
                extra = ', penwidth=2.5, color="#202124", shape=box3d'
            elif h == target:
                extra = f', penwidth=2.5, color="{RED}", shape=doubleoctagon'
            lines.append(f'  {q(h)} [fillcolor="{ZONE_COLORS[z]}"{extra}];')
        lines.append("}")

    for e in graph.edges:
        key, attrs = (e.source, e.target), [f'label="{e.cvss:g}"']
        if key in d_edges and key in b_edges:
            attrs += [f'color="{RED}:{BLUE}"', "penwidth=2.5", f'fontcolor="{RED}"']
        elif key in d_edges:
            attrs += [f'color="{RED}"', "penwidth=3", f'fontcolor="{RED}"']
        elif key in b_edges:
            attrs += [f'color="{BLUE}"', "penwidth=2.5", "style=dashed", f'fontcolor="{BLUE}"']
        lines.append(f'{q(e.source)} -> {q(e.target)} [{", ".join(attrs)}];')
    lines.append("}")
    return "\n".join(lines)


def time_it(fn, repeats: int = 5) -> float:
    """Best of several runs (seconds), with garbage collection paused for stable timings."""
    best = math.inf
    for _ in range(repeats):
        gc.collect()
        gc.disable()
        try:
            start = time.perf_counter()
            fn()
            best = min(best, time.perf_counter() - start)
        finally:
            gc.enable()
    return best


def run_benchmark(sizes=BENCH_SIZES, links_per_host: int = 4) -> pd.DataFrame:
    rows = []
    for n in sizes:
        g = AttackGraph.random(n, links_per_host, seed=n)
        e = len(g.edges)
        t_dij = time_it(lambda: dijkstra(g, "H0"))          # full run: no early exit
        t_bfs = time_it(lambda: bfs(g, "H0"))
        rows.append({
            "Hosts V": n, "Links E": e,
            "Dijkstra (ms)": t_dij * 1e3, "BFS (ms)": t_bfs * 1e3,
            "Dijkstra ÷ (V+E)·log₂V (ns)": t_dij * 1e9 / ((n + e) * math.log2(n)),
            "BFS ÷ (V+E) (ns)": t_bfs * 1e9 / (n + e),
        })
    return pd.DataFrame(rows)


def hop_table(graph: AttackGraph, path: list[str]) -> pd.DataFrame:
    rows, cumulative = [], 1.0
    for u, v in zip(path, path[1:]):
        e = graph.edge(u, v)
        cumulative *= e.probability
        rows.append({"From": u, "To": v, "Attack": e.attack or "-", "CVSS": e.cvss,
                     "p = CVSS/10": e.probability, "w = −ln(p)": e.weight,
                     "Cumulative P": cumulative * 100})
    return pd.DataFrame(rows)


# ----------------------------------------------------------------------
#  Page
# ----------------------------------------------------------------------
st.set_page_config(page_title="Attack Path Analyzer", page_icon="🛡️", layout="wide")
st.title("🛡️ Attack Path Analyzer")
st.caption("Finds the most likely attack path in a network using **Dijkstra** on weights "
           "w = −ln(CVSS/10), and compares it with the fewest-hops path from **BFS**.")

# ---------- Sidebar: inputs ----------
with st.sidebar:
    st.header("1. Network")
    mode = st.radio("Source", ["Sample network", "Upload CSV"], horizontal=True,
                    label_visibility="collapsed")
    if mode == "Upload CSV":
        upload = st.file_uploader("CSV file", type="csv",
                                  help="Columns: source, target, cvss (0–10], optional: attack")
        if upload is None:
            st.info("Upload a CSV with columns **source, target, cvss** and optionally **attack**.")
            st.stop()
        try:
            csv_text = upload.getvalue().decode("utf-8-sig")
        except UnicodeDecodeError:
            st.error("The file is not valid UTF-8 text.")
            st.stop()
    else:
        with open(SAMPLE_CSV, encoding="utf-8-sig") as f:
            csv_text = f.read()

try:
    graph = parse_network(csv_text)
except ValueError as err:
    st.error(f"Invalid network file. {err}")
    st.stop()

net_key = hashlib.md5(csv_text.encode()).hexdigest()
hosts = graph.nodes

with st.sidebar:
    st.success(f"Loaded **{len(graph)} hosts** and **{len(graph.edges)} links**.")
    st.header("2. Attack scenario")
    with st.form("scenario"):
        source = st.selectbox("Attacker starts at", hosts,
                              index=hosts.index("Internet") if "Internet" in hosts else 0)
        target = st.selectbox("Target host", hosts,
                              index=hosts.index("Payroll_DB") if "Payroll_DB" in hosts else len(hosts) - 1)
        run = st.form_submit_button("Run analysis", type="primary", width="stretch")
    st.caption("Assumption: exploit probability p = CVSS / 10, and exploits are independent.")

if run:
    st.session_state.query = (net_key, source, target)

query = st.session_state.get("query")
if not query or query[0] != net_key:
    st.info("Choose the attacker's start and the target in the sidebar, then click **Run analysis**.")
    st.graphviz_chart(build_dot(graph, [], [], None, None), width="stretch")
    st.stop()

_, source, target = query
if source == target:
    st.warning("The start host and the target host must be different.")
    st.stop()

# ---------- Run the algorithms ----------
dres = dijkstra(graph, source, target, record_trace=True)
b_path = bfs_path(graph, source, target)
b_prob = path_probability(graph, b_path) if b_path else 0.0

# ---------- Summary ----------
st.subheader(f"{source} → {target}")
if not dres.reachable:
    st.error(f"**No attack path.** {target} cannot be reached from {source}.")
else:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Most likely path · success", f"{dres.probability:.2%}", border=True,
              help="Dijkstra: product of edge probabilities on the best path")
    c2.metric("Most likely path · hops", dres.hops, border=True)
    c3.metric("Fewest-hops path · success", f"{b_prob:.2%}", border=True,
              help="BFS ignores CVSS, so its path can be less likely")
    c4.metric("Fewest-hops path · hops", len(b_path) - 1, border=True)

    st.markdown(f"🔴 **Dijkstra (most likely):** {arrow(dres.path)}  \n"
                f"🔵 **BFS (fewest hops):** {arrow(b_path)}")
    if dres.path == b_path:
        st.success("Both algorithms choose the same path.")
    else:
        st.warning("The fewest-hops path is **not** the most likely one. "
                   "Ignoring exploit difficulty would underestimate the real risk.")

# ---------- Network graph ----------
st.graphviz_chart(build_dot(graph, dres.path, b_path, source, target), width="stretch")
st.caption("🔴 Dijkstra path · 🔵 BFS path (dashed) · two-tone line = shared link · "
           "edge labels = CVSS · node color = security zone")

# ---------- Details ----------
t1, t2, t3, t4, t5, t7, t6 = st.tabs(["Path details", "Dijkstra trace", "Blast radius",
                                      "Patch impact", "Network data", "Complexity", "Performance"])

pct = st.column_config.NumberColumn(format="%.2f%%")      # values are stored as 0-100
num = st.column_config.NumberColumn(format="%.4f")

with t1:
    if dres.reachable:
        cmp = pd.DataFrame([
            {"Algorithm": "Dijkstra (most likely)", "Path": arrow(dres.path), "Hops": dres.hops,
             "Total weight Σw": dres.cost, "Success probability": dres.probability * 100},
            {"Algorithm": "BFS (fewest hops)", "Path": arrow(b_path), "Hops": len(b_path) - 1,
             "Total weight Σw": -math.log(b_prob), "Success probability": b_prob * 100},
        ])
        st.dataframe(cmp, hide_index=True, width="stretch",
                     column_config={"Total weight Σw": num, "Success probability": pct})
        st.markdown("**Hop-by-hop breakdown of the most likely path**")
        st.dataframe(hop_table(graph, dres.path), hide_index=True, width="stretch",
                     column_config={"p = CVSS/10": num, "w = −ln(p)": num, "Cumulative P": pct})
    else:
        st.info("No path to show.")

with t2:
    st.caption("Each step extracts the host with the smallest distance from the min-heap "
               "(its distance is then final) and relaxes its outgoing links.")
    trace = pd.DataFrame(dres.trace)
    trace["dist"] = trace["dist"].map("{:.4f}".format)
    trace["P(reach)"] = trace["P(reach)"].map("{:.2%}".format)
    trace["relaxed"] = trace["relaxed"].str.replace(" -> ", " → ").replace("-", "none")
    trace.columns = ["Step", "Extracted", "dist", "P(reach)", "Relaxed (neighbor: old → new)", "Heap size"]
    st.table(trace, hide_index=True)

with t3:
    compromised = st.selectbox("If this host is compromised", hosts,
                               index=hosts.index("HR_Workstation") if "HR_Workstation" in hosts else 0)
    reach = blast_radius(graph, compromised)
    st.metric("Hosts the attacker can reach (BFS)", f"{len(reach)} of {len(hosts) - 1}")
    if reach:
        st.dataframe(pd.DataFrame([{"Host": h, "Zone": zone(h), "Hops away": d} for h, d in reach.items()]),
                     hide_index=True, width="stretch")
    else:
        st.success("No other host is reachable from here.")

with t4:
    if dres.reachable:
        st.caption("Removes one link of the most likely path at a time and re-runs Dijkstra.")
        impact = pd.DataFrame(patch_impact(graph, source, target))
        best = impact.iloc[0].copy()
        impact[["risk_before", "risk_after"]] *= 100
        for col in ("patched_link", "new_path"):
            impact[col] = impact[col].str.replace(" -> ", " → ")
        st.dataframe(
            impact.rename(columns={"patched_link": "Patched link", "risk_before": "Risk before",
                                   "risk_after": "Risk after", "reduction_%": "Reduction",
                                   "new_path": "Attacker's new path"}),
            hide_index=True, width="stretch",
            column_config={"Risk before": pct, "Risk after": pct, "Reduction": pct})
        if best["risk_after"] == 0:
            st.success(f"Patching **{best['patched_link'].replace(' -> ', ' → ')}** fully secures {target}.")
        else:
            st.warning(f"No single fix secures {target}. The best one leaves the risk at "
                       f"**{best['risk_after']:.2%}**. Several layers of defence are needed.")
    else:
        st.info(f"{target} is already unreachable.")

with t5:
    edges = pd.DataFrame([{"Source": e.source, "Target": e.target, "Attack": e.attack or "-",
                           "CVSS": e.cvss, "p": e.probability, "w = −ln(p)": e.weight}
                          for e in graph.edges])
    st.dataframe(edges, hide_index=True, width="stretch",
                 column_config={"p": num, "w = −ln(p)": num})
    st.download_button("Download network CSV", csv_text, "network.csv", "text/csv")

with t7:
    V, E = len(graph), len(graph.edges)
    logV = math.log2(V)
    ds, bs = dres.stats, bfs(graph, source).stats
    k = dres.hops
    st.caption("Step-by-step cost of **our implementation**. *Bound here* = worst case for the loaded network; "
               f"*This run* = operations actually counted for {source} → {target}. "
               "Dijkstra stops early when the target is extracted, so a run can use fewer operations than the bound.")
    m1, m2, m3, m4 = st.columns([1, 1, 1.7, 1.2])
    m1.metric("Hosts V", V, border=True)
    m2.metric("Links E", E, border=True)
    m3.metric("Overall time", "O((V+E) log V)", border=True)
    m4.metric("Overall space", "O(V+E)", border=True)

    st.markdown("#### Dijkstra (most likely path)")
    st.table(pd.DataFrame([
        ["1. Build adjacency list", "AttackGraph.from_csv_text", "O(1) per link → O(V + E)", "O(V + E)",
         f"{V + E}", f"{V} hosts + {E} links"],
        ["2. Initialise dist, prev, heap", "dist = {v: ∞}", "O(V)", "O(V)", f"{V}", f"{V}"],
        ["3. Insert into heap", "heappush", "O(log V) each, ≤ E + 1 times → O(E log V)",
         "O(E) heap entries", f"{E + 1}", f"{ds['pushes']} (max heap {ds['max_heap']})"],
        ["4. Extract-min", "heappop", "O(log V) each, ≤ E + 1 times → O(E log V)", "O(1)",
         f"{E + 1}", f"{ds['pops']} ({ds['stale']} stale skipped)"],
        ["5. Scan and relax links", "for e in neighbors(u)", "each link once → O(E)", "O(1)",
         f"{E}", f"{ds['edges_scanned']} scanned, {ds['relaxations']} improved"],
        ["6. Mark host final", "done.add(u)", "O(1) each → O(V)", "O(V)", f"{V}", f"{ds['finalised']}"],
        ["7. Rebuild path", "reconstruct_path", "O(V)", "O(V)", f"{V}", f"{len(dres.path)} hosts"],
        ["Total", "", "O((V + E) log V)", "O(V + E)", f"≈ {(V + E) * logV:,.0f}", ""],
    ], columns=["Step", "Code", "Time", "Space", "Bound here", "This run"]), hide_index=True)
    st.caption("Heap operations cost O(log V): the heap holds at most E + 1 entries and E ≤ V², "
               "so log(E + 1) ≤ 2 log V + 1. Lazy deletion (skipping stale entries) replaces decrease-key.")

    st.markdown("#### BFS (fewest hops)")
    st.table(pd.DataFrame([
        ["1. Initialise parent, level, queue", "deque([source])", "O(1)", "O(1)", "1", "1"],
        ["2. Enqueue / dequeue hosts", "q.append, q.popleft", "each host at most once → O(V)",
         "O(V) queue", f"{V}", f"{bs['enqueued']}"],
        ["3. Scan links", "for e in neighbors(u)", "each link once → O(E)", "O(1)",
         f"{E}", f"{bs['edges_scanned']}"],
        ["4. Store parent and level", "parent[v] = u", "O(1) each → O(V)", "O(V)", f"{V}", f"{bs['enqueued']}"],
        ["5. Rebuild path", "reconstruct_path", "O(V)", "O(V)", f"{V}", f"{len(b_path)} hosts"],
        ["Total", "", "O(V + E)", "O(V)", f"{V + E}", ""],
    ], columns=["Step", "Code", "Time", "Space", "Bound here", "This run"]), hide_index=True)

    st.markdown("#### Other features")
    st.table(pd.DataFrame([
        ["Path probability", "Multiply p along the path (O(1) link lookup)", "O(V)", "O(1)"],
        ["Blast radius", "BFS + sort reached hosts by hops", "O(V + E + V log V)", "O(V)"],
        ["Patch impact", f"For each of the k = {k} links on the path: copy graph O(V + E) + Dijkstra",
         "O(k (V + E) log V)", "O(V + E)"],
        ["Dijkstra trace (display only)", "One row per extracted host", "O(V)", "O(V)"],
    ], columns=["Feature", "How", "Time", "Space"]), hide_index=True)

with t6:
    st.caption("Times Dijkstra (full run) and BFS on random networks with 4 links per host, "
               "to check the complexity analysis with real measurements. Each time is the best of 5 runs.")
    if st.button("Run benchmark", type="primary"):
        with st.spinner("Running benchmark…"):
            st.session_state.bench = run_benchmark()
    bench = st.session_state.get("bench")
    if bench is not None:
        long = bench.melt(id_vars="Hosts V", value_vars=["Dijkstra (ms)", "BFS (ms)"],
                          var_name="Algorithm", value_name="Time (ms)")
        chart = alt.Chart(long).mark_line(point=True).encode(
            x=alt.X("Hosts V:Q", title="Hosts V (links E = 4V)",
                    scale=alt.Scale(domain=[0, int(bench["Hosts V"].max())])),
            y=alt.Y("Time (ms):Q", title="Time (ms)"),
            color=alt.Color("Algorithm:N", scale=alt.Scale(domain=["Dijkstra (ms)", "BFS (ms)"],
                                                           range=[RED, BLUE])),
            tooltip=["Algorithm", "Hosts V", alt.Tooltip("Time (ms):Q", format=".2f")],
        )
        st.altair_chart(chart, width="stretch")
        ms, ns = st.column_config.NumberColumn(format="%.2f"), st.column_config.NumberColumn(format="%.1f")
        st.dataframe(bench, hide_index=True, width="stretch",
                     column_config={"Dijkstra (ms)": ms, "BFS (ms)": ms,
                                    "Dijkstra ÷ (V+E)·log₂V (ns)": ns, "BFS ÷ (V+E) (ns)": ns})
        st.info("**How to read this:** if the last two columns stay roughly constant while the network "
                "grows 20×, the times follow **O((V + E) log V)** for Dijkstra and **O(V + E)** for BFS. "
                "Small rises at large sizes come from CPU cache and memory effects, which Big-O does not "
                "model. Absolute times depend on the computer.")
