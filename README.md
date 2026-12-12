# 🛡️ Attack Path Analyzer

Finds the **most likely path an attacker can take** through a computer network to reach a critical asset, using **Dijkstra's algorithm**, and compares it with the **fewest-hops path** found by **Breadth-First Search (BFS)**.

> Semester project (Problem-Based Learning) for **Analysis of Algorithms**.

---

## Problem

Attackers rarely hit a critical server directly. They compromise a weak machine first and move from host to host until they reach the target. Security teams need to know:

1. Which path is the attacker **most likely** to succeed on?
2. Which hosts fall if one machine is compromised (**blast radius**)?
3. Which single fix reduces the risk the most?

## Approach

The network is modelled as a **directed weighted graph**:

| Graph element | Meaning |
|---|---|
| Node | A host (server, workstation, laptop, database, …) |
| Edge A → B | An attacker on A can compromise B |
| CVSS score (0–10] | Severity of the vulnerability on that link |

Each edge is converted to a success probability and a weight:

```
p = CVSS / 10          (exploit success probability)
w = −ln(p)             (edge weight, always ≥ 0)
```

Because `−ln(p1 · p2 · … · pk) = w1 + w2 + … + wk`, the **shortest path by weight is the most probable attack path**. All weights are non-negative, so Dijkstra's algorithm is valid.

## Algorithms

| Algorithm | Purpose | Time | Space |
|---|---|---|---|
| Dijkstra (binary min-heap) | Most likely attack path | O((V + E) log V) | O(V + E) |
| BFS | Fewest-hops path, blast radius | O(V + E) | O(V) |
| Patch simulation | Re-run Dijkstra without each link on the best path | O(k (V + E) log V) | O(V + E) |

V = hosts, E = links, k = links on the best path.

## Features

- Load the built-in sample network or **upload your own CSV**
- Interactive network graph with the Dijkstra path (red) and BFS path (blue)
- Success probability and hop count for both algorithms
- Step-by-step **Dijkstra trace** (dry run)
- **Blast radius** of any compromised host
- **Patch impact**: effect of fixing each link on the attack path
- Input validation with clear error messages

## Project structure

```
attack-path-analyzer/
├── core/
│   ├── graph.py            # Network model, CSV loading, validation
│   └── algorithms.py       # Dijkstra, BFS, blast radius, patch simulation
├── data/
│   ├── sample_network.csv  # 15 hosts, 27 links
│   └── complex_network.csv # 41 hosts, 106 links
├── tests/
│   └── test_algorithms.py  # 54 automated tests
├── app.py                  # Streamlit user interface
├── demo.py                 # Terminal demo
└── requirements.txt
```

## Installation

Requires **Python 3.10 or newer** and **Git**.

```bash
git clone https://github.com/MSafwanAwan/attack-path-analyzer.git
cd attack-path-analyzer
python -m venv .venv
```

Activate the virtual environment:

| OS | Command |
|---|---|
| Windows (PowerShell) | `.venv\Scripts\activate` |
| macOS / Linux | `source .venv/bin/activate` |

Install the dependencies:

```bash
pip install -r requirements.txt
```

## Usage

**Web interface**

```bash
streamlit run app.py
```

Opens at `http://localhost:8501`. Pick the attacker's start host and the target host in the sidebar, then click **Run analysis**.

**Terminal demo**

```bash
python demo.py
```

**Tests**

```bash
python -m pytest -v
```

Expected: `54 passed`.

## CSV input format

| Column | Required | Description |
|---|---|---|
| `source` | Yes | Host the attacker moves from |
| `target` | Yes | Host the attacker moves to |
| `cvss` | Yes | Number in (0, 10] |
| `attack` | No | Name of the attack technique |

Example:

```csv
source,target,attack,cvss
Internet,Web_Server,SQL injection / remote code execution,9.8
Web_Server,App_Server,Internal API abuse,7.2
```

## Sample result (Internet → Payroll_DB)

| Algorithm | Path | Hops | Success probability |
|---|---|---|---|
| **Dijkstra** | Internet → Web_Server → App_Server → Domain_Controller → Payroll_DB | 4 | **51.86%** |
| BFS | Internet → Mail_Server → CEO_Laptop → Payroll_DB | 3 | 39.20% |

The fewest-hops path is **not** the most dangerous one, which is why a weighted algorithm is needed.

## Assumptions

- Exploit success probability is approximated as CVSS / 10.
- Exploits on different links succeed independently of each other.
- The network map (hosts, links, CVSS scores) is known.

## Team

| Member | Role |
|---|---|
| Member 1 Muhammad Safwan | Dijkstra, probability model, repository |
| Member 2 Muneeba Siddique | BFS, blast radius, testing |
| Member 3 Aatik Abid| User interface, complexity analysis |

**Course:** Analysis of Algorithms · **Instructor GitHub:** saimayasmeen4

## License

MIT. See [LICENSE](LICENSE).