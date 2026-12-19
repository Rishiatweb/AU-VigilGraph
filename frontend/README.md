# VigilGraph dashboard

From this folder, run `npm ci` and `npm run dev` with Node 24. Use `npm test` and `npm run build` for the client tests and a production bundle.

## Two modes

- **Offline fixture (default):** reads the synthetic T1 snapshot in `public/t1.json`. The Graph, Inventory and Relationships tabs work, and evidence IDs are shown without artifacts. No backend is needed.
- **Stored scans:** with the backend running (`make up`) and scans seeded (`make demo`, or `make seed` for T1 and T2), choose **Use stored scans** or open `?scan_id=<id>`. A supplied `scan_id` always selects the API, including during errors and retries; it never falls back to the fixture. The header picker switches between stored scans.

Vite forwards `/api` to the backend on port 8000. Set `VITE_API_PROXY=http://127.0.0.1:8001` to use another backend. Production hosting needs the same-origin `/api` route.

## Tabs

| Tab | What it shows | API route |
| --- | --- | --- |
| Overview | Aggregate risk, open findings by severity, KEV count, shadow candidates (hosts the CMDB omits), APIs, third parties, PQC coverage, changes since the previous scan, top findings and synthetic threat review cues | `/overview`, `/threat-activity` |
| Graph | Cytoscape graph with type filters, neighbour focus (click a node; click again to expand a hop) and supply-chain path highlighting. Dashed lines are inferred relationships. | `/graph/subgraph`, `/graph/supply-chain` |
| Inventory | Six tabs (hosts, IP addresses, technologies, third parties, certificates, APIs). Hosts the CMDB omits are marked. | `/graph/subgraph`, `/overview` |
| Relationships | The original list-and-detail view of every node and its relationships | `/graph/subgraph` |
| Changes | The organisation's completed scans on a timeline and the factual drift between two of them, filtered by severity and category | `/scans/list`, `/drift/diff` |
| Findings | Scored review candidates with their original artifacts | `/findings` |

Selecting a node, relationship or inventory row opens the **evidence drawer**. It shows status and confidence, the rationale fields (how the element was found, attribution, applicability, matched CPE and so on), and each evidence ID's original artifact: source, collection time, type, SHA-256 checked against the ID, and payload (`/evidence/{id}?scan_id=`). Inferred elements are labelled as derived, not observed.

Threat review shows the age and origin count of synthetic notices beside the unchanged baseline score. A direct relationship can prompt analyst review; stale or unlinked leads do not increase severity. Selecting **Open linked evidence** opens the graph evidence drawer. See the [threat review contract](../docs/contracts/threat-review-priority.md).

In stored-scan mode, the **Control Room banner** polls `/control-room` every five seconds. It can halt all work with a reason, and resume. A halt that cannot be recorded, or a resume that is refused, is shown as returned by the server.

Regenerate the public fixture with `python -m scripts.export_t1_ui` from `backend/` after an intentional T1 update. Only the committed synthetic T1 is suitable for this public directory. The exporter omits payloads and evaluation labels.

The interface uses React, Zod and Cytoscape.js with Vite and TypeScript. Exact packages and licenses are tracked in the npm lockfile. Include applicable upstream notices when redistributing the built UI.
