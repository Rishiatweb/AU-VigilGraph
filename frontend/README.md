# Exposure dashboard

From this folder, run `npm ci` and `npm run dev` with Node 24. Use `npm test` and `npm run build` for the client tests and a production bundle. The default view reads the committed synthetic T1 files `public/overview-t1.json` and `public/t1.json`. No backend or provider key is needed for this offline view.

The overview shows aggregate risk, host count, CMDB gaps, measured TLS readiness, top findings, snapshot changes and synthetic threat leads. Browse the six inventory tabs, search by name or key, filter by environment, and open a row to inspect its finding or graph relationships. A CMDB gap is a candidate for ownership review. An unmeasured TLS readiness value remains unknown. Threat review priority stays separate from the existing finding score. See the [threat review contract](../docs/contracts/threat-review-priority.md).

For stored data, start the backend and select a completed scan in the Data source menu. The app requests the selected scan from the API and shows an error if it is missing. It does not substitute offline data. Compare two stored scans to see the observed changes and their time interval. Vite forwards API requests to the local backend on port 8000. Production hosting needs a same-origin `/api` route. Select a finding to inspect its original hash-verified evidence. See the [response examples](../docs/contracts/review-api.md).

Regenerate the overview fixture with `python -m scripts.export_overview` and the graph fixture with `python -m scripts.export_t1_ui` from `backend/` after an intentional T1 update. Only committed synthetic data is suitable for this public directory. The overview exporter omits raw payloads and evaluation labels.

The interface uses React and Zod with Vite and TypeScript. Exact packages and licenses are tracked in the npm lockfile. Include applicable upstream notices when redistributing the built UI.
