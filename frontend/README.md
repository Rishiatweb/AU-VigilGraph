# T1 inventory

From this folder, run `npm ci` and `npm run dev` with Node 24. Use `npm test` and `npm run build` for the client tests and a production bundle. The default view reads the synthetic snapshot in `public/t1.json`.

After seeding T1, visit [the stored T1 scan](http://localhost:5173/?scan_id=4d4f97cb-8e94-52a9-aa89-c4bde417422d). Vite forwards API requests to the local backend on port 8000. Production hosting needs the same-origin `/api` route. A supplied `scan_id` always selects the API, including during errors and retries. Select a finding to inspect its original evidence. See the [response examples](../docs/contracts/review-api.md).

Search by canonical key or type, select the login host, and follow its outgoing identity relationship. Expand Evidence ID to compare the node and edge references. The confidence shown belongs to the synthetic source. The display makes no claims about a real organisation.

Regenerate the public fixture with `python -m scripts.export_t1_ui` from `backend/` after an intentional T1 update. Only the committed synthetic T1 is suitable for this public directory. The exporter omits payloads and evaluation labels.

The interface uses React and Zod with Vite and TypeScript. Exact packages and licenses are tracked in the npm lockfile. Include applicable upstream notices when redistributing the built UI.
