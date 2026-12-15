# T1 inventory

From this folder, run `npm ci` and `npm run dev` with Node 24. Use `npm run build` for type checking and a production bundle. The default view reads the synthetic snapshot in `public/t1.json`. The optional API client branch is awaiting #19 and is never selected automatically.

Search by canonical key or type, select the login host, and follow its outgoing identity relationship. Expand Evidence ID to compare the node and edge references. The confidence shown belongs to the synthetic source. The display makes no claims about a real organisation.

Regenerate the public fixture with `python -m scripts.export_t1_ui` from `backend/` after an intentional T1 update. Only the committed synthetic T1 is suitable for this public directory. The exporter omits payloads and evaluation labels.

The interface uses React and Zod with Vite and TypeScript. Exact packages and licenses are tracked in the npm lockfile. Include applicable upstream notices when redistributing the built UI.
