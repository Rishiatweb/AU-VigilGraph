import type { InventoryRow } from "./client"

export const groups = {
  "Assets": ["Subdomain", "RootDomain"],
  "APIs": ["APIEndpoint"],
  "Infrastructure": ["IPAddress", "TLSCertificate", "ASN", "CloudAsset", "Technology"],
  "Vulnerabilities": ["Vulnerability"],
  "Third parties": ["ThirdPartyVendor"],
  "Shadow assets": ["Subdomain", "RootDomain"],
} as const

export type Group = keyof typeof groups

export function inventoryRows(rows: InventoryRow[], tab: Group, search = "", environment = "") {
  const labels: readonly string[] = groups[tab]
  const query = search.trim().toLowerCase()
  return rows.filter(row => labels.includes(row.label) && (tab !== "Shadow assets" || row.missing_cmdb)
    && (!environment || row.environment === environment)
    && [row.key, row.label, row.display, row.detail].some(value => value.toLowerCase().includes(query)))
    .sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1)
      || Number(b.missing_cmdb) - Number(a.missing_cmdb) || a.key.localeCompare(b.key, "en"))
}
