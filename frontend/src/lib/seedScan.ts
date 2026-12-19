const ACTIVE_SEED_SCAN_STATUSES = new Set(["queued", "running", "halted"])

export function shouldShowControlRoom(scanId: string | null, seedScanStatus: string | null): boolean {
  return scanId !== null || (seedScanStatus !== null && ACTIVE_SEED_SCAN_STATUSES.has(seedScanStatus))
}
