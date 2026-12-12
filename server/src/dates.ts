/**
 * Certificate expiry dates arrive in two shapes: ISO from our own issuance and
 * RFC 1123 ("Jan 22 00:22:59 2027 GMT") from the ACME chain. SQLite compares
 * TEXT lexicographically, and "Jan…" sorts above every ISO date — which is how
 * `expires_at < cutoff` silently matched nothing and stopped renewals. Parse
 * numerically, and store ISO so the column is comparable again.
 */
export function expiryStamp(value: string | null): number {
  if (!value) return Number.NaN;
  const stamp = Date.parse(value);
  return Number.isFinite(stamp) ? stamp : Number.NaN;
}

export function toIsoExpiry(value: string | null): string | null {
  const stamp = expiryStamp(value);
  return Number.isFinite(stamp) ? new Date(stamp).toISOString() : value;
}

/** True when `days` from `now` reaches `expiresAt`. */
export function expiresWithin(expiresAt: string | null, days: number, now = Date.now()): boolean {
  const stamp = expiryStamp(expiresAt);
  return Number.isFinite(stamp) && stamp <= now + days * 24 * 60 * 60 * 1000;
}
