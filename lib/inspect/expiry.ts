/** Limits for certificates that live for months; shorter lifetimes scale them down. */
export const EXPIRY_WARNING_DAYS = 30;
export const EXPIRY_CRITICAL_DAYS = 14;
const WARNING_SHARE = 0.3;
const CRITICAL_SHARE = 0.15;
const DAY_MS = 86_400_000;

type Validity = { validFrom?: unknown; validTo?: unknown; daysRemaining?: unknown; validityDatesValid?: unknown };

/** The certificate's full lifetime in days, or null when its dates are unusable. */
export function certificateLifetimeDays({ validFrom, validTo }: Validity) {
  const from = Date.parse(String(validFrom));
  const to = Date.parse(String(validTo));
  return to > from ? (to - from) / DAY_MS : null;
}

/**
 * The highest number of whole days remaining that still counts as critical or
 * as a warning. ACME clients renew once a third of the lifetime is left, so a
 * healthy 45-day or 6-day certificate never comes near a fixed 30-day limit.
 * At 30% of the lifetime that renewal is overdue, whatever the lifetime is.
 */
export function expiryLimits(lifetimeDays: number | null) {
  const limit = (share: number, cap: number) => lifetimeDays === null ? cap : Math.min(cap, Math.round(lifetimeDays * share) - 1);
  return { warning: limit(WARNING_SHARE, EXPIRY_WARNING_DAYS), critical: limit(CRITICAL_SHARE, EXPIRY_CRITICAL_DAYS) };
}

export type ExpiryStatus = "expired" | "critical" | "warning" | "ok";

/** Null when the evidence cannot support a statement about expiry. */
export function certificateExpiry(tls: Validity): ExpiryStatus | null {
  const { daysRemaining, validityDatesValid } = tls;
  if (validityDatesValid === false || typeof daysRemaining !== "number" || !Number.isFinite(daysRemaining)) return null;
  const limits = expiryLimits(certificateLifetimeDays(tls));
  return daysRemaining < 0 ? "expired" : daysRemaining <= limits.critical ? "critical" : daysRemaining <= limits.warning ? "warning" : "ok";
}
