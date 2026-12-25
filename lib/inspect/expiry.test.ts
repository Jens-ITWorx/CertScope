import { describe, expect, it } from "vitest";
import { certificateExpiry, certificateLifetimeDays, expiryLimits } from "./expiry";

const HOUR = 3_600_000;
/** Evidence for a certificate with the given lifetime and time left, dated as CAs do (one second short). */
function tls(lifetimeHours: number, hoursLeft: number) {
  const now = Date.parse("2026-12-24T12:00:00Z");
  const to = now + hoursLeft * HOUR;
  return { validFrom: new Date(to - lifetimeHours * HOUR + 1_000).toUTCString(), validTo: new Date(to).toUTCString(), daysRemaining: Math.floor(hoursLeft / 24) };
}
const days = (lifetime: number, left: number) => certificateExpiry(tls(lifetime * 24, left * 24));

describe("certificate expiry limits", () => {
  it("keeps the fixed limits for long and for unknown lifetimes", () => {
    expect(expiryLimits(null)).toEqual({ warning: 30, critical: 14 });
    expect(expiryLimits(398)).toEqual({ warning: 30, critical: 14 });
    expect(certificateExpiry({ daysRemaining: 14 })).toBe("critical");
    expect(certificateExpiry({ daysRemaining: 15 })).toBe("warning");
    expect(certificateExpiry({ daysRemaining: 30 })).toBe("warning");
    expect(certificateExpiry({ daysRemaining: 31 })).toBe("ok");
  });

  it.each([90, 64, 47, 45, 160 / 24])("never flags a %d-day certificate before its regular renewal at a third of the lifetime", (lifetime) => {
    for (let share = 1; share >= 1 / 3; share -= 0.01) expect(days(lifetime, lifetime * share)).toBe("ok");
    expect(days(lifetime, lifetime * 0.25)).toBe("warning");
    expect(days(lifetime, lifetime * 0.1)).toBe("critical");
    expect(days(lifetime, -0.1)).toBe("expired");
  });

  it("matches the table in docs/SCORING.md", () => {
    const second = 1 / 86_400;
    expect([90, 47, 45, 160 / 24].map((lifetime) => Object.values(expiryLimits(lifetime - second)))).toEqual([[26, 12], [13, 6], [12, 6], [1, 0]]);
  });

  it("makes no statement about unusable dates", () => {
    expect(certificateExpiry({ validityDatesValid: false, daysRemaining: 3 })).toBeNull();
    expect(certificateExpiry({ daysRemaining: null })).toBeNull();
    expect(certificateLifetimeDays({ validFrom: "2026-02-01", validTo: "2026-01-01" })).toBeNull();
    expect(certificateLifetimeDays({})).toBeNull();
  });
});
