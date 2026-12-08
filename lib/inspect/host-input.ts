/**
 * Browser-safe convenience for the hostname field: people paste full URLs or
 * `host:port`. Only the hostname is extracted here; the server still applies
 * the authoritative hostname policy and rejects IPs, ports and anything else.
 */
export function hostFromUserInput(raw: string) {
  const trimmed = raw.trim();
  if (!trimmed || !/[/:?#@]/.test(trimmed)) return trimmed;
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : "http://" + trimmed);
    return url.hostname || trimmed;
  } catch {
    return trimmed;
  }
}
