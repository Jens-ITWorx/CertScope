export const DEADLINE_EXPIRED_CODE = "ETIMEOUT";

export function createDeadline(budgetMs: number, now = Date.now()) {
  return now + Math.max(0, budgetMs);
}

export function remainingMs(deadline: number, now = Date.now()) {
  return Math.max(0, deadline - now);
}

export function timeoutError(message: string) {
  const error = new Error(message) as Error & { code: string };
  error.code = DEADLINE_EXPIRED_CODE;
  return error;
}

export const ABORTED_CODE = "EABORTED";

/** Raised when the requesting client went away; never a finding or a 500. */
export class InspectionAbortedError extends Error {
  readonly code = ABORTED_CODE;
  constructor() {
    super("Inspection was cancelled because the client disconnected.");
    this.name = "InspectionAbortedError";
  }
}

export function throwIfAborted(signal?: AbortSignal) {
  if (signal?.aborted) throw new InspectionAbortedError();
}

/**
 * Runs `onAbort` once if the signal fires and returns a disposer. Collectors use
 * it to destroy sockets and cancel resolvers as soon as the client disconnects.
 */
export function onAbort(signal: AbortSignal | undefined, callback: () => void) {
  if (!signal) return () => undefined;
  if (signal.aborted) {
    callback();
    return () => undefined;
  }
  signal.addEventListener("abort", callback, { once: true });
  return () => signal.removeEventListener("abort", callback);
}

export async function withDeadline<T>(
  operation: Promise<T>,
  deadline: number,
  onTimeout: () => void,
  message: string,
  signal?: AbortSignal,
): Promise<T> {
  const remaining = remainingMs(deadline);
  if (!remaining) {
    onTimeout();
    throw timeoutError(message);
  }
  throwIfAborted(signal);

  let timer: ReturnType<typeof setTimeout> | undefined;
  let disposeAbort = () => undefined as void;
  const timeout = new Promise<T>((_, reject) => {
    timer = setTimeout(() => {
      onTimeout();
      reject(timeoutError(message));
    }, remaining);
    disposeAbort = onAbort(signal, () => {
      onTimeout();
      reject(new InspectionAbortedError());
    });
  });

  try {
    return await Promise.race([operation, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
    disposeAbort();
  }
}
