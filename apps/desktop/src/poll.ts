/** Consecutive unreachable polls before the offline screen is shown. */
export const OFFLINE_AFTER_FAILURES = 3;

export type PollFailureKind = "unauthorized" | "unreachable" | "rpc";

function errorName(err: unknown): string {
  return err instanceof Error ? err.name : "";
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === "string") return err;
  return "";
}

/** Fetch/IPC drops and timeouts. RPC method errors mean the node answered. */
export function classifyPollError(err: unknown): PollFailureKind {
  const raw = errorMessage(err);
  const name = errorName(err);
  if (raw === "unauthorized") return "unauthorized";
  if (name === "AbortError" || name === "TimeoutError") return "unreachable";
  if (err instanceof SyntaxError) return "unreachable";
  if (err instanceof TypeError) return "unreachable";
  if (
    /failed to fetch|load failed|networkerror|network request failed|could not reach|timed out|timeout|econnrefused|connection refused|ipc/i.test(
      raw,
    )
  ) {
    return "unreachable";
  }
  return "rpc";
}

export function nextFailureCount(current: number, ok: boolean): number {
  return ok ? 0 : current + 1;
}

export function shouldShowOffline(
  failures: number,
  threshold = OFFLINE_AFTER_FAILURES,
): boolean {
  return failures >= threshold;
}
