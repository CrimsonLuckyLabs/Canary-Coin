export const RPC = "http://127.0.0.1:18621";

const SECRET_KEY = "canary.rpc";
const RPC_TIMEOUT_MS = 15_000;

export function hasRpcSecret(): boolean {
  return sessionStorage.getItem(SECRET_KEY) !== null;
}

/** `user:password` for this tab. The desktop shell fills this from rpc.cookie. Never render or log it. */
export function setRpcSecret(user: string, password: string) {
  sessionStorage.setItem(SECRET_KEY, `${user}:${password}`);
}

export function clearRpcSecret() {
  sessionStorage.removeItem(SECRET_KEY);
}

export async function rpc<T>(method: string, params: unknown[] = []): Promise<T> {
  const secret = sessionStorage.getItem(SECRET_KEY);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (secret) {
    headers.authorization = `Basic ${btoa(secret)}`;
  }
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), RPC_TIMEOUT_MS);
  try {
    const response = await fetch(RPC, {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: controller.signal,
    });
    const body = (await response.json()) as { result?: T; error?: { message: string } };
    if (body.error) {
      throw new Error(body.error.message);
    }
    return body.result as T;
  } catch (err) {
    if (controller.signal.aborted) {
      throw new Error("The local node timed out.");
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}
