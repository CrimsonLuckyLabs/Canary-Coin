import { useEffect, useId, useRef, useState } from "react";
import QRCode from "qrcode";
import { clearRpcSecret, hasRpcSecret, rpc, setRpcSecret } from "./rpc";

type Info = { network: string; blocks: number; canary: string; relay_fee: string; genesis: string };
type Balance = { feathers: number; amount: string };
type Canary = {
  status: string;
  max_solved_dimension: number;
  active_scheme: string;
  migration_deadline: number | null;
  next_scheme: string | null;
  honeypot_tripped?: boolean;
};
type Row = {
  txid: string;
  height: number | null;
  time: number;
  feathers: number;
  amount: string;
  fee_feathers: number | null;
  fee: string | null;
  category: string;
  to_self?: boolean;
  confirmations: number;
  mempool: boolean;
};
type WalletStatus = { has_wallet: boolean; unlocked: boolean; autolock_seconds: number };
type Preview = {
  amount: string;
  amount_feathers: number;
  fee: string;
  fee_feathers: number;
  change: string;
  change_feathers: number;
  bytes: number;
};
type MineInfo = {
  mining: boolean;
  height: number;
  threads: number;
  eco: boolean;
  attempts: number;
  tickets: number;
  blocks_found: number;
  tickets_per_second: number;
  last_interval_seconds: number | null;
  last_interval_ms: number | null;
};
type NetInfo = {
  network: string;
  peers: number;
  banned: number;
  height: number;
  sync: string;
  listen: string;
  seeds?: string[];
  remembered?: string[];
};
type BookEntry = { label: string; address: string };
type Screen =
  | "boot"
  | "offline"
  | "rpc"
  | "explain"
  | "setup"
  | "seed"
  | "verify"
  | "locked"
  | "home"
  | "receive"
  | "send"
  | "review"
  | "activity"
  | "detail"
  | "mining"
  | "network"
  | "security"
  | "settings"
  | "book"
  | "backup";

const BOOK_KEY = "canary.book.v1";
const THEME_KEY = "canary.theme";
const UNITS_KEY = "canary.units";

function loadBook(): BookEntry[] {
  try {
    const raw = localStorage.getItem(BOOK_KEY);
    return raw ? (JSON.parse(raw) as BookEntry[]) : [];
  } catch {
    return [];
  }
}

function messageOf(err: unknown, fallback: string): string {
  const raw = err instanceof Error ? err.message : typeof err === "string" ? err : fallback;
  if (!raw || raw.includes("__cookie__:")) return fallback;
  return raw;
}

type ShellInvoke = (cmd: string) => Promise<unknown>;

function shellInvoke(): ShellInvoke | null {
  const internals = (window as Window & { __TAURI_INTERNALS__?: { invoke?: ShellInvoke } }).__TAURI_INTERNALS__;
  return internals?.invoke ?? null;
}

/** Ask the desktop shell for the local node cookie. The value is never shown. */
async function readShellCookie(): Promise<string> {
  const invoke = shellInvoke();
  if (!invoke) {
    throw new Error("The desktop shell is not available, so Canary could not read the node cookie.");
  }
  let last = "The local node cookie is not ready.";
  for (let attempt = 0; attempt < 8; attempt++) {
    try {
      const secret = await invoke("read_rpc_cookie");
      if (typeof secret !== "string" || secret.length === 0) {
        throw new Error("The local node cookie was empty.");
      }
      return secret;
    } catch (err) {
      last = messageOf(err, last);
      if (!/not ready|not available|data directory/i.test(last)) break;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }
  throw new Error(last);
}

function gaugeCopy(
  status: string,
  solved: number,
  scheme: string,
  deadline: number | null,
  honeypot: boolean,
): string {
  const window = deadline === null ? "" : ` through height ${deadline}`;
  if (honeypot && status === "red") {
    return `The published ${scheme} honeypot was spent. New spends signed by ${scheme} are refused. Coins on that key move with the SPHINCS+ backup during the window${window}. After the window the key is retired.`;
  }
  if (status === "red") {
    return `Solved lattice dimension ${solved} has reached the published SVP-record band for ${scheme}. A migration window is open${window}. After that height the current key stops, and the backup key can spend. Move the coins before the window ends.`;
  }
  if (status === "amber") {
    return `Solved lattice dimension ${solved} is in the warning band under the published record, compared with ${scheme}. You can move to the next key. Spending on the current key still works. The bounty output is a published ${scheme} honeypot: a valid spend of it turns the scheme red.`;
  }
  return `Solved lattice dimension ${solved} is still small next to ${scheme}. The gauge is green. Spending stays on the current key. The backup key cannot spend while the gauge is green. The bounty output is a published ${scheme} honeypot. A valid spend of it turns this scheme red from the next block.`;
}

function ladder(status: string): "green" | "amber" | "red" {
  if (status === "red") return "red";
  if (status === "amber") return "amber";
  return "green";
}

export default function App() {
  const [screen, setScreen] = useState<Screen>("boot");
  const screenRef = useRef<Screen>("boot");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState("");
  const [password, setPassword] = useState("");
  const [bip39, setBip39] = useState("");
  const [phrase, setPhrase] = useState("");
  const [restore, setRestore] = useState(false);
  const [checks, setChecks] = useState<number[]>([0, 1, 2]);
  const [typed, setTyped] = useState(["", "", ""]);
  const [info, setInfo] = useState<Info | null>(null);
  const [balance, setBalance] = useState<Balance | null>(null);
  const [address, setAddress] = useState("");
  const [qr, setQr] = useState("");
  const [copied, setCopied] = useState(false);
  const [canary, setCanary] = useState<Canary | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const [selected, setSelected] = useState<Row | null>(null);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [mine, setMine] = useState<MineInfo | null>(null);
  const mineGen = useRef(0);
  const mineCfg = useRef({ threads: 1, eco: false });
  const [net, setNet] = useState<NetInfo | null>(null);
  const [book, setBook] = useState<BookEntry[]>(loadBook);
  const [label, setLabel] = useState("");
  const [migrateStep, setMigrateStep] = useState(0);
  const [backupWords, setBackupWords] = useState("");
  const [backupPass, setBackupPass] = useState("");
  const [backupOk, setBackupOk] = useState<boolean | null>(null);
  const [theme, setTheme] = useState(localStorage.getItem(THEME_KEY) || "light");
  const [units, setUnits] = useState(localStorage.getItem(UNITS_KEY) === "feathers" ? "feathers" : "canary");
  const [autolock, setAutolock] = useState(600);
  const [rpcUser, setRpcUser] = useState("canary");
  const [rpcPass, setRpcPass] = useState("");
  const [peer, setPeer] = useState("");
  const addressRef = useRef("");
  const refreshing = useRef(false);

  function go(next: Screen) {
    screenRef.current = next;
    setScreen(next);
    setError("");
    setNotice("");
  }

  function show(amountText: string, feathers: number) {
    return units === "feathers" ? `${feathers.toLocaleString()} feathers` : amountText;
  }

  async function refresh() {
    if (!hasRpcSecret()) {
      screenRef.current = "rpc";
      setScreen("rpc");
      setError("Canary could not sign in to the local node.");
      return;
    }
    const chain = await rpc<Info>("getblockchaininfo");
    setInfo(chain);
    const status = await rpc<WalletStatus>("walletstatus");
    setAutolock(status.autolock_seconds);
    if (!status.has_wallet) {
      if (screenRef.current === "seed" || screenRef.current === "verify" || screenRef.current === "setup") return;
      go("explain");
      return;
    }
    if (!status.unlocked) {
      if (
        screenRef.current === "boot" ||
        screenRef.current === "home" ||
        screenRef.current === "locked" ||
        screenRef.current === "offline" ||
        screenRef.current === "rpc"
      ) {
        go("locked");
      }
      return;
    }
    const bal = await rpc<Balance>("getbalance");
    setBalance(bal);
    const tx = await rpc<Row[]>("listtransactions");
    setRows(tx);
    const gauge = await rpc<Canary>("getcanarystatus");
    setCanary(gauge);
    if (screenRef.current === "mining") {
      const gen = mineGen.current;
      const info = await rpc<MineInfo>("getmininginfo");
      if (gen === mineGen.current) {
        mineCfg.current = { threads: info.threads || 1, eco: info.eco };
        setMine(info);
      }
    }
    if (screenRef.current === "network") {
      setNet(await rpc<NetInfo>("getnetworkinfo"));
    }
    if (!addressRef.current) {
      const existing = await rpc<string>("getreceivingaddress").catch(() => "");
      if (existing) {
        addressRef.current = existing;
        setAddress(existing);
      }
    }
    if (
      screenRef.current === "boot" ||
      screenRef.current === "locked" ||
      screenRef.current === "explain" ||
      screenRef.current === "offline" ||
      screenRef.current === "rpc"
    ) {
      go("home");
    }
  }

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem(UNITS_KEY, units);
  }, [units]);

  useEffect(() => {
    let stop = false;
    const tick = async () => {
      if (refreshing.current) return;
      refreshing.current = true;
      try {
        if (!hasRpcSecret()) {
          if (screenRef.current === "rpc") return;
          const secret = await readShellCookie();
          if (stop) return;
          setRpcSecret("__cookie__", secret);
        }
        await refresh();
      } catch (err) {
        const message = messageOf(err, "");
        if (message === "unauthorized") {
          clearRpcSecret();
          if (!stop) {
            screenRef.current = "rpc";
            setScreen("rpc");
            setNotice("");
            setError("The node refused that sign-in. Try the cookie again, or use a password only if this node was started with one.");
          }
        } else if (!stop && screenRef.current !== "seed" && screenRef.current !== "verify" && screenRef.current !== "rpc") {
          go("offline");
        }
      } finally {
        refreshing.current = false;
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 2000);
    return () => {
      stop = true;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (screen !== "home" && screen !== "send" && screen !== "activity" && screen !== "mining" && screen !== "network") return;
    let timer = 0;
    let lastTouch = 0;
    const arm = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        void rpc("lock").then(() => {
          setPassword("");
          setBip39("");
          setMigrateStep(0);
          go("locked");
        });
      }, autolock * 1000);
      const now = Date.now();
      if (now - lastTouch > 30_000) {
        lastTouch = now;
        void rpc("walletactivity").catch(() => undefined);
      }
    };
    arm();
    window.addEventListener("pointerdown", arm);
    window.addEventListener("keydown", arm);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("pointerdown", arm);
      window.removeEventListener("keydown", arm);
    };
  }, [screen, autolock]);

  useEffect(() => {
    if (!address) return;
    const paper = theme === "dark" ? "#f6f4ea" : "#fbfbf8";
    void QRCode.toDataURL(address, { margin: 1, width: 240, color: { dark: "#111111", light: paper } }).then(setQr);
  }, [address, theme]);

  useEffect(() => {
    if (screen !== "send") return;
    const handle = window.setTimeout(() => {
      const value = amount.trim();
      if (!value) {
        setPreview(null);
        return;
      }
      void rpc<Preview>("previewsend", [value === "max" ? "max" : value])
        .then(setPreview)
        .catch(() => setPreview(null));
    }, 300);
    return () => window.clearTimeout(handle);
  }, [amount, screen]);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      const back = backTarget(screenRef.current);
      if (back) go(back);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  async function deriveAddress() {
    setStage("Deriving Falcon-512 and the SLH-DSA backup key…");
    const next = await rpc<string>("getreceivingaddress");
    addressRef.current = next;
    setAddress(next);
    setStage("");
  }

  async function onCreate() {
    setBusy(true);
    setError("");
    try {
      if (restore) {
        const words = phrase.trim().split(/\s+/).filter(Boolean);
        if (words.length !== 24) throw new Error("Enter all 24 words.");
        setStage("Encrypting the seed with Argon2id…");
        await rpc("restore", [phrase.trim(), password, bip39]);
        await deriveAddress();
        setPhrase("");
        setBip39("");
        go("home");
        await refresh();
      } else {
        setStage("Drawing 256 bits from the operating system…");
        const drafted = await rpc<{ mnemonic: string }>("draftwallet");
        setStage("Encrypting the seed with Argon2id…");
        await rpc("sealwallet", [password, bip39]);
        const words = drafted.mnemonic.trim().split(/\s+/);
        const picked = [2, 11, 20].map((n) => Math.min(n, words.length - 1));
        setChecks(picked);
        setTyped(["", "", ""]);
        setPhrase(drafted.mnemonic);
        setBip39("");
        go("seed");
        await deriveAddress();
        setStage("");
      }
    } catch (err) {
      if (!restore && screenRef.current !== "seed") {
        await rpc("canceldraft").catch(() => undefined);
        setPhrase("");
        go("setup");
      }
      setStage("");
      setError(err instanceof Error ? err.message : "could not open the wallet");
    } finally {
      setBusy(false);
    }
  }

  function onVerify(event: React.FormEvent) {
    event.preventDefault();
    const words = phrase.trim().split(/\s+/);
    const ok = checks.every((index, i) => typed[i].trim() === words[index]);
    if (!ok) {
      setError("Those words do not match. Check the list and try again.");
      return;
    }
    setPhrase("");
    setTyped(["", "", ""]);
    go("home");
    void refresh();
  }

  async function onUnlock() {
    setBusy(true);
    setError("");
    setStage("Unlocking…");
    try {
      await rpc("unlock", [password, bip39]);
      setPassword("");
      setBip39("");
      setStage("");
      go("home");
      await refresh();
    } catch (err) {
      setStage("");
      setError(err instanceof Error ? err.message : "unlock failed");
    } finally {
      setBusy(false);
    }
  }

  async function onLock() {
    await rpc("lock");
    setPassword("");
    setBip39("");
    setPhrase("");
    setMigrateStep(0);
    go("locked");
  }

  async function onSend() {
    if (!preview) return;
    setBusy(true);
    setError("");
    try {
      const txid = await rpc<string>("sendtoaddress", [to.trim(), amount.trim()]);
      setNotice(`Sent. ${txid.slice(0, 18)}…`);
      setAmount("");
      setPreview(null);
      go("activity");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "send failed");
    } finally {
      setBusy(false);
    }
  }

  async function onMine(next: boolean) {
    setError("");
    try {
      if (!addressRef.current) await deriveAddress();
      await rpc("setmining", [next]);
      const gen = mineGen.current;
      const info = await rpc<MineInfo>("getmininginfo");
      if (gen !== mineGen.current) return;
      mineCfg.current = { threads: info.threads || 1, eco: info.eco };
      setMine(info);
    } catch (err) {
      setError(err instanceof Error ? err.message : "mining");
    }
  }

  async function loadMine() {
    const gen = mineGen.current;
    const info = await rpc<MineInfo>("getmininginfo");
    if (gen !== mineGen.current) return;
    mineCfg.current = { threads: info.threads || 1, eco: info.eco };
    setMine(info);
  }

  async function applyMiner(threads: number, eco: boolean) {
    mineCfg.current = { threads, eco };
    const gen = ++mineGen.current;
    setMine((prev) => (prev ? { ...prev, threads, eco } : prev));
    try {
      await rpc("setminerconfig", [threads, eco]);
      const info = await rpc<MineInfo>("getmininginfo");
      if (gen !== mineGen.current) return;
      mineCfg.current = { threads: info.threads || 1, eco: info.eco };
      setMine(info);
    } catch (err) {
      if (gen !== mineGen.current) return;
      setError(err instanceof Error ? err.message : "miner config");
    }
  }

  async function loadNet() {
    setNet(await rpc<NetInfo>("getnetworkinfo"));
  }

  async function onMigrate() {
    setBusy(true);
    setError("");
    try {
      const moved = await rpc<{ txid: string; address: string }>("migrate");
      addressRef.current = moved.address;
      setAddress(moved.address);
      setNotice(`Migration broadcast. ${moved.txid.slice(0, 18)}…`);
      setMigrateStep(0);
      go("activity");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "migration failed");
    } finally {
      setBusy(false);
    }
  }

  async function copyAddress() {
    await navigator.clipboard.writeText(address);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  }

  async function retryCookie() {
    setError("");
    setStage("Reading the local node cookie…");
    clearRpcSecret();
    try {
      const secret = await readShellCookie();
      setRpcSecret("__cookie__", secret);
      setStage("");
      go("boot");
      await refresh();
    } catch (err) {
      setStage("");
      const message = messageOf(err, "Could not read the local node cookie.");
      if (message === "unauthorized") clearRpcSecret();
      screenRef.current = "rpc";
      setScreen("rpc");
      setError(message === "unauthorized" ? "The node refused the local cookie." : message);
    }
  }

  function saveBook(next: BookEntry[]) {
    setBook(next);
    localStorage.setItem(BOOK_KEY, JSON.stringify(next));
  }

  const words = phrase.trim().split(/\s+/).filter(Boolean);
  const status = canary?.status ?? info?.canary ?? "green";
  const back = backTarget(screen);
  const threadCount = mine?.threads ?? 1;
  const threadChoices = [1, 2, 3, 4, 6, 8, 12, 16];
  if (!threadChoices.includes(threadCount)) threadChoices.unshift(threadCount);

  return (
    <main className="app" data-screen={screen}>
      <header className="topbar">
        {back ? (
          <button className="icon-btn" type="button" aria-label="Back" onClick={() => go(back)}>
            ←
          </button>
        ) : (
          <div className="mark" title="Canary">
            <Bird />
          </div>
        )}
        <div className="topbar-copy">
          <p className="brand">Canary</p>
          <h1>{titleFor(screen)}</h1>
        </div>
        {screen === "home" && (
          <button className="lock" type="button" onClick={() => void onLock()}>
            Lock
          </button>
        )}
      </header>

      {screen === "boot" && (
        <section className="card stack">
          <p>Connecting to the local node…</p>
        </section>
      )}

      {screen === "offline" && (
        <section className="card stack">
          <p>The wallet talks only to a Canary node on this computer.</p>
          <p className="muted">This app starts a mainnet node on 127.0.0.1:18621. Mining stays off until you turn it on.</p>
        </section>
      )}

      {screen === "rpc" && (
        <section className="card stack">
          <p>Canary signs in to the node on this computer with its cookie. That did not work, so the usual screen is waiting.</p>
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <button className="btn btn-primary" type="button" onClick={() => void retryCookie()}>
            {stage || "Try the cookie again"}
          </button>
          <details className="disclosure">
            <summary>Use a node password instead</summary>
            <form
              className="stack"
              onSubmit={(event) => {
                event.preventDefault();
                setRpcSecret(rpcUser.trim(), rpcPass);
                setError("");
                go("boot");
                void refresh().catch((err: unknown) => {
                  const message = messageOf(err, "Could not reach the node.");
                  if (message === "unauthorized") clearRpcSecret();
                  screenRef.current = "rpc";
                  setScreen("rpc");
                  setError(message === "unauthorized" ? "That password was refused." : message);
                });
              }}
            >
              <p className="muted">Only for a node you started yourself with --rpc-password. Leave this closed for the app’s own node.</p>
              <label className="stack">
                <span className="menu-label">User</span>
                <input className="field" value={rpcUser} onChange={(event) => setRpcUser(event.target.value)} autoComplete="username" />
              </label>
              <label className="stack">
                <span className="menu-label">Password</span>
                <input className="field" type="password" value={rpcPass} onChange={(event) => setRpcPass(event.target.value)} autoComplete="current-password" />
              </label>
              <button className="btn btn-quiet" type="submit" disabled={rpcPass.length < 4}>
                Sign in
              </button>
              <button
                className="text-btn"
                type="button"
                onClick={() => {
                  clearRpcSecret();
                  setRpcPass("");
                }}
              >
                Clear saved secret
              </button>
            </form>
          </details>
        </section>
      )}

      {screen === "explain" && (
        <section className="card stack">
          <p>Canary spends with Falcon-512, a signature meant to stay sound if a large quantum computer arrives.</p>
          <p className="muted">You will write down 24 words. They are the wallet. The password only encrypts the copy on this computer.</p>
          <button className="btn btn-primary" type="button" onClick={() => go("setup")}>
            Continue
          </button>
        </section>
      )}

      {screen === "setup" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            void onCreate();
          }}
        >
          <p className="muted">{restore ? "Enter the 24 words. Add the BIP39 passphrase only if you set one." : "Choose a password. The 24 words appear once."}</p>
          {restore && (
            <textarea className="area" value={phrase} onChange={(event) => setPhrase(event.target.value)} placeholder="24 words" autoComplete="off" />
          )}
          <input className="field" type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Password" autoComplete="new-password" />
          <details className="disclosure">
            <summary>Optional BIP39 passphrase</summary>
            <input className="field" type="password" value={bip39} onChange={(event) => setBip39(event.target.value)} placeholder="Leave empty if you did not set one" autoComplete="off" />
          </details>
          <button className="btn btn-primary" disabled={busy || password.length < 4} type="submit">
            {busy ? stage || "Working…" : restore ? "Restore" : "Create wallet"}
          </button>
          {busy && stage && <p className="ok">{stage}</p>}
          {error && <p className="error">{error}</p>}
          <button className="text-btn" type="button" onClick={() => setRestore((value) => !value)}>
            {restore ? "Create a new wallet" : "I already have words"}
          </button>
        </form>
      )}

      {screen === "seed" && (
        <section className="card stack">
          <p>Write these 24 words down. They are shown only this once.</p>
          <ol className="words">
            {words.map((word, index) => (
              <li key={`${index}-${word}`}>
                <span className="muted">{index + 1}. </span>
                {word}
              </li>
            ))}
          </ol>
          {stage && <p className="ok">{stage}</p>}
          <button className="btn btn-primary" type="button" disabled={busy} onClick={() => go("verify")}>
            I wrote them down
          </button>
        </section>
      )}

      {screen === "verify" && (
        <form className="card stack" onSubmit={onVerify}>
          <p>Type three of the words to confirm the backup.</p>
          {checks.map((index, i) => (
            <label className="stack" key={index}>
              <span className="menu-label">Word {index + 1}</span>
              <input
                className="field"
                value={typed[i]}
                autoComplete="off"
                onChange={(event) => {
                  const next = [...typed];
                  next[i] = event.target.value;
                  setTyped(next);
                }}
              />
            </label>
          ))}
          {error && <p className="error">{error}</p>}
          <button className="btn btn-primary" type="submit">
            Confirm backup
          </button>
          <button className="text-btn" type="button" onClick={() => go("seed")}>
            Show the words again
          </button>
        </form>
      )}

      {screen === "locked" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            void onUnlock();
          }}
        >
          <p className="muted">The seed is encrypted. Unlock to see the balance or send.</p>
          <input className="field" type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Wallet password" autoComplete="current-password" />
          <details className="disclosure">
            <summary>BIP39 passphrase, if this wallet has one</summary>
            <input className="field" type="password" value={bip39} onChange={(event) => setBip39(event.target.value)} autoComplete="off" />
          </details>
          <button className="btn btn-primary" type="submit" disabled={busy || password.length < 1}>
            {busy ? stage || "Unlocking…" : "Unlock"}
          </button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "home" && (
        <section className="stack">
          <div className="hero">
            <p className="eyebrow">Balance</p>
            <p className="balance">{balance ? show(balance.amount, balance.feathers) : "…"}</p>
            <Dial status={status} />
            <div className="hero-row">
              <p className="hero-foot">{info?.network ?? "mainnet"} · height {info?.blocks ?? 0}</p>
              <button className="fab" type="button" aria-label="Send" onClick={() => go("send")}>
                <span aria-hidden="true">→</span>
              </button>
            </div>
          </div>
          <nav className="pills">
            <Pill title="Receive" hint="Your address" onClick={() => go("receive")} />
            <Pill title="Activity" hint={rows[0] ? rows[0].category : "No payments yet"} onClick={() => go("activity")} />
            <Pill title="Mining" hint="Threads and rate" onClick={() => { go("mining"); void loadMine(); }} />
            <Pill title="Network" hint="Peers and seeds" onClick={() => { go("network"); void loadNet(); }} />
            <Pill title="Canary" hint={ladderName(status)} onClick={() => go("security")} />
            <Pill title="Addresses" hint={`${book.length} saved`} onClick={() => go("book")} />
            <Pill title="Settings" hint="Lock, theme, units" onClick={() => go("settings")} />
          </nav>
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {screen === "receive" && (
        <section className="card stack">
          {qr && <img src={qr} alt="" className="qr" />}
          <p className="break">{address || "Deriving an address…"}</p>
          <button className="btn btn-primary" type="button" onClick={() => void copyAddress()} disabled={!address}>
            {copied ? "Copied" : "Copy address"}
          </button>
        </section>
      )}

      {screen === "send" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            if (preview) go("review");
          }}
        >
          <label className="stack">
            <span className="menu-label">To</span>
            <input className="field" value={to} onChange={(event) => setTo(event.target.value)} autoComplete="off" spellCheck={false} />
          </label>
          {book.length > 0 && (
            <Menu
              label="Address book"
              value={book.some((entry) => entry.address === to) ? to : ""}
              options={[{ value: "", label: "Choose a saved address" }, ...book.map((entry) => ({ value: entry.address, label: entry.label }))]}
              onChange={(value) => {
                if (value) setTo(value);
              }}
            />
          )}
          <label className="stack">
            <span className="menu-label">Amount</span>
            <input className="field" inputMode="decimal" value={amount} onChange={(event) => setAmount(event.target.value)} placeholder="0.00" />
          </label>
          <button className="text-btn" type="button" onClick={() => setAmount("max")}>
            Use the spendable balance
          </button>
          {preview && (
            <p className="muted">
              Fee {preview.fee_feathers.toLocaleString()} feathers ({preview.fee}). Change {preview.change}. About {preview.bytes} bytes.
            </p>
          )}
          {amount && !preview && <p className="error">That amount does not fit the balance and fee.</p>}
          {error && <p className="error">{error}</p>}
          <button className="btn btn-primary" type="submit" disabled={!preview || !to.trim()}>
            Review
          </button>
        </form>
      )}

      {screen === "review" && preview && (
        <section className="card stack">
          <p>Send {preview.amount} to</p>
          <p className="break">{to}</p>
          <p className="muted">Fee {preview.fee_feathers.toLocaleString()} feathers ({preview.fee}). Change {show(preview.change, preview.change_feathers)}.</p>
          <button className="btn btn-primary" type="button" disabled={busy} onClick={() => void onSend()}>
            {busy ? "Sending…" : "Confirm send"}
          </button>
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {screen === "activity" && (
        <section className="stack">
          {notice && <p className="ok">{notice}</p>}
          {rows.length === 0 && <p className="card muted">No payments yet. Mining or a receive will show up here with confirmations.</p>}
          <div className="pills">
            {rows.map((row) => (
              <button
                className="pill-row"
                type="button"
                key={`${row.txid}-${row.category}-${row.height}`}
                onClick={() => {
                  setSelected(row);
                  go("detail");
                }}
              >
                <span>
                  <span className="pill-title capitalize">{row.category}</span>
                  <span className="pill-hint">
                    {row.to_self ? "To this wallet · " : ""}
                    {row.mempool ? "Unconfirmed" : `${row.confirmations} confirmation${row.confirmations === 1 ? "" : "s"}`}
                  </span>
                </span>
                <span className="pill-amount">{show(row.amount, row.feathers)}</span>
              </button>
            ))}
          </div>
        </section>
      )}

      {screen === "detail" && selected && (
        <section className="card stack">
          <p className="capitalize">{selected.category}</p>
          <p className="balance">{show(selected.amount, selected.feathers)}</p>
          <p className="muted">{selected.mempool ? "In the mempool, unconfirmed." : `${selected.confirmations} confirmation${selected.confirmations === 1 ? "" : "s"} at height ${selected.height}.`}</p>
          {selected.to_self && <p className="muted">This payment came back to this wallet. The figure is the fee.</p>}
          {selected.fee_feathers !== null && <p className="muted">Fee {selected.fee_feathers.toLocaleString()} feathers{selected.fee ? ` (${selected.fee})` : ""}.</p>}
          <p className="break">{selected.txid}</p>
        </section>
      )}

      {screen === "mining" && (
        <section className="stack">
          <div className="hero">
            <p className="eyebrow">{mine?.mining ? "Mining" : "Idle"}</p>
            <p className="balance">{mine ? mine.tickets_per_second.toFixed(2) : "…"}</p>
            <p className="hero-meta">Tickets per second</p>
          </div>
          <div className="card stack">
            <Menu
              label="Threads"
              value={String(threadCount)}
              options={threadChoices.map((count) => ({
                value: String(count),
                label: count === 1 ? "1 thread" : `${count} threads`,
              }))}
              onChange={(value) => {
                const threads = Number(value);
                if (!Number.isFinite(threads) || threads < 1 || threads > 64) return;
                void applyMiner(threads, mineCfg.current.eco);
              }}
            />
            <label className="check">
              <input
                type="checkbox"
                checked={mine?.eco ?? false}
                onChange={(event) => {
                  void applyMiner(mineCfg.current.threads, event.target.checked);
                }}
              />
              Eco mode, about a quarter of one core
            </label>
            <p>Nonces tried: {(mine?.attempts ?? 0).toLocaleString()}. Successful tickets: {(mine?.tickets ?? 0).toLocaleString()}.</p>
            <p>Blocks found this session: {mine?.blocks_found ?? 0}</p>
            <p className="muted">
              {mine?.last_interval_ms != null
                ? mine.last_interval_ms < 1000
                  ? `Last block interval ${mine.last_interval_ms} ms.`
                  : `Last block interval ${(mine.last_interval_ms / 1000).toFixed(1)} seconds.`
                : "No interval yet. An estimate appears after the second block of this session."}
            </p>
            <button className="btn btn-primary" type="button" onClick={() => void onMine(!(mine?.mining ?? false))}>
              {mine?.mining ? "Stop mining" : "Start mining"}
            </button>
            {error && <p className="error">{error}</p>}
          </div>
        </section>
      )}

      {screen === "network" && (
        <section className="stack">
          <div className="hero">
            <p className="eyebrow">{net?.network ?? info?.network ?? "mainnet"}</p>
            <p className="balance">{net?.peers ?? 0}</p>
            <p className="hero-meta">Peers · height {net?.height ?? info?.blocks ?? 0}</p>
          </div>
          <div className="card stack">
            <p>Banned this session: {net?.banned ?? 0}</p>
            <p className="muted">{net?.sync ?? "Peer height is known. A sync percent is not computed."}</p>
            {net?.listen && <p className="break muted">{net.listen}</p>}
            <p className="muted">This wallet starts with the public seed and remembers public addresses that worked. It does not publish a private network address. Without a port forward it cannot accept incoming connections. The wallet connection stays on this computer.</p>
            {net?.seeds && net.seeds.length > 0 && <p className="break">{net.seeds.join("\n")}</p>}
            {net?.remembered && net.remembered.length > 0 && <p className="break muted">{net.remembered.join("\n")}</p>}
            <form
              className="stack"
              onSubmit={(event) => {
                event.preventDefault();
                setError("");
                setNotice("");
                void rpc<{ dial: string; saved: boolean }>("addnode", [peer.trim()])
                  .then(async (added) => {
                    setNotice(added.saved ? `Dialing ${added.dial}. Saved for the next start.` : `Dialing ${added.dial}. Already saved.`);
                    setPeer("");
                    setNet(await rpc<NetInfo>("getnetworkinfo"));
                  })
                  .catch((err: unknown) => {
                    setError(err instanceof Error ? err.message : "Could not add that peer.");
                  });
              }}
            >
              <label className="stack">
                <span className="menu-label">Add a peer</span>
                <input className="field" value={peer} onChange={(event) => setPeer(event.target.value)} placeholder="host:port" autoComplete="off" spellCheck={false} />
              </label>
              <p className="muted">Saved in this app’s data directory and dialed again on the next start.</p>
              <button className="btn btn-primary" type="submit" disabled={!peer.trim()}>
                Add peer
              </button>
            </form>
            {error && <p className="error">{error}</p>}
            {notice && <p className="ok">{notice}</p>}
          </div>
        </section>
      )}

      {screen === "security" && (
        <section className="stack">
          <div className="hero">
            <p className="eyebrow">Ladder</p>
            <Dial status={status} size="lg" />
            <p className="hero-meta">
              {canary?.active_scheme ?? "falcon-512"} · dimension {canary?.max_solved_dimension ?? 0}
            </p>
          </div>
          <div className="card stack">
            <p>{gaugeCopy(status, canary?.max_solved_dimension ?? 0, canary?.active_scheme ?? "falcon-512", canary?.migration_deadline ?? null, canary?.honeypot_tripped ?? false)}</p>
            <p className="muted">Each block’s bounty is a honeypot for the active scheme. The public key is a real key. Whoever holds the secret can spend it and turn that scheme red. On mainnet that holder is the owner of the honeypot file. On devnet and testnet the secret is a published test seed. The mempool then refuses further spends of the tripped scheme.</p>
            {canary?.next_scheme && <p className="muted">Next key: {canary.next_scheme}.</p>}
          </div>
          {migrateStep === 0 && (
            <button className="btn btn-quiet" type="button" onClick={() => setMigrateStep(1)}>
              Move coins to the next key
            </button>
          )}
          {migrateStep === 1 && (
            <div className="card stack">
              <p>This spends every unlocked output on {canary?.active_scheme}. The destination is a fresh {canary?.next_scheme} address. It cannot be undone.</p>
              <button className="btn btn-primary" type="button" onClick={() => setMigrateStep(2)}>
                I understand
              </button>
              <button className="text-btn" type="button" onClick={() => setMigrateStep(0)}>
                Cancel
              </button>
            </div>
          )}
          {migrateStep === 2 && (
            <div className="card stack">
              <button className="btn btn-primary" type="button" disabled={busy} onClick={() => void onMigrate()}>
                {busy ? "Moving…" : "Confirm migration"}
              </button>
              <button className="text-btn" type="button" onClick={() => setMigrateStep(0)}>
                Cancel
              </button>
            </div>
          )}
          {error && <p className="error">{error}</p>}
          {notice && <p className="ok">{notice}</p>}
          <button className="btn btn-quiet" type="button" onClick={() => { setBackupOk(null); go("backup"); }}>
            Check the 24 words
          </button>
        </section>
      )}

      {screen === "backup" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            setBusy(true);
            void rpc<boolean>("verifyphrase", [backupWords.trim(), backupPass])
              .then((ok) => setBackupOk(ok))
              .catch((err) => setError(err instanceof Error ? err.message : "check failed"))
              .finally(() => setBusy(false));
          }}
        >
          <p>Type the 24 words. This checks them and does not show the stored seed.</p>
          <textarea className="area" value={backupWords} onChange={(event) => setBackupWords(event.target.value)} autoComplete="off" />
          <input className="field" type="password" value={backupPass} onChange={(event) => setBackupPass(event.target.value)} placeholder="BIP39 passphrase, if any" />
          <button className="btn btn-primary" type="submit" disabled={busy}>
            Check
          </button>
          {backupOk === true && <p className="ok">Those words match this wallet.</p>}
          {backupOk === false && <p className="error">Those words do not match.</p>}
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "book" && (
        <section className="card stack">
          {book.length === 0 && <p className="muted">No saved addresses yet.</p>}
          {book.map((entry) => (
            <div key={entry.address} className="stack">
              <p>{entry.label}</p>
              <p className="break muted">{entry.address}</p>
              <button className="text-btn" type="button" onClick={() => saveBook(book.filter((item) => item.address !== entry.address))}>
                Remove
              </button>
            </div>
          ))}
          <input className="field" value={label} onChange={(event) => setLabel(event.target.value)} placeholder="Label" />
          <input className="field" value={to} onChange={(event) => setTo(event.target.value)} placeholder="Address" spellCheck={false} />
          <button
            className="btn btn-primary"
            type="button"
            onClick={() => {
              if (!label.trim() || !to.trim()) return;
              saveBook([...book.filter((item) => item.address !== to.trim()), { label: label.trim(), address: to.trim() }]);
              setLabel("");
              setTo("");
            }}
          >
            Save
          </button>
        </section>
      )}

      {screen === "settings" && (
        <section className="card stack">
          <Menu
            label="Theme"
            value={theme}
            options={[
              { value: "light", label: "Light" },
              { value: "dark", label: "Dark" },
            ]}
            onChange={setTheme}
          />
          <Menu
            label="Units"
            value={units}
            options={[
              { value: "canary", label: "CANARY" },
              { value: "feathers", label: "Feathers" },
            ]}
            onChange={setUnits}
          />
          <Menu
            label="Auto-lock"
            value={String(autolock)}
            options={[
              { value: "60", label: "1 minute" },
              { value: "300", label: "5 minutes" },
              { value: "600", label: "10 minutes" },
              { value: "1800", label: "30 minutes" },
            ]}
            onChange={(value) => {
              const seconds = Number(value);
              setAutolock(seconds);
              void rpc("setautolock", [seconds]);
            }}
          />
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              setError("");
              void rpc<{ added: number }>("rescan")
                .then((result) => {
                  const added = result?.added ?? 0;
                  setNotice(
                    added === 1
                      ? "Rescan finished. 1 new address."
                      : `Rescan finished. ${added} new addresses.`,
                  );
                })
                .catch((err: unknown) => {
                  setError(err instanceof Error ? err.message : "rescan failed");
                })
                .finally(() => setBusy(false));
            }}
          >
            Rescan wallet
          </button>
          <p className="muted">Looks through the chain this wallet already stores for coins it has not counted yet.</p>
        </section>
      )}
    </main>
  );
}

function titleFor(screen: Screen): string {
  switch (screen) {
    case "explain":
    case "setup":
    case "seed":
    case "verify":
      return "New wallet";
    case "locked":
      return "Locked";
    case "receive":
      return "Wallet";
    case "send":
    case "review":
      return "Send";
    case "activity":
    case "detail":
      return "Activity";
    case "mining":
      return "Mining";
    case "network":
      return "Network";
    case "security":
    case "backup":
      return "Canary";
    case "book":
      return "Addresses";
    case "settings":
      return "Settings";
    case "rpc":
      return "Node";
    case "home":
      return "Overview";
    default:
      return "Canary";
  }
}

function backTarget(screen: Screen): Screen | null {
  switch (screen) {
    case "receive":
    case "send":
    case "activity":
    case "mining":
    case "network":
    case "security":
    case "settings":
    case "book":
      return "home";
    case "review":
      return "send";
    case "detail":
      return "activity";
    case "backup":
      return "security";
    case "verify":
      return "seed";
    case "setup":
      return "explain";
    default:
      return null;
  }
}

/** The bird drawn in apps/site/index.html. Same shapes and colours. */
function Bird() {
  return (
    <svg className="bird" viewBox="0 0 180 200" aria-hidden="true">
      <ellipse cx="92" cy="186" rx="36" ry="8" fill="#1a1c12" opacity="0.4" />
      <path d="M74 150v28M62 178h22M112 152v26M100 178h22" stroke="#e07a1f" strokeWidth="4" strokeLinecap="round" />
      <ellipse cx="96" cy="118" rx="46" ry="38" fill="#FDD303" stroke="#14160c" strokeWidth="5" />
      <path d="M68 114q26 20 48 2" fill="none" stroke="#14160c" strokeWidth="4" strokeLinecap="round" />
      <circle cx="62" cy="78" r="28" fill="#FDD303" stroke="#14160c" strokeWidth="5" />
      <path d="M40 76 L16 84 L40 92 Z" fill="#e07a1f" stroke="#14160c" strokeWidth="3" strokeLinejoin="round" />
      <circle cx="52" cy="72" r="5.5" fill="#14160c" />
      <circle cx="54" cy="70" r="1.8" fill="#fff" />
      <path d="M44 90q12 10 22 0" fill="none" stroke="#14160c" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

function Pill({ title, hint, onClick }: { title: string; hint?: string; onClick: () => void }) {
  return (
    <button className="pill-row" type="button" onClick={onClick}>
      <span>
        <span className="pill-title">{title}</span>
        {hint && <span className="pill-hint">{hint}</span>}
      </span>
      <span className="pill-chevron" aria-hidden="true">
        ›
      </span>
    </button>
  );
}

function Menu({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const listId = useId();
  useEffect(() => {
    if (!open) return;
    const onPointer = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.stopPropagation();
      setOpen(false);
    };
    window.addEventListener("pointerdown", onPointer);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("pointerdown", onPointer);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [open]);
  const current = options.find((item) => item.value === value)?.label ?? value;
  return (
    <div className={open ? "menu open" : "menu"} ref={root}>
      <span className="menu-label" id={listId}>
        {label}
      </span>
      <button
        type="button"
        className="menu-trigger"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-labelledby={listId}
        onClick={() => setOpen((next) => !next)}
      >
        <span>{current}</span>
        <span aria-hidden="true">{open ? "▴" : "▾"}</span>
      </button>
      {open && (
        <ul className="menu-pop" role="listbox" aria-labelledby={listId}>
          {options.map((option) => (
            <li key={`${label}-${option.value}`}>
              <button
                type="button"
                role="option"
                aria-selected={option.value === value}
                onClick={() => {
                  onChange(option.value);
                  setOpen(false);
                }}
              >
                {option.label}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function polar(deg: number, radius: number): [number, number] {
  const rad = (deg * Math.PI) / 180;
  return [100 + radius * Math.cos(rad), 100 + radius * Math.sin(rad)];
}

function arc(start: number, end: number, radius: number): string {
  const [x1, y1] = polar(start, radius);
  const [x2, y2] = polar(end, radius);
  return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius} ${radius} 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
}

function ladderName(status: string): "Green" | "Amber" | "Red" {
  const value = ladder(status);
  if (value === "red") return "Red";
  if (value === "amber") return "Amber";
  return "Green";
}

function Dial({ status, size = "md" }: { status: string; size?: "md" | "lg" }) {
  const zone = ladder(status);
  const needle = zone === "green" ? 212 : zone === "amber" ? 270 : 328;
  const [x2, y2] = polar(needle, 58);
  const [x1, y1] = polar(needle, 16);
  return (
    <div className={size === "lg" ? "dial dial-lg" : "dial"} role="img" aria-label={`Canary status ${ladderName(status)}`}>
      <svg viewBox="0 0 200 118">
        <path className="zone zone-green" d={arc(188, 236, 78)} />
        <path className="zone zone-amber" d={arc(244, 296, 78)} />
        <path className="zone zone-red" d={arc(304, 352, 78)} />
        <line className="needle" x1={x1} y1={y1} x2={x2} y2={y2} />
        <circle className="hub" cx="100" cy="100" r="6" />
      </svg>
      <div className="dial-label">
        <strong>{ladderName(status)}</strong>
        <span>ladder</span>
      </div>
    </div>
  );
}
