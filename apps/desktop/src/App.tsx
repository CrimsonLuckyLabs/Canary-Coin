import { useEffect, useRef, useState } from "react";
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
  const [theme, setTheme] = useState(localStorage.getItem(THEME_KEY) || "dark");
  const [units, setUnits] = useState(localStorage.getItem(UNITS_KEY) === "feathers" ? "feathers" : "canary");
  const [autolock, setAutolock] = useState(600);
  const [rpcUser, setRpcUser] = useState("__cookie__");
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
      go("rpc");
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
      if (screenRef.current === "boot" || screenRef.current === "home" || screenRef.current === "locked") go("locked");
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
    if (screenRef.current === "boot" || screenRef.current === "locked" || screenRef.current === "explain") go("home");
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
        await refresh();
        if (!stop && screenRef.current === "offline") go("boot");
      } catch (err) {
        const message = err instanceof Error ? err.message : "";
        if (message === "unauthorized") {
          if (!stop) go("rpc");
        } else if (!stop && screenRef.current !== "seed" && screenRef.current !== "verify") {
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
    const dark = theme === "dark" ? "#12261c" : "#1b241c";
    const light = theme === "dark" ? "#f6f3e8" : "#fffdf8";
    void QRCode.toDataURL(address, { margin: 1, width: 220, color: { dark, light } }).then(setQr);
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
      const sub: Screen[] = ["receive", "send", "review", "activity", "detail", "mining", "network", "security", "settings", "book", "backup"];
      if (sub.includes(screenRef.current)) go("home");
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

  function saveBook(next: BookEntry[]) {
    setBook(next);
    localStorage.setItem(BOOK_KEY, JSON.stringify(next));
  }

  const words = phrase.trim().split(/\s+/).filter(Boolean);
  const status = canary?.status ?? info?.canary ?? "green";

  return (
    <main className="shell">
      <header className="mb-6 flex items-start justify-between gap-3">
        <div>
          <p className="kicker">Canary</p>
          <h1 className="display">{titleFor(screen)}</h1>
        </div>
        <div className="flex items-center gap-3">
          {screen === "home" && (
            <button className="linkish" type="button" onClick={() => void onLock()}>
              Lock
            </button>
          )}
          <span className="pill" title="Canary gauge">
            <span className={`dot ${status === "green" ? "" : status}`} />
            {status}
          </span>
        </div>
      </header>

      {screen === "boot" && <p className="muted">Looking for the local node…</p>}

      {screen === "offline" && (
        <section className="panel stack">
          <p>The wallet talks only to a Canary node on this computer.</p>
          <p className="muted">This app starts a mainnet node on 127.0.0.1:18621. Mining stays off until you turn it on. Mainnet has not been launched on a public network.</p>
        </section>
      )}

      {screen === "rpc" && (
        <form
          className="panel stack"
          onSubmit={(event) => {
            event.preventDefault();
            setRpcSecret(rpcUser.trim(), rpcPass);
            go("boot");
            void refresh();
          }}
        >
          <p>This node checks a cookie file, or a password you set for the user <code>canary</code>.</p>
          <label className="stack">
            <span className="muted">User</span>
            <input className="field" value={rpcUser} onChange={(event) => setRpcUser(event.target.value)} autoComplete="username" />
          </label>
          <label className="stack">
            <span className="muted">Password or cookie</span>
            <input className="field" type="password" value={rpcPass} onChange={(event) => setRpcPass(event.target.value)} autoComplete="current-password" />
          </label>
          <button className="btn btn-primary" type="submit" disabled={rpcPass.length < 4}>
            Connect
          </button>
          <button
            className="linkish"
            type="button"
            onClick={() => {
              clearRpcSecret();
              setRpcPass("");
            }}
          >
            Clear saved secret
          </button>
        </form>
      )}

      {screen === "explain" && (
        <section className="panel stack">
          <p>Canary spends with Falcon-512, a signature meant to stay sound if a large quantum computer arrives.</p>
          <p className="muted">You will write down 24 words. They are the wallet. The password only encrypts the copy on this computer.</p>
          <button className="btn btn-primary" type="button" onClick={() => go("setup")}>
            Continue
          </button>
        </section>
      )}

      {screen === "setup" && (
        <form
          className="panel stack"
          onSubmit={(event) => {
            event.preventDefault();
            void onCreate();
          }}
        >
          <p className="muted">{restore ? "Enter the 24 words. Add the BIP39 passphrase only if you set one." : "Choose a password. The 24 words appear once."}</p>
          {restore && (
            <textarea className="field h-28" value={phrase} onChange={(event) => setPhrase(event.target.value)} placeholder="24 words" autoComplete="off" />
          )}
          <input className="field" type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Password" autoComplete="new-password" />
          <details>
            <summary className="muted">Optional BIP39 passphrase</summary>
            <input className="field mt-2" type="password" value={bip39} onChange={(event) => setBip39(event.target.value)} placeholder="Leave empty if you did not set one" autoComplete="off" />
          </details>
          <button className="btn btn-primary" disabled={busy || password.length < 4} type="submit">
            {busy ? stage || "Working…" : restore ? "Restore" : "Create wallet"}
          </button>
          {busy && stage && <p className="ok">{stage}</p>}
          {error && <p className="error">{error}</p>}
          <button className="linkish" type="button" onClick={() => setRestore((value) => !value)}>
            {restore ? "Create a new wallet" : "I already have words"}
          </button>
        </form>
      )}

      {screen === "seed" && (
        <section className="panel stack">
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
        <form className="panel stack" onSubmit={onVerify}>
          <p>Type three of the words to confirm the backup.</p>
          {checks.map((index, i) => (
            <label className="stack" key={index}>
              <span className="muted">Word {index + 1}</span>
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
          <button className="linkish" type="button" onClick={() => go("seed")}>
            Show the words again
          </button>
        </form>
      )}

      {screen === "locked" && (
        <form
          className="panel stack"
          onSubmit={(event) => {
            event.preventDefault();
            void onUnlock();
          }}
        >
          <p className="muted">The seed is encrypted. Unlock to see the balance or send.</p>
          <input className="field" type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Password" autoComplete="current-password" />
          <details>
            <summary className="muted">BIP39 passphrase, if this wallet has one</summary>
            <input className="field mt-2" type="password" value={bip39} onChange={(event) => setBip39(event.target.value)} autoComplete="off" />
          </details>
          <button className="btn btn-primary" type="submit" disabled={busy || password.length < 1}>
            {busy ? stage || "Unlocking…" : "Unlock"}
          </button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "home" && (
        <section className="stack">
          <div className="panel">
            <p className="muted">{info?.network ?? "mainnet"} · height {info?.blocks ?? 0}</p>
            <p className="balance">{balance ? show(balance.amount, balance.feathers) : "…"}</p>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <button className="btn btn-primary" type="button" onClick={() => go("receive")}>Receive</button>
            <button className="btn btn-quiet" type="button" onClick={() => go("send")}>Send</button>
          </div>
          <nav>
            <Nav label="Activity" hint={rows[0] ? rows[0].category : "No payments yet"} onClick={() => go("activity")} />
            <Nav label="Mining" hint="Threads and rate" onClick={() => { go("mining"); void loadMine(); }} />
            <Nav label="Network" hint="Peers and height" onClick={() => { go("network"); void loadNet(); }} />
            <Nav label="Security" hint={gaugeCopy(status, canary?.max_solved_dimension ?? 0, canary?.active_scheme ?? "falcon-512", canary?.migration_deadline ?? null, canary?.honeypot_tripped ?? false).slice(0, 42) + "…"} onClick={() => go("security")} />
            <Nav label="Address book" hint={`${book.length} saved`} onClick={() => go("book")} />
            <Nav label="Settings" hint="Lock, theme, units" onClick={() => go("settings")} />
          </nav>
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {screen === "receive" && (
        <section className="panel stack">
          {qr && <img src={qr} alt="" className="mx-auto w-52 rounded-xl" />}
          <p className="break-all text-sm">{address || "Deriving an address…"}</p>
          <button className="btn btn-primary" type="button" onClick={() => void copyAddress()} disabled={!address}>
            {copied ? "Copied" : "Copy address"}
          </button>
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
        </section>
      )}

      {screen === "send" && (
        <form
          className="panel stack"
          onSubmit={(event) => {
            event.preventDefault();
            if (preview) go("review");
          }}
        >
          <label className="stack">
            <span className="muted">To</span>
            <input className="field" value={to} onChange={(event) => setTo(event.target.value)} autoComplete="off" spellCheck={false} />
          </label>
          {book.length > 0 && (
            <label className="stack">
              <span className="muted">Address book</span>
              <select className="field" value="" onChange={(event) => setTo(event.target.value)}>
                <option value="">Choose</option>
                {book.map((entry) => (
                  <option key={entry.address} value={entry.address}>{entry.label}</option>
                ))}
              </select>
            </label>
          )}
          <label className="stack">
            <span className="muted">Amount</span>
            <input className="field" inputMode="decimal" value={amount} onChange={(event) => setAmount(event.target.value)} placeholder="0.00" />
          </label>
          <button className="linkish" type="button" onClick={() => setAmount("max")}>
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
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
        </form>
      )}

      {screen === "review" && preview && (
        <section className="panel stack">
          <p>Send {preview.amount} to</p>
          <p className="break-all text-sm">{to}</p>
          <p className="muted">Fee {preview.fee_feathers.toLocaleString()} feathers ({preview.fee}). Change {show(preview.change, preview.change_feathers)}.</p>
          <button className="btn btn-primary" type="button" disabled={busy} onClick={() => void onSend()}>
            {busy ? "Sending…" : "Confirm send"}
          </button>
          {error && <p className="error">{error}</p>}
          <button className="linkish" type="button" onClick={() => go("send")}>Back</button>
        </section>
      )}

      {screen === "activity" && (
        <section className="stack">
          {notice && <p className="ok">{notice}</p>}
          {rows.length === 0 && <p className="panel muted">No payments yet. Mining or a receive will show up here with confirmations.</p>}
          {rows.map((row) => (
            <button
              className="nav-row"
              type="button"
              key={`${row.txid}-${row.category}-${row.height}`}
              onClick={() => {
                setSelected(row);
                go("detail");
              }}
            >
              <span>
                <span className="block capitalize">{row.category}</span>
                <span className="muted text-sm">{row.to_self ? "To this wallet · " : ""}{row.mempool ? "Unconfirmed" : `${row.confirmations} confirmation${row.confirmations === 1 ? "" : "s"}`}</span>
              </span>
              <span>{show(row.amount, row.feathers)}</span>
            </button>
          ))}
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
        </section>
      )}

      {screen === "detail" && selected && (
        <section className="panel stack">
          <p className="capitalize">{selected.category}</p>
          <p className="balance text-3xl">{show(selected.amount, selected.feathers)}</p>
          <p className="muted">{selected.mempool ? "In the mempool, unconfirmed." : `${selected.confirmations} confirmation${selected.confirmations === 1 ? "" : "s"} at height ${selected.height}.`}</p>
          {selected.to_self && <p className="muted">This payment came back to this wallet. The figure is the fee.</p>}
          {selected.fee_feathers !== null && <p className="muted">Fee {selected.fee_feathers.toLocaleString()} feathers{selected.fee ? ` (${selected.fee})` : ""}.</p>}
          <p className="break-all text-sm">{selected.txid}</p>
          <button className="linkish" type="button" onClick={() => go("activity")}>Back</button>
        </section>
      )}

      {screen === "mining" && (
        <section className="panel stack">
          <p>Threads: {mine?.threads ?? 1}. Nonces are split across those threads. Each thread runs at low priority.</p>
          <label className="stack">
            Threads
            <input
              className="field"
              type="number"
              min={1}
              max={64}
              value={mine?.threads ?? 1}
              onChange={(event) => {
                const threads = Number(event.target.value);
                if (!Number.isFinite(threads) || threads < 1 || threads > 64) return;
                void applyMiner(threads, mineCfg.current.eco);
              }}
            />
          </label>
          <label className="row">
            <input
              type="checkbox"
              checked={mine?.eco ?? false}
              onChange={(event) => {
                void applyMiner(mineCfg.current.threads, event.target.checked);
              }}
            />
            Eco mode, about a quarter of one core
          </label>
          <p>Nonces tried: {mine?.attempts ?? 0}. Successful tickets: {mine?.tickets ?? 0}.</p>
          <p>Tickets per second: {mine ? mine.tickets_per_second.toFixed(2) : "…"} (successful vectors, wall clock)</p>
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
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
        </section>
      )}

      {screen === "network" && (
        <section className="panel stack">
          <p>{net?.network ?? info?.network} · height {net?.height ?? info?.blocks ?? 0}</p>
          <p>Peers: {net?.peers ?? 0}</p>
          <p>Banned this session: {net?.banned ?? 0}</p>
          <p className="muted">{net?.sync ?? "Peer height is known. A sync percent is not computed."}</p>
          <p className="break-all text-sm muted">{net?.listen}</p>
          {net?.seeds && net.seeds.length > 0 && (
            <p className="break-all text-sm">{net.seeds.join("\n")}</p>
          )}
          <form
            className="stack"
            onSubmit={(event) => {
              event.preventDefault();
              setError("");
              setNotice("");
              void rpc<{ dial: string; saved: boolean }>("addnode", [peer.trim()])
                .then(async (added) => {
                  setNotice(
                    added.saved
                      ? `Dialing ${added.dial}. Saved for the next start.`
                      : `Dialing ${added.dial}. Already saved.`
                  );
                  setPeer("");
                  setNet(await rpc<NetInfo>("getnetworkinfo"));
                })
                .catch((err: unknown) => {
                  setError(err instanceof Error ? err.message : "Could not add that peer.");
                });
            }}
          >
            <label className="stack">
              <span className="muted">Seed</span>
              <input
                className="field"
                value={peer}
                onChange={(event) => setPeer(event.target.value)}
                placeholder="host:port"
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <p className="muted">Paste the Railway TCP proxy as host:port. Its public port is not 18620. The address is saved in this computer’s data directory and dialed again on the next start.</p>
            <button className="btn btn-primary" type="submit" disabled={!peer.trim()}>Add peer</button>
          </form>
          {error && <p className="error">{error}</p>}
          {notice && <p className="ok">{notice}</p>}
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
        </section>
      )}

      {screen === "security" && (
        <section className="stack">
          <div className="panel stack">
            <p className="capitalize">{status}</p>
            <p>{gaugeCopy(status, canary?.max_solved_dimension ?? 0, canary?.active_scheme ?? "falcon-512", canary?.migration_deadline ?? null, canary?.honeypot_tripped ?? false)}</p>
            <p className="muted">Each block’s bounty is a honeypot for the active scheme. The public key is a real key. Whoever holds the secret can spend it and turn that scheme red. On mainnet that holder is the owner of the honeypot file. On devnet and testnet the secret is a published test seed. The mempool then refuses further spends of the tripped scheme.</p>
            {canary?.next_scheme && <p className="muted">Next key: {canary.next_scheme}.</p>}
          </div>
          {migrateStep === 0 && (
            <button className="btn btn-quiet" type="button" onClick={() => setMigrateStep(1)}>Move coins to the next key</button>
          )}
          {migrateStep === 1 && (
            <div className="panel stack">
              <p>This spends every unlocked output on {canary?.active_scheme}. The destination is a fresh {canary?.next_scheme} address. It cannot be undone.</p>
              <button className="btn btn-primary" type="button" onClick={() => setMigrateStep(2)}>I understand</button>
              <button className="linkish" type="button" onClick={() => setMigrateStep(0)}>Cancel</button>
            </div>
          )}
          {migrateStep === 2 && (
            <div className="panel stack">
              <button className="btn btn-primary" type="button" disabled={busy} onClick={() => void onMigrate()}>
                {busy ? "Moving…" : "Confirm migration"}
              </button>
              <button className="linkish" type="button" onClick={() => setMigrateStep(0)}>Cancel</button>
            </div>
          )}
          {error && <p className="error">{error}</p>}
          {notice && <p className="ok">{notice}</p>}
          <button className="btn btn-quiet" type="button" onClick={() => { setBackupOk(null); go("backup"); }}>Check the 24 words</button>
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
        </section>
      )}

      {screen === "backup" && (
        <form
          className="panel stack"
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
          <textarea className="field h-28" value={backupWords} onChange={(event) => setBackupWords(event.target.value)} autoComplete="off" />
          <input className="field" type="password" value={backupPass} onChange={(event) => setBackupPass(event.target.value)} placeholder="BIP39 passphrase, if any" />
          <button className="btn btn-primary" type="submit" disabled={busy}>Check</button>
          {backupOk === true && <p className="ok">Those words match this wallet.</p>}
          {backupOk === false && <p className="error">Those words do not match.</p>}
          {error && <p className="error">{error}</p>}
          <button className="linkish" type="button" onClick={() => go("security")}>Back</button>
        </form>
      )}

      {screen === "book" && (
        <section className="panel stack">
          {book.length === 0 && <p className="muted">No saved addresses yet.</p>}
          {book.map((entry) => (
            <div key={entry.address} className="stack">
              <p>{entry.label}</p>
              <p className="break-all text-sm muted">{entry.address}</p>
              <button className="linkish" type="button" onClick={() => saveBook(book.filter((item) => item.address !== entry.address))}>Remove</button>
            </div>
          ))}
          <input className="field" value={label} onChange={(event) => setLabel(event.target.value)} placeholder="Label" />
          <input className="field" value={to} onChange={(event) => setTo(event.target.value)} placeholder="Address" />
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
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
        </section>
      )}

      {screen === "settings" && (
        <section className="panel stack">
          <label className="stack">
            <span>Theme</span>
            <select className="field" value={theme} onChange={(event) => setTheme(event.target.value)}>
              <option value="dark">Dark</option>
              <option value="light">Light</option>
            </select>
          </label>
          <label className="stack">
            <span>Units</span>
            <select className="field" value={units} onChange={(event) => setUnits(event.target.value)}>
              <option value="canary">CANARY</option>
              <option value="feathers">feathers</option>
            </select>
          </label>
          <label className="stack">
            <span>Auto-lock</span>
            <select
              className="field"
              value={String(autolock)}
              onChange={(event) => {
                const seconds = Number(event.target.value);
                setAutolock(seconds);
                void rpc("setautolock", [seconds]);
              }}
            >
              <option value="60">1 minute</option>
              <option value="300">5 minutes</option>
              <option value="600">10 minutes</option>
              <option value="1800">30 minutes</option>
            </select>
          </label>
          <button className="linkish" type="button" onClick={() => go("home")}>Back</button>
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
      return "Receive";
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
      return "Security";
    case "book":
      return "Address book";
    case "settings":
      return "Settings";
    case "rpc":
      return "Node login";
    default:
      return "Wallet";
  }
}

function Nav({ label, hint, onClick }: { label: string; hint: string; onClick: () => void }) {
  return (
    <button className="nav-row" type="button" onClick={onClick}>
      <span>{label}</span>
      <span className="muted text-sm">{hint}</span>
    </button>
  );
}
