import { useEffect, useRef, useState, type ReactNode } from "react";
import QRCode from "qrcode";
import { rpc } from "./rpc";

type Info = {
  network: string;
  blocks: number;
  canary: string;
  relay_fee: string;
};

type Balance = { feathers: number; amount: string };
type Canary = {
  status: string;
  max_solved_dimension: number;
  active_scheme: string;
  migration_deadline: number | null;
};
type Row = { txid: string; height: number; amount: string; category: string };

type Phase = "boot" | "offline" | "setup" | "seed" | "wallet";

export default function App() {
  const [phase, setPhase] = useState<Phase>("boot");
  const [error, setError] = useState("");
  const [password, setPassword] = useState("");
  const [phrase, setPhrase] = useState("");
  const [restore, setRestore] = useState(false);
  const [info, setInfo] = useState<Info | null>(null);
  const [balance, setBalance] = useState<Balance | null>(null);
  const [address, setAddress] = useState("");
  const [qr, setQr] = useState("");
  const [canary, setCanary] = useState<Canary | null>(null);
  const [mining, setMining] = useState(false);
  const [rows, setRows] = useState<Row[]>([]);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const holdSeed = useRef(false);

  async function refresh() {
    const chain = await rpc<Info>("getblockchaininfo");
    setInfo(chain);
    try {
      const bal = await rpc<Balance>("getbalance");
      if (holdSeed.current) {
        setBalance(bal);
        return;
      }
      setBalance(bal);
      const tx = await rpc<Row[]>("listtransactions");
      setRows(tx.slice(-4).reverse());
      const mine = await rpc<{ mining: boolean }>("getmininginfo");
      setMining(mine.mining);
      const status = await rpc<Canary>("getcanarystatus");
      setCanary(status);
      setPhase("wallet");
      if (!address) {
        const existing = await rpc<string>("getreceivingaddress").catch(() => "");
        if (existing) setAddress(existing);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : "wallet";
      if (message.includes("no wallet")) {
        setPhase("setup");
      } else {
        setError(message);
      }
    }
  }

  useEffect(() => {
    let stop = false;
    const tick = async () => {
      try {
        await refresh();
        if (!stop) setError("");
      } catch {
        if (!stop) setPhase("offline");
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
    if (!address) return;
    void QRCode.toDataURL(address, { margin: 1, width: 220, color: { dark: "#102018", light: "#f6f3e8" } }).then(setQr);
  }, [address]);

  async function makeAddress() {
    setBusy(true);
    setNotice("Deriving a receive key. A debug build can take a little while.");
    try {
      const next = await rpc<string>("getreceivingaddress");
      setAddress(next);
      setNotice("");
    } finally {
      setBusy(false);
    }
  }

  async function onCreate() {
    setBusy(true);
    setError("");
    try {
      if (restore) {
        await rpc("restore", [phrase.trim(), password]);
        await makeAddress();
        setPhrase("");
        setPhase("wallet");
        await refresh();
      } else {
        const created = await rpc<{ mnemonic: string }>("createwallet", [password]);
        holdSeed.current = true;
        setPhrase(created.mnemonic);
        setPhase("seed");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not open the wallet");
    } finally {
      setBusy(false);
    }
  }

  async function onSend() {
    setBusy(true);
    setNotice("");
    setError("");
    try {
      const txid = await rpc<string>("sendtoaddress", [to.trim(), amount.trim()]);
      setNotice(`Sent. ${txid.slice(0, 16)}…`);
      setAmount("");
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
      if (!address) await makeAddress();
      await rpc("setmining", [next]);
      setMining(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "mining");
    }
  }

  return (
    <main className="mx-auto flex min-h-screen w-full max-w-[420px] flex-col px-5 py-8 font-sans">
      <header className="mb-8 flex items-center justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.22em] text-gold">Canary</p>
          <h1 className="font-display text-3xl text-mist">Wallet</h1>
        </div>
        <Gauge status={canary?.status ?? "green"} />
      </header>

      {phase === "boot" && <p className="text-mist/70">Looking for the local node…</p>}
      {phase === "offline" && (
        <Panel>
          <p>The wallet talks only to a node on this computer.</p>
          <p className="mt-3 text-sm text-mist/70">Start one with <code>canary node</code>. RPC is 127.0.0.1:18421 and has no authentication.</p>
        </Panel>
      )}

      {phase === "setup" && (
        <Panel>
          <p className="text-sm text-mist/70">{restore ? "Enter the 24 words and a password." : "Choose a password. The 24 words appear once."}</p>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void onCreate();
            }}
          >
          {restore && (
            <textarea
              className="mt-4 h-28 w-full rounded-2xl border border-line bg-ink px-3 py-2 text-sm"
              value={phrase}
              onChange={(event) => setPhrase(event.target.value)}
              placeholder="24 words"
            />
          )}
          <input
            className="mt-3 w-full rounded-2xl border border-line bg-ink px-3 py-3"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            placeholder="Password"
            autoComplete="current-password"
          />
          <button className="mt-4 w-full rounded-full bg-gold py-3 font-medium text-ink disabled:opacity-40" disabled={busy || password.length < 4} type="submit">
            {busy ? "Working…" : restore ? "Restore" : "Create wallet"}
          </button>
          </form>
          <button className="mt-3 w-full text-sm text-mist/70" onClick={() => setRestore((value) => !value)}>
            {restore ? "Create a new wallet" : "I already have words"}
          </button>
        </Panel>
      )}

      {phase === "seed" && (
        <Panel>
          <p className="text-sm text-gold">Write these words down. The node will not show them again.</p>
          <p className="mt-4 font-display text-lg leading-relaxed">{phrase}</p>
          <button
            className="mt-5 w-full rounded-full bg-gold py-3 font-medium text-ink"
            onClick={() => {
              holdSeed.current = false;
              setPhrase("");
              void makeAddress().then(() => refresh());
            }}
          >
            I wrote them down
          </button>
        </Panel>
      )}

      {phase === "wallet" && info && balance && (
        <>
          <section className="rounded-3xl border border-line bg-panel/80 p-5">
            <p className="text-xs uppercase tracking-[0.18em] text-mist/50">{info.network}</p>
            <p className="mt-2 font-display text-4xl text-gold">{balance.amount}</p>
            <p className="mt-1 text-sm text-mist/60">{balance.feathers.toLocaleString()} feathers · block {info.blocks}</p>
            <div className="mt-4 flex items-center justify-between text-sm">
              <span>{mining ? "Mining" : "Not mining"}</span>
              <button className="rounded-full border border-gold px-4 py-1 text-gold" onClick={() => void onMine(!mining)}>
                {mining ? "Stop" : "Mine"}
              </button>
            </div>
          </section>

          <CanaryNote canary={canary} />

          <section className="mt-4 rounded-3xl border border-line bg-panel/80 p-5">
            <h2 className="text-sm uppercase tracking-[0.16em] text-mist/50">Receive</h2>
            {address ? (
              <>
                {qr && <img alt="Receive QR" className="mx-auto mt-4 rounded-2xl" src={qr} />}
                <p className="mt-3 break-all text-center text-xs leading-5 text-mist/80">{address}</p>
                <button className="mt-3 w-full text-sm text-gold" onClick={() => void navigator.clipboard.writeText(address)}>
                  Copy address
                </button>
              </>
            ) : (
              <button className="mt-3 text-gold" onClick={() => void makeAddress()}>
                Show a receive address
              </button>
            )}
          </section>

          <section className="mt-4 rounded-3xl border border-line bg-panel/80 p-5">
            <h2 className="text-sm uppercase tracking-[0.16em] text-mist/50">Send</h2>
            <input className="mt-3 w-full rounded-2xl border border-line bg-ink px-3 py-3 text-sm" placeholder="canary1…" value={to} onChange={(event) => setTo(event.target.value)} />
            <input className="mt-3 w-full rounded-2xl border border-line bg-ink px-3 py-3" placeholder="Amount in CANARY" value={amount} onChange={(event) => setAmount(event.target.value)} />
            <p className="mt-2 text-xs text-mist/50">Relay fee is {info.relay_fee} per byte. The wallet adds it on top.</p>
            <button className="mt-4 w-full rounded-full bg-gold py-3 font-medium text-ink disabled:opacity-40" disabled={busy || !to || !amount} onClick={() => void onSend()}>
              {busy ? "Signing…" : "Send"}
            </button>
          </section>

          {rows.length > 0 && (
            <section className="mt-4 space-y-2">
              {rows.map((row) => (
                <div key={row.txid + row.height} className="flex items-center justify-between text-sm">
                  <span className="text-mist/60">{row.category === "receive" ? "Received" : row.category}</span>
                  <span>{row.amount}</span>
                </div>
              ))}
            </section>
          )}
        </>
      )}

      {notice && <p className="mt-4 text-sm text-gold">{notice}</p>}
      {error && <p className="mt-4 text-sm text-red-300">{error}</p>}
    </main>
  );
}

function Panel({ children }: { children: ReactNode }) {
  return <section className="rounded-3xl border border-line bg-panel/80 p-5">{children}</section>;
}

function Gauge({ status }: { status: string }) {
  const color = status === "red" ? "#e15b4c" : status === "amber" ? "#e6a23c" : "#7dcea0";
  return (
    <svg width="72" height="72" viewBox="0 0 72 72" aria-label={`Canary ${status}`}>
      <circle cx="36" cy="36" r="28" fill="none" stroke="#1e3a2c" strokeWidth="6" />
      <circle cx="36" cy="36" r="28" fill="none" stroke={color} strokeWidth="6" strokeDasharray="120 176" strokeLinecap="round" transform="rotate(135 36 36)" />
      <text x="36" y="40" textAnchor="middle" fill={color} fontSize="10" fontFamily="Outfit, sans-serif">
        {status}
      </text>
    </svg>
  );
}

function CanaryNote({ canary }: { canary: Canary | null }) {
  if (!canary) return null;
  return (
    <p className="mt-3 text-xs leading-5 text-mist/50">
      {canary.active_scheme} · largest solved dimension {canary.max_solved_dimension}. Devnet stays at dimension 8, so this gauge stays {canary.status}.
      {canary.status === "red" ? " A migration window is open." : ""}
    </p>
  );
}
