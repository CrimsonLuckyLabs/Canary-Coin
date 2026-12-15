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
  next_scheme: string | null;
};
type Row = { txid: string; height: number; amount: string; category: string };
type WalletStatus = { has_wallet: boolean; unlocked: boolean; autolock_seconds: number };

type Phase = "boot" | "offline" | "setup" | "seed" | "locked" | "wallet";

const AUTOLOCK_MS = 10 * 60 * 1000;

export default function App() {
  const [phase, setPhase] = useState<Phase>("boot");
  const [error, setError] = useState("");
  const [password, setPassword] = useState("");
  const [bip39, setBip39] = useState("");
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
  const [stage, setStage] = useState("");
  const [notice, setNotice] = useState("");
  const [migrateStep, setMigrateStep] = useState(0);
  const phaseRef = useRef<Phase>("boot");
  const addressRef = useRef("");

  function go(next: Phase) {
    phaseRef.current = next;
    setPhase(next);
  }

  function rememberAddress(next: string) {
    addressRef.current = next;
    setAddress(next);
  }

  async function refresh() {
    const chain = await rpc<Info>("getblockchaininfo");
    setInfo(chain);
    const status = await rpc<WalletStatus>("walletstatus");
    if (!status.has_wallet) {
      if (phaseRef.current !== "seed") go("setup");
      return;
    }
    const bal = await rpc<Balance>("getbalance");
    setBalance(bal);
    if (!status.unlocked) {
      if (phaseRef.current === "wallet" || phaseRef.current === "boot") go("locked");
      return;
    }
    if (phaseRef.current === "seed" || phaseRef.current === "setup") return;
    const tx = await rpc<Row[]>("listtransactions");
    setRows(tx.slice(-4).reverse());
    const mine = await rpc<{ mining: boolean }>("getmininginfo");
    setMining(mine.mining);
    const gauge = await rpc<Canary>("getcanarystatus");
    setCanary(gauge);
    if (!addressRef.current) {
      const existing = await rpc<string>("getreceivingaddress").catch(() => "");
      if (existing) rememberAddress(existing);
    }
    if (phaseRef.current === "locked" || phaseRef.current === "boot") go("wallet");
  }

  const refreshing = useRef(false);
  useEffect(() => {
    let stop = false;
    const tick = async () => {
      if (refreshing.current) return;
      refreshing.current = true;
      try {
        await refresh();
        if (!stop && phaseRef.current === "offline") go("boot");
      } catch {
        if (!stop && phaseRef.current !== "seed") go("offline");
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
    if (phase !== "wallet") return;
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
      }, AUTOLOCK_MS);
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
  }, [phase]);

  useEffect(() => {
    if (!address) return;
    void QRCode.toDataURL(address, { margin: 1, width: 220, color: { dark: "#102018", light: "#f6f3e8" } }).then(setQr);
  }, [address]);

  async function deriveAddress() {
    setStage("Deriving Falcon-512 and the SLH-DSA backup key…");
    const next = await rpc<string>("getreceivingaddress");
    rememberAddress(next);
    setStage("");
  }

  async function onCreate() {
    setBusy(true);
    setError("");
    setNotice("");
    let draftOpen = false;
    try {
      if (restore) {
        const words = phrase.trim().split(/\s+/).filter(Boolean);
        if (words.length !== 24) {
          throw new Error("Enter all 24 words.");
        }
        setStage("Encrypting the seed with Argon2id…");
        await rpc("restore", [phrase.trim(), password, bip39]);
        await deriveAddress();
        setPhrase("");
        setBip39("");
        go("wallet");
        await refresh();
      } else {
        setStage("Drawing 256 bits from the operating system…");
        const drafted = await rpc<{ mnemonic: string }>("draftwallet");
        draftOpen = true;
        setPhrase(drafted.mnemonic);
        go("seed");
        setStage("Encrypting the seed with Argon2id…");
        await rpc("sealwallet", [password, bip39]);
        draftOpen = false;
        setBip39("");
        await deriveAddress();
      }
    } catch (err) {
      if (draftOpen) {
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

  async function onUnlock() {
    setBusy(true);
    setError("");
    setStage("Unlocking…");
    try {
      await rpc("unlock", [password, bip39]);
      setPassword("");
      setBip39("");
      setStage("");
      go("wallet");
      await refresh();
    } catch (err) {
      setStage("");
      setError(err instanceof Error ? err.message : "unlock failed");
    } finally {
      setBusy(false);
    }
  }

  async function onLock() {
    setError("");
    await rpc("lock");
    setPassword("");
    setBip39("");
    setPhrase("");
    setMigrateStep(0);
    go("locked");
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
      if (!addressRef.current) await deriveAddress();
      await rpc("setmining", [next]);
      setMining(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "mining");
    }
  }

  async function onMigrate() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const moved = await rpc<{ txid: string; address: string }>("migrate");
      rememberAddress(moved.address);
      setNotice(`Migration broadcast. ${moved.txid.slice(0, 16)}…`);
      setMigrateStep(0);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "migration failed");
    } finally {
      setBusy(false);
    }
  }

  const nextScheme = canary?.next_scheme;

  return (
    <main className="mx-auto flex min-h-screen w-full max-w-[420px] flex-col px-5 py-8 font-sans">
      <header className="mb-8 flex items-center justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.22em] text-gold">Canary</p>
          <h1 className="font-display text-3xl text-mist">Wallet</h1>
        </div>
        <div className="flex items-center gap-4">
          {phase === "wallet" && (
            <button className="text-xs uppercase tracking-[0.18em] text-mist/60" onClick={() => void onLock()} type="button">
              Lock
            </button>
          )}
          <Gauge status={canary?.status ?? info?.canary ?? "green"} />
        </div>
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
          <p className="text-sm text-mist/70">{restore ? "Enter the 24 words, the password, and the BIP39 passphrase if you set one." : "Choose a password. The 24 words appear once, while the seed is encrypted."}</p>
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
              autoComplete="new-password"
            />
            <PassphraseField value={bip39} onChange={setBip39} />
            <button className="mt-4 w-full rounded-full bg-gold py-3 font-medium text-ink disabled:opacity-40" disabled={busy || password.length < 4} type="submit">
              {busy ? stage || "Working…" : restore ? "Restore" : "Create wallet"}
            </button>
          </form>
          {busy && stage && <p className="mt-3 text-sm text-gold">{stage}</p>}
          <button className="mt-3 w-full text-sm text-mist/70" onClick={() => setRestore((value) => !value)} type="button">
            {restore ? "Create a new wallet" : "I already have words"}
          </button>
        </Panel>
      )}

      {phase === "seed" && (
        <Panel>
          <p className="text-sm text-gold">Write these words down. The node will not show them again.</p>
          <p className="mt-4 font-display text-lg leading-relaxed">{phrase}</p>
          {stage && <p className="mt-4 text-sm text-mist/70">{stage}</p>}
          <button
            className="mt-5 w-full rounded-full bg-gold py-3 font-medium text-ink disabled:opacity-40"
            disabled={busy || Boolean(stage)}
            onClick={() => {
              setPhrase("");
              go("wallet");
              void refresh();
            }}
            type="button"
          >
            {stage ? "Still preparing the wallet…" : "I wrote them down"}
          </button>
        </Panel>
      )}

      {phase === "locked" && (
        <Panel>
          {balance && <p className="font-display text-3xl text-gold/80">{balance.amount}</p>}
          <p className="mt-3 text-sm text-mist/70">The seed and keys are wiped from memory. Enter the password to spend again.</p>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void onUnlock();
            }}
          >
            <input
              className="mt-4 w-full rounded-2xl border border-line bg-ink px-3 py-3"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="Password"
              autoComplete="current-password"
            />
            <PassphraseField value={bip39} onChange={setBip39} compact />
            <button className="mt-4 w-full rounded-full bg-gold py-3 font-medium text-ink disabled:opacity-40" disabled={busy || password.length < 4} type="submit">
              {busy ? stage || "Unlocking…" : "Unlock"}
            </button>
          </form>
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
              <button className="rounded-full border border-gold px-4 py-1 text-gold" onClick={() => void onMine(!mining)} type="button">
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
                <button className="mt-3 w-full text-sm text-gold" onClick={() => void navigator.clipboard.writeText(address)} type="button">
                  Copy address
                </button>
              </>
            ) : (
              <button className="mt-3 text-gold" onClick={() => void deriveAddress()} type="button">
                {stage || "Show a receive address"}
              </button>
            )}
          </section>

          <section className="mt-4 rounded-3xl border border-line bg-panel/80 p-5">
            <h2 className="text-sm uppercase tracking-[0.16em] text-mist/50">Send</h2>
            <input className="mt-3 w-full rounded-2xl border border-line bg-ink px-3 py-3 text-sm" placeholder="canary1…" value={to} onChange={(event) => setTo(event.target.value)} />
            <input className="mt-3 w-full rounded-2xl border border-line bg-ink px-3 py-3" placeholder="Amount in CANARY" value={amount} onChange={(event) => setAmount(event.target.value)} />
            <p className="mt-2 text-xs text-mist/50">Relay fee is {info.relay_fee} per byte. The wallet adds it on top.</p>
            <button className="mt-4 w-full rounded-full bg-gold py-3 font-medium text-ink disabled:opacity-40" disabled={busy || !to || !amount} onClick={() => void onSend()} type="button">
              {busy ? "Signing…" : "Send"}
            </button>
          </section>

          {nextScheme && (
            <section className="mt-4 rounded-3xl border border-line bg-panel/80 p-5">
              <h2 className="text-sm uppercase tracking-[0.16em] text-mist/50">Key migration</h2>
              {migrateStep === 0 && (
                <>
                  <p className="mt-3 text-sm leading-6 text-mist/70">
                    Move spendable {canary?.active_scheme} outputs to a new {nextScheme} address. The wallet signs with the current scheme and pays the relay fee in feathers.
                  </p>
                  <button className="mt-4 text-sm text-gold" onClick={() => setMigrateStep(1)} type="button">
                    Review migration
                  </button>
                </>
              )}
              {migrateStep === 1 && (
                <>
                  <p className="mt-3 text-sm leading-6 text-mist/80">
                    This spends every unlocked output on {canary?.active_scheme}. The destination is a fresh {nextScheme} address. It cannot be undone.
                  </p>
                  <button className="mt-4 w-full rounded-full border border-gold py-3 text-gold" onClick={() => setMigrateStep(2)} type="button">
                    Continue
                  </button>
                  <button className="mt-2 w-full text-sm text-mist/50" onClick={() => setMigrateStep(0)} type="button">
                    Cancel
                  </button>
                </>
              )}
              {migrateStep === 2 && (
                <>
                  <p className="mt-3 text-sm leading-6 text-gold">Confirm the broadcast. The node will sign and send the migration now.</p>
                  <button className="mt-4 w-full rounded-full bg-gold py-3 font-medium text-ink disabled:opacity-40" disabled={busy} onClick={() => void onMigrate()} type="button">
                    {busy ? "Signing the migration…" : "Migrate now"}
                  </button>
                  <button className="mt-2 w-full text-sm text-mist/50" onClick={() => setMigrateStep(0)} type="button">
                    Cancel
                  </button>
                </>
              )}
            </section>
          )}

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

function PassphraseField({ value, onChange, compact }: { value: string; onChange: (value: string) => void; compact?: boolean }) {
  return (
    <div className="mt-3">
      <input
        className="w-full rounded-2xl border border-line bg-ink px-3 py-3 text-sm"
        type="password"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder="BIP39 passphrase (optional)"
        autoComplete="off"
      />
      <p className="mt-2 text-xs leading-5 text-gold/80">
        {compact
          ? "Leave this blank unless you set a passphrase when the wallet was created. A wrong one will not unlock."
          : "Optional. It is not written next to the words. If you set one and lose it, the 24 words open a different wallet and the funds are gone."}
      </p>
    </div>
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
