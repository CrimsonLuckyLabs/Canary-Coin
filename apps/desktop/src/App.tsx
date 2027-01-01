import { useEffect, useId, useRef, useState } from "react";
import QRCode from "qrcode";
import {
  classifyPollError,
  nextFailureCount,
  shouldShowOffline,
} from "./poll";
import { clearRpcSecret, hasRpcSecret, rpc, setRpcSecret } from "./rpc";

type Info = { network: string; blocks: number; canary: string; relay_fee: string; genesis: string };
type SchemeBalance = { scheme: string; feathers: number; amount: string };
type TokenBalance = { id: string; name: string; ticker: string; amount: number; creator_holds?: number };
type Balance = { feathers: number; amount: string; schemes?: SchemeBalance[]; tokens?: TokenBalance[]; tokens_active?: boolean; contracts_active?: boolean; tokens_activation_mtp_ms?: number | null; contracts_activation_mtp_ms?: number | null };
type ContractRow = { txid: string; vout: number; kind: string; height: number; feathers: number; detail: string; role: string };
type WalletAddress = {
  address: string;
  kind: string;
  scheme: string;
  label: string;
  index: number;
  utxos: number;
  feathers: number;
  amount: string;
  payout: boolean;
};
type UpdateInfo = { available: boolean; version: string; summary: string; download_url: string };
type Canary = {
  status: string;
  max_solved_dimension: number;
  active_scheme: string;
  migration_deadline: number | null;
  next_scheme: string | null;
  honeypot_tripped?: boolean;
  tripped?: boolean[];
  disabled?: boolean[];
};

const SCHEME_ORDER = ["falcon-512", "ml-dsa-65", "falcon-1024", "slh-dsa-shake-128s"];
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
type WalletStatus = { has_wallet: boolean; unlocked: boolean; watch_only?: boolean; autolock_seconds: number };
type OfflineReview = { fingerprint: string; fee_feathers: number; lines: string[] };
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
  hashing?: boolean;
  paused?: boolean;
  pause_without_peers?: boolean;
  peers?: number;
  warning?: string | null;
  payout?: string | null;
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
  peer_height?: number;
  sync: string;
  listen: string;
  seeds?: string[];
  remembered?: string[];
};
type NodeStatus = {
  phase: string;
  message: string;
  height: number;
  stored: number | null;
  peers: number;
  peer_height: number | null;
  error: string | null;
  ready: boolean;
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
  | "addresses"
  | "backup"
  | "tokens"
  | "token-create"
  | "token-send"
  | "token-burn"
  | "contracts"
  | "escrow-create"
  | "multi-create"
  | "swap-create"
  | "signer";

const BOOK_KEY = "canary.book.v1";
const THEME_KEY = "canary.theme";
const UNITS_KEY = "canary.units";
const PAUSE_KEY = "canary.pauseWithoutPeers";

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

async function readNodeStatus(): Promise<NodeStatus | null> {
  const invoke = shellInvoke();
  if (!invoke) return null;
  try {
    const value = await invoke("node_status");
    if (!value || typeof value !== "object") return null;
    return value as NodeStatus;
  } catch {
    // Keep the last status. A single IPC miss is not a dead node.
    return null;
  }
}

/** Ask the desktop shell for the local node cookie. The value is never shown. */
async function readShellCookie(): Promise<string> {
  const invoke = shellInvoke();
  if (!invoke) {
    throw new Error("The desktop shell is not available, so Canary could not read the node cookie.");
  }
  let last = "The local node cookie is not ready.";
  for (let attempt = 0; attempt < 40; attempt++) {
    try {
      const secret = await invoke("read_rpc_cookie");
      if (typeof secret !== "string" || secret.length === 0) {
        throw new Error("The local node cookie was empty.");
      }
      return secret;
    } catch (err) {
      last = messageOf(err, last);
      if (!/not ready|not available|data directory|still starting|loading local chain|starting peer/i.test(last)) break;
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  throw new Error(last);
}

function statusSummary(
  status: string,
  scheme: string,
  next: string,
  deadline: number | null,
  honeypot: boolean,
): string {
  const until = deadline === null ? "" : ` until height ${deadline}`;
  if (honeypot && status === "red") {
    return `Someone spent the ${scheme} bounty. New ${scheme} sends are blocked. Move remaining coins with the backup key${until}.`;
  }
  if (status === "red") {
    return `${scheme} is no longer safe. Move coins to ${next}${until}. After that, ${scheme} stops.`;
  }
  if (status === "amber") {
    return `${scheme} is getting closer to a known break. You can keep using it, or move to ${next} early.`;
  }
  return `${scheme} is safe — no action needed right now.`;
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
  const [watchText, setWatchText] = useState("");
  const [requestText, setRequestText] = useState("");
  const [signedText, setSignedText] = useState("");
  const [confirmPrint, setConfirmPrint] = useState("");
  const [offlineLines, setOfflineLines] = useState<string[]>([]);
  const [prepareKind, setPrepareKind] = useState("send");
  const [prepareArgs, setPrepareArgs] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [mine, setMine] = useState<MineInfo | null>(null);
  const mineGen = useRef(0);
  const mineCfg = useRef({ threads: 1, eco: false });
  const [net, setNet] = useState<NetInfo | null>(null);
  const [book, setBook] = useState<BookEntry[]>(loadBook);
  const [label, setLabel] = useState("");
  const [migrateStep, setMigrateStep] = useState(0);
  const [migrateEarly, setMigrateEarly] = useState(false);
  const [backupWords, setBackupWords] = useState("");
  const [backupPass, setBackupPass] = useState("");
  const [backupOk, setBackupOk] = useState<boolean | null>(null);
  const [theme, setTheme] = useState(localStorage.getItem(THEME_KEY) || "light");
  const [units, setUnits] = useState(localStorage.getItem(UNITS_KEY) === "feathers" ? "feathers" : "canary");
  const [autolock, setAutolock] = useState(600);
  const [rpcUser, setRpcUser] = useState("canary");
  const [rpcPass, setRpcPass] = useState("");
  const [peer, setPeer] = useState("");
  const [nodeStatus, setNodeStatus] = useState<NodeStatus | null>(null);
  const [scheme, setScheme] = useState("");
  const [walletAddresses, setWalletAddresses] = useState<WalletAddress[]>([]);
  const [pauseWithoutPeers, setPauseWithoutPeers] = useState(localStorage.getItem(PAUSE_KEY) === "1");
  const [update, setUpdate] = useState<UpdateInfo | null>(null);
  const [tokenName, setTokenName] = useState("");
  const [tokenTicker, setTokenTicker] = useState("");
  const [tokenSupply, setTokenSupply] = useState("");
  const [tokenPick, setTokenPick] = useState("");
  const [tokenAmount, setTokenAmount] = useState("");
  const [contracts, setContracts] = useState<ContractRow[]>([]);
  const [escrowBuyer, setEscrowBuyer] = useState("");
  const [escrowSeller, setEscrowSeller] = useState("");
  const [escrowArbiter, setEscrowArbiter] = useState("");
  const [escrowAmount, setEscrowAmount] = useState("");
  const [escrowTimeout, setEscrowTimeout] = useState("20");
  const [escrowClaim, setEscrowClaim] = useState("20");
  const [escrowToken, setEscrowToken] = useState("");
  const [escrowTokenAmount, setEscrowTokenAmount] = useState("");
  const [multiThreshold, setMultiThreshold] = useState("2");
  const [multiSigners, setMultiSigners] = useState("");
  const [multiAmount, setMultiAmount] = useState("");
  const [swapOfferId, setSwapOfferId] = useState("CANARY");
  const [swapOfferAmount, setSwapOfferAmount] = useState("");
  const [swapWantId, setSwapWantId] = useState("");
  const [swapWantAmount, setSwapWantAmount] = useState("");
  const [swapExpiry, setSwapExpiry] = useState("20");
  const [multiDest, setMultiDest] = useState("");
  const [payoutDraft, setPayoutDraft] = useState("");
  const [labelDraft, setLabelDraft] = useState("");
  const addressRef = useRef("");
  const refreshing = useRef(false);
  const pollFailures = useRef(0);
  const pauseSynced = useRef(false);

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
    if (!status.unlocked && !status.watch_only) {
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
    const funded = (bal.schemes ?? []).filter((row) => row.feathers > 0);
    if (funded.length === 1) setScheme(funded[0].scheme);
    if (funded.length > 1 && !funded.some((row) => row.scheme === scheme)) {
      setScheme(funded[0].scheme);
    }
    const tx = await rpc<Row[]>("listtransactions");
    setRows(tx);
    const gauge = await rpc<Canary>("getcanarystatus");
    setCanary(gauge);
    const gen = mineGen.current;
    const mineInfo = await rpc<MineInfo>("getmininginfo").catch(() => null);
    if (mineInfo && gen === mineGen.current) {
      mineCfg.current = { threads: mineInfo.threads || 1, eco: mineInfo.eco };
      setMine(mineInfo);
    }
    if (screenRef.current === "network") {
      setNet(await rpc<NetInfo>("getnetworkinfo"));
    }
    if (screenRef.current === "addresses" || screenRef.current === "receive" || screenRef.current === "mining") {
      setWalletAddresses(await rpc<WalletAddress[]>("listaddresses").catch(() => []));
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
    localStorage.setItem(PAUSE_KEY, pauseWithoutPeers ? "1" : "0");
    if (!hasRpcSecret()) return;
    void rpc("setpausewithoutpeers", [pauseWithoutPeers]).catch(() => undefined);
  }, [pauseWithoutPeers]);

  useEffect(() => {
    const invoke = shellInvoke();
    if (!invoke) return;
    void invoke("check_update")
      .then((value) => {
        if (value && typeof value === "object" && (value as UpdateInfo).available) {
          setUpdate(value as UpdateInfo);
        }
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    let stop = false;
    const tick = async () => {
      if (refreshing.current) return;
      refreshing.current = true;
      try {
        const shell = shellInvoke();
        if (shell) {
          const status = await readNodeStatus();
          if (stop) return;
          if (status) setNodeStatus(status);
          if (status?.phase === "error") {
            screenRef.current = "boot";
            setScreen("boot");
            setError(status.error || status.message);
            return;
          }
          if (status && !status.ready) {
            if (screenRef.current !== "boot") {
              screenRef.current = "boot";
              setScreen("boot");
            }
            setError("");
            return;
          }
        }
        if (!hasRpcSecret()) {
          if (screenRef.current === "rpc") return;
          const secret = await readShellCookie();
          if (stop) return;
          setRpcSecret("__cookie__", secret);
          pauseSynced.current = false;
        }
        if (!pauseSynced.current) {
          pauseSynced.current = true;
          void rpc("setpausewithoutpeers", [localStorage.getItem(PAUSE_KEY) === "1"]).catch(() => {
            pauseSynced.current = false;
          });
        }
        await refresh();
        if (shell) {
          const status = await readNodeStatus();
          if (!stop && status) setNodeStatus(status);
        } else if (hasRpcSecret()) {
          const netInfo = await rpc<NetInfo>("getnetworkinfo").catch(() => null);
          if (!stop && netInfo) {
            setNodeStatus({
              phase:
                (netInfo.peers ?? 0) === 0
                  ? "connecting"
                  : (netInfo.peer_height ?? 0) > netInfo.height
                    ? "syncing"
                    : "ready",
              message: netInfo.sync,
              height: netInfo.height,
              stored: null,
              peers: netInfo.peers,
              peer_height: netInfo.peer_height ?? null,
              error: null,
              ready: true,
            });
          }
        }
        pollFailures.current = nextFailureCount(pollFailures.current, true);
      } catch (err) {
        const message = messageOf(err, "");
        const kind = classifyPollError(err);
        if (kind === "unauthorized" || message === "unauthorized") {
          pollFailures.current = 0;
          pauseSynced.current = false;
          clearRpcSecret();
          if (!stop) {
            screenRef.current = "rpc";
            setScreen("rpc");
            setNotice("");
            setError("The node refused that sign-in. Try the cookie again, or use a password only if this node was started with one.");
          }
        } else if (kind === "rpc") {
          // The node answered. Keep the last wallet screen and show the method error.
          pollFailures.current = nextFailureCount(pollFailures.current, true);
          if (!stop && screenRef.current !== "seed" && screenRef.current !== "verify") {
            setError(message || "The node returned an error.");
          }
        } else if (!stop) {
          pollFailures.current = nextFailureCount(pollFailures.current, false);
          if (!shouldShowOffline(pollFailures.current)) {
            return;
          }
          if (
            screenRef.current !== "seed" &&
            screenRef.current !== "verify" &&
            screenRef.current !== "rpc" &&
            screenRef.current !== "boot"
          ) {
            go("offline");
          } else if (screenRef.current === "boot" && !shellInvoke()) {
            go("offline");
          } else if (screenRef.current === "boot") {
            setError(message || "Could not sign in to the local node.");
          }
        }
      } finally {
        refreshing.current = false;
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 1000);
    return () => {
      stop = true;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (screen !== "home" && screen !== "send" && screen !== "activity" && screen !== "mining" && screen !== "network" && screen !== "addresses" && screen !== "receive") return;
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
      void rpc<Preview>("previewsend", scheme ? [value === "max" ? "max" : value, scheme] : [value === "max" ? "max" : value])
        .then(setPreview)
        .catch(() => setPreview(null));
    }, 300);
    return () => window.clearTimeout(handle);
  }, [amount, screen, scheme]);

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
      const txid = await rpc<string>(
        "sendtoaddress",
        scheme ? [to.trim(), amount.trim(), scheme] : [to.trim(), amount.trim()],
      );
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

  async function onMigrate(early: boolean) {
    setBusy(true);
    setError("");
    try {
      let moved: {
        txid: string;
        address: string;
        txids?: string[];
        complete?: boolean;
        note?: string;
        moved_feathers?: number;
        left_feathers?: number;
      } | null = null;
      let batches = 0;
      for (let step = 0; step < 256; step += 1) {
        try {
          moved = await rpc<{
            txid: string;
            address: string;
            txids?: string[];
            complete?: boolean;
            note?: string;
            moved_feathers?: number;
            left_feathers?: number;
          }>("migrate", early ? [true] : []);
          batches += moved.txids?.length ?? 1;
          if (moved.complete !== undefined) {
            break;
          }
        } catch (err) {
          const message = err instanceof Error ? err.message : "migration failed";
          if (
            moved &&
            (message.includes("nothing to migrate") ||
              message.includes("no coins on the active scheme") ||
              message.includes("cannot pay the migration fee") ||
              message.includes("not enough feathers"))
          ) {
            break;
          }
          throw err;
        }
      }
      if (!moved) {
        throw new Error("migration failed");
      }
      if (moved.address) {
        addressRef.current = moved.address;
        setAddress(moved.address);
      }
      const movedAmount = moved.moved_feathers ?? 0;
      const leftAmount = moved.left_feathers ?? 0;
      setNotice(
        moved.note
          ? moved.note
          : leftAmount > 0
            ? `Moved ${movedAmount} feathers. ${leftAmount} feathers left behind.`
            : batches > 1
              ? `Migration broadcast. ${batches} transactions.`
              : `Migration broadcast. ${moved.txid.slice(0, 18)}…`,
      );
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
  const nodeReady = !shellInvoke() || Boolean(nodeStatus?.ready);
  const catchingUp = nodeStatus?.phase === "syncing" || nodeStatus?.phase === "connecting";
  const currentKey = canary?.active_scheme ?? "falcon-512";
  const nextKey = canary?.next_scheme ?? "ml-dsa-65";
  const fundedSchemes = (balance?.schemes ?? []).filter((row) => row.feathers > 0);
  const needsSweep = fundedSchemes.some((row) => {
    const index = SCHEME_ORDER.indexOf(row.scheme);
    return index >= 0 && Boolean(canary?.tripped?.[index] || canary?.disabled?.[index]);
  });
  const selectedSchemeBalance = fundedSchemes.find((row) => row.scheme === scheme);
  const miningWithoutPeers = Boolean(mine?.mining) && (mine?.peers ?? net?.peers ?? nodeStatus?.peers ?? 0) === 0;

  return (
    <main className="app" data-screen={screen}>
      <header className="topbar">
        {back ? (
          <button className="icon-btn" type="button" aria-label="Back" onClick={() => go(back)}>
            ←
          </button>
        ) : (
          <div className="mark" title="Canary">
            <img className="bird" src="/logo.png" alt="" aria-hidden="true" />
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

      {nodeStatus && nodeStatus.phase !== "ready" && (
        <section className={`sync-banner sync-${nodeStatus.phase}`} role="status">
          <p className="sync-label">{syncLabel(nodeStatus.phase)}</p>
          <p>{nodeStatus.message}</p>
        </section>
      )}

      {update?.available && (
        <section className="sync-banner update-banner" role="status">
          <p className="sync-label">Update available</p>
          <p>
            Version {update.version}
            {update.summary ? ` — ${update.summary}` : ""}
          </p>
        </section>
      )}

      {miningWithoutPeers && (
        <section className="sync-banner mine-warn" role="status">
          <p className="sync-label">Mining without peers</p>
          <p>
            Mining is active with 0 connected peers. Blocks mined while disconnected may end up on an isolated fork.
            {mine?.paused ? " Mining is paused until a peer reconnects." : ""}
          </p>
        </section>
      )}

      {screen === "boot" && (
        <section className="card stack">
          <p>{nodeStatus?.phase === "error" ? "The local node could not start." : "Starting the local node…"}</p>
          {nodeStatus?.phase !== "error" && (
            <p className="muted">{nodeStatus?.message ?? "Opening the window first, then loading the chain."}</p>
          )}
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
        </section>
      )}

      {screen === "offline" && (
        <section className="card stack">
          <p>Canary could not reach the node on this computer.</p>
          <p className="muted">The wallet stays on this machine. Mining stays off until you turn it on.</p>
        </section>
      )}

      {screen === "rpc" && (
        <section className="card stack">
          <p>Canary could not sign in to the local node. Try again, or use a password only if you started the node yourself.</p>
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
              <p className="muted">Leave this closed unless you started a separate node with a password.</p>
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
          <p>Canary uses Falcon-512 signatures, chosen to stay safe even if a large quantum computer arrives.</p>
          <p className="muted">You will write down 24 words. Those words are the wallet. The password only locks the copy on this computer.</p>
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
            {fundedSchemes.length > 1 && (
              <div className="scheme-split">
                {fundedSchemes.map((row) => (
                  <p key={row.scheme} className="hero-foot">
                    {row.scheme} · {show(row.amount, row.feathers)}
                  </p>
                ))}
              </div>
            )}
            <Dial status={status} />
            <div className="hero-row">
              <p className="hero-foot">{info?.network ?? "mainnet"} · height {info?.blocks ?? 0}</p>
              <button className="fab" type="button" aria-label="Send" disabled={!nodeReady} onClick={() => go("send")}>
                <span aria-hidden="true">→</span>
              </button>
            </div>
            {!nodeReady && <p className="hero-foot">Send waits until the local node finishes loading.</p>}
            {nodeReady && catchingUp && <p className="hero-foot">Catching up with the network. You can still view this wallet.</p>}
          </div>
          <nav className="pills">
            <Pill title="Receive" hint="Your address" onClick={() => go("receive")} />
            <Pill title="CHIRPS20" hint={balance?.tokens_active ? `${balance.tokens?.length ?? 0} held` : "Not active yet"} onClick={() => go("tokens")} />
            <Pill title="Contracts" hint={balance?.contracts_active ? `${contracts.length} open` : "Not active yet"} onClick={() => { go("contracts"); void rpc<{ contracts: ContractRow[] }>("listcontracts").then((row) => setContracts(row.contracts ?? [])).catch(() => setContracts([])); }} />
            <Pill title="Activity" hint={rows[0] ? rows[0].category : "No payments yet"} onClick={() => go("activity")} />
            <Pill title="Mining" hint="Threads and rate" onClick={() => { go("mining"); void loadMine(); }} />
            <Pill title="Network" hint="Peers and seeds" onClick={() => { go("network"); void loadNet(); }} />
            <Pill title="Ladder" hint={ladderName(status)} onClick={() => go("security")} />
            <Pill title="Addresses" hint="Receive, change, payout" onClick={() => { go("addresses"); void rpc<WalletAddress[]>("listaddresses").then(setWalletAddresses); }} />
            <Pill title="Address book" hint={`${book.length} saved`} onClick={() => go("book")} />
            <Pill title="Offline" hint="Watch-only and air-gap signing" onClick={() => go("signer")} />
            <Pill title="Settings" hint="Lock, theme, units" onClick={() => go("settings")} />
          </nav>
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {screen === "tokens" && (
        <section className="card stack">
          <button className="btn btn-quiet" type="button" onClick={() => go("home")}>Back</button>
          {!balance?.tokens_active && <p className="hero-foot">{balance?.tokens_activation_mtp_ms ? "CHIRPS20 activates when median time past reaches 12:00 UTC on 14 January 2027." : "CHIRPS20 is not active on this network."}</p>}
          {(balance?.tokens ?? []).length === 0 && <p>No CHIRPS20 tokens in this wallet.</p>}
          {(balance?.tokens ?? []).map((row) => (
            <button
              key={row.id}
              className="pill"
              type="button"
              onClick={() => {
                setTokenPick(row.id);
                go("token-send");
              }}
            >
              <strong>{row.ticker}</strong>
              <span>{row.name} · {row.amount}</span>
            </button>
          ))}
          <button className="btn btn-primary" type="button" disabled={!balance?.tokens_active} onClick={() => go("token-create")}>Create CHIRPS20 token</button>
          <button className="btn btn-quiet" type="button" disabled={!tokenPick} onClick={() => go("token-burn")}>Burn selected</button>
          {error && <p className="error">{error}</p>}
          {notice && <p className="notice">{notice}</p>}
        </section>
      )}

      {screen === "token-create" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            setBusy(true);
            void rpc<string>("issuetoken", [tokenName.trim(), tokenTicker.trim().toUpperCase(), tokenSupply.trim()])
              .then((txid) => {
                setNotice("Created. " + txid.slice(0, 12));
                go("tokens");
              })
              .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not create the token"))
              .finally(() => setBusy(false));
          }}
        >
          <button className="btn btn-quiet" type="button" onClick={() => go("tokens")}>Back</button>
          <label className="stack"><span className="menu-label">Name</span><input className="field" value={tokenName} maxLength={32} onChange={(e) => setTokenName(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Ticker</span><input className="field" value={tokenTicker} maxLength={8} onChange={(e) => setTokenTicker(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Fixed supply</span><input className="field" inputMode="numeric" value={tokenSupply} onChange={(e) => setTokenSupply(e.target.value)} /></label>
          <p className="hero-foot">The whole supply comes to this wallet. Nobody can mint more. The fee is paid in CANARY.</p>
          <button className="btn btn-primary" type="submit" disabled={busy}>Create</button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "token-send" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            setBusy(true);
            void rpc<string>("sendtoken", [tokenPick, to.trim(), tokenAmount.trim()])
              .then((txid) => {
                setNotice("Sent. " + txid.slice(0, 12));
                go("tokens");
              })
              .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not send the token"))
              .finally(() => setBusy(false));
          }}
        >
          <button className="btn btn-quiet" type="button" onClick={() => go("tokens")}>Back</button>
          <Menu
            label="Token"
            value={tokenPick}
            options={(balance?.tokens ?? []).map((row) => ({ value: row.id, label: row.ticker + " · " + row.name }))}
            onChange={setTokenPick}
          />
          <label className="stack"><span className="menu-label">To</span><input className="field" value={to} onChange={(e) => setTo(e.target.value)} autoComplete="off" spellCheck={false} /></label>
          <label className="stack"><span className="menu-label">Amount</span><input className="field" inputMode="numeric" value={tokenAmount} onChange={(e) => setTokenAmount(e.target.value)} /></label>
          <p className="hero-foot">Identify a token by its id, not its ticker. The fee is paid in CANARY.</p>
          <button className="btn btn-primary" type="submit" disabled={busy || !tokenPick}>Send</button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "token-burn" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            setBusy(true);
            void rpc<string>("burntoken", [tokenPick, tokenAmount.trim()])
              .then((txid) => {
                setNotice("Burned. " + txid.slice(0, 12));
                go("tokens");
              })
              .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not burn the token"))
              .finally(() => setBusy(false));
          }}
        >
          <button className="btn btn-quiet" type="button" onClick={() => go("tokens")}>Back</button>
          <label className="stack"><span className="menu-label">Amount to burn</span><input className="field" inputMode="numeric" value={tokenAmount} onChange={(e) => setTokenAmount(e.target.value)} /></label>
          <p className="hero-foot">Burning is permanent. An ordinary CANARY payment cannot burn tokens.</p>
          <button className="btn btn-primary" type="submit" disabled={busy || !tokenPick}>Burn</button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "signer" && (
        <section className="card stack">
          <button className="btn btn-quiet" type="button" onClick={() => go("home")}>Back</button>
          <p className="hero-foot">No commercial hardware wallet signs Canary. Keep the seed on an offline machine. This screen prepares a request, shows the decoded review, and checks signatures before broadcast.</p>
          <button className="btn btn-quiet" type="button" onClick={() => void rpc<string>("exportwatch").then((text) => { setWatchText(text); setNotice("Watch file ready. It has no seed."); }).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not export"))}>Export watch file</button>
          <textarea className="field" rows={3} value={watchText} onChange={(e) => setWatchText(e.target.value)} placeholder="Watch file" />
          <button className="btn btn-quiet" type="button" disabled={!watchText.trim()} onClick={() => void rpc<boolean>("loadwatch", [watchText]).then(() => setNotice("Watch-only wallet loaded.")).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not load watch file"))}>Load watch file</button>
          <label className="stack"><span className="menu-label">Prepare</span>
            <select className="field" value={prepareKind} onChange={(e) => setPrepareKind(e.target.value)}>
              <option value="send">CANARY send</option>
              <option value="sendtoken">Token send</option>
              <option value="issuetoken">Token issue</option>
              <option value="burntoken">Token burn</option>
              <option value="createescrow">Create escrow</option>
              <option value="createmulti">Create multisig</option>
              <option value="createswap">Create swap</option>
              <option value="spendescrow">Spend escrow</option>
              <option value="spendmulti">Spend multisig</option>
              <option value="fillswap">Fill swap</option>
              <option value="cancelswap">Cancel swap</option>
            </select>
          </label>
          <input className="field" value={prepareArgs} onChange={(e) => setPrepareArgs(e.target.value)} placeholder="Arguments, separated by |" />
          <button className="btn btn-quiet" type="button" onClick={() => {
            const args = prepareArgs.split("|").map((item) => item.trim()).filter(Boolean);
            void rpc<Record<string, unknown>>("preparerequest", [prepareKind, args]).then((request) => {
              setRequestText(JSON.stringify(request, null, 2));
              setOfflineLines(Array.isArray(request.review) ? request.review.map(String) : []);
            }).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not prepare"));
          }}>Prepare request</button>
          <textarea className="field" rows={4} value={requestText} onChange={(e) => setRequestText(e.target.value)} placeholder="Signing request" />
          <button className="btn btn-quiet" type="button" disabled={!requestText.trim()} onClick={() => void rpc<OfflineReview>("reviewrequest", [requestText]).then((review) => setOfflineLines(review.lines)).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not review"))}>Review bytes</button>
          {offlineLines.map((line) => <p key={line} className="hero-foot">{line}</p>)}
          <input className="field" value={confirmPrint} onChange={(e) => setConfirmPrint(e.target.value)} placeholder="Type the fingerprint to sign" />
          <button className="btn btn-quiet" type="button" disabled={!requestText.trim() || !confirmPrint.trim()} onClick={() => void rpc<{ signed_tx: string }>("signoffline", [requestText, confirmPrint.trim()]).then((signed) => { setSignedText(signed.signed_tx); setNotice("Signed. Keys stayed in this wallet."); }).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not sign"))}>Sign on this wallet</button>
          <textarea className="field" rows={3} value={signedText} onChange={(e) => setSignedText(e.target.value)} placeholder="Signed transaction hex" />
          <button className="btn btn-primary" type="button" disabled={!requestText.trim() || !signedText.trim()} onClick={() => void rpc<string>("submitsigned", [requestText, signedText.trim()]).then((txid) => { setNotice(txid); go("home"); }).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not submit"))}>Verify and broadcast</button>
          {notice && <p className="hero-foot">{notice}</p>}
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {screen === "contracts" && (
        <section className="card stack">
          <button className="btn btn-quiet" type="button" onClick={() => go("home")}>Back</button>
          {!balance?.contracts_active && <p className="hero-foot">{balance?.contracts_activation_mtp_ms ? "Built-in contracts activate when median time past reaches 12:00 UTC on 14 January 2027." : "Built-in contracts are not active on this network."}</p>}
          {contracts.length === 0 && <p>No open contracts.</p>}
          {contracts.map((row) => (
            <div key={row.txid + row.vout} className="stack">
              <p className="menu-label">{row.kind} · {row.feathers} feathers</p>
              <p className="hero-foot">{row.role || "open"} · {row.detail}</p>
              {row.kind === "escrow" && (
                <div className="hero-row">
                  <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active} onClick={() => void rpc<string>("spendescrow", [row.txid, row.vout, "refund"]).then(() => go("home")).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not refund"))}>Refund</button>
                  <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active} onClick={() => void rpc<string>("spendescrow", [row.txid, row.vout, "release"]).then(() => go("home")).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not release"))}>Release</button>
                  <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active} onClick={() => void rpc<string>("spendescrow", [row.txid, row.vout, "claim"]).then(() => go("home")).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not claim"))}>Claim</button>
                </div>
              )}
              {row.kind === "multisig" && (
                <div className="stack">
                  <input className="field" placeholder="Pay to address" value={multiDest} onChange={(e) => setMultiDest(e.target.value)} />
                  <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active || !multiDest.trim()} onClick={() => void rpc<string>("spendmulti", [row.txid, row.vout, multiDest.trim()]).then(() => go("home")).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not spend"))}>Spend</button>
                </div>
              )}
              {row.kind === "swap" && (
                <div className="hero-row">
                  <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active} onClick={() => void rpc<string>("fillswap", [row.txid, row.vout]).then(() => go("home")).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not fill"))}>Fill</button>
                  <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active} onClick={() => void rpc<string>("cancelswap", [row.txid, row.vout]).then(() => go("home")).catch((err: unknown) => setError(err instanceof Error ? err.message : "could not cancel"))}>Cancel</button>
                </div>
              )}
            </div>
          ))}
          <button className="btn btn-primary" type="button" disabled={!balance?.contracts_active} onClick={() => go("escrow-create")}>New escrow</button>
          <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active} onClick={() => go("multi-create")}>New multisig</button>
          <button className="btn btn-quiet" type="button" disabled={!balance?.contracts_active} onClick={() => go("swap-create")}>New swap</button>
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {screen === "escrow-create" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            void rpc<string>("createescrow", [escrowBuyer.trim(), escrowSeller.trim(), escrowArbiter.trim(), escrowAmount.trim(), Number(escrowTimeout), Number(escrowClaim), escrowToken.trim(), escrowTokenAmount.trim()])
              .then(() => go("contracts"))
              .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not create the escrow"));
          }}
        >
          <button className="btn btn-quiet" type="button" onClick={() => go("contracts")}>Back</button>
          <label className="stack"><span className="menu-label">Buyer</span><input className="field" value={escrowBuyer} onChange={(e) => setEscrowBuyer(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Seller</span><input className="field" value={escrowSeller} onChange={(e) => setEscrowSeller(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Arbiter</span><input className="field" value={escrowArbiter} onChange={(e) => setEscrowArbiter(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Amount in feathers</span><input className="field" inputMode="numeric" value={escrowAmount} onChange={(e) => setEscrowAmount(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Timeout blocks</span><input className="field" inputMode="numeric" value={escrowTimeout} onChange={(e) => setEscrowTimeout(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Claim after timeout</span><input className="field" inputMode="numeric" value={escrowClaim} onChange={(e) => setEscrowClaim(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Token id, optional</span><input className="field" value={escrowToken} onChange={(e) => setEscrowToken(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Token amount</span><input className="field" inputMode="numeric" value={escrowTokenAmount} onChange={(e) => setEscrowTokenAmount(e.target.value)} /></label>
          <p className="hero-foot">The buyer can refund after the timeout. The seller can claim later. Fees are CANARY.</p>
          <button className="btn btn-primary" type="submit" disabled={busy}>Lock</button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "multi-create" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            const signers = multiSigners.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean);
            void rpc<string>("createmulti", [Number(multiThreshold), signers, multiAmount.trim()])
              .then(() => go("contracts"))
              .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not create the multisig"));
          }}
        >
          <button className="btn btn-quiet" type="button" onClick={() => go("contracts")}>Back</button>
          <label className="stack"><span className="menu-label">Threshold</span><input className="field" inputMode="numeric" value={multiThreshold} onChange={(e) => setMultiThreshold(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Signer addresses</span><input className="field" value={multiSigners} onChange={(e) => setMultiSigners(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Amount in feathers</span><input className="field" inputMode="numeric" value={multiAmount} onChange={(e) => setMultiAmount(e.target.value)} /></label>
          <p className="hero-foot">Two to five distinct addresses. Spends need that many signatures.</p>
          <button className="btn btn-primary" type="submit" disabled={busy}>Lock</button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "swap-create" && (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            void rpc<string>("createswap", [swapOfferId.trim() || "CANARY", swapOfferAmount.trim(), swapWantId.trim() || "CANARY", swapWantAmount.trim(), Number(swapExpiry)])
              .then(() => go("contracts"))
              .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not create the swap"));
          }}
        >
          <button className="btn btn-quiet" type="button" onClick={() => go("contracts")}>Back</button>
          <label className="stack"><span className="menu-label">Offer id</span><input className="field" value={swapOfferId} onChange={(e) => setSwapOfferId(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Offer amount</span><input className="field" inputMode="numeric" value={swapOfferAmount} onChange={(e) => setSwapOfferAmount(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Want id</span><input className="field" value={swapWantId} onChange={(e) => setSwapWantId(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Want amount</span><input className="field" inputMode="numeric" value={swapWantAmount} onChange={(e) => setSwapWantAmount(e.target.value)} /></label>
          <label className="stack"><span className="menu-label">Expiry blocks</span><input className="field" inputMode="numeric" value={swapExpiry} onChange={(e) => setSwapExpiry(e.target.value)} /></label>
          <p className="hero-foot">Use CANARY for feathers, or a token id. The maker can cancel, including after expiry.</p>
          <button className="btn btn-primary" type="submit" disabled={busy}>Offer</button>
          {error && <p className="error">{error}</p>}
        </form>
      )}

      {screen === "receive" && (
        <section className="card stack">
          {qr && <img src={qr} alt="" className="qr" />}
          <p className="break">{address || "Deriving an address…"}</p>
          <button className="btn btn-primary" type="button" onClick={() => void copyAddress()} disabled={!address}>
            {copied ? "Copied" : "Copy address"}
          </button>
          <button
            className="btn btn-quiet"
            type="button"
            onClick={() => {
              setBusy(true);
              void rpc<string>("getnewaddress", [])
                .then((next) => {
                  addressRef.current = next;
                  setAddress(next);
                  return rpc<WalletAddress[]>("listaddresses");
                })
                .then(setWalletAddresses)
                .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not derive an address"))
                .finally(() => setBusy(false));
            }}
          >
            New address
          </button>
          {error && <p className="error">{error}</p>}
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
          {fundedSchemes.length > 1 && (
            <Menu
              label="Spend from"
              value={scheme}
              options={fundedSchemes.map((row) => ({
                value: row.scheme,
                label: `${row.scheme} · ${show(row.amount, row.feathers)}`,
              }))}
              onChange={setScheme}
            />
          )}
          {fundedSchemes.length > 1 && selectedSchemeBalance && (
            <p className="muted">Available on {scheme}: {show(selectedSchemeBalance.amount, selectedSchemeBalance.feathers)}. One send cannot mix schemes.</p>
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
          {!nodeReady && <p className="muted">Send waits until the local node finishes loading.</p>}
          {nodeReady && catchingUp && <p className="muted">The node is still catching up. A send uses the chain stored on this computer.</p>}
          <button className="btn btn-primary" type="submit" disabled={!preview || !to.trim() || !nodeReady}>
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
            <p className="eyebrow">{mine?.paused ? "Paused" : mine?.mining ? "Mining" : "Idle"}</p>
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
            <p className="muted">CPU mining. The node checks each ticket with the original integer search.</p>
            <label className="check">
              <input
                type="checkbox"
                checked={pauseWithoutPeers}
                onChange={(event) => setPauseWithoutPeers(event.target.checked)}
              />
              Pause mining when no peers are connected
            </label>
            {mine?.payout && <p className="break muted">Mining payout {mine.payout}</p>}
            {miningWithoutPeers && (
              <p className="error">Mining with 0 connected peers. Blocks found now may sit on an isolated fork.</p>
            )}
            <p>Nonces tried: {(mine?.attempts ?? 0).toLocaleString()}. Successful tickets: {(mine?.tickets ?? 0).toLocaleString()}.</p>
            <p>Blocks found this session: {mine?.blocks_found ?? 0}</p>
            <p className="muted">
              {mine?.last_interval_ms != null
                ? mine.last_interval_ms < 1000
                  ? `Last block interval ${mine.last_interval_ms} ms.`
                  : `Last block interval ${(mine.last_interval_ms / 1000).toFixed(1)} seconds.`
                : "No interval yet. An estimate appears after the second block of this session."}
            </p>
            {!nodeReady && <p className="muted">Mining waits until the local node finishes loading.</p>}
            {nodeReady && catchingUp && <p className="muted">The node is still catching up with peers. Mining a stale tip is usually wasted work.</p>}
            <button
              className="btn btn-primary"
              type="button"
              disabled={!nodeReady && !(mine?.mining ?? false)}
              onClick={() => void onMine(!(mine?.mining ?? false))}
            >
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
            <p className="muted">{net?.sync ?? nodeStatus?.message ?? "Looking up peers."}</p>
            {(net?.peer_height ?? 0) > 0 && (
              <p>Peer height {net?.peer_height}. Local height {net?.height ?? info?.blocks ?? 0}.</p>
            )}
            <p>Banned this session: {net?.banned ?? 0}</p>
            {net?.listen && <p className="break muted">{net.listen}</p>}
            <p className="muted">This app starts from the public seed and remembers peers that worked. Incoming connections need a forwarded port. Wallet traffic stays on this computer.</p>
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
              <p className="muted">Saved on this computer and tried again next time the app starts.</p>
              <button className="btn btn-primary" type="submit" disabled={!peer.trim()}>
                Add peer
              </button>
            </form>
            {error && <p className="error">{error}</p>}
            {notice && <p className="ok">{notice}</p>}
            <DiagnosticsButtons setNotice={setNotice} setError={setError} />
          </div>
        </section>
      )}

      {screen === "security" && (
        <section className="stack">
          <div className="hero">
            <p className="eyebrow">Status</p>
            <Dial status={status} size="lg" />
            <p className="hero-meta">
              {statusSummary(
                status,
                currentKey,
                nextKey,
                canary?.migration_deadline ?? null,
                canary?.honeypot_tripped ?? false,
              )}
            </p>
          </div>
          <div className="card stack">
            <p className="menu-label">How the ladder works</p>
            <p>Canary can switch signature keys if a scheme ever weakens. Every block funds a live bounty locked to the current key, {currentKey}. If anyone cracks that key and spends the bounty, the gauge turns red and the network shifts to the next key, {nextKey}.</p>
          </div>
          <div className="card stack">
            <p className="menu-label">Current keys</p>
            <dl className="facts">
              <div>
                <dt>Current key</dt>
                <dd>{currentKey}</dd>
              </div>
              <div>
                <dt>Next key</dt>
                <dd>{nextKey}</dd>
              </div>
              <div>
                <dt>Solved lattice dimension</dt>
                <dd>{canary?.max_solved_dimension ?? 0}</dd>
              </div>
            </dl>
          </div>
          {migrateStep === 0 && needsSweep && (
            <div className="card stack">
              <p className="menu-label">Move coins off a tripped key</p>
              <p>This wallet still holds coins on a tripped or disabled key. Move those coins first. Healthy {currentKey} coins stay where they are.</p>
              <button
                className="btn btn-primary"
                type="button"
                disabled={!nodeReady}
                onClick={() => {
                  setMigrateEarly(false);
                  setMigrateStep(1);
                }}
              >
                Sweep coins off the tripped key
              </button>
            </div>
          )}
          {migrateStep === 0 && (
            <div className="card stack">
              <p className="menu-label">Moving early</p>
              {needsSweep ? (
                <p>Moving {currentKey} coins to {nextKey} is optional, and it waits until the tripped coins are swept.</p>
              ) : status === "green" ? (
                <p>Moving to {nextKey} while the gauge is green is optional. You do not need to do this yet.</p>
              ) : (
                <p>You can move coins to {nextKey} now. Check the status above before you decide.</p>
              )}
              <ul className="plain-list">
                <li>Your coins stay normal and spendable on {nextKey}.</li>
                <li>The move is one-way. You cannot move them back to {currentKey}.</li>
                <li>You pay a transaction fee to move. {nextKey} signatures are larger, so later sends cost a little more.</li>
                <li>If you keep mining or receiving {currentKey}, the balance splits across both keys. One send cannot mix {currentKey} and {nextKey} coins.</li>
              </ul>
              <button
                className="btn btn-quiet"
                type="button"
                disabled={!nodeReady || needsSweep}
                onClick={() => {
                  setMigrateEarly(true);
                  setMigrateStep(1);
                }}
              >
                {status === "green" ? `Move coins to ${nextKey} (optional)` : `Move coins to ${nextKey} (optional)`}
              </button>
            </div>
          )}
          {migrateStep === 1 && (
            <div className="card stack">
              <p>
                {migrateEarly
                  ? `This moves every unlocked ${currentKey} coin to a new ${nextKey} address.`
                  : "This moves coins off each tripped or disabled key. Healthy coins on the current key stay where they are."}
              </p>
              <ul className="plain-list">
                <li>The move is one-way.</li>
                <li>It pays a normal transaction fee.</li>
                <li>{nextKey} sends are a bit larger, so later fees are slightly higher.</li>
                <li>Coins on different keys cannot be combined in one send.</li>
              </ul>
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
              <button className="btn btn-primary" type="button" disabled={busy || !nodeReady} onClick={() => void onMigrate(migrateEarly)}>
                {busy ? "Moving…" : "Confirm move"}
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

      {screen === "addresses" && (
        <section className="stack">
          {walletAddresses.length === 0 && <p className="card muted">No addresses yet.</p>}
          {walletAddresses.map((row) => (
            <div className="card stack" key={row.address}>
              <p className="menu-label">
                {row.kind} · {row.scheme}
                {row.payout ? " · mining payout" : ""}
              </p>
              {row.label && <p>{row.label}</p>}
              <p className="break">{row.address}</p>
              <p className="muted">
                {row.utxos} UTXO{row.utxos === 1 ? "" : "s"} · {show(row.amount, row.feathers)}
              </p>
              <button
                className="btn btn-quiet"
                type="button"
                onClick={() => {
                  void rpc("setminingpayout", [row.address])
                    .then(() => rpc<WalletAddress[]>("listaddresses"))
                    .then(setWalletAddresses)
                    .then(() => setNotice("Mining payout pinned."))
                    .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not pin payout"));
                }}
              >
                Use as mining payout
              </button>
              <button
                className="text-btn"
                type="button"
                onClick={() => {
                  addressRef.current = row.address;
                  setAddress(row.address);
                  go("receive");
                }}
              >
                Show on Receive
              </button>
            </div>
          ))}
          <div className="card stack">
            <input className="field" value={labelDraft} onChange={(event) => setLabelDraft(event.target.value)} placeholder="Label" />
            <input className="field" value={payoutDraft} onChange={(event) => setPayoutDraft(event.target.value)} placeholder="Address to label" spellCheck={false} />
            <button
              className="btn"
              type="button"
              onClick={() => {
                if (!payoutDraft.trim()) return;
                void rpc("setaddresslabel", [payoutDraft.trim(), labelDraft.trim()])
                  .then(() => rpc<WalletAddress[]>("listaddresses"))
                  .then((rows) => {
                    setWalletAddresses(rows);
                    setLabelDraft("");
                    setPayoutDraft("");
                  })
                  .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not save label"));
              }}
            >
              Save label
            </button>
          </div>
          {error && <p className="error">{error}</p>}
          {notice && <p className="ok">{notice}</p>}
        </section>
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
          <p className="muted">Looks through the stored chain for coins this wallet has not counted yet.</p>
          <DiagnosticsButtons setNotice={setNotice} setError={setError} />
          {notice && <p className="ok">{notice}</p>}
          {error && <p className="error">{error}</p>}
        </section>
      )}
    </main>
  );
}

function DiagnosticsButtons({
  setNotice,
  setError,
}: {
  setNotice: (value: string) => void;
  setError: (value: string) => void;
}) {
  return (
    <div className="stack">
      <button
        className="btn btn-quiet"
        type="button"
        onClick={() => {
          const invoke = shellInvoke();
          if (!invoke) {
            setError("Diagnostics are available in the desktop app.");
            return;
          }
          void invoke("copy_diagnostics")
            .then(async (text) => {
              await navigator.clipboard.writeText(String(text ?? ""));
              setNotice("Diagnostics copied.");
            })
            .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not copy diagnostics"));
        }}
      >
        Copy diagnostics
      </button>
      <button
        className="btn btn-quiet"
        type="button"
        onClick={() => {
          const invoke = shellInvoke();
          if (!invoke) {
            setError("The log folder is available in the desktop app.");
            return;
          }
          void invoke("open_log_folder")
            .then(() => setNotice("Opened the log folder."))
            .catch((err: unknown) => setError(err instanceof Error ? err.message : "could not open the log folder"));
        }}
      >
        Open log folder
      </button>
    </div>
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
      return "Ladder";
    case "backup":
      return "Backup";
    case "addresses":
      return "Addresses";
    case "book":
      return "Address book";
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
    case "addresses":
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

function syncLabel(phase: string): string {
  if (phase === "loading_chain") return "Loading";
  if (phase === "starting_network") return "Starting";
  if (phase === "connecting") return "Connecting";
  if (phase === "syncing") return "Syncing";
  if (phase === "error") return "Startup error";
  return "Status";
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
        <span>status</span>
      </div>
    </div>
  );
}
