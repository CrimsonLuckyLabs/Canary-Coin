const note = document.querySelector("#ex-note");
const live = document.querySelector("#ex-live");

function group(value) {
  return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function shortHash(hash) {
  if (!hash || hash.length < 16) return hash || "";
  return hash.slice(0, 6) + "…" + hash.slice(-4);
}

function shortKey(fingerprint) {
  if (!fingerprint) return "key not set";
  return fingerprint.slice(0, 6) + "…" + fingerprint.slice(-4);
}

function polar(deg, radius) {
  const rad = (deg * Math.PI) / 180;
  return [100 + radius * Math.cos(rad), 100 + radius * Math.sin(rad)];
}

function arc(start, end, radius) {
  const [x1, y1] = polar(start, radius);
  const [x2, y2] = polar(end, radius);
  return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius} ${radius} 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
}

function ladderName(status) {
  if (status === "red") return "Red";
  if (status === "amber") return "Amber";
  return "Green";
}

function drawDial(status) {
  const zone = status === "red" ? "red" : status === "amber" ? "amber" : "green";
  const needle = zone === "green" ? 212 : zone === "amber" ? 270 : 328;
  const [x2, y2] = polar(needle, 58);
  const [x1, y1] = polar(needle, 16);
  const root = document.querySelector("#ex-dial");
  root.replaceChildren();
  root.className = "dial";
  root.setAttribute("role", "img");
  root.setAttribute("aria-label", "Canary ladder " + ladderName(zone));
  root.innerHTML =
    `<svg viewBox="0 0 200 118" aria-hidden="true">` +
    `<path class="zone zone-green" d="${arc(188, 236, 78)}"/>` +
    `<path class="zone zone-amber" d="${arc(244, 296, 78)}"/>` +
    `<path class="zone zone-red" d="${arc(304, 352, 78)}"/>` +
    `<line class="needle" x1="${x1.toFixed(2)}" y1="${y1.toFixed(2)}" x2="${x2.toFixed(2)}" y2="${y2.toFixed(2)}"/>` +
    `<circle class="hub" cx="100" cy="100" r="6"/>` +
    `</svg>` +
    `<div class="dial-label"><strong class="${zone}">${ladderName(zone)}</strong><span>ladder</span></div>`;
}

function drawMeter(data) {
  const parts = [
    ["Circulating", data.supply.circulating_feathers, data.supply.circulating, "#3ddc84"],
    ["Maturing", data.supply.immature_feathers, data.supply.immature, "#FDD303"],
    ["Ladder", data.supply.ladder_feathers, data.supply.ladder, "#e07a1f"],
    ["Burned", data.supply.burned_feathers, data.supply.burned, "#6f6c64"],
  ];
  const total = parts.reduce((sum, part) => sum + part[1], 0) || 1;
  const meter = document.querySelector("#ex-meter");
  meter.replaceChildren();
  meter.setAttribute(
    "aria-label",
    parts.map((part) => part[0] + " " + part[2]).join(", ")
  );
  parts.forEach((part) => {
    if (!part[1]) return;
    const slice = document.createElement("span");
    slice.style.flexGrow = String(part[1]);
    slice.style.background = part[3];
    slice.style.width = Math.max(4, Math.round((part[1] / total) * 100)) + "%";
    meter.append(slice);
  });
  const legend = document.querySelector("#ex-legend");
  legend.replaceChildren();
  parts.forEach((part) => {
    const item = document.createElement("p");
    const swatch = document.createElement("i");
    swatch.style.background = part[3];
    const text = document.createElement("span");
    const name = document.createElement("b");
    name.textContent = part[0];
    const amount = document.createElement("em");
    amount.textContent = part[2];
    text.append(name, amount);
    item.append(swatch, text);
    legend.append(item);
  });
}

function drawChart(points) {
  const svg = document.querySelector("#ex-chart");
  svg.replaceChildren();
  const odds = points.map((point) => Number(point.one_in));
  if (odds.length === 0 || odds.some((n) => !Number.isFinite(n))) return;
  const min = Math.min(...odds);
  const max = Math.max(...odds);
  const span = max - min || 1;
  const coords = odds.map((n, i) => {
    const x = odds.length === 1 ? 160 : (i / (odds.length - 1)) * 300 + 10;
    const y = 70 - ((n - min) / span) * 52;
    return [x, y];
  });
  const ns = "http://www.w3.org/2000/svg";
  const area = document.createElementNS(ns, "polygon");
  const poly = coords.map(([x, y]) => `${x},${y}`).join(" ");
  const last = coords[coords.length - 1][0];
  const first = coords[0][0];
  area.setAttribute("points", `${first},78 ${poly} ${last},78`);
  area.setAttribute("fill", "rgba(253, 211, 3, 0.18)");
  const line = document.createElementNS(ns, "polyline");
  line.setAttribute("fill", "none");
  line.setAttribute("stroke", "#FDD303");
  line.setAttribute("stroke-width", "3");
  line.setAttribute("stroke-linecap", "round");
  line.setAttribute("stroke-linejoin", "round");
  line.setAttribute("points", poly);
  svg.append(area, line);
  coords.forEach(([x, y]) => {
    const dot = document.createElementNS(ns, "circle");
    dot.setAttribute("cx", x);
    dot.setAttribute("cy", y);
    dot.setAttribute("r", "3.5");
    dot.setAttribute("fill", "#FDD303");
    svg.append(dot);
  });
}

function show(data) {
  note.hidden = true;
  live.hidden = false;
  document.querySelector("#ex-circ").textContent = data.supply.circulating;
  document.querySelector("#ex-height").textContent =
    data.network + " · height " + data.height + " · maturity " + data.maturity;
  drawMeter(data);
  drawDial(data.ladder.status);
  let detail = data.ladder.active + " · dimension " + data.ladder.max_solved_dimension;
  if (data.ladder.tripped) detail += " · honeypot spent";
  if (data.ladder.migration_deadline != null) detail += " · moves at " + data.ladder.migration_deadline;
  document.querySelector("#ex-ladder-detail").textContent = detail;

  const points = data.difficulty || [];
  const latest = points[points.length - 1];
  document.querySelector("#ex-odds").textContent = latest ? "1 in " + group(latest.one_in) : "";
  drawChart(points);

  const odds = (data.recent || []).map((block) => Number(block.one_in));
  const min = Math.min(...odds);
  const max = Math.max(...odds);
  const span = max - min || 1;
  const blocks = document.querySelector("#ex-blocks");
  blocks.replaceChildren();
  (data.recent || []).forEach((block, index) => {
    const card = document.createElement("article");
    card.className = index === 0 ? "block latest" : "block";
    const fill = document.createElement("span");
    fill.className = "fill";
    fill.style.height = (18 + ((Number(block.one_in) - min) / span) * 70) + "%";
    const height = document.createElement("strong");
    height.textContent = String(block.height);
    const when = document.createElement("em");
    when.textContent = new Date(block.time_ms).toISOString().slice(5, 16).replace("T", " ");
    const oddsLine = document.createElement("small");
    oddsLine.textContent = "1 in " + group(block.one_in);
    card.title = block.hash;
    card.append(fill, height, when, oddsLine);
    blocks.append(card);
  });

  const potTotal = (data.honeypots || []).reduce((sum, pot) => sum + pot.feathers, 0) || 1;
  const pots = document.querySelector("#ex-pots");
  pots.replaceChildren();
  (data.honeypots || []).forEach((pot) => {
    const card = document.createElement("article");
    card.className = "pot";
    const name = document.createElement("span");
    name.textContent = pot.scheme;
    const amount = document.createElement("strong");
    amount.textContent = pot.amount;
    const bar = document.createElement("i");
    bar.style.width = Math.round((pot.feathers / potTotal) * 100) + "%";
    const key = document.createElement("em");
    key.textContent = shortKey(pot.fingerprint);
    key.title = pot.fingerprint;
    card.append(name, amount, bar, key);
    pots.append(card);
  });

  const rich = document.querySelector("#ex-rich");
  rich.replaceChildren();
  if (!data.richest || data.richest.length === 0) {
    const empty = document.createElement("p");
    empty.className = "pill";
    empty.textContent = "No addresses yet";
    rich.append(empty);
  } else {
    data.richest.slice(0, 5).forEach((item, index) => {
      const row = document.createElement("p");
      row.className = "pill";
      const rank = document.createElement("b");
      rank.textContent = String(index + 1);
      const addr = document.createElement("button");
      addr.type = "button";
      addr.className = "addr";
      addr.dataset.address = item.address;
      addr.textContent = shortHash(item.address);
      addr.title = item.address;
      addr.setAttribute("aria-label", "Address " + shortHash(item.address));
      const amount = document.createElement("strong");
      amount.textContent = item.amount;
      row.append(rank, addr, amount);
      rich.append(row);
    });
  }
}

// Two-minute blocks. Ten seconds shows a new one soon after it lands.
const REFRESH_MS = 10000;
let snapshot = "";
let addressSnapshot = "";
let mempoolSnapshot = "";
let activeQuery = "";
let lookupSerial = 0;
let timer = 0;
let loading = false;
let hashReady = false;

function activitySignature(data) {
  const rows = (data.activity || []).map((row) =>
    [row.kind, row.pending, row.height, row.amount, row.txid, row.counterparty || "", row.fee || ""].join("|")
  );
  return [data.amount, data.spendable, data.outputs, data.truncated, rows.join(";")].join("\n");
}

function moveLabel(row) {
  if (row.pending && row.kind === "sent") return "Sending";
  if (row.pending && row.kind === "received") return "Receiving";
  if (row.kind === "mined") return "Mined";
  if (row.kind === "sent") return "Sent";
  return "Received";
}

function moveClass(row) {
  if (row.pending) return "kind kind-pending";
  if (row.kind === "sent") return "kind kind-sent";
  if (row.kind === "mined") return "kind kind-mined";
  return "kind kind-received";
}

function partyButton(address, prefix) {
  const wrap = document.createElement("span");
  wrap.append(document.createTextNode(prefix));
  const button = document.createElement("button");
  button.type = "button";
  button.className = "addr";
  button.dataset.address = address;
  button.textContent = shortHash(address);
  button.title = address;
  wrap.append(button);
  return wrap;
}

function paintMove(row) {
  const card = document.createElement("article");
  card.className = "move";
  const kind = document.createElement("b");
  kind.className = moveClass(row);
  kind.textContent = moveLabel(row);
  const amount = document.createElement("strong");
  amount.textContent = row.amount;
  const meta = document.createElement("em");
  const bits = [];
  if (row.pending) bits.push("pending");
  else if (row.height != null) bits.push("height " + row.height);
  if (row.time_ms) bits.push(new Date(row.time_ms).toISOString().slice(5, 16).replace("T", " "));
  if (row.fee) bits.push("fee " + row.fee);
  if (row.txid) bits.push(shortHash(row.txid));
  meta.textContent = bits.join(" · ");
  if (row.counterparty) {
    meta.append(document.createTextNode(" · "));
    meta.append(partyButton(row.counterparty, row.kind === "sent" ? "to " : "from "));
  }
  card.append(kind, amount, meta);
  return card;
}

function paintAddress(data, fromClick) {
  const out = document.querySelector("#ex-addr");
  const signature = activitySignature(data);
  if (signature === addressSnapshot && out.querySelector(".hero")) {
    if (fromClick) out.scrollIntoView({ block: "nearest" });
    return;
  }
  addressSnapshot = signature;
  out.replaceChildren();
  const card = document.createElement("section");
  card.className = "hero";
  const eye = document.createElement("p");
  eye.className = "eyebrow";
  eye.textContent = "Address";
  const amount = document.createElement("p");
  amount.className = "balance balance-sm";
  amount.textContent = data.amount;
  const who = document.createElement("p");
  who.className = "mono";
  who.textContent = data.address;
  const foot = document.createElement("p");
  foot.className = "hero-foot";
  let extra = data.outputs + (data.outputs === 1 ? " output" : " outputs");
  if (data.spendable_feathers !== data.feathers) extra += " · spendable " + data.spendable;
  foot.textContent = extra;
  card.append(eye, amount, who, foot);
  out.append(card);

  if (!Object.prototype.hasOwnProperty.call(data, "activity")) {
    const missing = document.createElement("p");
    missing.className = "moves-note";
    missing.textContent = "Activity is not available from this node.";
    out.append(missing);
  } else if (data.activity.length === 0) {
    const empty = document.createElement("p");
    empty.className = "moves-note";
    empty.textContent = "No sends or receives yet.";
    out.append(empty);
  } else {
    const list = document.createElement("div");
    list.className = "moves";
    data.activity.forEach((row) => list.append(paintMove(row)));
    out.append(list);
    if (data.truncated) {
      const note = document.createElement("p");
      note.className = "moves-note";
      note.textContent = "Latest " + data.activity.length + " movements.";
      out.append(note);
    }
  }
  if (fromClick) out.scrollIntoView({ block: "nearest" });
}

function paintMempool(data, error) {
  const root = document.querySelector("#ex-mempool");
  root.replaceChildren();
  if (!data) {
    const line = document.createElement("p");
    line.className = "pool-note";
    line.textContent = error || "Mempool is not available from this node.";
    root.append(line);
    return;
  }
  if (!data.txs || data.txs.length === 0) {
    const line = document.createElement("p");
    line.className = "pool-note";
    line.textContent = "Nothing pending.";
    root.append(line);
    return;
  }
  const list = document.createElement("div");
  list.className = "moves";
  data.txs.forEach((tx) => {
    const card = document.createElement("article");
    card.className = "move";
    const id = document.createElement("b");
    id.className = "kind kind-pending";
    id.textContent = shortHash(tx.txid);
    id.title = tx.txid;
    const fee = document.createElement("strong");
    fee.textContent = tx.fee ? "fee " + tx.fee : "no fee";
    const meta = document.createElement("em");
    const outs = tx.outputs || [];
    meta.textContent = tx.inputs + (tx.inputs === 1 ? " input" : " inputs") + " · " + outs.length + (outs.length === 1 ? " output" : " outputs");
    outs.forEach((output) => {
      meta.append(document.createTextNode(" · "));
      if (output.address) meta.append(partyButton(output.address, ""));
      else meta.append(document.createTextNode(output.kind || "output"));
      meta.append(document.createTextNode(" " + output.amount));
    });
    card.append(id, fee, meta);
    list.append(card);
  });
  root.append(list);
  if (data.truncated) {
    const more = document.createElement("p");
    more.className = "pool-note";
    more.textContent = "Showing " + data.txs.length + " of " + data.count + ".";
    root.append(more);
  }
}

function hashQuery() {
  const raw = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  if (!raw) return "";
  try {
    return decodeURIComponent(raw).trim();
  } catch {
    return "";
  }
}

function syncFromHash() {
  const q = hashQuery();
  if (q === activeQuery) return;
  activeQuery = q;
  addressSnapshot = "";
  lookupSerial += 1;
  document.querySelector("#ex-q").value = q;
  document.querySelector("#ex-addr").replaceChildren();
}

function selectAddress(q, fromClick) {
  const next = "#" + encodeURIComponent(q);
  if (location.hash !== next) history.pushState(null, "", next);
  activeQuery = q;
  addressSnapshot = "";
  lookupSerial += 1;
  document.querySelector("#ex-q").value = q;
  document.querySelector("#ex-addr").replaceChildren();
  return loadAddress(q, lookupSerial, fromClick);
}

document.querySelector("#ex-live").addEventListener("click", (event) => {
  const button = event.target.closest("[data-address]");
  if (!button || !button.dataset.address) return;
  selectAddress(button.dataset.address, true);
});

document.querySelector("#ex-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const q = document.querySelector("#ex-q").value.trim();
  if (!q) return;
  selectAddress(q, true);
});

async function loadAddress(q, serial, fromClick) {
  const out = document.querySelector("#ex-addr");
  const showPending = !out.querySelector(".hero");
  let pending = null;
  if (showPending) {
    out.replaceChildren();
    pending = document.createElement("p");
    pending.className = "hero-foot";
    pending.textContent = "Looking up…";
    out.append(pending);
  }
  try {
    const response = await fetch("/api/address?q=" + encodeURIComponent(q), { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    paintAddress(data, fromClick);
  } catch (err) {
    if (serial !== lookupSerial) return;
    if (pending) pending.textContent = err instanceof Error ? err.message : "Lookup failed.";
  }
}

async function refreshLookup() {
  const q = activeQuery;
  if (!q) return;
  await loadAddress(q, lookupSerial, false);
}

async function refreshMempool() {
  try {
    const response = await fetch("/api/mempool", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Mempool is not available from this node.");
    const next = JSON.stringify(data);
    if (next === mempoolSnapshot) return;
    mempoolSnapshot = next;
    paintMempool(data);
  } catch (err) {
    if (mempoolSnapshot) return;
    paintMempool(null, err instanceof Error ? err.message : "Mempool is not available from this node.");
  }
}

async function load() {
  if (loading) return;
  loading = true;
  try {
    const response = await fetch("/api/explorer", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The explorer is not connected to a node.");
    const next = JSON.stringify(data);
    if (next !== snapshot) {
      show(data);
      snapshot = next;
    }
    if (!hashReady) {
      hashReady = true;
      syncFromHash();
    }
    await refreshLookup();
    await refreshMempool();
  } catch (err) {
    if (live.hidden) {
      note.textContent = err instanceof Error ? err.message : "The explorer is not connected to a node.";
    }
  } finally {
    loading = false;
  }
}

function schedule() {
  window.clearTimeout(timer);
  timer = window.setTimeout(async () => {
    if (!document.hidden) await load();
    schedule();
  }, REFRESH_MS);
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) return;
  window.clearTimeout(timer);
  load().finally(schedule);
});

window.addEventListener("popstate", () => {
  syncFromHash();
  refreshLookup();
});

load().finally(schedule);
