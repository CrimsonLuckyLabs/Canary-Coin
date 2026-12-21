const note = document.querySelector("#ex-note");
const live = document.querySelector("#ex-live");

function group(value) {
  return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

const FEATHERS_PER_CANARY = 100000000n;
const COMPACT_HUNDREDTHS = 1000000n;

function asFeathers(feathers, amount) {
  if (feathers != null && feathers !== "") {
    try {
      return BigInt(feathers);
    } catch {
      /* fall through to the formatted amount */
    }
  }
  if (amount == null || amount === "") return null;
  const text = String(amount).trim().replace(/,/g, "");
  const match = text.match(/^(-?)(\d+)(?:\.(\d+))?(?:\s*CANARY)?$/i);
  if (!match) return null;
  const sign = match[1] ? -1n : 1n;
  const whole = BigInt(match[2]);
  const frac = (match[3] || "").padEnd(8, "0").slice(0, 8);
  return sign * (whole * FEATHERS_PER_CANARY + BigInt(frac || "0"));
}

function splitCanary(feathers) {
  const neg = feathers < 0n;
  const abs = neg ? -feathers : feathers;
  return {
    neg,
    whole: abs / FEATHERS_PER_CANARY,
    frac: abs % FEATHERS_PER_CANARY,
    abs,
  };
}

function exactNumber(feathers) {
  const parts = splitCanary(feathers);
  let text = group(parts.whole.toString());
  if (parts.frac !== 0n) {
    let frac = parts.frac.toString().padStart(8, "0");
    while (frac.endsWith("0")) frac = frac.slice(0, -1);
    text += "." + frac;
  }
  return (parts.neg ? "-" : "") + text;
}

function compactNumber(feathers) {
  const parts = splitCanary(feathers);
  const rounded = (parts.abs + COMPACT_HUNDREDTHS / 2n) / COMPACT_HUNDREDTHS;
  if (parts.abs > 0n && rounded === 0n) return exactNumber(feathers);
  const whole = rounded / 100n;
  const frac = rounded % 100n;
  const fracText = frac < 10n ? "0" + frac.toString() : frac.toString();
  return (parts.neg ? "-" : "") + group(whole.toString()) + "." + fracText;
}

function exactLabel(feathers) {
  return exactNumber(feathers) + " CANARY";
}

function compactLabel(feathers) {
  return compactNumber(feathers) + " CANARY";
}

function paintAmount(node, feathers, amount, mode) {
  if (!node) return;
  const value = asFeathers(feathers, amount);
  if (value == null) {
    node.textContent = amount || "—";
    node.removeAttribute("title");
    return;
  }
  const exact = exactLabel(value);
  node.title = exact;
  if (mode === "exact") {
    node.replaceChildren();
    node.textContent = exact;
    return;
  }
  if (mode === "exact-number") {
    node.replaceChildren();
    node.textContent = exactNumber(value);
    return;
  }
  node.replaceChildren();
  const amt = document.createElement("span");
  amt.className = "amt";
  if (mode === "compact-label") amt.textContent = compactLabel(value);
  else if (mode === "exact-hero") amt.textContent = exactNumber(value);
  else amt.textContent = compactNumber(value);
  node.append(amt);
  if (mode !== "compact-label" && mode !== "compact-number") {
    const unit = document.createElement("span");
    unit.className = "unit";
    unit.textContent = "CANARY";
    node.append(unit);
  }
}

function paintCompactAmount(node, feathers, amount) {
  paintAmount(node, feathers, amount, "compact-label");
}

function paintExactAmount(node, feathers, amount) {
  paintAmount(node, feathers, amount, "exact");
}

function amountLabel(feathers, amount, compact) {
  const value = asFeathers(feathers, amount);
  if (value == null) return amount || "—";
  return compact ? compactLabel(value) : exactLabel(value);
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
    parts.map((part) => part[0] + " " + amountLabel(part[1], part[2], false)).join(", ")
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
    paintCompactAmount(amount, part[1], part[2]);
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

// Same window rule as `estimate_hashrate` in canary-consensus. Used only when
// an older seed omits `hashrate`. This response has at most six recent
// blocks, so the fallback window is shorter than the seed's twenty.
const HASHRATE_MIN_SPAN_MS = 1000;
const HASHRATE_STALE_SPACINGS = 6;
const MAINNET_SPACING_MS = 120000;

function emptyHashrate() {
  return {
    hashes_per_second: null,
    display: "—",
    window_blocks: 0,
    window_ms: 0,
    idle_ms: 0,
    stale: false,
    basis: "Not enough blocks yet",
  };
}

function formatDuration(ms) {
  const secs = ms / 1000n;
  if (secs < 60n) return secs.toString() + "s";
  const mins = secs / 60n;
  if (mins < 60n) return mins.toString() + "m";
  const hours = mins / 60n;
  if (hours < 48n) return hours.toString() + "h";
  return (hours / 24n).toString() + "d";
}

function basisLine(blocks, stale, idleMs) {
  const phrase = blocks === 1 ? "1 block" : blocks + " blocks";
  if (stale) return "Idle " + formatDuration(idleMs) + " · est. from " + phrase;
  return "Est. from " + phrase;
}

function formatHashrate(hps) {
  const units = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
  if (hps === 0n) return "0 H/s";
  const thousand = 1000n;
  let unit = 0;
  let whole = hps;
  let frac = 0n;
  while (whole >= thousand && unit + 1 < units.length) {
    frac = whole % thousand;
    whole = whole / thousand;
    unit += 1;
  }
  if (unit === 0 || whole >= thousand) return whole.toString() + " " + units[unit];
  const wholeN = Number(whole);
  const fracN = Number(frac);
  if (wholeN >= 100) return wholeN + " " + units[unit];
  if (wholeN >= 10) {
    const tenth = Math.floor(fracN / 100);
    if (tenth === 0) return wholeN + " " + units[unit];
    return wholeN + "." + tenth + " " + units[unit];
  }
  const hundredths = Math.floor(fracN / 10);
  if (hundredths === 0) return wholeN + " " + units[unit];
  if (hundredths % 10 === 0) return wholeN + "." + hundredths / 10 + " " + units[unit];
  const padded = hundredths < 10 ? "0" + hundredths : String(hundredths);
  return wholeN + "." + padded + " " + units[unit];
}

function estimateHashrate(recent, nowMs, spacingMs) {
  const rows = [];
  for (const block of recent || []) {
    if (!block) continue;
    let expected;
    try {
      expected = BigInt(block.one_in);
    } catch {
      continue;
    }
    const height = Number(block.height);
    const time = Number(block.time_ms);
    if (!Number.isFinite(height) || !Number.isFinite(time) || time < 0) continue;
    rows.push({
      height: Math.trunc(height),
      time_ms: BigInt(Math.trunc(time)),
      expected,
    });
  }
  rows.sort((a, b) => a.height - b.height);
  if (rows.length < 2) return emptyHashrate();
  let cursor = 0;
  let work = 0n;
  let counted = 0;
  let start = null;
  let lastGood = null;
  for (let i = 1; i < rows.length; i++) {
    const dt = rows[i].time_ms - rows[cursor].time_ms;
    if (dt <= 0n) continue;
    if (rows[i].expected <= 0n) {
      cursor = i;
      continue;
    }
    if (start === null) start = rows[cursor].time_ms;
    work += rows[i].expected;
    counted += 1;
    lastGood = rows[i].time_ms;
    cursor = i;
  }
  if (start === null || lastGood === null || counted === 0 || work <= 0n) return emptyHashrate();
  const now = BigInt(Math.max(0, Math.trunc(Number(nowMs) || 0)));
  const tip = rows[rows.length - 1].time_ms;
  const idle = now > tip ? now - tip : 0n;
  const end = now > lastGood ? now : lastGood;
  const span = end - start;
  if (span < BigInt(HASHRATE_MIN_SPAN_MS)) return emptyHashrate();
  const hps = (work * 1000n) / span;
  const spacing = BigInt(spacingMs > 0 ? Math.trunc(spacingMs) : MAINNET_SPACING_MS);
  const stale = spacing > 0n && idle > spacing * BigInt(HASHRATE_STALE_SPACINGS);
  return {
    hashes_per_second: hps.toString(),
    display: formatHashrate(hps),
    window_blocks: counted,
    window_ms: span > BigInt(Number.MAX_SAFE_INTEGER) ? 0 : Number(span),
    idle_ms: idle > BigInt(Number.MAX_SAFE_INTEGER) ? 0 : Number(idle),
    stale,
    basis: basisLine(counted, stale, idle),
  };
}

function hashrateFrom(data) {
  if (data && data.hashrate && data.hashrate.display) return data.hashrate;
  return estimateHashrate(data && data.recent, Date.now(), MAINNET_SPACING_MS);
}

function applyHashrate(data) {
  const value = document.querySelector("#ex-power");
  const basis = document.querySelector("#ex-power-basis");
  if (!value || !basis) return;
  const est = hashrateFrom(data);
  value.textContent = est.display || "—";
  basis.textContent = est.basis || "";
  basis.classList.toggle("is-stale", !!est.stale);
  if (est.hashes_per_second) value.title = est.hashes_per_second + " H/s";
  else value.removeAttribute("title");
}

function chainSignature(data) {
  if (!data || typeof data !== "object") return JSON.stringify(data);
  const rest = Object.assign({}, data);
  delete rest.hashrate;
  return JSON.stringify(rest);
}

function schemeLabel(scheme) {
  if (scheme === "falcon-512") return "Falcon-512";
  if (scheme === "ml-dsa-65") return "ML-DSA-65";
  if (scheme === "falcon-1024") return "Falcon-1024";
  if (scheme === "slh-dsa-shake-128s") return "SLH-DSA-SHAKE-128s";
  return scheme || "";
}

function setText(selector, value) {
  const node = document.querySelector(selector);
  if (node) node.textContent = value;
}

function paintChrome(data) {
  const status = ladderName(data.ladder && data.ladder.status);
  setText("#kpi-height", data.height == null ? "—" : group(data.height));
  setText("#kpi-height-foot", (data.network || "mainnet") + " · maturity " + data.maturity);
  const supply = data.supply || {};
  paintAmount(
    document.querySelector("#ex-circ-hero"),
    supply.circulating_feathers,
    supply.circulating,
    "hero"
  );
  const tip = data.tip ? "tip " + shortHash(data.tip) : "";
  setText("#ex-tip", tip);
  const tipNode = document.querySelector("#ex-tip");
  if (tipNode && data.tip) tipNode.title = data.tip;
  setText("#kpi-ladder", status);
  const ladderKpi = document.querySelector("#kpi-ladder");
  if (ladderKpi) {
    ladderKpi.classList.remove("green", "amber", "red");
    ladderKpi.classList.add((data.ladder && data.ladder.status) || "green");
  }
  setText(
    "#kpi-ladder-foot",
    schemeLabel(data.ladder && data.ladder.active) +
      " · dim " +
      (data.ladder && data.ladder.max_solved_dimension != null ? data.ladder.max_solved_dimension : "—")
  );
  paintAmount(document.querySelector("#kpi-supply"), supply.circulating_feathers, supply.circulating, "hero");
  paintAmount(document.querySelector("#kpi-maturing"), supply.immature_feathers, supply.immature, "compact-number");
  paintAmount(document.querySelector("#kpi-ladder-supply"), supply.ladder_feathers, supply.ladder, "compact-number");
  paintAmount(document.querySelector("#kpi-burned"), supply.burned_feathers, supply.burned, "compact-number");
  setText("#hdr-height", "h " + (data.height == null ? "—" : group(data.height)));
  setText("#hdr-status", status);
  const dot = document.querySelector("#hdr-dot");
  if (dot) {
    dot.classList.add("is-live");
    dot.classList.remove("is-error");
  }
  document.querySelectorAll("#ex-rungs [data-scheme]").forEach((item) => {
    item.classList.toggle("is-active", item.dataset.scheme === (data.ladder && data.ladder.active));
  });
}

function show(data) {
  note.hidden = true;
  live.hidden = false;
  paintAmount(
    document.querySelector("#ex-circ"),
    data.supply && data.supply.circulating_feathers,
    data.supply && data.supply.circulating,
    "hero"
  );
  document.querySelector("#ex-height").textContent =
    data.network + " · height " + group(data.height) + " · maturity " + data.maturity;
  paintChrome(data);
  drawMeter(data);
  drawDial(data.ladder.status);
  let detail = data.ladder.active + " · dimension " + data.ladder.max_solved_dimension;
  if (data.ladder.tripped) detail += " · honeypot spent";
  if (data.ladder.migration_deadline != null) detail += " · moves at " + data.ladder.migration_deadline;
  document.querySelector("#ex-ladder-detail").textContent = detail;

  const points = data.difficulty || [];
  const latest = points[points.length - 1];
  const oddsText = latest ? "1 in " + group(latest.one_in) : "";
  document.querySelector("#ex-odds").textContent = oddsText;
  setText("#ex-odds-hero", oddsText);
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
    paintCompactAmount(amount, pot.feathers, pot.amount);
    const bar = document.createElement("i");
    bar.style.width = Math.round((pot.feathers / potTotal) * 100) + "%";
    const key = document.createElement("em");
    key.textContent = shortKey(pot.fingerprint);
    key.title = pot.fingerprint;
    card.append(name, amount, bar, key);
    if (pot.fingerprint) card.append(copyButton(pot.fingerprint, "Copy fingerprint"));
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
      paintCompactAmount(amount, item.feathers, item.amount);
      row.append(rank, addr, copyButton(item.address, "Copy"), amount);
      rich.append(row);
    });
  }
  applyHashrate(data);
}

// Two-minute blocks. Ten seconds shows a new one soon after it lands.
const REFRESH_MS = 10000;
let snapshot = "";
let activeQuery = "";
let lookupSerial = 0;
let timer = 0;
let loading = false;
let hashReady = false;

const PAGE = 20;
const MAX_OFFSET = PAGE * 20;
let addrState = null;
let poolState = { first: [], extra: [], hasMore: false, next: 0, done: false, sig: "" };
let paging = "";

function moveKey(row) {
  return [row.kind, row.pending ? 1 : 0, row.txid || "", row.height == null ? "" : row.height, row.amount || ""].join("|");
}

function txKey(tx) {
  return tx.txid || "";
}

function moreButton(kind) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "more";
  button.dataset.more = kind;
  button.textContent = "Load more";
  return button;
}

function keepPlace(draw) {
  const y = window.scrollY;
  draw();
  if (window.scrollY !== y) window.scrollTo(0, y);
}

function pageHasMore(data) {
  return data.has_more === true && typeof data.offset === "number" && data.offset < MAX_OFFSET;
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
  paintExactAmount(amount, row.feathers, row.amount);
  const meta = document.createElement("em");
  const bits = [];
  if (row.pending) bits.push("pending");
  else if (row.height != null) bits.push("height " + row.height);
  if (row.time_ms) bits.push(new Date(row.time_ms).toISOString().slice(5, 16).replace("T", " "));
  if (row.fee) bits.push("fee " + amountLabel(row.fee_feathers, row.fee, false));
  if (row.txid) bits.push(shortHash(row.txid));
  meta.textContent = bits.join(" · ");
  if (row.counterparty) {
    meta.append(document.createTextNode(" · "));
    meta.append(partyButton(row.counterparty, row.kind === "sent" ? "to " : "from "));
  }
  card.append(kind, amount, meta);
  return card;
}

function addressRows() {
  if (!addrState) return [];
  return addrState.first.concat(addrState.extra);
}

function poolRows() {
  return poolState.first.concat(poolState.extra);
}

function paintAddress(fromClick) {
  const out = document.querySelector("#ex-addr");
  if (!addrState) {
    out.replaceChildren();
    return;
  }
  const data = addrState.hero;
  const rows = addressRows();
  const signature = [data.amount, data.spendable, data.outputs, addrState.hasMore, rows.map(moveKey).join(";")].join("\n");
  if (signature === addrState.sig && out.querySelector(".hero")) {
    if (fromClick) out.scrollIntoView({ block: "nearest" });
    return;
  }
  addrState.sig = signature;
  const draw = () => {
    out.replaceChildren();
    const card = document.createElement("section");
    card.className = "hero";
    const eye = document.createElement("p");
    eye.className = "eyebrow";
    eye.textContent = "Address";
    const amount = document.createElement("p");
    amount.className = "balance balance-sm";
    paintAmount(amount, data.feathers, data.amount, "exact-hero");
    const who = document.createElement("p");
    who.className = "mono";
    who.textContent = data.address;
    const foot = document.createElement("p");
    foot.className = "hero-foot";
    let extra = data.outputs + (data.outputs === 1 ? " output" : " outputs");
    if (data.spendable_feathers !== data.feathers) {
      extra += " · spendable " + amountLabel(data.spendable_feathers, data.spendable, false);
    }
    foot.textContent = extra;
    const row = document.createElement("div");
    row.className = "addr-row";
    row.append(who, copyButton(data.address, "Copy"));
    card.append(eye, amount, row, foot);
    out.append(card);
    if (!Object.prototype.hasOwnProperty.call(data, "activity") && rows.length === 0) {
      const missing = document.createElement("p");
      missing.className = "moves-note";
      missing.textContent = "Activity is not available from this node.";
      out.append(missing);
    } else if (rows.length === 0) {
      const empty = document.createElement("p");
      empty.className = "moves-note";
      empty.textContent = "No sends or receives yet.";
      out.append(empty);
    } else {
      const list = document.createElement("div");
      list.className = "moves";
      rows.forEach((row) => list.append(paintMove(row)));
      out.append(list);
      if (addrState.hasMore) out.append(moreButton("addr"));
      else if (data.truncated && typeof data.has_more !== "boolean") {
        const note = document.createElement("p");
        note.className = "moves-note";
        note.textContent = "Latest " + rows.length + " movements.";
        out.append(note);
      }
    }
  };
  if (fromClick) {
    draw();
    out.scrollIntoView({ block: "nearest" });
  } else {
    keepPlace(draw);
  }
}

function paintTx(tx) {
  const card = document.createElement("article");
  card.className = "move";
  const id = document.createElement("b");
  id.className = "kind kind-pending";
  id.textContent = shortHash(tx.txid);
  id.title = tx.txid;
  const fee = document.createElement("strong");
  if (tx.fee) {
    fee.textContent = "fee " + amountLabel(tx.fee_feathers, tx.fee, false);
    const feeValue = asFeathers(tx.fee_feathers, tx.fee);
    if (feeValue != null) fee.title = exactLabel(feeValue);
  } else {
    fee.textContent = "no fee";
  }
  const meta = document.createElement("em");
  const outs = tx.outputs || [];
  meta.textContent = tx.inputs + (tx.inputs === 1 ? " input" : " inputs") + " · " + outs.length + (outs.length === 1 ? " output" : " outputs");
  outs.forEach((output) => {
    meta.append(document.createTextNode(" · "));
    if (output.address) meta.append(partyButton(output.address, ""));
    else meta.append(document.createTextNode(output.kind || "output"));
    meta.append(document.createTextNode(" " + amountLabel(output.feathers, output.amount, false)));
  });
  card.append(id, fee, meta);
  return card;
}

function paintMempool(error) {
  const root = document.querySelector("#ex-mempool");
  const rows = poolRows();
  const signature = error || [poolState.hasMore, rows.map(txKey).join(";")].join("\n");
  if (!error && signature === poolState.sig && root.childElementCount) return;
  poolState.sig = signature;
  keepPlace(() => {
    root.replaceChildren();
    if (error && rows.length === 0) {
      const line = document.createElement("p");
      line.className = "pool-note";
      line.textContent = error;
      root.append(line);
      return;
    }
    if (rows.length === 0) {
      const line = document.createElement("p");
      line.className = "pool-note";
      line.textContent = "Nothing pending.";
      root.append(line);
      return;
    }
    const list = document.createElement("div");
    list.className = "moves";
    rows.forEach((tx) => list.append(paintTx(tx)));
    root.append(list);
    if (poolState.hasMore) root.append(moreButton("pool"));
  });
}

function rememberPool(data) {
  const fresh = data.txs || [];
  const freshKeys = new Set(fresh.map(txKey));
  if (poolState.extra.length) {
    const dropped = poolState.first.filter((tx) => !freshKeys.has(txKey(tx)));
    const extraKeys = new Set(poolState.extra.map(txKey));
    for (let i = dropped.length - 1; i >= 0; i -= 1) {
      const key = txKey(dropped[i]);
      if (!extraKeys.has(key)) {
        poolState.extra.unshift(dropped[i]);
        extraKeys.add(key);
      }
    }
    poolState.extra = poolState.extra.filter((tx) => !freshKeys.has(txKey(tx)));
  }
  poolState.first = fresh;
  if (typeof data.has_more !== "boolean") {
    poolState.hasMore = false;
    poolState.done = true;
    return;
  }
  if (!data.has_more) {
    poolState.extra = [];
    poolState.hasMore = false;
    poolState.done = true;
    poolState.next = fresh.length;
    return;
  }
  if (!poolState.done) {
    poolState.hasMore = true;
    if (!poolState.extra.length) {
      poolState.next = (typeof data.offset === "number" ? data.offset : 0) + fresh.length;
    }
  }
}

function rememberAddress(data) {
  const fresh = data.activity || [];
  const freshKeys = new Set(fresh.map(moveKey));
  if (addrState.extra.length) {
    const dropped = addrState.first.filter((row) => !freshKeys.has(moveKey(row)));
    const extraKeys = new Set(addrState.extra.map(moveKey));
    for (let i = dropped.length - 1; i >= 0; i -= 1) {
      const key = moveKey(dropped[i]);
      if (!extraKeys.has(key)) {
        addrState.extra.unshift(dropped[i]);
        extraKeys.add(key);
      }
    }
    addrState.extra = addrState.extra.filter((row) => !freshKeys.has(moveKey(row)));
  }
  addrState.first = fresh;
  addrState.hero = data;
  if (typeof data.has_more !== "boolean") {
    addrState.hasMore = false;
    addrState.done = true;
    return;
  }
  if (!data.has_more) {
    addrState.extra = [];
    addrState.hasMore = false;
    addrState.done = true;
    addrState.next = fresh.length;
    return;
  }
  if (!addrState.done) {
    addrState.hasMore = true;
    if (!addrState.extra.length) addrState.next = fresh.length;
  }
}

function blankAddress(q, data) {
  const rows = data.activity || [];
  addrState = {
    q,
    first: rows,
    extra: [],
    hasMore: pageHasMore(data),
    next: (typeof data.offset === "number" ? data.offset : 0) + rows.length,
    done: !pageHasMore(data),
    hero: data,
    sig: "",
  };
}

function looksLikeAddress(value) {
  return /^(canary1|dcanary1|tcanary1)[0-9a-z]+$/i.test(value || "");
}

function hashQuery() {
  const raw = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  if (!raw) return "";
  try {
    const q = decodeURIComponent(raw).trim();
    return looksLikeAddress(q) ? q : "";
  } catch {
    return "";
  }
}

const SECTION_IDS = ["explorer", "ladder", "blocks", "mempool", "address", "pool", "about", "specs", "start"];

function sectionHash() {
  const raw = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  if (!raw) return "";
  try {
    const id = decodeURIComponent(raw).trim();
    return SECTION_IDS.indexOf(id) !== -1 ? id : "";
  } catch {
    return "";
  }
}

function markNav() {
  const current = sectionHash() || (hashQuery() ? "address" : "explorer");
  document.querySelectorAll(".desk-nav a, .sheet-nav a").forEach((link) => {
    const href = link.getAttribute("href") || "";
    const id = href.startsWith("#") ? href.slice(1) : "";
    link.classList.toggle("is-active", id === current);
  });
}

function scrollToSection() {
  const id = sectionHash();
  if (!id) return;
  const node = document.getElementById(id);
  if (node) node.scrollIntoView();
}

function syncFromHash() {
  const q = hashQuery();
  if (q === activeQuery) return;
  activeQuery = q;
  lookupSerial += 1;
  addrState = null;
  document.querySelector("#ex-q").value = q;
  document.querySelector("#ex-addr").replaceChildren();
}

function selectAddress(q, fromClick) {
  const next = "#" + encodeURIComponent(q);
  if (location.hash !== next) history.pushState(null, "", next);
  activeQuery = q;
  lookupSerial += 1;
  addrState = null;
  document.querySelector("#ex-q").value = q;
  document.querySelector("#ex-addr").replaceChildren();
  return loadAddress(q, lookupSerial, fromClick);
}

document.addEventListener("click", (event) => {
  const copy = event.target.closest("[data-copy]");
  if (copy && copy.dataset.copy) {
    copyText(copy.dataset.copy, copy);
    return;
  }
  const more = event.target.closest("[data-more]");
  if (more) {
    if (more.dataset.more === "pool") loadMorePool();
    else loadMoreAddress();
    return;
  }
  const button = event.target.closest("[data-address]");
  if (!button || !button.dataset.address) return;
  closeSheets();
  selectAddress(button.dataset.address, true);
});

document.querySelector("#ex-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const q = document.querySelector("#ex-q").value.trim();
  if (!q) return;
  closeSheets();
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
    const response = await fetch("/api/address?q=" + encodeURIComponent(q) + "&offset=0", { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    blankAddress(q, data);
    paintAddress(fromClick);
  } catch (err) {
    if (serial !== lookupSerial) return;
    if (pending) pending.textContent = err instanceof Error ? err.message : "Lookup failed.";
  }
}

async function loadMoreAddress() {
  if (!addrState || !addrState.hasMore || paging) return;
  paging = "addr";
  const button = document.querySelector('#ex-addr [data-more="addr"]');
  if (button) {
    button.disabled = true;
    button.textContent = "Loading…";
  }
  const q = addrState.q;
  const offset = addrState.next;
  const serial = lookupSerial;
  try {
    const response = await fetch("/api/address?q=" + encodeURIComponent(q) + "&offset=" + offset, { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial || !addrState || addrState.q !== q) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    if (!pageHasMore(data) && data.has_more !== false) {
      addrState.hasMore = false;
      addrState.done = true;
      paintAddress(false);
      return;
    }
    const seen = new Set(addressRows().map(moveKey));
    for (const row of data.activity || []) {
      const key = moveKey(row);
      if (seen.has(key)) continue;
      addrState.extra.push(row);
      seen.add(key);
    }
    addrState.next = data.offset + (data.activity || []).length;
    addrState.hasMore = pageHasMore(data);
    addrState.done = !addrState.hasMore;
    paintAddress(false);
  } catch (err) {
    if (button && button.isConnected) {
      button.disabled = false;
      button.textContent = "Load more";
    }
  } finally {
    if (paging === "addr") paging = "";
  }
}

async function refreshLookup() {
  const q = activeQuery;
  if (!q || paging === "addr") return;
  const serial = lookupSerial;
  try {
    const response = await fetch("/api/address?q=" + encodeURIComponent(q) + "&offset=0", { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial || paging === "addr") return;
    if (!response.ok) return;
    if (!addrState || addrState.q !== q) blankAddress(q, data);
    else rememberAddress(data);
    paintAddress(false);
  } catch {
    return;
  }
}

async function loadMorePool() {
  if (!poolState.hasMore || paging) return;
  paging = "pool";
  const button = document.querySelector('#ex-mempool [data-more="pool"]');
  if (button) {
    button.disabled = true;
    button.textContent = "Loading…";
  }
  const offset = poolState.next;
  try {
    const response = await fetch("/api/mempool?offset=" + offset, { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Mempool is not available from this node.");
    if (typeof data.offset !== "number" || typeof data.has_more !== "boolean") {
      poolState.hasMore = false;
      poolState.done = true;
      paintMempool();
      return;
    }
    const seen = new Set(poolRows().map(txKey));
    for (const tx of data.txs || []) {
      const key = txKey(tx);
      if (seen.has(key)) continue;
      poolState.extra.push(tx);
      seen.add(key);
    }
    poolState.next = data.offset + (data.txs || []).length;
    poolState.hasMore = pageHasMore(data);
    poolState.done = !poolState.hasMore;
    paintMempool();
  } catch (err) {
    if (button && button.isConnected) {
      button.disabled = false;
      button.textContent = "Load more";
    }
  } finally {
    if (paging === "pool") paging = "";
  }
}

async function refreshMempool() {
  if (paging === "pool") return;
  try {
    const response = await fetch("/api/mempool?offset=0", { cache: "no-store" });
    const data = await response.json();
    if (paging === "pool") return;
    if (!response.ok) throw new Error(data.error || "Mempool is not available from this node.");
    rememberPool(data);
    paintMempool();
  } catch (err) {
    if (poolRows().length) return;
    paintMempool(err instanceof Error ? err.message : "Mempool is not available from this node.");
  }
}

async function load() {
  if (loading) return;
  loading = true;
  try {
    const response = await fetch("/api/explorer", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The explorer is not connected to a node.");
    const next = chainSignature(data);
    if (next !== snapshot) {
      show(data);
      snapshot = next;
    } else {
      applyHashrate(data);
    }
    if (!hashReady) {
      hashReady = true;
      syncFromHash();
      scrollToSection();
      markNav();
    }
    await refreshLookup();
    await refreshMempool();
  } catch (err) {
    if (live.hidden) {
      note.textContent = err instanceof Error ? err.message : "The explorer is not connected to a node.";
    }
    setText("#hdr-height", live.hidden ? "Offline" : document.querySelector("#hdr-height").textContent);
    setText("#hdr-status", live.hidden ? "no node" : document.querySelector("#hdr-status").textContent);
    const dot = document.querySelector("#hdr-dot");
    if (dot && live.hidden) {
      dot.classList.add("is-error");
      dot.classList.remove("is-live");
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
  markNav();
});

window.addEventListener("hashchange", () => {
  markNav();
});

function copyButton(value, label) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  button.dataset.copy = value;
  button.textContent = "Copy";
  button.setAttribute("aria-label", label || "Copy");
  return button;
}

async function copyText(value, button) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(value);
    } else {
      const area = document.createElement("textarea");
      area.value = value;
      document.body.append(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    if (button) {
      button.textContent = "Copied";
      window.setTimeout(() => {
        if (button.isConnected) button.textContent = "Copy";
      }, 1200);
    }
  } catch {
    if (button) button.textContent = "Copy";
  }
}

const desktopQuery = window.matchMedia("(min-width: 960px)");
let openSheet = "";
let lockedScrollY = 0;

function isDesktop() {
  return desktopQuery.matches;
}

function placeForm() {
  const form = document.querySelector("#ex-form");
  const headerSlot = document.querySelector("#header-search");
  const searchSlot = document.querySelector("#search-slot");
  if (!form || !headerSlot || !searchSlot) return;
  const target = isDesktop() ? headerSlot : searchSlot;
  if (form.parentElement === target) return;
  const input = document.querySelector("#ex-q");
  const restoreFocus = Boolean(input && document.activeElement === input);
  target.append(form);
  if (restoreFocus && input) input.focus({ preventScroll: true });
}

function syncFolds() {
  document.querySelectorAll("details.fold").forEach((fold, index) => {
    if (isDesktop()) fold.open = true;
    else if (!fold.dataset.user) fold.open = index === 0;
  });
}

function closeSheets() {
  const backdrop = document.querySelector("#sheet-backdrop");
  const search = document.querySelector("#search-sheet");
  const menu = document.querySelector("#menu-sheet");
  const searchBtn = document.querySelector("#btn-search");
  const menuBtn = document.querySelector("#btn-menu");
  if (search) search.hidden = true;
  if (menu) menu.hidden = true;
  if (backdrop) backdrop.hidden = true;
  if (searchBtn) searchBtn.setAttribute("aria-expanded", "false");
  if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
  const restore = document.body.classList.contains("sheet-open");
  document.body.classList.remove("sheet-open");
  document.documentElement.classList.remove("sheet-open");
  openSheet = "";
  if (restore) window.scrollTo(0, lockedScrollY);
}

function openSheetNamed(name) {
  if (!document.body.classList.contains("sheet-open")) lockedScrollY = window.scrollY;
  closeSheets();
  const backdrop = document.querySelector("#sheet-backdrop");
  const sheet = document.querySelector(name === "search" ? "#search-sheet" : "#menu-sheet");
  const button = document.querySelector(name === "search" ? "#btn-search" : "#btn-menu");
  if (!sheet || !backdrop) return;
  placeForm();
  sheet.hidden = false;
  backdrop.hidden = false;
  if (button) button.setAttribute("aria-expanded", "true");
  document.documentElement.classList.add("sheet-open");
  document.body.classList.add("sheet-open");
  openSheet = name;
  if (window.scrollY !== lockedScrollY) window.scrollTo(0, lockedScrollY);
  if (name === "search") {
    const input = document.querySelector("#ex-q");
    if (input) input.focus({ preventScroll: true });
  }
}

document.querySelector("#btn-search").addEventListener("click", () => {
  if (openSheet === "search") closeSheets();
  else openSheetNamed("search");
});
document.querySelector("#btn-menu").addEventListener("click", () => {
  if (openSheet === "menu") closeSheets();
  else openSheetNamed("menu");
});
document.querySelector("#btn-search-page").addEventListener("click", () => {
  openSheetNamed("search");
});
document.querySelector("#sheet-backdrop").addEventListener("click", closeSheets);
document.querySelectorAll("[data-close-sheet]").forEach((button) => {
  button.addEventListener("click", closeSheets);
});
document.querySelector("#menu-sheet").addEventListener("click", (event) => {
  const link = event.target.closest("a");
  if (link) closeSheets();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeSheets();
});
document.querySelectorAll("details.fold").forEach((fold) => {
  fold.addEventListener("toggle", () => {
    if (!isDesktop()) fold.dataset.user = "1";
  });
});

function onViewport() {
  placeForm();
  syncFolds();
  if (isDesktop()) closeSheets();
}

desktopQuery.addEventListener("change", onViewport);
onViewport();
markNav();
if (sectionHash()) scrollToSection();

fetch("version.json", { cache: "no-store" })
  .then((response) => (response.ok ? response.json() : null))
  .then((info) => {
    if (!info) return;
    const link = document.querySelector("#dl-link");
    if (link && info.download_url) link.href = info.download_url;
    const line = document.querySelector("#ver-line");
    if (line) {
      const bits = [];
      if (info.version) bits.push("Site build " + info.version);
      if (info.summary) bits.push(info.summary);
      line.textContent = bits.join(" · ");
    }
  })
  .catch(() => {});

load().finally(schedule);
