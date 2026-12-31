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
    card.dataset.block = String(block.height);
    card.tabIndex = 0;
    card.setAttribute("role", "button");
    card.setAttribute("aria-label", "Block " + block.height);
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
  if (sectionHash()) scrollToSection();
}

// Two-minute blocks. Ten seconds shows a new one soon after it lands.
const REFRESH_MS = 10000;
let snapshot = "";
let activeQuery = "";
let activeKind = "";
let lookupSerial = 0;
let txState = null;
let blockState = null;
let tokenState = null;
let contractState = null;
let timer = 0;
let loading = false;
let routeReady = false;

const PAGE = 20;
const MAX_OFFSET = PAGE * 20;
let addrState = null;
let poolState = { first: [], extra: [], hasMore: false, next: 0, done: false, sig: "", ready: false };
let paging = "";
const OFFLINE_AFTER_MISSES = 3;
let explorerMisses = 0;
let mempoolMisses = 0;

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

function routeHash(kind, q) {
  if (kind === "tx") return "#tx/" + encodeURIComponent(q);
  if (kind === "token") return "#token/" + encodeURIComponent(q);
  if (kind === "contract") return "#contract/" + encodeURIComponent(q);
  if (kind === "block") return "#block/" + encodeURIComponent(q);
  return "#" + encodeURIComponent(q);
}

function looksLikeContract(value) {
  return /^[0-9a-fA-F]{64}\/[0-9]+$/.test(value || "");
}

function contractKey(txid, vout) {
  return String(txid).toLowerCase() + "/" + String(vout);
}

function hashLink(kind, value, label) {
  const link = document.createElement("a");
  link.className = "hash-link";
  link.href = routeHash(kind, value);
  link.textContent = label == null ? shortHash(value) : label;
  link.title = String(value);
  return link;
}

function partyButton(address, prefix) {
  const wrap = document.createElement("span");
  wrap.append(document.createTextNode(prefix));
  wrap.append(hashLink("address", address));
  return wrap;
}

function paintMove(row) {
  const card = document.createElement("article");
  card.className = "move";
  if (row.txid) {
    card.dataset.txid = row.txid;
    card.tabIndex = 0;
    card.setAttribute("role", "button");
    card.setAttribute("aria-label", "Transaction " + shortHash(row.txid));
    card.classList.add("move-tx");
  }
  const kind = document.createElement("b");
  kind.className = moveClass(row);
  kind.textContent = moveLabel(row);
  const amount = document.createElement("strong");
  paintCompactAmount(amount, row.feathers, row.amount);
  const value = asFeathers(row.feathers, row.amount);
  if (value != null) amount.title = exactLabel(value);
  const meta = document.createElement("em");
  let started = false;
  function addSep() {
    if (started) meta.append(document.createTextNode(" · "));
    started = true;
  }
  if (row.pending) {
    addSep();
    meta.append(document.createTextNode("pending"));
  } else if (row.height != null) {
    addSep();
    meta.append(hashLink("block", String(row.height), "height " + row.height));
  }
  if (row.time_ms) {
    addSep();
    meta.append(document.createTextNode(new Date(row.time_ms).toISOString().slice(5, 16).replace("T", " ")));
  }
  if (row.fee) {
    addSep();
    meta.append(document.createTextNode("fee " + amountLabel(row.fee_feathers, row.fee, true)));
  }
  if (row.detail) {
    addSep();
    meta.append(document.createTextNode(row.detail));
  }
  if (row.txid) {
    addSep();
    meta.append(hashLink("tx", row.txid));
  }
  if (row.counterparty) {
    addSep();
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

function detailRoot() {
  return document.querySelector("#detail");
}

function showOverview() {
  document.body.classList.remove("detail-view");
  const overview = document.querySelector("#overview");
  const detail = detailRoot();
  if (overview) overview.hidden = false;
  if (detail) {
    detail.hidden = true;
    detail.replaceChildren();
  }
  document.title = "Canary · $CANARY explorer";
}

function showDetail() {
  document.body.classList.add("detail-view");
  const overview = document.querySelector("#overview");
  const detail = detailRoot();
  if (overview) overview.hidden = true;
  if (detail) detail.hidden = false;
}

function backLink() {
  const link = document.createElement("a");
  link.className = "detail-back";
  link.href = "#explorer";
  link.textContent = "← Back to Explorer";
  return link;
}

function detailMessage(text, isError) {
  const detail = detailRoot();
  detail.replaceChildren();
  detail.append(backLink());
  const line = document.createElement("p");
  line.className = isError ? "detail-error" : "detail-pending";
  line.textContent = text;
  detail.append(line);
}

function paintAmountChip(node, feathers, amount) {
  paintCompactAmount(node, feathers, amount);
  const value = asFeathers(feathers, amount);
  if (value != null) node.title = exactLabel(value);
}

function paintAddress(fromNav) {
  const out = detailRoot();
  if (!addrState) {
    out.replaceChildren();
    return;
  }
  const data = addrState.hero;
  const rows = addressRows();
  const signature = [data.amount, data.spendable, data.outputs, addrState.hasMore, rows.map(moveKey).join(";"), JSON.stringify(data.tokens || []), JSON.stringify(data.contracts || [])].join("\n");
  if (signature === addrState.sig && out.querySelector(".hero")) return;
  addrState.sig = signature;
  const draw = () => {
    out.replaceChildren();
    out.append(backLink());
    const head = document.createElement("div");
    head.className = "detail-head";
    const titles = document.createElement("div");
    const kicker = document.createElement("p");
    kicker.className = "detail-kicker";
    kicker.textContent = "Address";
    const title = document.createElement("h1");
    title.textContent = "Address";
    titles.append(kicker, title);
    head.append(titles);
    out.append(head);

    const card = document.createElement("section");
    card.className = "hero";
    const eye = document.createElement("p");
    eye.className = "eyebrow";
    eye.textContent = "Balance";
    const amount = document.createElement("p");
    amount.className = "balance balance-sm";
    paintAmount(amount, data.feathers, data.amount, "hero");
    const who = document.createElement("p");
    who.className = "mono hash-full";
    who.textContent = data.address;
    const foot = document.createElement("p");
    foot.className = "hero-foot";
    let extra = data.outputs + (data.outputs === 1 ? " output" : " outputs");
    if (data.spendable_feathers !== data.feathers) {
      extra += " · spendable " + amountLabel(data.spendable_feathers, data.spendable, true);
    }
    foot.textContent = extra;
    const row = document.createElement("div");
    row.className = "addr-row";
    row.append(who, copyButton(data.address, "Copy address"));
    card.append(eye, amount, row, foot);
    out.append(card);

    const held = Array.isArray(data.tokens) ? data.tokens : [];
    if (held.length) {
      const tokenHead = document.createElement("div");
      tokenHead.className = "section-head";
      const tokenTitle = document.createElement("h2");
      tokenTitle.textContent = "CHIRPS20";
      tokenHead.append(tokenTitle);
      out.append(tokenHead);
      held.forEach((token) => {
        const line = document.createElement("p");
        line.className = "moves-note";
        const link = document.createElement("a");
        link.href = "#token/" + encodeURIComponent(token.id);
        link.textContent = (token.ticker || "") + " · " + (token.name || "") + " · " + String(token.amount);
        line.append(link);
        const id = document.createElement("span");
        id.className = "mono";
        id.textContent = " " + shortHash(token.id);
        line.append(id);
        out.append(line);
      });
    }

    const heldContracts = Array.isArray(data.contracts) ? data.contracts : [];
    if (heldContracts.length) {
      const contractHead = document.createElement("div");
      contractHead.className = "section-head";
      const contractTitle = document.createElement("h2");
      contractTitle.textContent = "Open contracts";
      contractHead.append(contractTitle);
      out.append(contractHead);
      heldContracts.forEach((row) => out.append(contractCard(row)));
    }

    const activityHead = document.createElement("div");
    activityHead.className = "section-head";
    const activityTitle = document.createElement("h2");
    activityTitle.textContent = "Activity";
    activityHead.append(activityTitle);
    out.append(activityHead);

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
      rows.forEach((item) => list.append(paintMove(item)));
      out.append(list);
      if (addrState.hasMore) out.append(moreButton("addr"));
      else if (data.truncated && typeof data.has_more !== "boolean") {
        const noteLine = document.createElement("p");
        noteLine.className = "moves-note";
        noteLine.textContent = "Latest " + rows.length + " movements.";
        out.append(noteLine);
      }
    }
    document.title = "Address · Canary explorer";
  };
  if (fromNav) {
    draw();
    window.scrollTo(0, 0);
  } else {
    keepPlace(draw);
  }
}

function paintTx(tx) {
  const card = document.createElement("article");
  card.className = "move move-tx";
  card.dataset.txid = tx.txid;
  card.tabIndex = 0;
  card.setAttribute("role", "button");
  card.setAttribute("aria-label", "Transaction " + shortHash(tx.txid));
  const id = document.createElement("b");
  id.className = "kind kind-pending";
  id.textContent = shortHash(tx.txid);
  id.title = tx.txid;
  const fee = document.createElement("strong");
  if (tx.fee) {
    paintAmountChip(fee, tx.fee_feathers, tx.fee);
    fee.prepend(document.createTextNode("fee "));
  } else {
    fee.textContent = "no fee";
  }
  const meta = document.createElement("em");
  const outs = tx.outputs || [];
  const size = tx.size ? tx.size + " B · " : "";
  meta.textContent = size + tx.inputs + (tx.inputs === 1 ? " input" : " inputs") + " · " + outs.length + (outs.length === 1 ? " output" : " outputs");
  if (tx.token_op && tx.token_op.kind && tx.token_op.kind !== "transfer") {
    meta.append(document.createTextNode(" · " + tokenOpLabel(tx.token_op)));
  }
  outs.forEach((output) => {
    meta.append(document.createTextNode(" · "));
    if (output.address) meta.append(partyButton(output.address, ""));
    else meta.append(document.createTextNode(output.kind || "output"));
    meta.append(document.createTextNode(" " + amountLabel(output.feathers, output.amount, true)));
    if (output.token_amount != null) {
      meta.append(document.createTextNode(" · " + output.token_amount + " " + (output.token_ticker || "tokens")));
    }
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

function looksLikeTxid(value) {
  return /^[0-9a-fA-F]{64}$/.test(value || "");
}

function looksLikeHeight(value) {
  return /^[0-9]+$/.test(value || "");
}

function classifyQuery(value) {
  const q = (value || "").trim();
  if (!q) return null;
  if (looksLikeAddress(q)) return { kind: "address", q };
  if (looksLikeTxid(q)) return { kind: "tx", q: q.toLowerCase() };
  if (looksLikeHeight(q)) return { kind: "block", q };
  return { kind: "unknown", q };
}

function hashRoute() {
  const raw = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  if (!raw) return null;
  try {
    const q = decodeURIComponent(raw).trim();
    if (q.startsWith("token/")) {
      const id = q.slice(6).trim();
      return looksLikeTxid(id) ? { kind: "token", q: id.toLowerCase() } : null;
    }
    if (q.startsWith("contract/")) {
      const id = q.slice(9).trim();
      return looksLikeContract(id) ? { kind: "contract", q: id.toLowerCase() } : null;
    }
    if (q.startsWith("tx/")) {
      const id = q.slice(3).trim();
      return looksLikeTxid(id) ? { kind: "tx", q: id.toLowerCase() } : null;
    }
    if (q.startsWith("block/")) {
      const id = q.slice(6).trim();
      if (looksLikeHeight(id) || looksLikeTxid(id)) {
        return { kind: "block", q: looksLikeTxid(id) ? id.toLowerCase() : id };
      }
      return null;
    }
    return looksLikeAddress(q) ? { kind: "address", q } : null;
  } catch {
    return null;
  }
}

const SECTION_IDS = ["explorer", "ladder", "blocks", "mempool", "tokens", "contracts", "pool", "about", "specs", "start"];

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
  const current = sectionHash() || (hashRoute() ? "explorer" : "explorer");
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
  const route = hashRoute();
  const q = route ? route.q : "";
  const kind = route ? route.kind : "";
  if (q === activeQuery && kind === activeKind && ((route && detailRoot() && !detailRoot().hidden) || (!route && !document.body.classList.contains("detail-view")))) {
    markNav();
    return false;
  }
  activeQuery = q;
  activeKind = kind;
  lookupSerial += 1;
  addrState = null;
  txState = null;
  blockState = null;
  tokenState = null;
  contractState = null;
  const input = document.querySelector("#ex-q");
  if (input) input.value = q;
  markNav();
  return true;
}

function selectLookup(kind, q, fromNav) {
  const next = routeHash(kind, q);
  if (location.hash !== next) history.pushState(null, "", next);
  activeQuery = q;
  activeKind = kind;
  lookupSerial += 1;
  addrState = null;
  txState = null;
  blockState = null;
  tokenState = null;
  contractState = null;
  const input = document.querySelector("#ex-q");
  if (input) input.value = q;
  showDetail();
  markNav();
  return loadLookup(kind, q, lookupSerial, fromNav);
}

function selectAddress(q, fromNav) {
  return selectLookup("address", q, fromNav);
}

function applyRoute(fromNav) {
  const route = hashRoute();
  const q = route ? route.q : "";
  const kind = route ? route.kind : "";
  if (route && q === activeQuery && kind === activeKind && document.body.classList.contains("detail-view")) {
    markNav();
    return Promise.resolve();
  }
  const changed = syncFromHash();
  if (!route) {
    showOverview();
    if (fromNav || sectionHash()) scrollToSection();
    refreshMempool();
    return Promise.resolve();
  }
  showDetail();
  if (!changed && ((route.kind === "address" && addrState) || (route.kind === "tx" && txState) || (route.kind === "block" && blockState) || (route.kind === "token" && tokenState) || (route.kind === "contract" && contractState))) {
    return Promise.resolve();
  }
  return loadLookup(route.kind, route.q, lookupSerial, fromNav !== false);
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
  const hashNav = event.target.closest("a.hash-link, a.detail-back, a.detail-jump");
  if (hashNav) {
    closeSheets();
    const href = hashNav.getAttribute("href") || "";
    if (hashNav.classList.contains("detail-back")) return;
    event.preventDefault();
    const raw = href.startsWith("#") ? href.slice(1) : href;
    let q = raw;
    try { q = decodeURIComponent(raw); } catch { /* keep raw */ }
    if (q.startsWith("tx/")) selectLookup("tx", q.slice(3), true);
    else if (q.startsWith("token/")) selectLookup("token", q.slice(6), true);
    else if (q.startsWith("contract/")) selectLookup("contract", q.slice(9), true);
    else if (q.startsWith("block/")) selectLookup("block", q.slice(6), true);
    else if (looksLikeAddress(q)) selectLookup("address", q, true);
    return;
  }
  const address = event.target.closest("[data-address]");
  if (address && address.dataset.address) {
    closeSheets();
    selectAddress(address.dataset.address, true);
    return;
  }
  const tx = event.target.closest("[data-txid]");
  if (tx && tx.dataset.txid) {
    closeSheets();
    selectLookup("tx", tx.dataset.txid, true);
    return;
  }
  const block = event.target.closest("[data-block]");
  if (block && block.dataset.block) {
    closeSheets();
    selectLookup("block", block.dataset.block, true);
  }
});

document.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const card = event.target.closest("[data-txid], [data-block]");
  if (!card || card.matches("button, a, input")) return;
  event.preventDefault();
  card.click();
});

document.querySelector("#ex-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const q = document.querySelector("#ex-q").value.trim();
  if (!q) return;
  closeSheets();
  submitQuery(q, true);
});

async function submitQuery(q, fromNav) {
  const guess = classifyQuery(q);
  if (!guess) return;
  if (guess.kind === "address" || guess.kind === "block") {
    return selectLookup(guess.kind, guess.q, fromNav);
  }
  if (guess.kind === "tx") {
    const found = await probeTx(guess.q);
    if (found === "tx") return selectLookup("tx", guess.q, fromNav);
    if (found === "missing") {
      const block = await probeBlock(guess.q);
      if (block) return selectLookup("block", guess.q, fromNav);
      const token = await probeToken(guess.q);
      if (token) return selectLookup("token", guess.q, fromNav);
    }
    return selectLookup("tx", guess.q, fromNav);
  }
  showDetail();
    detailMessage("Enter a canary address, a 64-character transaction or token ID, or a block height or hash.", true);
}

async function probeTx(q) {
  try {
    const response = await fetch("/api/tx?q=" + encodeURIComponent(q), { cache: "no-store" });
    if (response.ok) return "tx";
    if (response.status === 404) return "missing";
    return "error";
  } catch {
    return "error";
  }
}

async function probeBlock(q) {
  try {
    const response = await fetch("/api/block?q=" + encodeURIComponent(q), { cache: "no-store" });
    return response.ok;
  } catch {
    return false;
  }
}

async function probeToken(q) {
  try {
    const response = await fetch("/api/token?id=" + encodeURIComponent(q), { cache: "no-store" });
    return response.ok;
  } catch {
    return false;
  }
}

async function loadLookup(kind, q, serial, fromNav) {
  if (kind === "tx") return loadTx(q, serial, fromNav);
  if (kind === "token") return loadToken(q, serial, fromNav);
  if (kind === "contract") return loadContract(q, serial, fromNav);
  if (kind === "block") return loadBlock(q, serial, fromNav);
  return loadAddress(q, serial, fromNav);
}

function tokenOpLabel(op) {
  if (!op || !op.kind) return "Token transfer";
  if (op.kind === "issue") return "Issued " + (op.ticker || "") + " · " + (op.name || "") + " · supply " + String(op.supply);
  if (op.kind === "burn") return "Burned " + String(op.amount) + " " + (op.ticker || "tokens");
  return "Token transfer";
}

function contractTitle(row) {
  if (row.kind === "escrow") return "Escrow";
  if (row.kind === "multisig") return (row.threshold || "?") + " of " + (row.signers || "?") + " multi-approval";
  if (row.kind === "swap") return "Atomic swap";
  return row.kind || "Contract";
}

function assetLabel(id, amount) {
  if (!id || id === "CANARY") return amountLabel(amount, null, false);
  return String(amount) + " tokens · " + shortHash(id);
}

function assetNode(id, amount) {
  if (!id || id === "CANARY") return amountNode(amount, null);
  const wrap = document.createElement("span");
  wrap.append(document.createTextNode(String(amount) + " "));
  wrap.append(hashLink("token", id, shortHash(id)));
  return wrap;
}

function settlementAction(settlement) {
  if (!settlement) return "";
  if (settlement.action) return settlement.action;
  if (settlement.witness && settlement.witness.action) return settlement.witness.action;
  return "";
}

function contractTermsLine(row) {
  if (row.kind === "escrow") {
    return "buyer " + shortHash(row.buyer) + " · seller " + shortHash(row.seller) + " · arbiter " + shortHash(row.arbiter) + " · timeout " + row.timeout_height + " · claim " + row.claim_height;
  }
  if (row.kind === "multisig") {
    return (row.threshold || "?") + " of " + (row.signers || "?") + " signatures required";
  }
  if (row.kind === "swap") {
    return "maker " + shortHash(row.maker) + " · offer " + assetLabel(row.offer_id, row.offer_amount) + " · want " + assetLabel(row.want_id, row.want_amount) + " · expiry " + row.expiry_height;
  }
  return "";
}

function contractCard(row) {
  const card = document.createElement("article");
  card.className = "move";
  const kind = document.createElement("b");
  kind.className = "kind";
  kind.textContent = contractTitle(row);
  const status = document.createElement("strong");
  status.textContent = row.status === "settled" ? "Settled" : "Open";
  const meta = document.createElement("em");
  const link = hashLink("contract", contractKey(row.txid, row.vout), shortHash(row.txid) + " · vout " + row.vout);
  meta.append(link);
  if (row.height != null) meta.append(document.createTextNode(" · height " + row.height));
  if (row.token_amount != null) meta.append(document.createTextNode(" · " + row.token_amount + " " + (row.token_ticker || "tokens")));
  if (settlementAction(row.settlement)) meta.append(document.createTextNode(" · " + settlementAction(row.settlement)));
  card.append(kind, status, meta);
  return card;
}

function paintToken(fromNav) {
  const out = detailRoot();
  if (!tokenState) {
    out.replaceChildren();
    return;
  }
  const data = tokenState;
  const signature = viewSignature(data);
  if (signature === tokenState.sig && out.querySelector(".token-hero")) return;
  tokenState.sig = signature;
  const draw = () => {
    out.replaceChildren();
    out.append(backLink());
    const head = document.createElement("div");
    head.className = "detail-head";
    const titles = document.createElement("div");
    const kicker = document.createElement("p");
    kicker.className = "detail-kicker";
    kicker.textContent = "CHIRPS20";
    const title = document.createElement("h1");
    title.textContent = (data.ticker || "") + " · " + (data.name || "");
    titles.append(kicker, title);
    head.append(titles);
    out.append(head);
    const card = document.createElement("section");
    card.className = "hero token-hero";
    card.append(hashLine(data.id || "", "Copy token ID"));
    const fields = document.createElement("div");
    fields.className = "tx-fields";
    fields.append(fieldRow("Supply", String(data.supply)));
    fields.append(fieldRow("Circulating", String(data.circulating)));
    fields.append(fieldRow("Burned", String(data.burned)));
    fields.append(fieldRow("Creator holds", String(data.creator_holds)));
    if (data.creator) {
      const wrap = document.createElement("div");
      wrap.className = "addr-row";
      wrap.append(hashLink("address", data.creator, data.creator), copyButton(data.creator, "Copy creator address"));
      fields.append(fieldRow("Creator", wrap));
    }
    if (data.issue_height != null) {
      fields.append(fieldRow("Issued", hashLink("block", String(data.issue_height), "Block #" + data.issue_height)));
    }
    if (data.issue_txid) {
      const wrap = document.createElement("div");
      wrap.className = "addr-row";
      wrap.append(hashLink("tx", data.issue_txid, data.issue_txid), copyButton(data.issue_txid, "Copy issue transaction"));
      fields.append(fieldRow("Issue tx", wrap));
    }
    card.append(fields);
    out.append(card);
    const eventHead = document.createElement("div");
    eventHead.className = "section-head";
    const eventTitle = document.createElement("h2");
    eventTitle.textContent = "Creation, transfers, and burns";
    eventHead.append(eventTitle);
    out.append(eventHead);
    const events = Array.isArray(data.events) ? data.events : [];
    if (!events.length) {
      const empty = document.createElement("p");
      empty.className = "moves-note";
      empty.textContent = "No token events on this chain.";
      out.append(empty);
    } else {
      const list = document.createElement("div");
      list.className = "moves";
      events.forEach((event) => {
        const row = document.createElement("article");
        row.className = "move move-tx";
        row.dataset.txid = event.txid;
        const kind = document.createElement("b");
        kind.className = "kind";
        kind.textContent = event.kind === "issue" ? "Created" : event.kind === "burn" ? "Burned" : "Transferred";
        const hash = document.createElement("div");
        hash.className = "block-tx-id";
        hash.append(hashLink("tx", event.txid, event.txid));
        const meta = document.createElement("em");
        meta.textContent = event.height != null ? "height " + event.height : "";
        row.append(kind, hash, meta);
        list.append(row);
      });
      out.append(list);
      if (data.events_truncated) {
        const noteLine = document.createElement("p");
        noteLine.className = "moves-note";
        noteLine.textContent = "Latest " + events.length + " events.";
        out.append(noteLine);
      }
    }
    document.title = (data.ticker || "Token") + " · Canary explorer";
  };
  if (fromNav) {
    draw();
    window.scrollTo(0, 0);
  } else {
    keepPlace(draw);
  }
}

function paintContract(fromNav) {
  const out = detailRoot();
  if (!contractState) {
    out.replaceChildren();
    return;
  }
  const data = contractState;
  const signature = viewSignature(data);
  if (signature === contractState.sig && out.querySelector(".contract-hero")) return;
  contractState.sig = signature;
  const draw = () => {
    out.replaceChildren();
    out.append(backLink());
    const head = document.createElement("div");
    head.className = "detail-head";
    const titles = document.createElement("div");
    const kicker = document.createElement("p");
    kicker.className = "detail-kicker";
    kicker.textContent = "Contract";
    const title = document.createElement("h1");
    title.textContent = contractTitle(data);
    titles.append(kicker, title);
    head.append(titles, statusBadge(data.status !== "settled" && data.status !== "open" ? true : false));
    const badge = head.querySelector(".status-badge");
    if (badge) {
      badge.className = data.status === "settled" ? "status-badge is-confirmed" : "status-badge is-pending";
      badge.textContent = data.status === "settled" ? "Settled" : "Open";
    }
    out.append(head);
    const card = document.createElement("section");
    card.className = "hero contract-hero";
    const fields = document.createElement("div");
    fields.className = "tx-fields";
    fields.append(fieldRow("Status", data.status === "settled" ? "Settled" : "Open"));
    if (data.amount) fields.append(fieldRow("Locked", amountNode(data.feathers, data.amount)));
    if (data.token_amount != null) fields.append(fieldRow("Tokens", String(data.token_amount) + " " + (data.token_ticker || "")));
    if (data.height != null) fields.append(fieldRow("Created", hashLink("block", String(data.height), "Block #" + data.height)));
    if (data.txid) {
      const wrap = document.createElement("div");
      wrap.className = "addr-row";
      wrap.append(hashLink("tx", data.txid, data.txid), copyButton(data.txid, "Copy creating transaction"));
      fields.append(fieldRow("Creating tx", wrap));
    }
    if (data.vout != null) fields.append(fieldRow("Output", String(data.vout)));
    appendContractTerms(fields, data);
    if (data.settlement) {
      if (settlementAction(data.settlement)) fields.append(fieldRow("Settlement", settlementAction(data.settlement)));
      if (data.settlement.height != null) fields.append(fieldRow("Settled at", hashLink("block", String(data.settlement.height), "Block #" + data.settlement.height)));
      if (data.settlement.txid) {
        const wrap = document.createElement("div");
        wrap.className = "addr-row";
        wrap.append(hashLink("tx", data.settlement.txid, data.settlement.txid), copyButton(data.settlement.txid, "Copy settlement transaction"));
        fields.append(fieldRow("Settlement tx", wrap));
      }
    }
    card.append(fields);
    out.append(card);
    document.title = contractTitle(data) + " · Canary explorer";
  };
  if (fromNav) {
    draw();
    window.scrollTo(0, 0);
  } else {
    keepPlace(draw);
  }
}

function appendContractTerms(fields, data) {
  function partyField(label, address) {
    if (!address) return;
    const wrap = document.createElement("div");
    wrap.className = "addr-row";
    wrap.append(hashLink("address", address, address), copyButton(address, "Copy " + label.toLowerCase()));
    fields.append(fieldRow(label, wrap));
  }
  partyField("Buyer", data.buyer);
  partyField("Seller", data.seller);
  partyField("Arbiter", data.arbiter);
  partyField("Maker", data.maker);
  if (Array.isArray(data.signer_addresses)) {
    data.signer_addresses.forEach((address, index) => partyField("Signer " + (index + 1), address));
  }
  if (data.timeout_height != null) fields.append(fieldRow("Timeout", "Block " + data.timeout_height));
  if (data.claim_height != null) fields.append(fieldRow("Claim", "Block " + data.claim_height));
  if (data.threshold != null) fields.append(fieldRow("Threshold", data.threshold + " of " + data.signers));
  if (data.offer_amount != null) fields.append(fieldRow("Offer", assetNode(data.offer_id, data.offer_amount)));
  if (data.want_amount != null) fields.append(fieldRow("Want", assetNode(data.want_id, data.want_amount)));
  if (data.expiry_height != null) fields.append(fieldRow("Expiry", "Block " + data.expiry_height));
}

async function loadToken(q, serial, fromNav) {
  const out = detailRoot();
  if (!out.querySelector(".token-hero")) detailMessage("Looking up token…", false);
  try {
    const response = await fetch("/api/token?id=" + encodeURIComponent(q), { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    tokenState = data;
    paintToken(fromNav);
  } catch (err) {
    if (serial !== lookupSerial) return;
    detailMessage(err instanceof Error ? err.message : "Lookup failed.", true);
  }
}

async function loadContract(q, serial, fromNav) {
  const out = detailRoot();
  if (!out.querySelector(".contract-hero")) detailMessage("Looking up contract…", false);
  const parts = String(q).split("/");
  try {
    const response = await fetch("/api/contract?txid=" + encodeURIComponent(parts[0]) + "&vout=" + encodeURIComponent(parts[1] || "0"), { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    contractState = data;
    paintContract(fromNav);
  } catch (err) {
    if (serial !== lookupSerial) return;
    detailMessage(err instanceof Error ? err.message : "Lookup failed.", true);
  }
}

async function loadAddress(q, serial, fromNav) {
  const out = detailRoot();
  const showPending = !out.querySelector(".hero");
  if (showPending) detailMessage("Looking up address…", false);
  try {
    const response = await fetch("/api/address?q=" + encodeURIComponent(q) + "&offset=0", { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    blankAddress(q, data);
    paintAddress(fromNav);
  } catch (err) {
    if (serial !== lookupSerial) return;
    detailMessage(err instanceof Error ? err.message : "Lookup failed.", true);
  }
}

async function loadMoreAddress() {
  if (!addrState || !addrState.hasMore || paging) return;
  paging = "addr";
  const button = document.querySelector('#detail [data-more="addr"]');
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
  const kind = activeKind;
  if (!q || !kind) return;
  if (kind === "address") {
    if (paging === "addr") return;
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
    return;
  }
  if (kind === "tx") {
    const serial = lookupSerial;
    try {
      const response = await fetch("/api/tx?q=" + encodeURIComponent(q), { cache: "no-store" });
      const data = await response.json();
      if (serial !== lookupSerial) return;
      if (!response.ok) return;
      txState = data;
      paintTxDetail(false);
    } catch {
      return;
    }
    return;
  }
  if (kind === "block") {
    const serial = lookupSerial;
    try {
      const response = await fetch("/api/block?q=" + encodeURIComponent(q), { cache: "no-store" });
      const data = await response.json();
      if (serial !== lookupSerial) return;
      if (!response.ok) return;
      blockState = data;
      paintBlock(false);
    } catch {
      return;
    }
    return;
  }
  if (kind === "token") {
    const serial = lookupSerial;
    try {
      const response = await fetch("/api/token?id=" + encodeURIComponent(q), { cache: "no-store" });
      const data = await response.json();
      if (serial !== lookupSerial) return;
      if (!response.ok) {
        detailMessage(data.error || "This token is not on the current chain.", true);
        return;
      }
      tokenState = data;
      paintToken(false);
    } catch {
      return;
    }
    return;
  }
  if (kind === "contract") {
    const serial = lookupSerial;
    const parts = String(q).split("/");
    try {
      const response = await fetch("/api/contract?txid=" + encodeURIComponent(parts[0]) + "&vout=" + encodeURIComponent(parts[1] || "0"), { cache: "no-store" });
      const data = await response.json();
      if (serial !== lookupSerial) return;
      if (!response.ok) {
        detailMessage(data.error || "This contract is not on the current chain.", true);
        return;
      }
      contractState = data;
      paintContract(false);
    } catch {
      return;
    }
  }
}

function viewSignature(data) {
  if (!data) return "";
  const copy = Object.assign({}, data);
  delete copy.sig;
  return JSON.stringify(copy);
}

function fieldRow(label, valueNode) {
  const row = document.createElement("div");
  row.className = "tx-field";
  const name = document.createElement("span");
  name.textContent = label;
  const value = document.createElement("div");
  value.className = "tx-value";
  if (typeof valueNode === "string") value.textContent = valueNode;
  else if (valueNode) value.append(valueNode);
  row.append(name, value);
  return row;
}

function hashLine(value, copyLabel) {
  const wrap = document.createElement("div");
  wrap.className = "addr-row";
  const text = document.createElement("p");
  text.className = "mono hash-full";
  text.textContent = value;
  wrap.append(text, copyButton(value, copyLabel || "Copy"));
  return wrap;
}

function amountNode(feathers, amount) {
  const node = document.createElement("span");
  if (feathers == null && (amount == null || amount === "")) {
    node.textContent = "—";
    return node;
  }
  paintAmountChip(node, feathers, amount);
  return node;
}

function ioParty(row, full) {
  if (row.address) {
    const wrap = document.createElement("span");
    wrap.className = "io-party";
    const link = hashLink("address", row.address, full ? row.address : shortHash(row.address));
    if (full) link.classList.add("hash-full");
    wrap.append(link, copyButton(row.address, "Copy address"));
    return wrap;
  }
  const label = document.createElement("span");
  label.className = "io-party";
  if (row.kind === "note" && row.note) label.textContent = row.note;
  else if (row.kind === "note" && row.note_hex) label.textContent = "note · " + shortHash(row.note_hex);
  else if (row.kind === "honeypot") label.textContent = row.scheme ? "honeypot · " + row.scheme : "honeypot";
  else if (row.kind === "treasury") label.textContent = row.treasury ? "treasury · " + row.treasury : "treasury";
  else if (row.kind === "null") label.textContent = "null output";
  else if (row.kind === "escrow" || row.kind === "multisig" || row.kind === "swap") {
    const txid = row.txid;
    const vout = row.vout;
    if (txid && vout != null) label.append(hashLink("contract", contractKey(txid, vout), contractTitle(row)));
    else label.textContent = contractTitle(row);
  } else label.textContent = row.kind || "output";
  return label;
}

function paintIo(title, rows, input, txid) {
  const section = document.createElement("section");
  section.className = "tx-io";
  const head = document.createElement("div");
  head.className = "section-head";
  const name = document.createElement("h2");
  name.textContent = title + (rows.length ? " · " + rows.length : "");
  head.append(name);
  section.append(head);
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "moves-note";
    empty.textContent = "None.";
    section.append(empty);
    return section;
  }
  rows.forEach((row, index) => {
    const card = document.createElement("article");
    card.className = "io-row";
    const top = document.createElement("div");
    top.className = "io-top";
    const idx = document.createElement("b");
    idx.textContent = input ? (row.coinbase ? "coinbase" : "#" + index) : "#" + (row.vout != null ? row.vout : index);
    const amount = document.createElement("strong");
    if (row.coinbase && !row.amount) amount.textContent = "coinbase";
    else if (!row.amount && row.feathers == null) amount.textContent = "unresolved";
    else paintAmountChip(amount, row.feathers, row.amount);
    top.append(idx, amount);
    card.append(top);
    if (input && !row.coinbase) {
      const prev = document.createElement("div");
      prev.className = "io-prev";
      prev.append(hashLink("tx", row.txid, row.txid));
      const vout = document.createElement("span");
      vout.textContent = "vout " + row.vout;
      prev.append(vout, copyButton(row.txid, "Copy previous txid"));
      card.append(prev);
    }
    const partyRow = input || !txid ? row : Object.assign({}, row, { txid: txid });
    if (!row.coinbase) card.append(ioParty(partyRow, true));
    if (row.token_amount != null) {
      const token = document.createElement("p");
      token.className = "io-extra";
      const label = (row.token_ticker || "tokens") + " · " + String(row.token_amount);
      if (row.token) token.append(hashLink("token", row.token, label));
      else token.textContent = label;
      card.append(token);
    }
    if (row.kind === "escrow" || row.kind === "multisig" || row.kind === "swap") {
      const terms = document.createElement("p");
      terms.className = "io-extra";
      terms.textContent = contractTermsLine(row);
      card.append(terms);
    }
    if (input && row.signed_with) {
      const signed = document.createElement("p");
      signed.className = "io-extra";
      const schemes = Array.isArray(row.signed_with) ? row.signed_with.join(", ") : row.signed_with;
      signed.textContent = row.action ? "Signed with " + schemes + " · " + row.action : "Signed with " + schemes;
      card.append(signed);
    }
    section.append(card);
  });
  return section;
}

function statusBadge(pending) {
  const badge = document.createElement("span");
  badge.className = pending ? "status-badge is-pending" : "status-badge is-confirmed";
  badge.textContent = pending ? "Pending" : "Confirmed";
  return badge;
}

function paintTxDetail(fromNav) {
  const out = detailRoot();
  if (!txState) {
    out.replaceChildren();
    return;
  }
  const data = txState;
  const signature = viewSignature(data);
  if (signature === txState.sig && out.querySelector(".tx-hero")) return;
  txState.sig = signature;
  const draw = () => {
    out.replaceChildren();
    out.append(backLink());
    const head = document.createElement("div");
    head.className = "detail-head";
    const titles = document.createElement("div");
    const kicker = document.createElement("p");
    kicker.className = "detail-kicker";
    kicker.textContent = "Transaction";
    const title = document.createElement("h1");
    title.textContent = "Transaction Details";
    titles.append(kicker, title);
    head.append(titles, statusBadge(!!data.pending));
    out.append(head);

    const card = document.createElement("section");
    card.className = "hero tx-hero";
    card.append(hashLine(data.txid, "Copy transaction ID"));
    const fields = document.createElement("div");
    fields.className = "tx-fields";
    if (data.pending) {
      fields.append(fieldRow("Status", "Pending in Mempool"));
    } else {
      const status = document.createElement("span");
      status.append(document.createTextNode("Confirmed in "));
      if (data.height != null) status.append(hashLink("block", String(data.height), "Block #" + data.height));
      else status.append(document.createTextNode("a block"));
      fields.append(fieldRow("Status", status));
    }
    if (data.time_ms) fields.append(fieldRow("Timestamp", new Date(data.time_ms).toISOString().replace("T", " ").slice(0, 19) + " UTC"));
    if (!data.pending && data.confirmations != null) {
      fields.append(fieldRow("Confirmations", group(data.confirmations)));
    }
    const feeValue = data.fee || data.fee_feathers != null ? amountNode(data.fee_feathers, data.fee) : "none";
    fields.append(fieldRow("Fee", feeValue));
    if (data.fee_rate) fields.append(fieldRow("Fee rate", data.fee_rate));
    if (data.size != null) fields.append(fieldRow("Size", group(data.size) + " bytes"));
    if (data.coinbase) fields.append(fieldRow("Type", "Coinbase"));
    if (!data.pending && data.block_hash) {
      const wrap = document.createElement("div");
      wrap.className = "addr-row";
      wrap.append(hashLink("block", data.block_hash, data.block_hash), copyButton(data.block_hash, "Copy block hash"));
      fields.append(fieldRow("Block hash", wrap));
    }
    if (data.version != null) fields.append(fieldRow("Version", String(data.version)));
    if (data.lock_time != null) fields.append(fieldRow("Lock time", String(data.lock_time)));
    if (data.extra) fields.append(fieldRow("Extra", String(data.extra)));
    const tokenMoved = data.token_op && data.token_op.kind && data.token_op.kind !== "transfer";
    const tokenOutputs = (data.outputs || []).some((row) => row.token_amount != null) || (data.inputs || []).some((row) => row.token_amount != null);
    if (tokenMoved || tokenOutputs) fields.append(fieldRow("Token", tokenOpLabel(data.token_op)));
    if (Array.isArray(data.signed_with) && data.signed_with.length) {
      fields.append(fieldRow("Signed with", data.signed_with.join(", ")));
      if (data.signature_note) fields.append(fieldRow("Signature", data.signature_note));
    }
    if (data.witness_pruned) fields.append(fieldRow("Witness", "pruned"));
    card.append(fields);
    out.append(card);
    out.append(paintIo("Inputs", data.inputs || [], true));
    out.append(paintIo("Outputs", data.outputs || [], false, data.txid));
    document.title = "Transaction · Canary explorer";
  };
  if (fromNav) {
    draw();
    window.scrollTo(0, 0);
  } else {
    keepPlace(draw);
  }
}

function paintBlock(fromNav) {
  const out = detailRoot();
  if (!blockState) {
    out.replaceChildren();
    return;
  }
  const data = blockState;
  const signature = viewSignature(data);
  if (signature === blockState.sig && out.querySelector(".block-hero")) return;
  blockState.sig = signature;
  const draw = () => {
    out.replaceChildren();
    out.append(backLink());
    const head = document.createElement("div");
    head.className = "detail-head";
    const titles = document.createElement("div");
    const kicker = document.createElement("p");
    kicker.className = "detail-kicker";
    kicker.textContent = "Block";
    const title = document.createElement("h1");
    title.textContent = "Block #" + group(data.height);
    titles.append(kicker, title);
    const nav = document.createElement("div");
    nav.className = "detail-nav";
    if (data.height > 0) {
      const prev = document.createElement("a");
      prev.className = "detail-jump";
      prev.href = routeHash("block", String(data.height - 1));
      prev.textContent = "← Block #" + group(data.height - 1);
      nav.append(prev);
    } else {
      const prev = document.createElement("span");
      prev.textContent = "Genesis";
      nav.append(prev);
    }
    if (data.next) {
      const next = document.createElement("a");
      next.className = "detail-jump";
      next.href = routeHash("block", String(data.height + 1));
      next.textContent = "Block #" + group(data.height + 1) + " →";
      nav.append(next);
    }
    head.append(titles, nav);
    out.append(head);

    const card = document.createElement("section");
    card.className = "hero block-hero";
    card.append(hashLine(data.hash, "Copy block hash"));
    const fields = document.createElement("div");
    fields.className = "tx-fields";
    if (data.time_ms) fields.append(fieldRow("Timestamp", new Date(data.time_ms).toISOString().replace("T", " ").slice(0, 19) + " UTC"));
    if (data.confirmations != null) fields.append(fieldRow("Confirmations", group(data.confirmations)));
    if (data.tx_count != null) fields.append(fieldRow("Transactions", group(data.tx_count)));
    if (data.size != null) fields.append(fieldRow("Size", group(data.size) + " bytes"));
    if (data.one_in) fields.append(fieldRow("Difficulty", "1 in " + group(data.one_in)));
    if (data.nonce != null) fields.append(fieldRow("Nonce", String(data.nonce)));
    if (data.dimension != null) fields.append(fieldRow("Dimension", String(data.dimension)));
    if (data.prev) {
      const wrap = document.createElement("div");
      wrap.className = "addr-row";
      wrap.append(hashLink("block", data.prev, data.prev), copyButton(data.prev, "Copy previous hash"));
      fields.append(fieldRow("Previous", wrap));
    }
    if (data.next) {
      const wrap = document.createElement("div");
      wrap.className = "addr-row";
      wrap.append(hashLink("block", data.next, data.next), copyButton(data.next, "Copy next hash"));
      fields.append(fieldRow("Next", wrap));
    }
    card.append(fields);
    out.append(card);

    const listHead = document.createElement("div");
    listHead.className = "section-head";
    const listTitle = document.createElement("h2");
    listTitle.textContent = "Transactions";
    listHead.append(listTitle);
    out.append(listHead);

    const list = document.createElement("div");
    list.className = "moves";
    (data.txs || []).forEach((txid, index) => {
      const summary = (data.tx_summaries || [])[index] || {};
      const row = document.createElement("article");
      row.className = "move move-tx";
      row.dataset.txid = txid;
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      row.setAttribute("aria-label", "Transaction " + shortHash(txid));
      const id = document.createElement("b");
      id.className = "kind";
      id.textContent = summary.kind || (index === 0 ? "coinbase" : "tx " + index);
      const hash = document.createElement("div");
      hash.className = "block-tx-id";
      const link = hashLink("tx", txid, txid);
      link.classList.add("hash-full");
      hash.append(link, copyButton(txid, "Copy transaction ID"));
      row.append(id, hash);
      list.append(row);
    });
    out.append(list);
    document.title = "Block #" + data.height + " · Canary explorer";
  };
  if (fromNav) {
    draw();
    window.scrollTo(0, 0);
  } else {
    keepPlace(draw);
  }
}

async function loadTx(q, serial, fromNav) {
  const out = detailRoot();
  if (!out.querySelector(".tx-hero")) detailMessage("Looking up transaction…", false);
  try {
    const response = await fetch("/api/tx?q=" + encodeURIComponent(q), { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    txState = data;
    paintTxDetail(fromNav);
  } catch (err) {
    if (serial !== lookupSerial) return;
    detailMessage(err instanceof Error ? err.message : "Lookup failed.", true);
  }
}

async function loadBlock(q, serial, fromNav) {
  const out = detailRoot();
  if (!out.querySelector(".block-hero")) detailMessage("Looking up block…", false);
  try {
    const response = await fetch("/api/block?q=" + encodeURIComponent(q), { cache: "no-store" });
    const data = await response.json();
    if (serial !== lookupSerial) return;
    if (!response.ok) throw new Error(data.error || "Lookup failed.");
    blockState = data;
    paintBlock(fromNav);
  } catch (err) {
    if (serial !== lookupSerial) return;
    detailMessage(err instanceof Error ? err.message : "Lookup failed.", true);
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
    mempoolMisses = 0;
    poolState.ready = true;
    rememberPool(data);
    paintMempool();
  } catch (err) {
    mempoolMisses += 1;
    if (poolState.ready && mempoolMisses < OFFLINE_AFTER_MISSES) return;
    if (poolRows().length) return;
    paintMempool(err instanceof Error ? err.message : "Mempool is not available from this node.");
  }
}

function showExplorerOffline(err) {
  explorerMisses += 1;
  if (snapshot && explorerMisses < OFFLINE_AFTER_MISSES) return;
  if (live.hidden) {
    note.hidden = false;
    note.textContent = err instanceof Error ? err.message : "The explorer is not connected to a node.";
  }
  setText("#hdr-height", live.hidden ? "Offline" : document.querySelector("#hdr-height").textContent);
  setText("#hdr-status", live.hidden ? "no node" : document.querySelector("#hdr-status").textContent);
  const dot = document.querySelector("#hdr-dot");
  if (dot && live.hidden) {
    dot.classList.add("is-error");
    dot.classList.remove("is-live");
  }
}

async function refreshAssets(overview) {
  const tokenNote = document.querySelector("#ex-tokens-note");
  const contractNote = document.querySelector("#ex-contracts-note");
  if (tokenNote) {
    tokenNote.textContent = overview && overview.tokens_active
      ? "Newest issued CHIRPS20 tokens. Tap a ticker to open it."
      : overview && overview.tokens_activation_mtp_ms
        ? "CHIRPS20 activates when median time past reaches 12:00 UTC on 14 January 2027."
        : "CHIRPS20 is not active on this network.";
  }
  if (contractNote) {
    contractNote.textContent = overview && overview.contracts_active
      ? "Open escrow, multi-approval, and swap outputs, then recent settlements."
      : overview && overview.contracts_activation_mtp_ms
        ? "Escrow, multi-approval payments, and atomic swaps activate when median time past reaches 12:00 UTC on 14 January 2027."
        : "Built-in contracts are not active on this network.";
  }
  try {
    const tokenResponse = await fetch("/api/tokens", { cache: "no-store" });
    const tokenData = await tokenResponse.json();
    paintTokenList(tokenResponse.ok ? tokenData : null, tokenResponse.ok ? "" : (tokenData.error || "CHIRPS20 is not available from this node."));
  } catch {
    paintTokenList(null, "CHIRPS20 is not available from this node.");
  }
  try {
    const contractResponse = await fetch("/api/contracts", { cache: "no-store" });
    const contractData = await contractResponse.json();
    paintContractList(contractResponse.ok ? contractData : null, contractResponse.ok ? "" : (contractData.error || "Contracts are not available from this node."));
  } catch {
    paintContractList(null, "Contracts are not available from this node.");
  }
}

function paintTokenList(data, error) {
  const root = document.querySelector("#ex-tokens");
  if (!root) return;
  root.replaceChildren();
  if (error) {
    const line = document.createElement("p");
    line.className = "pool-note";
    line.textContent = error;
    root.append(line);
    return;
  }
  const rows = data && Array.isArray(data.tokens) ? data.tokens : [];
  if (!rows.length) {
    const line = document.createElement("p");
    line.className = "pool-note";
    line.textContent = data && data.tokens_active ? "No CHIRPS20 tokens issued yet." : "No CHIRPS20 tokens on this chain.";
    root.append(line);
    return;
  }
  const list = document.createElement("div");
  list.className = "moves";
  rows.forEach((token) => {
    const card = document.createElement("article");
    card.className = "move";
    const kind = document.createElement("b");
    kind.className = "kind";
    kind.textContent = token.ticker || "token";
    const name = document.createElement("strong");
    name.textContent = token.name || "";
    const meta = document.createElement("em");
    meta.append(hashLink("token", token.id, shortHash(token.id)));
    meta.append(document.createTextNode(" · circulating " + String(token.circulating)));
    card.append(kind, name, meta);
    list.append(card);
  });
  root.append(list);
}

function paintContractList(data, error) {
  const root = document.querySelector("#ex-contracts");
  if (!root) return;
  root.replaceChildren();
  if (error) {
    const line = document.createElement("p");
    line.className = "pool-note";
    line.textContent = error;
    root.append(line);
    return;
  }
  const open = data && Array.isArray(data.contracts) ? data.contracts : [];
  const settled = data && Array.isArray(data.settled) ? data.settled : [];
  if (!open.length && !settled.length) {
    const line = document.createElement("p");
    line.className = "pool-note";
    line.textContent = data && data.contracts_active ? "No open or recently settled contracts." : "No contracts on this chain.";
    root.append(line);
    return;
  }
  const list = document.createElement("div");
  list.className = "moves";
  open.forEach((row) => list.append(contractCard(row)));
  settled.forEach((row) => list.append(contractCard(row)));
  root.append(list);
}

async function load() {
  if (loading) return;
  loading = true;
  try {
    const response = await fetch("/api/explorer", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The explorer is not connected to a node.");
    explorerMisses = 0;
    const next = chainSignature(data);
    if (next !== snapshot) {
      show(data);
      snapshot = next;
    } else {
      applyHashrate(data);
    }
    if (!document.body.classList.contains("detail-view")) {
      await refreshMempool();
      await refreshAssets(data);
    } else await refreshLookup();
  } catch (err) {
    showExplorerOffline(err);
    if (!document.body.classList.contains("detail-view")) await refreshMempool();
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
  applyRoute(true);
});

window.addEventListener("hashchange", () => {
  if (!routeReady) return;
  applyRoute(true);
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
routeReady = true;
applyRoute(true);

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
