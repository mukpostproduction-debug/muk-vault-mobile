/* ==========================================================================
   MUK VAULT // POCKET HUD CLIENT ENGINE (v2)
   - WebCrypto PBKDF2-SHA256 (600,000 iter) + AES-256-GCM offline decryption
   - HMAC-SHA256 authenticated Cloudflare Tunnel / localhost live upgrade
   - 35-Day Overdraft Shield scrubber + Offline 4-Bucket Payday Splitter
   ========================================================================== */

const STORAGE_PIN_KEY = "muk_vault_device_pin_v1";
const STORAGE_TUNNEL_KEY = "muk_vault_custom_tunnel_v1";
const TUNNEL_HMAC_CONTEXT = "muk-vault-live-tunnel-v1";

let pinInput = "";
let activePin = null;
let bearerToken = null;
let vaultState = null;
let activeTab = "overview";
let runwayMode = "expected"; // "expected" | "conservative"
let splitterAmount = 1250;
let liveBaseUrl = null;

const cadFmt = new Intl.NumberFormat("en-CA", {
  style: "currency",
  currency: "CAD",
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
});

function fmtMoney(val, ccy = "CAD") {
  if (ccy === "CAD") return cadFmt.format(Number(val || 0));
  return new Intl.NumberFormat("en-CA", { style: "currency", currency: ccy }).format(Number(val || 0));
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

async function deriveTunnelBearer(pin) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(pin),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(TUNNEL_HMAC_CONTEXT));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function decryptEnvelope(envelope, pin) {
  const enc = new TextEncoder();
  const salt = b64ToBytes(envelope.salt_b64);
  const iv = b64ToBytes(envelope.iv_b64);
  const ciphertext = b64ToBytes(envelope.ciphertext_b64);

  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(pin),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: envelope.iterations || 600000,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ciphertext);
  const jsonText = new TextDecoder().decode(plainBuf);
  return JSON.parse(jsonText);
}

async function fetchEncryptedEnvelope() {
  const urls = [];
  if (window.location.pathname.startsWith("/mobile")) {
    urls.push("../api/mobile-sync/encrypted");
  }
  urls.push(`./data/vault_state.enc.json?t=${Date.now()}`);
  for (const url of urls) {
    try {
      const res = await fetch(url, { cache: "no-store" });
      if (res.ok) {
        const j = await res.json();
        if (j && j.ciphertext_b64) return j;
      }
    } catch (_) {
      // continue fallback
    }
  }
  throw new Error("Encrypted vault snapshot not found.");
}

async function probeLiveMacConnection(state, token) {
  const candidates = [];
  if (window.location.pathname.startsWith("/mobile")) {
    candidates.push("");
  }
  // Prefer the tunnel URL embedded inside the fresh encrypted snapshot first!
  if (state && state.live_tunnel_url) candidates.push(state.live_tunnel_url.replace(/\/+$/, ""));
  const savedTunnel = localStorage.getItem(STORAGE_TUNNEL_KEY);
  if (savedTunnel && !candidates.includes(savedTunnel.replace(/\/+$/, ""))) {
    candidates.push(savedTunnel.replace(/\/+$/, ""));
  }

  for (const base of candidates) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 2500);
      const res = await fetch(`${base}/api/mobile-sync/live-state`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: ctrl.signal,
      });
      clearTimeout(timer);
      if (res.ok) {
        const fresh = await res.json();
        liveBaseUrl = base;
        return fresh;
      }
    } catch (_) {
      // Mac asleep or tunnel offline — stay seamlessly on decrypted offline snapshot
    }
  }
  liveBaseUrl = null;
  return null;
}

function renderPinDots() {
  const wrap = document.getElementById("pinDots");
  const count = Math.max(6, pinInput.length);
  wrap.innerHTML = "";
  for (let i = 0; i < count; i++) {
    const dot = document.createElement("span");
    dot.className = "pin-dot" + (i < pinInput.length ? " filled" : "");
    wrap.appendChild(dot);
  }
}

async function attemptUnlock(pinToTry, fromSaved = false) {
  const errEl = document.getElementById("lockError");
  errEl.textContent = fromSaved ? "Decrypting..." : "Verifying AES-256-GCM key...";
  try {
    const env = await fetchEncryptedEnvelope();
    const state = await decryptEnvelope(env, pinToTry);
    const token = await deriveTunnelBearer(pinToTry);

    activePin = pinToTry;
    bearerToken = token;
    vaultState = state;

    if (document.getElementById("chkRememberDevice").checked) {
      localStorage.setItem(STORAGE_PIN_KEY, pinToTry);
    }

    document.getElementById("lockScreen").classList.add("hidden");
    document.getElementById("appShell").classList.remove("hidden");
    errEl.textContent = "";
    pinInput = "";
    renderPinDots();
    updateSyncIndicator();
    renderActiveTab();

    // Non-blocking live upgrade if Mac / tunnel is awake
    const live = await probeLiveMacConnection(state, token);
    if (live) {
      vaultState = live;
      updateSyncIndicator();
      renderActiveTab();
    }
  } catch (err) {
    if (fromSaved) {
      localStorage.removeItem(STORAGE_PIN_KEY);
      errEl.textContent = "";
    } else {
      errEl.textContent = "Invalid PIN — AES-GCM authentication failed.";
      pinInput = "";
      renderPinDots();
    }
  }
}

function updateSyncIndicator() {
  const pill = document.getElementById("syncPill");
  const label = document.getElementById("syncLabel");
  if (liveBaseUrl !== null) {
    pill.classList.add("live");
    label.textContent = "LIVE MAC";
  } else {
    pill.classList.remove("live");
    label.textContent = `CIPHER · ${vaultState?.as_of?.slice(5) || "OFFLINE"}`;
  }
}

/* ---------------- OFFLINE PAYDAY SPLITTER FORMULA ---------------- */
function computeLocalPaydaySplit(s, rawAmt) {
  const presetKey = Number(rawAmt || 0).toFixed(2);
  if (s.payday_presets && s.payday_presets[presetKey]) {
    return s.payday_presets[presetKey];
  }
  const gross = Math.max(Math.round(Number(rawAmt || 0) * 100) / 100, 0);
  const floor = s.cash_runway?.safety_floor ?? 100;
  const cheqCash = (s.accounts || []).find((a) => a.name.includes("RBC Chequing"))?.projected_cash ?? s.cash_total ?? 0;
  const visaBal = s.liabilities_total || 0;
  const ytdNet = s.sole_prop_tax?.ytd_net_business_income || 0;

  let rem = gross;
  const targetFloor = floor + 50;
  const shield = Math.min(rem, Math.max(0, Math.round((targetFloor - cheqCash) * 100) / 100));
  rem = Math.round((rem - shield) * 100) / 100;

  const taxable = Math.max(0, ytdNet + gross - Math.max(3500, ytdNet));
  const tax = Math.min(rem, Math.round(taxable * 0.17 * 100) / 100);
  rem = Math.round((rem - tax) * 100) / 100;

  const spendableCheq = Math.max(0, cheqCash - floor);
  const visaGap = Math.max(0, Math.round((visaBal - spendableCheq) * 100) / 100);
  const visaPay = Math.min(rem, visaGap);
  rem = Math.round((rem - visaPay) * 100) / 100;

  const macGoal = rem;
  const pct = (v) => (gross > 0 ? Math.round((v / gross) * 1000) / 10 : 0);

  return {
    payout_amount: gross,
    buckets: [
      { key: "chequing_shield", label: "Chequing Overdraft Shield", sublabel: `Keeps Chequing >= $${targetFloor}`, amount: shield, pct: pct(shield) },
      { key: "cra_tax_reserve", label: "CRA Tax & CPP Vault (17%)", sublabel: "11.9% CPP + ON/Fed tax buffer", amount: tax, pct: pct(tax) },
      { key: "visa_paydown", label: "RBC Visa+ Debt Wipe", sublabel: "Eliminates ~20% card APR first", amount: visaPay, pct: pct(visaPay) },
      { key: "mac_studio_goal", label: "Mac Studio Savings ($7k)", sublabel: "Clean surplus -> Mac Studio", amount: macGoal, pct: pct(macGoal) },
    ],
    urgent_visa_note:
      visaGap > 0 && visaPay < visaGap && tax > 0
        ? `Tip: To avoid 20% Visa interest on Dec 5, you can temporarily route the ${fmtMoney(tax)} tax slice to Visa (${fmtMoney(visaPay + tax)} total) and replenish Tax Vault next invoice.`
        : null,
  };
}

/* ---------------- 35-DAY OVERDRAFT SHIELD CARD ---------------- */
function buildRunwayCard(runway) {
  if (!runway || !runway.days || runway.days.length < 2) return "";
  const days = runway.days;
  const w = 340;
  const h = 132;
  const padX = 6;
  const padY = 14;
  const floor = runway.safety_floor || 100;

  const vals = days.map((d) => (runwayMode === "expected" ? d.expected_balance : d.conservative_balance));
  const minV = Math.min(...vals, 0, floor) - 80;
  const maxV = Math.max(...vals, floor + 200) + 80;
  const span = Math.max(maxV - minV, 1);

  const yOf = (v) => h - padY - ((v - minV) / span) * (h - padY * 2);
  const floorY = yOf(floor);
  const zeroY = yOf(0);

  const pts = days.map((d, idx) => {
    const v = runwayMode === "expected" ? d.expected_balance : d.conservative_balance;
    return {
      x: padX + (idx / (days.length - 1)) * (w - padX * 2),
      y: yOf(v),
      val: v,
      ...d,
    };
  });

  // Step-after path for bank balance realism
  let linePath = `M${pts[0].x.toFixed(1)},${pts[0].y.toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    linePath += ` L${pts[i].x.toFixed(1)},${pts[i - 1].y.toFixed(1)} L${pts[i].x.toFixed(1)},${pts[i].y.toFixed(1)}`;
  }

  const safePay =
    runwayMode === "expected"
      ? runway.visa_due?.safe_pay_with_pipeline ?? 0
      : runway.visa_due?.safe_pay_conservative ?? 0;

  const upcomingRows = (runway.upcoming_events || [])
    .slice(0, 5)
    .map(
      (ev) => `
      <div class="row-item" style="padding:7px 0;">
        <div>
          <div style="font-size:12px; font-weight:600; color:var(--ink);">${ev.label}</div>
          <div class="mono" style="font-size:10px; color:var(--ink-faint);">${ev.date}${ev.guaranteed ? "" : " · PIPELINE"}</div>
        </div>
        <div class="mono ${ev.amount >= 0 ? "text-up" : "text-down"}" style="font-size:12px; font-weight:600;">
          ${ev.amount >= 0 ? "+" : ""}${fmtMoney(ev.amount)}
        </div>
      </div>`
    )
    .join("");

  return `
    <section class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
        <span class="kicker">35-DAY OVERDRAFT SHIELD</span>
        <div style="display:flex; gap:4px;">
          <button type="button" id="btnModeExp" class="icon-btn" style="${runwayMode === "expected" ? "border-color:var(--indigo); color:var(--indigo); background:var(--indigo-tint);" : ""}">PIPELINE</button>
          <button type="button" id="btnModeCons" class="icon-btn" style="${runwayMode === "conservative" ? "border-color:var(--indigo); color:var(--indigo); background:var(--indigo-tint);" : ""}">CASH ONLY</button>
        </div>
      </div>

      <div style="margin-top:8px; font-size:12px; color:var(--ink-soft); line-height:1.45;">
        Max Safe ${runway.visa_due?.due_date ? runway.visa_due.due_date.slice(5) : "Next"} Visa Pay (keeping $${floor} floor): <strong class="mono text-up">${fmtMoney(safePay)}</strong>
      </div>

      <div class="chart-box">
        <div class="chart-readout">
          <span id="rwDate" class="mono">${pts[0].date}</span>
          <span id="rwVal" class="mono" style="font-weight:700; color:var(--ink);">${fmtMoney(pts[0].val)}</span>
        </div>
        <svg id="rwChartSvg" viewBox="0 0 ${w} ${h}" width="100%" height="${h}" style="overflow:visible;">
          <line x1="0" y1="${zeroY.toFixed(1)}" x2="${w}" y2="${zeroY.toFixed(1)}" stroke="#32323c" stroke-width="1" />
          <line x1="0" y1="${floorY.toFixed(1)}" x2="${w}" y2="${floorY.toFixed(1)}" stroke="#f8a695" stroke-dasharray="3 3" stroke-width="1" />
          <path d="${linePath}" fill="none" stroke="#8b90e8" stroke-width="2" />
          <line id="rwScrubLine" x1="${pts[0].x}" y1="4" x2="${pts[0].x}" y2="${h - padY}" stroke="#32323c" stroke-width="1" />
          <circle id="rwScrubDot" cx="${pts[0].x}" cy="${pts[0].y}" r="4" fill="#34d399" stroke="#0a0a0a" stroke-width="1.5" />
        </svg>
        <div style="display:flex; justify-content:space-between; font-size:10px; color:var(--ink-faint); margin-top:4px;" class="mono">
          <span>${days[0].date.slice(5)}</span>
          <span style="color:var(--salmon);">-- $${floor} Shield</span>
          <span>${days[days.length - 1].date.slice(5)}</span>
        </div>
      </div>

      <div class="row-list" style="margin-top:10px; border-top:1px solid var(--border); padding-top:6px;">
        ${upcomingRows}
      </div>
    </section>
  `;
}

function attachRunwayEvents(runway) {
  const bExp = document.getElementById("btnModeExp");
  const bCons = document.getElementById("btnModeCons");
  if (bExp) bExp.addEventListener("click", () => { runwayMode = "expected"; renderActiveTab(); });
  if (bCons) bCons.addEventListener("click", () => { runwayMode = "conservative"; renderActiveTab(); });

  const svg = document.getElementById("rwChartSvg");
  if (!svg || !runway || !runway.days) return;
  const days = runway.days;
  const w = 340;
  const h = 132;
  const padX = 6;
  const padY = 14;
  const floor = runway.safety_floor || 100;
  const vals = days.map((d) => (runwayMode === "expected" ? d.expected_balance : d.conservative_balance));
  const minV = Math.min(...vals, 0, floor) - 80;
  const maxV = Math.max(...vals, floor + 200) + 80;
  const span = Math.max(maxV - minV, 1);
  const yOf = (v) => h - padY - ((v - minV) / span) * (h - padY * 2);

  function scrub(clientX) {
    const rect = svg.getBoundingClientRect();
    const ratio = Math.min(Math.max((clientX - rect.left) / rect.width, 0), 1);
    const idx = Math.round(ratio * (days.length - 1));
    const d = days[idx];
    const v = runwayMode === "expected" ? d.expected_balance : d.conservative_balance;
    const x = padX + (idx / (days.length - 1)) * (w - padX * 2);
    const y = yOf(v);
    document.getElementById("rwScrubLine").setAttribute("x1", x);
    document.getElementById("rwScrubLine").setAttribute("x2", x);
    document.getElementById("rwScrubDot").setAttribute("cx", x);
    document.getElementById("rwScrubDot").setAttribute("cy", y);
    const evNote = d.events && d.events.length ? ` · ${d.events[0].label.split(" ")[0]}` : "";
    document.getElementById("rwDate").textContent = `${d.date}${evNote}`;
    const valEl = document.getElementById("rwVal");
    valEl.textContent = fmtMoney(v);
    valEl.style.color = v < floor ? "var(--salmon)" : "var(--ink)";
  }

  svg.addEventListener("pointerdown", (e) => scrub(e.clientX));
  svg.addEventListener("pointermove", (e) => { if (e.buttons > 0 || e.pointerType === "touch") scrub(e.clientX); });
  svg.addEventListener("touchmove", (e) => { if (e.touches[0]) scrub(e.touches[0].clientX); }, { passive: true });
}

/* ---------------- NET WORTH HISTORY CHART ---------------- */
function buildChartCard(series) {
  if (!series || series.length < 2) return "";
  const w = 340;
  const h = 128;
  const padX = 6;
  const padY = 12;

  const vals = series.map((p) => p.net_worth);
  const minV = Math.min(...vals, 0) * 0.92;
  const maxV = Math.max(...vals) * 1.05;
  const span = Math.max(maxV - minV, 1);

  const pts = series.map((p, idx) => {
    const x = padX + (idx / (series.length - 1)) * (w - padX * 2);
    const y = h - padY - ((p.net_worth - minV) / span) * (h - padY * 2);
    return { x, y, ...p };
  });

  const linePath = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const areaPath = `${linePath} L${pts[pts.length - 1].x.toFixed(1)},${h} L${pts[0].x.toFixed(1)},${h} Z`;
  const last = pts[pts.length - 1];

  return `
    <section class="card">
      <div style="display:flex; justify-content:space-between; align-items:baseline;">
        <span class="kicker">NET WORTH OVER TIME (${series.length} PTS)</span>
        <span class="mono" style="font-size:10px; color:var(--ink-faint);">SCRUB CHART</span>
      </div>
      <div class="chart-box">
        <div id="chartReadout" class="chart-readout">
          <span id="chartDate">${last.date}</span>
          <span id="chartVal" class="mono" style="font-weight:700; color:var(--ink);">
            ${fmtMoney(last.net_worth)} <span style="color:var(--ink-faint); font-weight:400;">(Debt ${fmtMoney(last.liabilities)})</span>
          </span>
        </div>
        <svg id="nwChartSvg" viewBox="0 0 ${w} ${h}" width="100%" height="${h}" style="overflow:visible;">
          <defs>
            <linearGradient id="nwGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#8b90e8" stop-opacity="0.32" />
              <stop offset="100%" stop-color="#8b90e8" stop-opacity="0.0" />
            </linearGradient>
          </defs>
          <line x1="0" y1="${h - padY}" x2="${w}" y2="${h - padY}" stroke="#1e1e24" stroke-width="1" />
          <path d="${areaPath}" fill="url(#nwGrad)" />
          <path d="${linePath}" fill="none" stroke="#8b90e8" stroke-width="2.2" />
          <line id="scrubLine" x1="${last.x}" y1="4" x2="${last.x}" y2="${h - padY}" stroke="#32323c" stroke-width="1" />
          <circle id="scrubDot" cx="${last.x}" cy="${last.y}" r="4.5" fill="#34d399" stroke="#0a0a0a" stroke-width="1.5" />
        </svg>
        <div style="display:flex; justify-content:space-between; font-size:10px; color:var(--ink-faint); margin-top:4px;" class="mono">
          <span>${series[0].date}</span>
          <span>${series[Math.floor(series.length / 2)].date}</span>
          <span>${last.date}</span>
        </div>
      </div>
    </section>
  `;
}

function attachChartScrubber(series) {
  const svg = document.getElementById("nwChartSvg");
  if (!svg || !series || series.length < 2) return;
  const w = 340;
  const h = 128;
  const padX = 6;
  const padY = 12;
  const vals = series.map((p) => p.net_worth);
  const minV = Math.min(...vals, 0) * 0.92;
  const maxV = Math.max(...vals) * 1.05;
  const span = Math.max(maxV - minV, 1);

  function scrubAt(clientX) {
    const rect = svg.getBoundingClientRect();
    const ratio = Math.min(Math.max((clientX - rect.left) / rect.width, 0), 1);
    const idx = Math.round(ratio * (series.length - 1));
    const pt = series[idx];
    const x = padX + (idx / (series.length - 1)) * (w - padX * 2);
    const y = h - padY - ((pt.net_worth - minV) / span) * (h - padY * 2);
    document.getElementById("scrubLine").setAttribute("x1", x);
    document.getElementById("scrubLine").setAttribute("x2", x);
    document.getElementById("scrubDot").setAttribute("cx", x);
    document.getElementById("scrubDot").setAttribute("cy", y);
    document.getElementById("chartDate").textContent = pt.date;
    document.getElementById("chartVal").innerHTML = `${fmtMoney(pt.net_worth)} <span style="color:var(--ink-faint); font-weight:400;">(Debt ${fmtMoney(pt.liabilities)})</span>`;
  }

  svg.addEventListener("pointerdown", (e) => scrubAt(e.clientX));
  svg.addEventListener("pointermove", (e) => {
    if (e.buttons > 0 || e.pointerType === "touch") scrubAt(e.clientX);
  });
  svg.addEventListener("touchmove", (e) => {
    if (e.touches[0]) scrubAt(e.touches[0].clientX);
  }, { passive: true });
}

/* ---------------- TAB RENDERERS ---------------- */
function renderOverview(s) {
  const openRec = s.studio_invoices?.open_total_cad || 0;
  const visaLiab = (s.liabilities || []).find((l) => l.kind === "credit_card" || (l.name || "").toLowerCase().includes("visa")) || s.liabilities?.[0];
  const visa = visaLiab?.balance || 0;
  const otherDebts = (s.liabilities || []).filter((l) => l !== visaLiab && (l.balance || 0) > 0);
  const visaDueLabel = s.cash_runway?.visa_due?.due_date || "NEXT CYCLE";
  const visaCapGoal = (s.goals || []).find((g) => (g.name || "").toLowerCase().includes("visa"));
  const visaCap = visaCapGoal?.target_amount || 0;
  const visaCapLeft = visaCap > 0 ? visaCap - visa : 0;
  const visaCapPct = visaCap > 0 ? Math.min((visa / visaCap) * 100, 100) : 0;
  const cheq = (s.accounts || []).find((a) => a.name.includes("RBC Chequing"))?.projected_cash ?? s.cash_total;
  const covered = cheq + openRec;
  const totalDebt = s.liabilities_total || visa;
  const covPct = totalDebt > 0 ? Math.min((covered / totalDebt) * 100, 100) : 100;

  const capBlock =
    visaCap > 0
      ? `
      <div style="margin-top:10px; padding-top:10px; border-top:1px solid var(--border);">
        <div style="display:flex; justify-content:space-between; align-items:baseline;">
          <span style="font-size:12px; color:var(--ink-soft);">Cycle Spend Cap</span>
          <span class="mono ${visaCapLeft >= 0 ? "text-up" : "text-down"}" style="font-size:12px; font-weight:700;">
            ${fmtMoney(visa)} / ${fmtMoney(visaCap)} (${visaCapLeft >= 0 ? fmtMoney(visaCapLeft) + " left" : fmtMoney(Math.abs(visaCapLeft)) + " over"})
          </span>
        </div>
        <div class="meter-track">
          <div class="meter-fill ${visaCapLeft >= 100 ? "emerald" : "warn"}" style="width:${visaCapPct.toFixed(1)}%"></div>
        </div>
      </div>`
      : "";

  const otherDebtRows = otherDebts
    .map(
      (d) => `
      <div style="margin-top:10px; padding-top:10px; border-top:1px solid var(--border); display:flex; justify-content:space-between; align-items:baseline; gap:8px;">
        <div>
          <div style="font-size:12px; font-weight:600; color:var(--ink);">${d.name}</div>
          <div style="font-size:10px; color:var(--ink-faint);">${d.notes || "Bridge / Personal Loan"}</div>
        </div>
        <div class="mono text-warn" style="font-size:13px; font-weight:700;">${fmtMoney(d.balance, d.currency)}</div>
      </div>`
    )
    .join("");

  return `
    <section class="card">
      <span class="kicker">TOTAL NET WORTH · ${s.as_of}</span>
      <div class="hero-value mono">${fmtMoney(s.net_worth)}</div>
      <div class="sub-metrics">
        <div>
          <div class="mini-stat-label">Investments</div>
          <div class="mini-stat-val text-indigo">${fmtMoney(s.investments_total)}</div>
        </div>
        <div>
          <div class="mini-stat-label">Cash</div>
          <div class="mini-stat-val text-up">${fmtMoney(s.cash_total)}</div>
        </div>
        <div>
          <div class="mini-stat-label">Total Debt</div>
          <div class="mini-stat-val text-down">-${fmtMoney(s.liabilities_total)}</div>
        </div>
      </div>
    </section>

    <section class="card">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span class="kicker">DEBTS &amp; VISA (${visaDueLabel})</span>
        <span class="badge ${covered >= totalDebt ? "badge-up" : "badge-warn"}">
          ${covered >= totalDebt ? "COVERED W/ PIPELINE" : "TIGHT CAP MODE"}
        </span>
      </div>
      <div style="display:flex; justify-content:space-between; align-items:baseline; margin-top:8px;">
        <span style="font-size:13px; color:var(--ink-soft);">Chequing + Open Milestones vs Debt</span>
        <span class="mono" style="font-size:14px; font-weight:700;">${fmtMoney(covered)} / ${fmtMoney(totalDebt)}</span>
      </div>
      <div class="meter-track">
        <div class="meter-fill ${covered >= totalDebt ? "emerald" : "warn"}" style="width:${covPct.toFixed(1)}%"></div>
      </div>
      <p style="font-size:11px; color:var(--ink-soft); line-height:1.45;">
        Chequing now <strong class="mono" style="color:var(--ink);">${fmtMoney(cheq)}</strong> + pending Muk Post milestones <strong class="mono" style="color:var(--ink);">${fmtMoney(openRec)}</strong>.
      </p>
      ${capBlock}
      ${otherDebtRows}
    </section>

    ${buildOverviewBudgetCard(s.monthly_budget)}

    ${buildRunwayCard(s.cash_runway)}

    ${buildChartCard(s.net_worth_series)}
  `;
}

function renderSplitterBody(split) {
  const colorMap = {
    chequing_shield: "text-warn",
    cra_tax_reserve: "text-indigo",
    visa_paydown: "text-down",
    mac_studio_goal: "text-up",
  };
  const rows = split.buckets
    .map(
      (b) => `
      <div class="row-item" style="padding:8px 0;">
        <div>
          <div class="row-title" style="font-size:12px;">${b.label}</div>
          <div class="row-sub" style="font-size:10px;">${b.sublabel}</div>
        </div>
        <div class="mono ${colorMap[b.key] || ""}" style="text-align:right;">
          <div style="font-size:13px; font-weight:700;">${fmtMoney(b.amount)}</div>
          <div style="font-size:9px; color:var(--ink-faint);">${b.pct.toFixed(1)}%</div>
        </div>
      </div>`
    )
    .join("");

  return `
    <div class="row-list" style="margin-top:8px;">
      ${rows}
    </div>
    ${
      split.urgent_visa_note
        ? `<p style="margin-top:10px; padding:8px; border:1px solid var(--border); background:var(--bg); border-radius:2px; font-size:10px; color:var(--ink-soft); line-height:1.45;">${split.urgent_visa_note}</p>`
        : ""
    }
  `;
}

function renderMukPost(s) {
  const tax = s.sole_prop_tax || {};
  const inv = s.studio_invoices || { open_receivables: [], paid_invoices: [] };
  const hstPct = Math.min((tax.hst_threshold_pct || 0) * 100, 100);
  const split = computeLocalPaydaySplit(s, splitterAmount);

  const openRows = inv.open_receivables.length
    ? inv.open_receivables
        .map(
          (r) => `
        <div class="row-item">
          <div>
            <div class="row-title">${r.client}</div>
            <div class="row-sub">${r.project_title}</div>
            <span class="badge badge-warn" style="margin-top:4px;">${r.due_date ? `Due ${r.due_date}` : "Final 50% Milestone"}</span>
          </div>
          <div class="mono text-indigo" style="font-size:14px; font-weight:700;">${fmtMoney(r.amount, r.currency)}</div>
        </div>`
        )
        .join("")
    : `<p style="font-size:12px; color:var(--ink-soft); margin-top:8px;">All issued invoices collected.</p>`;

  const paidRows = (inv.paid_invoices || [])
    .map(
      (p) => `
      <div class="row-item">
        <div>
          <div class="row-title">${p.client}</div>
          <div class="row-sub">${p.date} · <span class="mono">${p.invoice_no}</span></div>
        </div>
        <div class="mono text-up" style="font-size:13px; font-weight:600;">+${fmtMoney(p.amount, p.currency)}</div>
      </div>`
    )
    .join("");

  return `
    <section class="card">
      <span class="kicker">MUK POST // OPEN RECEIVABLES</span>
      <div class="hero-value mono text-indigo">${fmtMoney(inv.open_total_cad)}</div>
      <div class="row-list" style="margin-top:10px;">
        ${openRows}
      </div>
    </section>

    <section class="card">
      <span class="kicker">PAYDAY SPLITTER // 4-BUCKET WATERFALL</span>
      <div style="display:flex; flex-wrap:wrap; gap:5px; margin-top:8px;">
        ${[
          ["Plot $1,250", 1250],
          ["Warren $450", 450],
          ["All $1,700", 1700],
          ["$2,500", 2500],
        ]
          .map(
            ([lbl, val]) => `
            <button type="button" class="icon-btn preset-chip" data-amt="${val}" style="${Number(splitterAmount) === val ? "border-color:var(--indigo); color:var(--indigo); background:var(--indigo-tint);" : ""}">
              ${lbl}
            </button>`
          )
          .join("")}
      </div>
      <div class="field-group" style="margin-top:8px;">
        <input id="inpSplitterAmt" type="number" step="10" class="field-input" value="${splitterAmount}" />
      </div>
      <div id="splitterResults">
        ${renderSplitterBody(split)}
      </div>
    </section>

    <section class="card">
      <div style="display:flex; justify-content:space-between; align-items:baseline;">
        <span class="kicker">CRA $30,000 SMALL-SUPPLIER HST</span>
        <span class="mono" style="font-size:11px; color:var(--emerald);">${hstPct.toFixed(1)}% USED</span>
      </div>
      <div class="meter-track" style="margin-top:10px;">
        <div class="meter-fill emerald" style="width:${Math.max(hstPct, 2)}%"></div>
      </div>
      <p style="font-size:11px; color:var(--ink-soft); line-height:1.45;">
        <strong class="mono" style="color:var(--ink);">${fmtMoney(tax.hst_remaining_room || 0)}</strong> room remaining before mandatory 13% Ontario HST registration.
      </p>
      <div class="sub-metrics">
        <div>
          <div class="mini-stat-label">2026 Gross</div>
          <div class="mini-stat-val text-up">${fmtMoney(tax.ytd_gross_revenue)}</div>
        </div>
        <div>
          <div class="mini-stat-label">Write-Offs</div>
          <div class="mini-stat-val">${fmtMoney(tax.ytd_deductible_expenses)}</div>
        </div>
        <div>
          <div class="mini-stat-label">T2125 Net</div>
          <div class="mini-stat-val text-indigo">${fmtMoney(tax.ytd_net_business_income)}</div>
        </div>
      </div>
    </section>

    <section class="card">
      <span class="kicker">2026 PAID STUDIO INVOICES (${inv.paid_invoices?.length || 0})</span>
      <div class="row-list" style="margin-top:6px;">
        ${paidRows}
      </div>
    </section>
  `;
}

function attachMukPostEvents(s) {
  document.querySelectorAll(".preset-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      splitterAmount = Number(btn.getAttribute("data-amt"));
      renderActiveTab();
    });
  });
  const inp = document.getElementById("inpSplitterAmt");
  if (inp) {
    inp.addEventListener("input", () => {
      splitterAmount = parseFloat(inp.value || "0") || 0;
      const box = document.getElementById("splitterResults");
      if (box) box.innerHTML = renderSplitterBody(computeLocalPaydaySplit(s, splitterAmount));
    });
  }
}

function renderWealth(s) {
  const macStudioCash = (s.accounts || []).find((a) => a.name.includes("Mac Studio"))?.projected_cash || 10;
  const macGoalTarget = s.goals?.[0]?.target_amount || 7000;
  const macPct = Math.min((macStudioCash / macGoalTarget) * 100, 100);

  const byInst = {};
  for (const p of s.positions || []) {
    byInst[p.institution_name] = (byInst[p.institution_name] || 0) + (p.current_value || 0);
  }

  const acctRows = (s.accounts || [])
    .map((a) => {
      const invVal = byInst[a.name] || 0;
      const tot = invVal + (a.projected_cash || 0);
      return `
      <div class="row-item">
        <div>
          <div class="row-title">${a.name}</div>
          <div class="row-sub">${a.entity} · ${a.wrapper || a.tax_bucket}</div>
        </div>
        <div class="mono" style="font-size:13px; font-weight:600;">${fmtMoney(tot)}</div>
      </div>`;
    })
    .join("");

  return `
    <section class="card">
      <span class="kicker">STUDIO HARDWARE GOAL // MAC STUDIO</span>
      <div style="display:flex; justify-content:space-between; align-items:baseline; margin-top:6px;">
        <span class="mono" style="font-size:20px; font-weight:700;">${fmtMoney(macStudioCash)}</span>
        <span class="mono" style="font-size:12px; color:var(--ink-faint);">Target ${fmtMoney(macGoalTarget)}</span>
      </div>
      <div class="meter-track">
        <div class="meter-fill" style="width:${Math.max(macPct, 2)}%"></div>
      </div>
      <p style="font-size:11px; color:var(--ink-soft);">Wealthsimple — Mac Studio Savings</p>
    </section>

    <section class="card">
      <span class="kicker">ACCOUNTS &amp; TAX WRAPPERS</span>
      <div class="row-list" style="margin-top:6px;">
        ${acctRows}
      </div>
    </section>
  `;
}

function buildOverviewBudgetCard(mb) {
  if (!mb || !mb.envelopes) return "";
  const groc = mb.envelopes.groceries;
  const fun = mb.envelopes.fun;
  const mac = mb.mac_studio;
  const covered = mb.sufficiency?.is_covered_expected;

  return `
    <section class="card">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span class="kicker">${(mb.month_label || "MONTHLY").toUpperCase()} // WEEKLY BUDGET</span>
        <button type="button" id="btnJumpBudget" class="icon-btn" style="color:var(--indigo); border-color:var(--indigo);">BUDGET →</button>
      </div>
      <div class="sub-metrics" style="margin-top:10px;">
        <div>
          <div class="mini-stat-label">Groceries Left</div>
          <div class="mini-stat-val ${groc.remaining_this_week >= 0 ? "text-up" : "text-down"}">${fmtMoney(groc.remaining_this_week)}</div>
        </div>
        <div>
          <div class="mini-stat-label">Fun Left</div>
          <div class="mini-stat-val ${fun.remaining_this_week >= 0 ? "text-indigo" : "text-down"}">${fmtMoney(fun.remaining_this_week)}</div>
        </div>
        <div>
          <div class="mini-stat-label">Mac Studio Fuel</div>
          <div class="mini-stat-val ${covered ? "text-up" : "text-warn"}">${covered ? "+" + fmtMoney(mac.monthly_fuel_expected) : "-" + fmtMoney(mb.sufficiency.work_gap_to_cover)}</div>
        </div>
      </div>
    </section>
  `;
}

function renderBudget(s) {
  const mb = s.monthly_budget;
  if (!mb) {
    return `<section class="card"><span class="kicker">BUDGET PLANNER</span><p style="font-size:12px; color:var(--ink-soft); margin-top:6px;">Sync from your Mac Vault once to populate monthly budget targets.</p></section>`;
  }

  const groc = mb.envelopes.groceries;
  const fun = mb.envelopes.fun;
  const mac = mb.mac_studio;
  const suff = mb.sufficiency;
  const grocPct = groc.weekly_target > 0 ? Math.min(100, (groc.spent_this_week / groc.weekly_target) * 100) : 0;
  const funPct = fun.weekly_target > 0 ? Math.min(100, (fun.spent_this_week / fun.weekly_target) * 100) : 0;

  const fixedRows = (mb.fixed_costs?.items || [])
    .map(
      (b) => `
      <div class="row-item" style="padding:7px 0;">
        <div>
          <div style="font-size:12px; font-weight:600; color:var(--ink);">${b.name}</div>
          <div class="mono" style="font-size:10px; color:var(--ink-faint);">${b.entity.toUpperCase()} · ${b.frequency.toUpperCase()}</div>
        </div>
        <div class="mono" style="font-size:12px; font-weight:600;">${fmtMoney(b.monthly_amount)}</div>
      </div>`
    )
    .join("");

  const recentSpends = (mb.spend_entries || [])
    .slice(0, 12)
    .map(
      (sp) => `
      <div class="row-item" style="padding:7px 0;">
        <div>
          <div style="font-size:12px; font-weight:600; color:var(--ink);">${sp.description}</div>
          <div class="mono" style="font-size:10px; color:var(--ink-faint);">${sp.date} · ${sp.bucket.toUpperCase()} · ${sp.payment_method}</div>
        </div>
        <div class="mono" style="font-size:12px; font-weight:600;">-${fmtMoney(sp.amount, sp.currency)}</div>
      </div>`
    )
    .join("");

  return `
    <section class="card">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span class="kicker">${mb.month_label.toUpperCase()} // WORK &amp; MAC STUDIO</span>
        <span class="badge ${suff.is_covered_expected ? "badge-up" : "badge-warn"}">
          ${suff.is_covered_expected ? "MONTH COVERED" : "WORK GAP"}
        </span>
      </div>
      <div class="sub-metrics" style="margin-top:10px;">
        <div>
          <div class="mini-stat-label">Expected Work</div>
          <div class="mini-stat-val text-up">${fmtMoney(mb.income.expected_total)}</div>
        </div>
        <div>
          <div class="mini-stat-label">Total Burn</div>
          <div class="mini-stat-val">${fmtMoney(suff.required_monthly_expected)}</div>
        </div>
        <div>
          <div class="mini-stat-label">${suff.is_covered_expected ? "Mac Surplus" : "Work Needed"}</div>
          <div class="mini-stat-val ${suff.is_covered_expected ? "text-up" : "text-warn"}">
            ${suff.is_covered_expected ? "+" + fmtMoney(mac.monthly_fuel_expected) : fmtMoney(suff.work_gap_to_cover)}
          </div>
        </div>
      </div>

      <div style="margin-top:12px; padding-top:10px; border-top:1px solid var(--border);">
        <div style="display:flex; justify-content:space-between; font-size:11px;">
          <span style="color:var(--ink-soft);">Mac Studio ($7,000 Goal)</span>
          <span class="mono" style="font-weight:700; color:var(--emerald);">${fmtMoney(mac.projected_month_end_saved)} / ${fmtMoney(mac.target_amount)} (${mac.projected_progress_pct}%)</span>
        </div>
        <div class="meter-track">
          <div class="meter-fill emerald" style="width:${Math.max(2, mac.projected_progress_pct)}%"></div>
        </div>
        <div style="font-size:10px; color:var(--ink-faint); margin-top:4px;" class="mono">
          Saved now: ${fmtMoney(mac.current_saved)} ${mac.estimated_goal_month ? "· ETA " + mac.estimated_goal_month : ""}
        </div>
      </div>
    </section>

    <section class="card">
      <span class="kicker">THIS WEEK (${mb.week_window.label.toUpperCase()})</span>

      <div style="margin-top:10px;">
        <div style="display:flex; justify-content:space-between; align-items:baseline;">
          <span style="font-size:13px; font-weight:600;">Groceries Left</span>
          <span class="mono ${groc.remaining_this_week >= 0 ? "text-up" : "text-down"}" style="font-size:16px; font-weight:700;">
            ${fmtMoney(groc.remaining_this_week)}
          </span>
        </div>
        <div class="meter-track">
          <div class="meter-fill ${groc.remaining_this_week >= 0 ? "emerald" : "warn"}" style="width:${grocPct.toFixed(1)}%"></div>
        </div>
        <div class="mono" style="display:flex; justify-content:space-between; font-size:10px; color:var(--ink-faint);">
          <span>Spent ${fmtMoney(groc.spent_this_week)} of ${fmtMoney(groc.weekly_target)}/wk</span>
          <span>Month: ${fmtMoney(groc.spent_this_month)}/${fmtMoney(groc.monthly_target)}</span>
        </div>
      </div>

      <div style="margin-top:14px; padding-top:10px; border-top:1px solid var(--border);">
        <div style="display:flex; justify-content:space-between; align-items:baseline;">
          <span style="font-size:13px; font-weight:600;">Fun &amp; Dining Left</span>
          <span class="mono ${fun.remaining_this_week >= 0 ? "text-indigo" : "text-down"}" style="font-size:16px; font-weight:700;">
            ${fmtMoney(fun.remaining_this_week)}
          </span>
        </div>
        <div class="meter-track">
          <div class="meter-fill ${fun.remaining_this_week >= 0 ? "indigo" : "warn"}" style="width:${funPct.toFixed(1)}%"></div>
        </div>
        <div class="mono" style="display:flex; justify-content:space-between; font-size:10px; color:var(--ink-faint);">
          <span>Spent ${fmtMoney(fun.spent_this_week)} of ${fmtMoney(fun.weekly_target)}/wk</span>
          <span>Month: ${fmtMoney(fun.spent_this_month)}/${fmtMoney(fun.monthly_target)}</span>
        </div>
      </div>
    </section>

    <section class="card">
      <span class="kicker">QUICK-LOG SPEND ${liveBaseUrl !== null ? "(LIVE)" : "(REQUIRES AWAKE MAC)"}</span>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-top:8px;">
        <div>
          <label class="row-sub">Amount (CAD)</label>
          <input id="mobSpendAmt" type="number" step="0.01" placeholder="0.00" class="field-input" />
        </div>
        <div>
          <label class="row-sub">Bucket</label>
          <select id="mobSpendBucket" class="field-input">
            <option value="groceries">Groceries</option>
            <option value="fun">Fun &amp; Dining</option>
            <option value="other">Other</option>
          </select>
        </div>
      </div>
      <div class="field-group">
        <label class="row-sub">Merchant / Note</label>
        <input id="mobSpendDesc" type="text" placeholder="No Frills, Coffee, etc." class="field-input" />
      </div>
      <button type="button" id="btnMobLogSpend" class="primary-btn" ${liveBaseUrl === null ? "disabled style='opacity:0.45'" : ""}>
        Log Spend &amp; Update Cipher
      </button>
      <div id="mobSpendMsg" style="font-size:11px; color:var(--emerald); margin-top:8px;"></div>
    </section>

    <section class="card">
      <div style="display:flex; justify-content:space-between; align-items:baseline;">
        <span class="kicker">FIXED MONTHLY BILLS</span>
        <span class="mono" style="font-size:12px; font-weight:700;">${fmtMoney(mb.fixed_costs.total)}/mo</span>
      </div>
      <div class="row-list" style="margin-top:8px;">
        ${fixedRows}
      </div>
    </section>

    ${
      recentSpends
        ? `<section class="card">
            <span class="kicker">RECENT VARIABLE SPENDS</span>
            <div class="row-list" style="margin-top:8px;">${recentSpends}</div>
          </section>`
        : ""
    }
  `;
}

function bindBudgetActions() {
  const btn = document.getElementById("btnMobLogSpend");
  if (!btn || liveBaseUrl === null) return;
  btn.addEventListener("click", async () => {
    const amt = parseFloat(document.getElementById("mobSpendAmt").value);
    const bucket = document.getElementById("mobSpendBucket").value;
    const desc = document.getElementById("mobSpendDesc").value.trim() || (bucket === "groceries" ? "Groceries" : "Fun Spend");
    const msg = document.getElementById("mobSpendMsg");
    if (!amt || amt <= 0) return;
    msg.textContent = "Logging spend...";
    try {
      const today = new Date().toISOString().slice(0, 10);
      const res = await fetch(`${liveBaseUrl}/api/budget/spends`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bearerToken}`,
        },
        body: JSON.stringify({
          date: today,
          description: desc,
          amount: amt,
          currency: "CAD",
          bucket,
          payment_method: "RBC Visa+",
        }),
      });
      if (!res.ok) throw new Error("Failed");
      const updatedBudget = await res.json();
      vaultState.monthly_budget = updatedBudget;
      renderActiveTab();
    } catch (_) {
      msg.textContent = "Could not reach Mac tunnel.";
    }
  });
}

function renderSync(s) {
  const cheqNow = (s.accounts || []).find((a) => a.name.includes("RBC Chequing"))?.projected_cash ?? 770.1;
  const visaNow = s.liabilities?.[0]?.balance ?? 2006.8;
  const macNow = (s.accounts || []).find((a) => a.name.includes("Mac Studio"))?.projected_cash ?? 10;
  const savedTunnel = localStorage.getItem(STORAGE_TUNNEL_KEY) || s.live_tunnel_url || "";

  return `
    <section class="card">
      <span class="kicker">CONNECTION &amp; ZERO-KNOWLEDGE ENCRYPTION</span>
      <div style="margin-top:8px; font-size:13px; font-weight:600;">
        ${liveBaseUrl !== null ? "Connected live to your MacBook Pro." : "Viewing offline AES-256-GCM encrypted snapshot."}
      </div>
      <p style="font-size:11px; color:var(--ink-soft); margin-top:4px; line-height:1.45;">
        Snapshot generated <span class="mono">${s.generated_at || s.as_of}</span>. Your Mac's live tunnel URL is auto-discovered inside the encrypted snapshot whenever your Mac is awake.
      </p>
      <button type="button" id="btnRefreshState" class="primary-btn" style="background:var(--surface-2); color:var(--ink); border:1px solid var(--border-strong);">
        Pull Latest Encrypted Snapshot
      </button>
    </section>

    <section class="card">
      <span class="kicker">QUICK BALANCE CHECK-IN ${liveBaseUrl !== null ? "(LIVE)" : "(REQUIRES AWAKE MAC)"}</span>
      <div class="field-group">
        <label class="row-sub">RBC Chequing Balance (CAD)</label>
        <input id="inpCheq" type="number" step="0.01" class="field-input" value="${cheqNow.toFixed(2)}" />
      </div>
      <div class="field-group">
        <label class="row-sub">RBC Visa+ Balance (CAD)</label>
        <input id="inpVisa" type="number" step="0.01" class="field-input" value="${visaNow.toFixed(2)}" />
      </div>
      <div class="field-group">
        <label class="row-sub">Mac Studio Savings (CAD)</label>
        <input id="inpMac" type="number" step="0.01" class="field-input" value="${macNow.toFixed(2)}" />
      </div>
      <button type="button" id="btnSaveQuick" class="primary-btn" ${liveBaseUrl === null ? "disabled style='opacity:0.45'" : ""}>
        Save to Mac Vault &amp; Auto-Push Cipher
      </button>
      <div id="quickSaveMsg" style="font-size:11px; color:var(--emerald); margin-top:8px;"></div>
    </section>

    <section class="card">
      <span class="kicker">PERMANENT IPHONE HOME SCREEN APP</span>
      <p style="font-size:12px; color:var(--ink-soft); margin-top:6px; line-height:1.5;">
        Permanent URL:<br/>
        <span class="mono" style="font-size:11px; color:var(--indigo);">mukpostproduction-debug.github.io/muk-vault-mobile/</span><br/>
        Open in Safari → <strong>Share → Add to Home Screen</strong>.
      </p>
      <div class="field-group">
        <label class="row-sub">Optional Custom Tunnel Override</label>
        <input id="inpTunnelUrl" type="url" placeholder="Auto-discovered from cipher" class="field-input" value="${savedTunnel}" />
      </div>
      <button type="button" id="btnSaveTunnel" class="primary-btn" style="background:var(--surface-2); color:var(--ink); border:1px solid var(--border-strong);">
        Save Override
      </button>
    </section>
  `;
}

function renderActiveTab() {
  if (!vaultState) return;
  const body = document.getElementById("viewBody");
  if (activeTab === "overview") {
    body.innerHTML = renderOverview(vaultState);
    attachRunwayEvents(vaultState.cash_runway);
    attachChartScrubber(vaultState.net_worth_series);
    const jb = document.getElementById("btnJumpBudget");
    if (jb) {
      jb.addEventListener("click", () => {
        activeTab = "budget";
        document.querySelectorAll(".nav-btn").forEach((b) => {
          b.classList.toggle("active", b.getAttribute("data-tab") === "budget");
        });
        renderActiveTab();
        window.scrollTo({ top: 0, behavior: "instant" });
      });
    }
  } else if (activeTab === "budget") {
    body.innerHTML = renderBudget(vaultState);
    bindBudgetActions();
  } else if (activeTab === "mukpost") {
    body.innerHTML = renderMukPost(vaultState);
    attachMukPostEvents(vaultState);
  } else if (activeTab === "wealth") {
    body.innerHTML = renderWealth(vaultState);
  } else if (activeTab === "sync") {
    body.innerHTML = renderSync(vaultState);
    bindSyncActions();
  }
}

function bindSyncActions() {
  const btnRef = document.getElementById("btnRefreshState");
  if (btnRef) {
    btnRef.addEventListener("click", () => {
      if (activePin) attemptUnlock(activePin, true);
    });
  }
  const btnTun = document.getElementById("btnSaveTunnel");
  if (btnTun) {
    btnTun.addEventListener("click", async () => {
      const v = document.getElementById("inpTunnelUrl").value.trim();
      if (v) localStorage.setItem(STORAGE_TUNNEL_KEY, v);
      else localStorage.removeItem(STORAGE_TUNNEL_KEY);
      if (activePin) await attemptUnlock(activePin, true);
    });
  }
  const btnSave = document.getElementById("btnSaveQuick");
  if (btnSave && liveBaseUrl !== null) {
    btnSave.addEventListener("click", async () => {
      const msg = document.getElementById("quickSaveMsg");
      msg.textContent = "Saving...";
      try {
        const res = await fetch(`${liveBaseUrl}/api/mobile-sync/quick-update`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bearerToken}`,
          },
          body: JSON.stringify({
            chequing_balance: parseFloat(document.getElementById("inpCheq").value),
            visa_balance: parseFloat(document.getElementById("inpVisa").value),
            mac_studio_savings: parseFloat(document.getElementById("inpMac").value),
          }),
        });
        if (!res.ok) throw new Error("Save refused");
        const out = await res.json();
        vaultState = out.state;
        msg.textContent = "Saved to Mac & pushed fresh AES-256-GCM cipher to GitHub Pages.";
      } catch (_) {
        msg.textContent = "Could not reach Mac tunnel.";
      }
    });
  }
}

/* ---------------- BOOT & EVENT LISTENERS ---------------- */
document.addEventListener("DOMContentLoaded", () => {
  renderPinDots();

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }

  document.querySelectorAll("[data-digit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (pinInput.length < 16) {
        pinInput += btn.getAttribute("data-digit");
        renderPinDots();
        if (pinInput.length === 6) {
          attemptUnlock(pinInput, false);
        }
      }
    });
  });

  document.getElementById("btnClearPin").addEventListener("click", () => {
    pinInput = pinInput.slice(0, -1);
    renderPinDots();
  });

  document.getElementById("btnSubmitPin").addEventListener("click", () => {
    if (pinInput.length >= 4) attemptUnlock(pinInput, false);
  });

  window.addEventListener("keydown", (e) => {
    if (!document.getElementById("appShell").classList.contains("hidden")) return;
    if (/^\d$/.test(e.key) && pinInput.length < 16) {
      pinInput += e.key;
      renderPinDots();
      if (pinInput.length === 6) attemptUnlock(pinInput, false);
    } else if (e.key === "Backspace") {
      pinInput = pinInput.slice(0, -1);
      renderPinDots();
    } else if (e.key === "Enter" && pinInput.length >= 4) {
      attemptUnlock(pinInput, false);
    }
  });

  document.getElementById("btnLockVault").addEventListener("click", () => {
    localStorage.removeItem(STORAGE_PIN_KEY);
    activePin = null;
    bearerToken = null;
    vaultState = null;
    pinInput = "";
    renderPinDots();
    document.getElementById("appShell").classList.add("hidden");
    document.getElementById("lockScreen").classList.remove("hidden");
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeTab = btn.getAttribute("data-tab");
      renderActiveTab();
      window.scrollTo({ top: 0, behavior: "instant" });
    });
  });

  const remembered = localStorage.getItem(STORAGE_PIN_KEY);
  if (remembered) {
    attemptUnlock(remembered, true);
  }
});
