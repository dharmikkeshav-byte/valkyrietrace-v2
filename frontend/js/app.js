/* ValkyrieTrace Frontend Application Logic */
(() => {
  async function probeHealth() {
    const dot = document.querySelector(".status-dot");
    const txt = document.getElementById("health-text");
    if (!dot || !txt) return;
    try {
      const r = await fetch("/api/health");
      const j = await r.json();
      dot.style.background = j.status === "ok" ? "#34D399" : "#FBBF24";
      txt.textContent = `LLM: ${j.provider}`;
      const maxEl = document.getElementById("max-size");
      if (maxEl && j.max_upload_mb) maxEl.textContent = j.max_upload_mb;
    } catch {
      dot.style.background = "#F87171";
      txt.textContent = "Offline";
    }
  }
  probeHealth();

  function esc(s) {
    if (s == null) return "";
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function kvRows(rows) {
    return rows.map(([k, v]) => `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div>`).join("");
  }

  function defang(val) {
    return String(val)
      .replace(/^http:/i, "hxxp:")
      .replace(/^https:/i, "hxxps:")
      .replace(/\./g, "[.]");
  }

  function formatUtc(iso) {
    if (!iso) return "—";
    const clean = String(iso).replace("T", " ").replace("Z", "");
    const parts = clean.split(" ");
    if (parts.length === 2) {
      return `${esc(parts[0])}<br/><small>${esc(parts[1])} UTC</small>`;
    }
    return esc(clean);
  }

  /* ------------- Workbench / Index Page ------------- */
  const dz = document.getElementById("dropzone");
  if (dz) {
    const input = document.getElementById("file-input");
    const pick = document.getElementById("file-pick");
    const analyzeBtn = document.getElementById("analyze-btn");
    const resetBtn = document.getElementById("reset-btn");
    const loader = document.getElementById("loader");
    const errBox = document.getElementById("error");
    const stepEls = [...document.querySelectorAll("#steps .step")];
    let chosen = null;

    function setFile(f) {
      chosen = f;
      if (!f) {
        pick.textContent = "Supports PE (.exe/.dll/.sys), ELF, scripts (.ps1/.bat/.py/.js), Office, PDF, archives.";
        analyzeBtn.disabled = true;
        resetBtn.disabled = true;
        return;
      }
      pick.textContent = `${f.name} · ${(f.size / 1024).toFixed(1)} KB`;
      analyzeBtn.disabled = false;
      resetBtn.disabled = false;
    }

    input.addEventListener("change", e => setFile(e.target.files[0] || null));
    ["dragenter", "dragover"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add("drag"); }));
    ["dragleave", "drop"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove("drag"); }));
    dz.addEventListener("drop", e => {
      const f = e.dataTransfer.files?.[0];
      if (f) setFile(f);
    });
    resetBtn.addEventListener("click", () => {
      input.value = "";
      setFile(null);
      errBox.style.display = "none";
    });

    function animateProgress() {
      const order = ["hash", "static", "ml", "ai", "report"];
      let idx = 0;
      const paint = () => {
        stepEls.forEach(el => {
          el.classList.remove("now", "done");
          const k = el.dataset.step;
          const pos = order.indexOf(k);
          if (pos < idx) el.classList.add("done");
          else if (pos === idx) el.classList.add("now");
        });
      };
      paint();
      return setInterval(() => {
        idx = Math.min(idx + 1, order.length - 1);
        paint();
      }, 900);
    }

    async function handleSubmission(url, fetchOpts) {
      errBox.style.display = "none";
      analyzeBtn.disabled = true;
      resetBtn.disabled = true;
      loader.classList.add("visible");
      const timer = animateProgress();
      try {
        const r = await fetch(url, fetchOpts);
        const j = await r.json();
        clearInterval(timer);
        if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
        sessionStorage.setItem("valkyrie:last", JSON.stringify(j));
        sessionStorage.setItem("valkyrie:lastId", j.analysis_id);
        location.href = `/analysis.html?id=${j.analysis_id}`;
      } catch (err) {
        clearInterval(timer);
        loader.classList.remove("visible");
        errBox.textContent = "Analysis failed: " + err.message;
        errBox.style.display = "block";
        analyzeBtn.disabled = !chosen;
        resetBtn.disabled = !chosen;
      }
    }

    analyzeBtn.addEventListener("click", () => {
      if (!chosen) return;
      const fd = new FormData();
      fd.append("file", chosen);
      handleSubmission("/api/analyze", { method: "POST", body: fd });
    });

    (async () => {
      const grid = document.getElementById("demo-grid");
      try {
        const r = await fetch("/api/demos");
        const j = await r.json();
        grid.innerHTML = (j.demos || []).map(d => `
          <div class="demo-item">
            <div>
              <h3>${esc(d.filename)}</h3>
              <p>${esc(d.description)}</p>
            </div>
            <button class="btn sm outline" data-demo="${esc(d.id)}">Run Demo</button>
          </div>
        `).join("");
        grid.querySelectorAll("[data-demo]").forEach(btn => {
          btn.addEventListener("click", () => {
            handleSubmission(`/api/analyze-demo/${btn.dataset.demo}`, { method: "POST" });
          });
        });
      } catch {
        grid.innerHTML = `<p class="muted">Could not load demos.</p>`;
      }
    })();
  }

  /* ------------- Analysis Page ------------- */
  window.renderAnalysisPage = async function () {
    const params = new URLSearchParams(location.search);
    const id = params.get("id") || sessionStorage.getItem("valkyrie:lastId");
    if (!id) {
      document.getElementById("file-title").textContent = "No analysis selected.";
      return;
    }

    let data;
    try {
      const cached = sessionStorage.getItem("valkyrie:last");
      if (cached) data = JSON.parse(cached);
    } catch { /* ignore */ }
    if (!data || data.analysis_id !== id) {
      const r = await fetch(`/api/analysis/${id}`);
      if (!r.ok) {
        document.getElementById("file-title").textContent = "Analysis not found.";
        return;
      }
      data = await r.json();
    }

    const { static: stat, ml, ai, mitre, iocs, rules } = data;
    const reportUrl = `/api/report/${id}`;
    document.getElementById("download-pdf").href = reportUrl;
    document.getElementById("report-link").href = reportUrl;

    document.getElementById("file-title").textContent = stat.filename;
    document.getElementById("file-sub").textContent =
      `ID ${id} · ${stat.filetype} · ${stat.size_bytes.toLocaleString()} bytes · ${data.elapsed_seconds}s`;

    const verdictCls = "v-" + (ai.verdict || "");
    const sevCls = "v-" + (ai.severity || "");
    const mlPct = ml?.malicious_probability == null ? "N/A" : `${Math.round(ml.malicious_probability * 100)}%`;
    const riskTxt = stat.static_risk_score == null ? "N/A" : `${stat.static_risk_score}/100`;
    document.getElementById("verdict-grid").innerHTML = [
      ["Verdict", (ai.verdict || "unknown").toUpperCase(), verdictCls],
      ["Severity", (ai.severity || "unknown").toUpperCase(), sevCls],
      ["Confidence", `${Math.round((ai.confidence || 0) * 100)}%`, ""],
      ["Static Risk", riskTxt, (stat.static_risk_score || 0) >= 55 ? "v-high" : ""],
      ["ML Anomaly", mlPct, (ml?.malicious_probability || 0) >= 0.65 ? "v-high" : ""],
    ].map(([l, v, c]) =>
      `<div class="verdict-cell"><div class="label">${esc(l)}</div><div class="value ${c}">${esc(v)}</div></div>`
    ).join("");

    document.getElementById("exec-summary").textContent = ai.executive_summary || "—";

    const h = stat.hashes || {};
    const outerEnt = stat.outer_entropy ?? stat.raw_entropy;
    const isArch = Boolean(stat.archive?.is_archive);
    const hashLabel = isArch ? "Outer Artifact " : "";
    const fmtEnt = v => v == null ? "N/A" : `${v} / 8.0`;

    const metaRows = [
      ["Filename", stat.filename],
      ["Type", `${stat.filetype}${stat.mime_type ? ` (${stat.mime_type})` : ""}`],
      ["Size", `${stat.size_bytes.toLocaleString()} bytes`],
    ];
    if (isArch) {
      metaRows.push(["Outer Archive Entropy", fmtEnt(outerEnt)]);
      metaRows.push(["Inner Max Entropy", stat.entropy == null ? "N/A (unreadable/encrypted)" : fmtEnt(stat.entropy)]);
    } else if (stat.pdf?.is_pdf) {
      metaRows.push(["Structural Entropy", fmtEnt(stat.entropy)]);
      metaRows.push(["Outer Raw Entropy", fmtEnt(outerEnt)]);
    } else {
      metaRows.push(["Entropy", fmtEnt(outerEnt ?? stat.entropy)]);
    }
    metaRows.push(
      [`${hashLabel}MD5`, h.md5 || ""],
      [`${hashLabel}SHA-1`, h.sha1 || ""],
      [`${hashLabel}SHA-256`, h.sha256 || ""],
      ["AI Engine", ai._provider || "heuristic"],
      ["Family", ai.malware_family || "—"],
    );
    if (stat.pdf?.is_pdf) {
      const cs = stat.pdf.compressed_streams || {};
      const prims = Object.entries(stat.pdf.primitives || {}).map(([k, v]) => `${k}(${v})`).join(", ");
      metaRows.push(["PDF Streams", `${cs.flate_decode || 0} FlateDecode, ${cs.dct_decode || 0} DCTDecode excluded`]);
      metaRows.push(["PDF Primitives", prims || "None"]);
    }
    if (stat.archive?.is_archive) {
      metaRows.push(["Archive Unpack", `${stat.archive.leaf_count || 0} inner file(s), depth ${stat.archive.max_depth_reached || 1}`]);
    }
    document.getElementById("file-kv").innerHTML = kvRows(metaRows);

    renderEntropySvg(stat.entropy_profile || []);
    renderApisAndScripts(stat);
    renderMlPanel(ml);
    renderProcessTreeSvg(ai.process_tree || []);
    renderAttackChain(ai.attack_chain || []);
    renderSpam(data.spam);
    renderArchive(stat.archive);
    renderMitre(mitre || []);
    renderRules(rules || {});
    renderIocs(iocs || {});
    renderPeSections(stat.pe?.sections || []);

    const recs = ai.recommendations || [];
    document.getElementById("recs").innerHTML = recs.length
      ? recs.map(r => `<li>${esc(r)}</li>`).join("")
      : `<li class="muted">No recommendations.</li>`;

    document.getElementById("raw").textContent = JSON.stringify(data, null, 2);
    document.getElementById("toggle-raw").addEventListener("click", () => {
      const pre = document.getElementById("raw");
      pre.style.display = pre.style.display === "none" ? "block" : "none";
    });

    initChat(id);
  };

  function renderEntropySvg(chunks) {
    const el = document.getElementById("entropy-chart");
    if (!chunks.length) {
      el.innerHTML = `<p class="muted">No entropy profile available.</p>`;
      return;
    }
    const w = 520, h = 155, pad = 26;
    const bw = Math.max(6, (w - pad * 2) / chunks.length - 3);
    const yThresh = h - pad - (7.2 / 8.0) * (h - pad * 2);
    const bars = chunks.map((c, i) => {
      const bh = Math.max(2, (c.entropy / 8.0) * (h - pad * 2));
      const x = pad + i * ((w - pad * 2) / chunks.length);
      const y = h - pad - bh;
      const fill = c.entropy >= 7.2 ? "#F87171" : c.entropy >= 6.0 ? "#FBBF24" : "#38BDF8";
      return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="${fill}">
        <title>Offset ${c.offset_pct}%: ${c.entropy}</title></rect>`;
    }).join("");
    el.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" width="100%" style="max-height:175px;">
        <line x1="${pad}" y1="${yThresh.toFixed(1)}" x2="${w - pad}" y2="${yThresh.toFixed(1)}" stroke="#F87171" stroke-dasharray="4 4" stroke-width="1"/>
        <text x="${w - pad}" y="${yThresh - 4}" text-anchor="end" fill="#F87171" font-size="10">7.2 Packed/Encrypted</text>
        ${bars}
        <text x="${pad}" y="${h - 6}" fill="#94A3B8" font-size="10">0% offset</text>
        <text x="${w - pad}" y="${h - 6}" text-anchor="end" fill="#94A3B8" font-size="10">100% EOF</text>
      </svg>`;
  }

  function renderApisAndScripts(stat) {
    const apis = stat.suspicious_apis || [];
    const scripts = stat.script_indicators || [];
    const block = document.getElementById("apis-block");
    if (!apis.length && !scripts.length) return;
    const rows = [
      ...scripts.map(s => `<tr><td class="nowrap"><span class="pill pill-stage">${esc(s.indicator)}</span></td><td class="cell-break">${esc(s.reason)} <code>${esc(s.match)}</code></td></tr>`),
      ...apis.map(a => `<tr><td class="nowrap"><code>${esc(a.api)}</code></td><td class="cell-break">${esc(a.reason)}</td></tr>`),
    ].join("");
    block.innerHTML = `<div class="table-wrap"><table class="table"><thead><tr><th>Indicator / API</th><th>Context</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  function renderMlPanel(ml) {
    const mf = ml?.features || {};
    const mm = ml?.metrics || {};
    const pct = v => v == null ? "n/a" : `${Math.round(v * 100)}%`;
    document.getElementById("ml-kv").innerHTML = kvRows([
      ["Algorithm", ml?.model_algorithm || "—"],
      ["Label", ml?.label || "—"],
      ["Malicious Prob.", pct(ml?.malicious_probability)],
      ["Anomaly Score", ml?.anomaly_score == null ? "n/a" : `${ml.anomaly_score} (thresh ${ml.threshold})`],
      ["Outlier Flag", ml?.is_anomaly ? "YES (anomalous)" : "No"],
      ["Validation AUC", mm.test_auc ?? "—"],
      ["Suspicious APIs", mf.suspicious_api_count ?? 0],
      ["Script Indicators", mf.script_indicator_count ?? 0],
      ["Max Sec. Entropy", mf.max_section_entropy ?? 0],
    ]);
  }

  function renderProcessTreeSvg(tree) {
    const el = document.getElementById("tree-svg");
    if (!tree.length) {
      el.innerHTML = `<p class="muted">No process tree nodes.</p>`;
      return;
    }
    const adj = {}, parents = new Set(), children = new Set();
    tree.forEach(e => {
      if (!e.parent || !e.child) return;
      (adj[e.parent] ??= []).push(e.child);
      parents.add(e.parent);
      children.add(e.child);
    });
    const roots = [...parents].filter(p => !children.has(p));
    if (!roots.length && tree[0]?.parent) roots.push(tree[0].parent);

    const depth = {};
    const queue = roots.map(r => { depth[r] = 0; return r; });
    while (queue.length) {
      const cur = queue.shift();
      for (const nxt of (adj[cur] || [])) {
        if (depth[nxt] === undefined) {
          depth[nxt] = depth[cur] + 1;
          queue.push(nxt);
        }
      }
    }
    const layers = {};
    Object.entries(depth).forEach(([n, d]) => (layers[d] ??= []).push(n));
    const maxDepth = Math.max(0, ...Object.keys(layers).map(Number));
    const maxRows = Math.max(1, ...Object.values(layers).map(a => a.length));

    const boxW = 160, boxH = 40, colGap = 110, rowGap = 28, padX = 32, padY = 24;
    const w = Math.max(540, padX * 2 + (maxDepth + 1) * boxW + maxDepth * colGap);
    const h = Math.max(110, padY * 2 + maxRows * boxH + (maxRows - 1) * rowGap);

    const pos = {};
    Object.entries(layers).forEach(([dStr, nodes]) => {
      const d = Number(dStr);
      const colX = padX + d * (boxW + colGap) + boxW / 2;
      const totalH = nodes.length * boxH + (nodes.length - 1) * rowGap;
      const startY = (h - totalH) / 2 + boxH / 2;
      nodes.forEach((n, idx) => {
        pos[n] = { x: colX, y: startY + idx * (boxH + rowGap) };
      });
    });

    const edges = tree.map(e => {
      const a = pos[e.parent], b = pos[e.child];
      if (!a || !b) return "";
      const x1 = a.x + boxW / 2, y1 = a.y, x2 = b.x - boxW / 2 - 4, y2 = b.y;
      const mx = (x1 + x2) / 2;
      return `<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" fill="none" stroke="#38BDF8" stroke-width="1.8" marker-end="url(#arrow)"/>
              <text x="${mx}" y="${Math.min(y1, y2) - 6}" text-anchor="middle" fill="#94A3B8" font-size="10">${esc((e.via || "").slice(0, 26))}</text>`;
    }).join("");

    const boxes = Object.entries(pos).map(([n, p]) =>
      `<rect x="${p.x - boxW / 2}" y="${p.y - boxH / 2}" width="${boxW}" height="${boxH}" rx="8" fill="#17243D" stroke="#38BDF8" stroke-width="1.4"/>
       <text x="${p.x}" y="${p.y + 4}" text-anchor="middle" fill="#F8FAFC" font-size="11.5" font-family="monospace">${esc(n.slice(0, 20))}</text>`
    ).join("");

    el.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" style="max-width:100%;height:${Math.min(260, h)}px;">
        <defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="#38BDF8"/></marker></defs>
        ${edges}${boxes}
      </svg>`;
  }

  function renderAttackChain(chain) {
    if (!chain.length) return;
    document.getElementById("chain-block").innerHTML = `
      <div class="table-wrap"><table class="table">
        <thead><tr><th>#</th><th>Stage</th><th>Action</th><th>Evidence</th></tr></thead>
        <tbody>${chain.map(c => `
          <tr>
            <td class="nowrap">${esc(c.step)}</td>
            <td class="nowrap"><span class="pill pill-stage">${esc(c.stage)}</span></td>
            <td>${esc(c.action)}</td>
            <td class="cell-break">${esc(c.evidence)}</td>
          </tr>`).join("")}
        </tbody>
      </table></div>`;
  }

  function renderSpam(spam) {
    const card = document.getElementById("spam-card");
    const kv = document.getElementById("spam-kv");
    const sigEl = document.getElementById("spam-signals");
    if (!card || !spam || !spam.analyzed) return;
    card.style.display = "block";
    kv.innerHTML = kvRows([
      ["Classification", (spam.classification || "clean").toUpperCase()],
      ["Spam / Phishing Score", `${spam.spam_score ?? 0} / 100`],
      ["Confidence", `${Math.round((spam.confidence || 0) * 100)}%`],
      ["Is Spam / Phishing", spam.is_spam ? "YES" : "No"],
    ]);
    const sigs = spam.signals || [];
    if (!sigs.length) {
      sigEl.innerHTML = `<p class="muted">No spam or phishing signals detected in extracted text.</p>`;
      return;
    }
    sigEl.innerHTML = `
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Category</th><th>Signal</th><th>Evidence</th><th class="right">Weight</th></tr></thead>
        <tbody>${sigs.map(s => `
          <tr>
            <td class="nowrap"><span class="pill pill-stage">${esc(s.category)}</span></td>
            <td>${esc(s.indicator)}</td>
            <td class="cell-break">${esc(s.evidence)}</td>
            <td class="right nowrap">+${esc(s.weight)}</td>
          </tr>`).join("")}
        </tbody>
      </table></div>`;
  }

  function renderArchive(arch) {
    const card = document.getElementById("archive-card");
    const block = document.getElementById("archive-block");
    const sum = document.getElementById("archive-summary");
    if (!card || !arch || !arch.is_archive) return;
    card.style.display = "block";
    const warns = (arch.zip_bomb_warnings || []).length ? ` · Warnings: ${arch.zip_bomb_warnings.join("; ")}` : "";
    const outerEnt = arch.outer_entropy ?? arch.raw_entropy;
    sum.textContent = `Scanned ${arch.scanned_count ?? 0}/${arch.leaf_count || 0} inner artifact(s) across ${arch.max_depth_reached || 1} level(s). Outer archive entropy: ${outerEnt ?? "N/A"}/8.0.${warns}`;
    const children = arch.children || [];
    if (!children.length) {
      block.innerHTML = `<p class="muted">No inner entries unpacked.</p>`;
      return;
    }
    block.innerHTML = `
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Inner Path</th><th>Status</th><th>Type / Reason</th><th>Inner SHA-256</th><th class="right">Size</th><th class="right">Entropy</th><th class="right">Risk</th><th class="right">ML</th></tr></thead>
        <tbody>${children.map(c => {
          const st = c.extraction_status || (c.encrypted ? "encrypted" : "ok");
          const pillCls = st === "ok" ? "pill-clean" : "pill-inconclusive";
          const detail = c.error ? `${c.filetype || ""} — ${c.error}` : (c.filetype || "");
          return `
          <tr>
            <td class="cell-break"><code>${esc(c.path)}</code></td>
            <td class="nowrap"><span class="pill ${pillCls}">${esc(st.toUpperCase())}</span></td>
            <td class="cell-break">${esc(detail)}</td>
            <td class="cell-break"><code>${esc(c.sha256 ? c.sha256.slice(0, 16) + "…" : "N/A")}</code></td>
            <td class="right nowrap">${(c.size_bytes || 0).toLocaleString()} B</td>
            <td class="right nowrap">${c.entropy == null ? "N/A" : c.entropy}</td>
            <td class="right nowrap">${c.static_risk_score == null ? "N/A" : c.static_risk_score + "/100"}</td>
            <td class="right nowrap">${c.ml_probability == null ? "N/A" : Math.round(c.ml_probability * 100) + "%"}</td>
          </tr>`;
        }).join("")}
        </tbody>
      </table></div>`;
  }

  function renderMitre(mitre) {
    if (!mitre.length) return;
    document.getElementById("mitre-block").innerHTML = `
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Tactic</th><th>ID</th><th>Technique</th><th>Evidence</th></tr></thead>
        <tbody>${mitre.map(m => `
          <tr>
            <td class="nowrap"><span class="pill pill-tactic">${esc(m.tactic)}</span></td>
            <td class="nowrap"><a href="https://attack.mitre.org/techniques/${esc((m.id || "").replace(".", "/"))}" target="_blank" rel="noopener">${esc(m.id)}</a></td>
            <td>${esc(m.name)}</td>
            <td class="cell-break">${esc(m.evidence)}</td>
          </tr>`).join("")}
        </tbody>
      </table></div>`;
  }

  function renderRules(rules) {
    let active = "yara";
    const codeEl = document.getElementById("rule-code");
    const copyBtn = document.getElementById("copy-rule-btn");
    const paint = () => { codeEl.textContent = rules[active] || "# Not available"; };
    paint();
    document.querySelectorAll("[data-rule]").forEach(btn => {
      btn.addEventListener("click", () => {
        active = btn.dataset.rule;
        document.querySelectorAll("[data-rule]").forEach(b => b.classList.toggle("active", b === btn));
        paint();
      });
    });
    copyBtn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(codeEl.textContent); copyBtn.textContent = "Copied!"; setTimeout(() => { copyBtn.textContent = "Copy Rule"; }, 1200); } catch {}
    });
  }

  function renderIocs(iocs) {
    const labels = {
      urls: "URLs", domains: "Domains", ipv4: "IPv4 Addresses", emails: "Emails",
      btc: "Bitcoin Wallets", eth: "Ethereum Wallets", registry: "Registry Keys",
      filepaths: "File Paths", mutexes: "Mutexes", base64_blobs: "Base64 Payloads",
    };
    let isDefanged = false;
    const block = document.getElementById("iocs-block");
    const btn = document.getElementById("defang-btn");

    const paint = () => {
      const groups = [];
      for (const k of Object.keys(labels)) {
        const items = iocs[k] || [];
        if (!items.length) continue;
        groups.push(`
          <div class="ioc-group">
            <h3>${labels[k]} (${items.length})</h3>
            <ul>${items.map(v => `<li>${esc(isDefanged && (k === "urls" || k === "domains" || k === "ipv4") ? defang(v) : v)}</li>`).join("")}</ul>
          </div>`);
      }
      block.innerHTML = groups.length
        ? `<div class="ioc-grid">${groups.join("")}</div>`
        : `<p class="muted">No IOCs extracted.</p>`;
    };
    paint();
    btn.addEventListener("click", () => {
      isDefanged = !isDefanged;
      btn.textContent = isDefanged ? "Refang IOCs" : "Defang IOCs";
      paint();
    });
  }

  function renderPeSections(sections) {
    if (!sections.length) return;
    document.getElementById("sections-block").innerHTML = `
      <div class="table-wrap"><table class="table mono">
        <thead><tr><th>Name</th><th class="right">Virtual Size</th><th class="right">Raw Size</th><th class="right">Entropy</th><th>Flags</th></tr></thead>
        <tbody>${sections.map(s => `
          <tr>
            <td>${esc(s.name)}</td>
            <td class="right">${s.virtual_size.toLocaleString()}</td>
            <td class="right">${s.raw_size.toLocaleString()}</td>
            <td class="right">${s.entropy}</td>
            <td class="nowrap">${esc(s.characteristics)}${s.rwx ? ' <span class="pill pill-malicious">RWX</span>' : ""}</td>
          </tr>`).join("")}
        </tbody>
      </table></div>`;
  }

  /* ------------- Chat ------------- */
  function initChat(aid) {
    const win = document.getElementById("chat-window");
    const empty = document.getElementById("chat-empty");
    const form = document.getElementById("chat-form");
    const text = document.getElementById("chat-text");
    const send = document.getElementById("chat-send");
    const clear = document.getElementById("chat-clear");
    const badge = document.getElementById("chat-provider");
    if (!win || !form) return;
    let busy = false;

    function md(src) {
      const blocks = [];
      let tmp = String(src || "").replace(/```(\w+)?\n?([\s\S]*?)```/g, (_, l, c) => {
        blocks.push(`<pre class="chat-code"><code>${esc(c.replace(/\n$/, ""))}</code></pre>`);
        return ` BLOCK${blocks.length - 1} `;
      });
      tmp = esc(tmp)
        .replace(/`([^`]+)`/g, (_, c) => `<code>${c}</code>`)
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/^\s*[-*]\s+(.*)$/gm, "• $1")
        .replace(/\n/g, "<br/>")
        .replace(/ BLOCK(\d+) /g, (_, i) => blocks[+i]);
      return tmp;
    }

    function addBubble(role, content, prov) {
      if (empty) empty.style.display = "none";
      const d = document.createElement("div");
      d.className = `chat-msg chat-${role}`;
      const who = role === "user" ? "Analyst" : "ValkyrieTrace AI";
      d.innerHTML = `<div class="chat-meta">${who}${prov ? ` · ${esc(prov)}` : ""}</div><div class="chat-body">${md(content)}</div>`;
      win.appendChild(d);
      win.scrollTop = win.scrollHeight;
      return d;
    }

    (async () => {
      try {
        const r = await fetch(`/api/chat/${aid}`);
        const j = await r.json();
        (j.messages || []).forEach(m => addBubble(m.role, m.content, m.provider));
      } catch {}
    })();

    async function ask(q) {
      if (busy || !q.trim()) return;
      addBubble("user", q);
      text.value = "";
      busy = true; send.disabled = true;
      const wait = addBubble("assistant", "_Investigating dossier…_", "");
      try {
        const r = await fetch(`/api/chat/${aid}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: q }),
        });
        const j = await r.json();
        wait.remove();
        if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
        addBubble("assistant", j.response, j.provider);
        if (badge && j.provider) badge.textContent = j.provider;
      } catch (err) {
        wait.remove();
        addBubble("assistant", `Error: ${err.message}`, "error");
      } finally {
        busy = false; send.disabled = false;
      }
    }

    document.querySelectorAll("#chat-suggestions .chip").forEach(c => c.addEventListener("click", () => ask(c.dataset.q)));
    form.addEventListener("submit", e => { e.preventDefault(); ask(text.value); });
    text.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); ask(text.value); } });
    clear.addEventListener("click", async () => {
      await fetch(`/api/chat/${aid}`, { method: "DELETE" });
      win.querySelectorAll(".chat-msg").forEach(n => n.remove());
      if (empty) empty.style.display = "";
    });
  }

  /* ------------- History & IOC Hunter Page ------------- */
  window.renderHistoryPage = async function () {
    const tbl = document.getElementById("history-table");
    const grid = document.getElementById("stats-grid");
    const meta = document.getElementById("db-meta");
    const searchEl = document.getElementById("history-search");
    const filterBtns = [...document.querySelectorAll("[data-verdict]")];
    let currentVerdict = "";

    async function loadHistory() {
      const q = encodeURIComponent(searchEl.value.trim());
      const v = encodeURIComponent(currentVerdict);
      const r = await fetch(`/api/history?verdict=${v}&q=${q}`);
      const j = await r.json();
      const s = j.stats || {};
      grid.innerHTML = [
        ["Total", s.total ?? 0, ""],
        ["Malicious / Phish", (s.malicious ?? 0) + (s.phishing ?? 0), "v-malicious"],
        ["Suspicious / Spam", (s.suspicious ?? 0) + (s.spam ?? 0) + (s.inconclusive ?? 0), "v-suspicious"],
        ["Clean / Benign", (s.clean ?? 0) + (s.benign ?? 0), "v-clean"],
        ["Informational", s.informational ?? 0, "v-informational"],
      ].map(([l, val, cls]) => `<div class="verdict-cell"><div class="label">${l}</div><div class="value ${cls}">${val}</div></div>`).join("");
      meta.textContent = `Backend: SQLite (${j.db?.path || "valkyrie.db"}) · Showing ${j.count} records`;

      if (!(j.items || []).length) {
        tbl.innerHTML = `<p class="muted">No matching analyses found. Submit a sample or run a demo on the Workbench.</p>`;
        return;
      }
      tbl.innerHTML = `
        <div class="table-wrap"><table class="table">
          <thead>
            <tr>
              <th>File</th>
              <th>Verdict</th>
              <th>Severity</th>
              <th class="right">Risk</th>
              <th class="right">ML</th>
              <th class="center">IOCs</th>
              <th class="center">MITRE</th>
              <th>Time</th>
              <th class="right">Actions</th>
            </tr>
          </thead>
          <tbody>${j.items.map(it => `
            <tr>
              <td>
                <a class="file-title-link" title="${esc(it.filename)}" href="/analysis.html?id=${esc(it.analysis_id)}"><strong>${esc(it.filename)}</strong></a>
                <span class="hash-sub">${esc((it.sha256 || "").slice(0, 16))}…</span>
              </td>
              <td class="nowrap"><span class="pill pill-${esc(it.verdict || "unknown")}">${esc((it.verdict || "unknown").toUpperCase())}</span></td>
              <td class="nowrap">${esc((it.severity || "unknown").toUpperCase())}</td>
              <td class="right nowrap">${it.static_risk_score}/100</td>
              <td class="right nowrap">${it.ml_probability == null ? "—" : Math.round(it.ml_probability * 100) + "%"}</td>
              <td class="center nowrap">${it.ioc_total}</td>
              <td class="center nowrap">${it.mitre_count}</td>
              <td class="time-cell">${formatUtc(it.created_at)}</td>
              <td class="right">
                <div class="row-actions">
                  <a class="btn outline sm" href="/api/report/${esc(it.analysis_id)}" target="_blank">PDF</a>
                  <button class="btn danger sm" data-del="${esc(it.analysis_id)}">Del</button>
                </div>
              </td>
            </tr>`).join("")}
          </tbody>
        </table></div>`;
      tbl.querySelectorAll("[data-del]").forEach(btn => {
        btn.addEventListener("click", async () => {
          await fetch(`/api/analysis/${btn.dataset.del}`, { method: "DELETE" });
          loadHistory();
          loadIocs();
        });
      });
    }

    async function loadIocs() {
      const q = encodeURIComponent(document.getElementById("ioc-search").value.trim());
      const kind = encodeURIComponent(document.getElementById("ioc-kind").value);
      const r = await fetch(`/api/iocs?kind=${kind}&q=${q}`);
      const j = await r.json();
      const el = document.getElementById("ioc-hunt-table");
      if (!(j.items || []).length) {
        el.innerHTML = `<p class="muted">No matching IOCs.</p>`;
        return;
      }
      el.innerHTML = `
        <div class="table-wrap"><table class="table mono">
          <thead><tr><th>Type</th><th>Value</th><th>Sample</th><th>Verdict</th></tr></thead>
          <tbody>${j.items.map(x => `
            <tr>
              <td class="nowrap"><span class="pill pill-stage">${esc(x.kind)}</span></td>
              <td class="cell-break">${esc(x.value)}</td>
              <td><a class="file-title-link" title="${esc(x.filename)}" href="/analysis.html?id=${esc(x.analysis_id)}">${esc(x.filename)}</a></td>
              <td class="nowrap"><span class="pill pill-${esc(x.verdict || "unknown")}">${esc((x.verdict || "").toUpperCase())}</span></td>
            </tr>`).join("")}
          </tbody>
        </table></div>`;
    }

    filterBtns.forEach(btn => {
      btn.addEventListener("click", () => {
        currentVerdict = btn.dataset.verdict;
        filterBtns.forEach(b => b.classList.toggle("active", b === btn));
        loadHistory();
      });
    });
    document.getElementById("refresh").addEventListener("click", () => { loadHistory(); loadIocs(); });
    searchEl.addEventListener("input", () => loadHistory());
    document.getElementById("ioc-hunt-btn").addEventListener("click", () => loadIocs());
    document.getElementById("ioc-search").addEventListener("keydown", e => { if (e.key === "Enter") loadIocs(); });

    loadHistory();
    loadIocs();
  };
})();
