/* ValkyrieTrace Frontend Application Logic (XSS-safe vanilla JS) */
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

  function renderCompareResult(el, cmp) {
    const a = cmp.sample_a || {};
    const b = cmp.sample_b || {};
    const d = cmp.score_deltas || {};
    const ti = cmp.threat_intel_delta || {};
    const fmtDelta = v => (v > 0 ? `+${v}` : `${v}`);
    const listPreview = arr => (arr && arr.length) ? arr.slice(0, 12).map(x => `<code>${esc(x)}</code>`).join(" ") : `<span class="muted">None</span>`;

    el.style.display = "block";
    el.innerHTML = `
      <div class="compare-box">
        <div class="card-head" style="margin-bottom:10px;">
          <h3 style="margin:0;color:#F8FAFC;">Side-by-Side Comparison${cmp.same_sha256 ? ' <span class="pill pill-stage">Identical SHA-256</span>' : ""}</h3>
          <span class="muted" style="font-size:12px;">Risk delta: ${esc(fmtDelta(d.static_risk_delta ?? 0))} · Size delta: ${esc(fmtDelta(d.size_delta_bytes ?? 0))} B${d.entropy_delta != null ? ` · Entropy delta: ${esc(fmtDelta(d.entropy_delta))}` : ""}</span>
        </div>
        <div class="compare-grid">
          <div class="kv">${kvRows([
            ["Sample A", a.filename || "—"],
            ["Verdict / Severity", `${(a.verdict || "unknown").toUpperCase()} / ${(a.severity || "unknown").toUpperCase()}`],
            ["Static Risk", `${a.static_risk_score ?? 0}/100`],
            ["ML Score", a.ml_probability != null ? `${Math.round(a.ml_probability * 100)}% (${a.ml_score_type})` : (a.ml_anomaly_score != null ? `Anomaly ${a.ml_anomaly_score}` : "N/A")],
            ["Threat Intel", `${(ti.status_a || "n/a").toUpperCase()}${ti.family_a ? ` (${ti.family_a})` : ""}`],
            ["SHA-256", a.sha256 || "—"],
          ])}</div>
          <div class="kv">${kvRows([
            ["Sample B", b.filename || "—"],
            ["Verdict / Severity", `${(b.verdict || "unknown").toUpperCase()} / ${(b.severity || "unknown").toUpperCase()}`],
            ["Static Risk", `${b.static_risk_score ?? 0}/100`],
            ["ML Score", b.ml_probability != null ? `${Math.round(b.ml_probability * 100)}% (${b.ml_score_type})` : (b.ml_anomaly_score != null ? `Anomaly ${b.ml_anomaly_score}` : "N/A")],
            ["Threat Intel", `${(ti.status_b || "n/a").toUpperCase()}${ti.family_b ? ` (${ti.family_b})` : ""}`],
            ["SHA-256", b.sha256 || "—"],
          ])}</div>
        </div>
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>Dimension</th><th>Shared</th><th>Only in A</th><th>Only in B</th></tr></thead>
            <tbody>
              <tr><td class="nowrap"><strong>APIs</strong></td><td class="cell-break">${listPreview(cmp.apis?.shared)}</td><td class="cell-break">${listPreview(cmp.apis?.only_a)}</td><td class="cell-break">${listPreview(cmp.apis?.only_b)}</td></tr>
              <tr><td class="nowrap"><strong>IOCs</strong></td><td class="cell-break">${listPreview(cmp.iocs?.shared)}</td><td class="cell-break">${listPreview(cmp.iocs?.only_a)}</td><td class="cell-break">${listPreview(cmp.iocs?.only_b)}</td></tr>
              <tr><td class="nowrap"><strong>MITRE</strong></td><td class="cell-break">${listPreview(cmp.mitre?.shared)}</td><td class="cell-break">${listPreview(cmp.mitre?.only_a)}</td><td class="cell-break">${listPreview(cmp.mitre?.only_b)}</td></tr>
            </tbody>
          </table>
        </div>
      </div>`;
  }

  /* ------------- Workbench / Index Page ------------- */
  const dz = document.getElementById("dropzone");
  if (dz) {
    const input = document.getElementById("file-input");
    const pick = document.getElementById("file-pick");
    const analyzeBtn = document.getElementById("analyze-btn");
    const resetBtn = document.getElementById("reset-btn");
    const loader = document.getElementById("loader");
    const progressFill = document.getElementById("progress-fill");
    const statusLine = document.getElementById("job-status-line");
    const errBox = document.getElementById("error");
    const stepEls = [...document.querySelectorAll("#steps .step")];
    const stageOrder = [
      "static_parsing", "ioc_extraction", "ml_scoring",
      "threat_intel", "ai_investigation", "mitre_mapping", "report_generation", "completed",
    ];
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

    function paintStage(stage, pct) {
      if (progressFill) progressFill.style.width = `${Math.max(8, Math.min(100, Number(pct) || 8))}%`;
      if (statusLine) statusLine.textContent = `Backend stage: ${String(stage || "queued").replace(/_/g, " ")} (${pct || 0}%)`;
      const idx = stageOrder.indexOf(stage);
      stepEls.forEach(el => {
        el.classList.remove("now", "done");
        const pos = stageOrder.indexOf(el.dataset.step);
        if (idx === -1) return;
        if (pos < idx || stage === "completed") el.classList.add("done");
        else if (pos === idx) el.classList.add("now");
      });
    }

    async function pollJob(jobId) {
      const deadline = Date.now() + 180000;
      while (Date.now() < deadline) {
        const r = await fetch(`/api/jobs/${encodeURIComponent(jobId)}?include_result=1`);
        const j = await r.json();
        if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
        paintStage(j.stage, j.progress_pct);
        if (j.status === "completed") {
          if (j.result) {
            sessionStorage.setItem("valkyrie:last", JSON.stringify(j.result));
          }
          sessionStorage.setItem("valkyrie:lastId", j.analysis_id);
          location.href = `/analysis.html?id=${encodeURIComponent(j.analysis_id)}`;
          return;
        }
        if (j.status === "failed") {
          throw new Error(j.error || "Analysis job failed");
        }
        await new Promise(res => setTimeout(res, 350));
      }
      throw new Error("Analysis polling timed out");
    }

    async function handleSubmission(url, fetchOpts) {
      errBox.style.display = "none";
      analyzeBtn.disabled = true;
      resetBtn.disabled = true;
      loader.classList.add("visible");
      paintStage("static_parsing", 5);
      try {
        const sep = url.includes("?") ? "&" : "?";
        const r = await fetch(`${url}${sep}async=1`, fetchOpts);
        const j = await r.json();
        if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
        if (j.job_id) {
          await pollJob(j.job_id);
          return;
        }
        sessionStorage.setItem("valkyrie:last", JSON.stringify(j));
        sessionStorage.setItem("valkyrie:lastId", j.analysis_id);
        location.href = `/analysis.html?id=${encodeURIComponent(j.analysis_id)}`;
      } catch (err) {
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
            handleSubmission(`/api/analyze-demo/${encodeURIComponent(btn.dataset.demo)}`, { method: "POST" });
          });
        });
      } catch {
        grid.innerHTML = `<p class="muted">Could not load demos.</p>`;
      }
    })();
  }

  /* ------------- Beginner / Advanced Mode ------------- */
  function initViewMode() {
    const btn = document.getElementById("mode-toggle-btn");
    const apply = mode => {
      const m = mode === "advanced" ? "advanced" : "beginner";
      document.body.classList.remove("mode-beginner", "mode-advanced");
      document.body.classList.add(`mode-${m}`);
      if (btn) btn.textContent = `Mode: ${m === "advanced" ? "Advanced" : "Beginner"}`;
      try { localStorage.setItem("valkyrie:viewMode", m); } catch {}
    };
    let saved = "beginner";
    try { saved = localStorage.getItem("valkyrie:viewMode") || "beginner"; } catch {}
    apply(saved);
    if (btn) {
      btn.addEventListener("click", () => {
        const next = document.body.classList.contains("mode-advanced") ? "beginner" : "advanced";
        apply(next);
      });
    }
  }

  /* ------------- Analysis Page ------------- */
  window.renderAnalysisPage = async function () {
    initViewMode();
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
      const r = await fetch(`/api/analysis/${encodeURIComponent(id)}`);
      if (!r.ok) {
        document.getElementById("file-title").textContent = "Analysis not found.";
        return;
      }
      data = await r.json();
    }

    const stat = data.static || {};
    const ml = data.ml || {};
    const ai = data.ai || {};
    const mitre = data.mitre || [];
    const iocs = data.iocs || {};
    const iocRecords = data.ioc_records || [];
    const rules = data.rules || {};
    const ti = data.threat_intel || null;

    const reportUrl = `/api/report/${encodeURIComponent(id)}`;
    document.getElementById("download-pdf").href = reportUrl;
    document.getElementById("report-link").href = reportUrl;

    document.getElementById("file-title").textContent = stat.filename || "Sample";
    document.getElementById("file-sub").textContent =
      `ID ${id} · ${stat.filetype || "unknown"} · ${Number(stat.size_bytes || 0).toLocaleString()} bytes · ${data.elapsed_seconds ?? 0}s`;

    renderWarningsBanner(stat, ml, ai);

    const verdictCls = "v-" + (ai.verdict || "");
    const sevCls = "v-" + (ai.severity || "");
    const isCal = Boolean(ml.probability_calibrated);
    const calProb = ml.calibrated_probability ?? ml.malicious_probability;
    let mlLabel = "ML Anomaly";
    let mlVal = "N/A";
    let mlCls = "";
    if (isCal && calProb != null) {
      mlLabel = "Calibrated ML";
      mlVal = `${Math.round(calProb * 100)}%`;
      mlCls = calProb >= 0.65 ? "v-high" : "";
    } else if (ml.anomaly_score != null) {
      mlVal = String(ml.anomaly_score);
      mlCls = ml.is_anomaly ? "v-suspicious" : "";
    } else if (calProb != null) {
      mlVal = `${Math.round(calProb * 100)}%`;
      mlCls = calProb >= 0.65 ? "v-high" : "";
    }

    const riskTxt = stat.static_risk_score == null ? "N/A" : `${stat.static_risk_score}/100`;
    document.getElementById("verdict-grid").innerHTML = [
      ["Verdict", (ai.verdict || "unknown").toUpperCase(), verdictCls],
      ["Severity", (ai.severity || "unknown").toUpperCase(), sevCls],
      ["Confidence", `${Math.round((ai.confidence || 0) * 100)}%`, ""],
      ["Static Risk", riskTxt, (stat.static_risk_score || 0) >= 55 ? "v-high" : ""],
      [mlLabel, mlVal, mlCls],
    ].map(([l, v, c]) =>
      `<div class="verdict-cell"><div class="label">${esc(l)}</div><div class="value ${esc(c)}">${esc(v)}</div></div>`
    ).join("");

    document.getElementById("exec-summary").textContent = ai.executive_summary || "—";

    const h = stat.hashes || {};
    const outerEnt = stat.outer_entropy ?? stat.raw_entropy;
    const isArch = Boolean(stat.archive?.is_archive);
    const hashLabel = isArch ? "Outer Artifact " : "";
    const fmtEnt = v => v == null ? "N/A" : `${v} / 8.0`;

    const metaRows = [
      ["Filename", stat.filename || "—"],
      ["Type", `${stat.filetype || "unknown"}${stat.mime_type ? ` (${stat.mime_type})` : ""}`],
      ["Size", `${Number(stat.size_bytes || 0).toLocaleString()} bytes`],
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
    if (stat.pe?.is_pe) {
      if (stat.pe.has_overlay) {
        metaRows.push(["PE Overlay", `offset=${stat.pe.overlay_offset}, size=${Number(stat.pe.overlay_size || 0).toLocaleString()} B, entropy=${stat.pe.overlay_entropy}`]);
      }
      metaRows.push(["PE Signature", stat.pe.signature_note || (stat.pe.has_signature ? "Present (unverified)" : "None")]);
    }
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
    renderThreatIntel(ti);
    renderProcessTreeSvg(ai);
    renderAttackChain(ai.attack_chain || []);
    renderSpam(data.spam);
    renderArchive(stat.archive);
    renderMitre(mitre);
    renderRules(rules);
    renderIocs(iocs, iocRecords);
    renderPeSections(stat.pe?.sections || []);
    initAnalysisComparison(id);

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

  function renderWarningsBanner(stat, ml, ai) {
    const el = document.getElementById("warnings-banner");
    if (!el) return;
    const banners = [];
    if (!ai?.runtime_behavior_available) {
      banners.push(`<div class="warn-banner info">Static Analysis Only: ${esc(ai?.dynamic_trace_note || "No runtime execution data available.")}</div>`);
    }
    if (ml?.is_prototype) {
      banners.push(`<div class="warn-banner">Prototype ML Notice: Unsupervised Isolation Forest baseline trained on synthetic data — anomaly scores are NOT calibrated malware probabilities.</div>`);
    }
    if (stat?.pe?.has_signature && !stat?.pe?.signature_verified) {
      banners.push(`<div class="warn-banner">${esc(stat.pe.signature_note || "Authenticode directory present; cryptographic verification is not performed offline.")}</div>`);
    }
    if (stat?.archive?.has_unscanned_entries || stat?.archive?.has_encrypted_entries) {
      banners.push(`<div class="warn-banner">Unscanned Archive Entries: One or more inner entries could not be decrypted or extracted for inspection.</div>`);
    }
    el.innerHTML = banners.join("");
  }

  async function initAnalysisComparison(currentId) {
    const sel = document.getElementById("compare-select");
    const btn = document.getElementById("compare-run-btn");
    const panel = document.getElementById("compare-panel");
    if (!sel || !btn || !panel) return;
    try {
      const r = await fetch("/api/history?limit=40");
      const j = await r.json();
      const others = (j.items || []).filter(it => it.analysis_id !== currentId);
      others.forEach(it => {
        const opt = document.createElement("option");
        opt.value = it.analysis_id;
        opt.textContent = `${it.filename} (${(it.verdict || "?").toUpperCase()})`;
        sel.appendChild(opt);
      });
    } catch { /* ignore */ }

    sel.addEventListener("change", () => { btn.disabled = !sel.value; });
    btn.addEventListener("click", async () => {
      if (!sel.value) return;
      btn.disabled = true;
      try {
        const r = await fetch(`/api/compare?a=${encodeURIComponent(currentId)}&b=${encodeURIComponent(sel.value)}`);
        const j = await r.json();
        if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
        renderCompareResult(panel, j);
      } catch (err) {
        panel.style.display = "block";
        panel.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
      } finally {
        btn.disabled = !sel.value;
      }
    });
  }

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
        <title>Offset ${esc(c.offset_pct)}%: ${esc(c.entropy)}</title></rect>`;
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
    const impApis = stat.imported_apis || [];
    const strApis = stat.string_apis || [];
    const combos = stat.api_combinations || [];
    const legacyApis = stat.suspicious_apis || [];
    const scripts = stat.script_indicators || [];
    const block = document.getElementById("apis-block");
    if (!impApis.length && !strApis.length && !legacyApis.length && !scripts.length && !combos.length) return;

    const comboHtml = combos.length ? `
      <div style="margin-bottom:10px;">
        ${combos.map(c => `<div class="warn-banner"><strong>${esc(c.name)}</strong> (${esc(c.mitre_id)}) — ${esc((c.apis || []).map(a => `${a.api} [${(a.sources || []).join("/")}]`).join(", "))}</div>`).join("")}
      </div>` : "";

    const apiRows = (impApis.length || strApis.length)
      ? [
          ...impApis.map(a => `<tr><td class="nowrap"><code>${esc(a.api)}</code></td><td class="nowrap"><span class="pill pill-suspected">pe_import</span></td><td class="cell-break">${esc(a.dll ? a.dll + ": " : "")}${esc(a.reason)}</td></tr>`),
          ...strApis.map(a => `<tr><td class="nowrap"><code>${esc(a.api)}</code></td><td class="nowrap"><span class="pill pill-inferred">string_match</span></td><td class="cell-break">${esc(a.reason)}</td></tr>`),
        ]
      : legacyApis.map(a => `<tr><td class="nowrap"><code>${esc(a.api)}</code></td><td class="nowrap"><span class="pill pill-stage">${esc(a.source || "legacy")}</span></td><td class="cell-break">${esc(a.reason)}</td></tr>`);

    const rows = [
      ...scripts.map(s => `<tr><td class="nowrap"><span class="pill pill-stage">${esc(s.indicator)}</span></td><td class="nowrap"><span class="pill pill-confirmed">static</span></td><td class="cell-break">${esc(s.reason)} <code>${esc(s.match)}</code></td></tr>`),
      ...apiRows,
    ].join("");
    block.innerHTML = `${comboHtml}<div class="table-wrap"><table class="table"><thead><tr><th>Indicator / API</th><th>Source</th><th>Context</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  function renderMlPanel(ml) {
    const mf = ml?.features || {};
    const mm = ml?.metrics || {};
    const isCal = Boolean(ml?.probability_calibrated);
    const calP = ml?.calibrated_probability ?? (isCal ? ml?.malicious_probability : null);
    const rows = [
      ["Algorithm", ml?.model_algorithm || "—"],
      ["Score Type", ml?.score_type || (isCal ? "calibrated_malware_probability" : "unsupervised_anomaly_score")],
      ["Calibrated", isCal ? "Yes" : "No (anomaly/heuristic score only)"],
      ["Dataset / Provenance", ml?.dataset_source || (ml?.is_prototype ? "synthetic_prototype" : "—")],
      ["Label", ml?.label || "—"],
      ["Calibrated Prob.", calP == null ? "N/A (uncalibrated)" : `${Math.round(calP * 100)}%`],
      ["Anomaly Score", ml?.anomaly_score == null ? "n/a" : `${ml.anomaly_score} (thresh ${ml.threshold})`],
      ["Validation / Test AUC", mm.roc_auc ?? mm.test_auc ?? "—"],
    ];
    if (mm.pr_auc != null || mm.f1 != null) {
      rows.push(["PR-AUC / F1", `PR-AUC=${mm.pr_auc ?? "—"} · F1=${mm.f1 ?? "—"}`]);
    }
    rows.push(["Max Sec. Entropy", mf.max_section_entropy ?? 0]);
    document.getElementById("ml-kv").innerHTML = kvRows(rows);

    const exEl = document.getElementById("ml-explain-chart");
    if (!exEl) return;
    const explanations = ml?.explanations || [];
    if (!explanations.length) {
      exEl.innerHTML = `<p class="muted" style="font-size:12px;">No per-feature attribution available for this artifact type.</p>`;
      return;
    }
    const maxMag = Math.max(0.01, ...explanations.map(e => Math.abs(Number(e.contribution ?? e.z_score ?? 0))));
    const barRows = explanations.slice(0, 8).map(e => {
      const raw = Number(e.contribution ?? e.z_score ?? 0);
      const wPct = Math.max(4, Math.min(100, Math.round((Math.abs(raw) / maxMag) * 100)));
      const isRisk = e.direction === "malicious" || e.direction === "anomalous_deviation";
      const valLabel = e.z_score != null ? `z=${e.z_score}` : `${raw >= 0 ? "+" : ""}${raw}`;
      return `
        <div class="explain-row">
          <div class="cell-break"><code>${esc(e.feature)}</code> <span class="muted adv-only">(${esc(e.value)})</span></div>
          <div class="explain-bar-track"><div class="explain-bar-fill ${isRisk ? "pos" : "neg"}" style="width:${wPct}%"></div></div>
          <div class="right nowrap">${esc(valLabel)}</div>
        </div>`;
    }).join("");
    exEl.innerHTML = `<div class="explain-wrap"><div class="muted" style="font-size:11.5px;margin-bottom:6px;">Top Feature Contributions (red = risk/deviation, green = benign/baseline)</div>${barRows}</div>`;
  }

  function renderThreatIntel(ti) {
    const el = document.getElementById("ti-block");
    if (!el) return;
    if (!ti) {
      el.innerHTML = `<p class="muted">No threat intelligence metadata recorded (legacy analysis record).</p>`;
      return;
    }
    const provs = ti.providers || {};
    const vt = provs.virustotal || { status: ti.status || "disabled" };
    const mb = provs.malwarebazaar || { status: ti.status || "disabled" };
    const pill = s => `<span class="pill pill-${esc(s || "disabled")}">${esc((s || "disabled").toUpperCase())}</span>`;
    const vtDetail = vt.status === "ok"
      ? `Malicious: ${vt.malicious_count ?? 0}/${vt.total_engines ?? 0}${vt.malware_family ? ` · Family: ${vt.malware_family}` : ""}${vt.cached ? " · cached" : ""}`
      : (vt.error || (vt.status === "disabled" ? "Disabled (opt-in via THREAT_INTEL_ENABLED=1)" : "No detections or unconfigured"));
    const mbDetail = mb.status === "ok"
      ? `Family: ${mb.malware_family || "Unknown"}${mb.first_seen ? ` · First seen: ${mb.first_seen}` : ""}${mb.cached ? " · cached" : ""}`
      : (mb.error || (mb.status === "disabled" ? "Disabled (hash-only mode)" : "Not found or unconfigured"));

    el.innerHTML = `
      <div class="ti-grid">
        <div class="ti-card-item">
          <h3>Overall Status ${pill(ti.status)}</h3>
          <div class="muted" style="font-size:12.5px;">Mode: ${ti.hash_lookup_only !== false ? "Hash-only (no sample upload)" : "Upload allowed"}</div>
          <div class="muted" style="font-size:12.5px;">Known Malicious: <strong>${ti.is_known_malicious ? "YES" : "No"}</strong></div>
        </div>
        <div class="ti-card-item">
          <h3>VirusTotal v3 ${pill(vt.status)}</h3>
          <div class="muted cell-break" style="font-size:12.5px;">${esc(vtDetail)}</div>
        </div>
        <div class="ti-card-item">
          <h3>MalwareBazaar ${pill(mb.status)}</h3>
          <div class="muted cell-break" style="font-size:12.5px;">${esc(mbDetail)}</div>
        </div>
      </div>`;
  }

  function renderProcessTreeSvg(ai) {
    const el = document.getElementById("tree-svg");
    const tree = ai?.process_tree || [];
    if (!ai?.runtime_behavior_available || !tree.length) {
      el.innerHTML = `<p class="muted">${esc(ai?.dynamic_trace_note || "No runtime execution data available — static analysis only.")}</p>`;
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
        <thead><tr><th>#</th><th>Stage</th><th>Status</th><th>Action</th><th>Evidence</th></tr></thead>
        <tbody>${chain.map(c => `
          <tr>
            <td class="nowrap">${esc(c.step)}</td>
            <td class="nowrap"><span class="pill pill-stage">${esc(c.stage)}</span></td>
            <td class="nowrap"><span class="pill pill-${esc(c.status === "observed_static" ? "confirmed" : "inferred")}">${esc(c.status || "inferred")}</span></td>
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
            <td class="nowrap"><span class="pill ${esc(pillCls)}">${esc(st.toUpperCase())}</span></td>
            <td class="cell-break">${esc(detail)}</td>
            <td class="cell-break"><code>${esc(c.sha256 ? c.sha256.slice(0, 16) + "…" : "N/A")}</code></td>
            <td class="right nowrap">${Number(c.size_bytes || 0).toLocaleString()} B</td>
            <td class="right nowrap">${esc(c.entropy == null ? "N/A" : c.entropy)}</td>
            <td class="right nowrap">${esc(c.static_risk_score == null ? "N/A" : c.static_risk_score + "/100")}</td>
            <td class="right nowrap">${esc(c.ml_probability == null ? "N/A" : Math.round(c.ml_probability * 100) + "%")}</td>
          </tr>`;
        }).join("")}
        </tbody>
      </table></div>`;
  }

  function renderMitre(mitre) {
    const block = document.getElementById("mitre-block");
    if (!mitre.length) return;
    const statusSel = document.getElementById("mitre-status-filter");
    const confSel = document.getElementById("mitre-conf-filter");
    const tacticSel = document.getElementById("mitre-tactic-filter");
    if (tacticSel) {
      const tactics = [...new Set(mitre.map(m => m.tactic).filter(Boolean))].sort();
      tactics.forEach(t => {
        const opt = document.createElement("option");
        opt.value = t;
        opt.textContent = t;
        tacticSel.appendChild(opt);
      });
    }

    const paint = () => {
      const stFilter = statusSel ? statusSel.value : "";
      const cfFilter = confSel ? confSel.value : "";
      const tcFilter = tacticSel ? tacticSel.value : "";
      const filtered = mitre.filter(m => {
        const st = m.detection_status || "inferred";
        const cf = m.confidence || "low";
        const tc = m.tactic || "";
        return (!stFilter || st === stFilter) && (!cfFilter || cf === cfFilter) && (!tcFilter || tc === tcFilter);
      });
      if (!filtered.length) {
        block.innerHTML = `<p class="muted">No MITRE techniques match the selected filters.</p>`;
        return;
      }
      block.innerHTML = `
        <div class="table-wrap"><table class="table">
          <thead><tr><th>Tactic</th><th>ID</th><th>Technique</th><th>Status</th><th>Conf.</th><th>Evidence &amp; Source</th></tr></thead>
          <tbody>${filtered.map(m => {
            const st = m.detection_status || "inferred";
            const cf = m.confidence || "—";
            const src = m.evidence_source || "static";
            const tidPath = encodeURIComponent(String(m.id || "").replace(".", "/")).replace(/%2F/gi, "/");
            return `
            <tr>
              <td class="nowrap"><span class="pill pill-tactic">${esc(m.tactic)}</span></td>
              <td class="nowrap"><a href="https://attack.mitre.org/techniques/${tidPath}" target="_blank" rel="noopener">${esc(m.id)}</a></td>
              <td>${esc(m.name)}</td>
              <td class="nowrap"><span class="pill pill-${esc(st)}">${esc(st)}</span></td>
              <td class="nowrap">${esc(cf)}</td>
              <td class="cell-break">
                <details>
                  <summary style="cursor:pointer;"><span class="pill pill-stage">${esc(src)}</span> ${esc(String(m.evidence || "").slice(0, 68))}${String(m.evidence || "").length > 68 ? "…" : ""}</summary>
                  <div class="mitre-evidence-box">${esc(m.evidence)}</div>
                </details>
              </td>
            </tr>`;
          }).join("")}
          </tbody>
        </table></div>`;
    };

    paint();
    [statusSel, confSel, tacticSel].forEach(el => { if (el) el.addEventListener("change", paint); });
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

  function renderIocs(iocs, iocRecords) {
    const labels = {
      urls: "URLs", domains: "Domains", ipv4: "IPv4 Addresses", ipv6: "IPv6 Addresses", emails: "Emails",
      btc: "Bitcoin Wallets", eth: "Ethereum Wallets", registry: "Registry Keys",
      filepaths: "File Paths", mutexes: "Mutexes", base64_blobs: "Base64 Payloads",
    };
    let isDefanged = false;
    const block = document.getElementById("iocs-block");
    const btn = document.getElementById("defang-btn");

    const recMap = {};
    (iocRecords || []).forEach(r => {
      recMap[`${r.type}:${r.value}`] = r;
    });

    const paint = () => {
      const groups = [];
      for (const k of Object.keys(labels)) {
        const items = iocs[k] || [];
        if (!items.length) continue;
        groups.push(`
          <div class="ioc-group">
            <h3>${esc(labels[k])} (${items.length})</h3>
            <ul>${items.map(v => {
              const disp = isDefanged && (k === "urls" || k === "domains" || k === "ipv4") ? defang(v) : v;
              const rec = recMap[`${k}:${v}`];
              const metaHtml = rec
                ? ` <span class="pill pill-${esc(rec.classification === "confirmed_malicious" ? "malicious" : (rec.classification === "flagged_suspicious" ? "suspicious" : "extracted"))}">${esc(rec.classification)}</span> <span class="muted adv-only">(${esc(rec.source)}, ${esc(rec.confidence)}${rec.defanged ? `, raw: ${esc(rec.raw)}` : ""})</span>`
                : "";
              return `<li>${esc(disp)}${metaHtml}</li>`;
            }).join("")}</ul>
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
            <td class="right">${Number(s.virtual_size || 0).toLocaleString()}</td>
            <td class="right">${Number(s.raw_size || 0).toLocaleString()}</td>
            <td class="right">${esc(s.entropy)}</td>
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
      d.innerHTML = `<div class="chat-meta">${esc(who)}${prov ? ` · ${esc(prov)}` : ""}</div><div class="chat-body">${md(content)}</div>`;
      win.appendChild(d);
      win.scrollTop = win.scrollHeight;
      return d;
    }

    (async () => {
      try {
        const r = await fetch(`/api/chat/${encodeURIComponent(aid)}`);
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
        const r = await fetch(`/api/chat/${encodeURIComponent(aid)}`, {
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
      await fetch(`/api/chat/${encodeURIComponent(aid)}`, { method: "DELETE" });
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
    const cmpBtn = document.getElementById("compare-selected-btn");
    const cmpPanel = document.getElementById("history-compare-panel");
    let currentVerdict = "";
    let selectedIds = [];

    function updateCompareBtn() {
      if (!cmpBtn) return;
      cmpBtn.textContent = `Compare Selected (${selectedIds.length}/2)`;
      cmpBtn.disabled = selectedIds.length !== 2;
    }

    if (cmpBtn && cmpPanel) {
      cmpBtn.addEventListener("click", async () => {
        if (selectedIds.length !== 2) return;
        const r = await fetch(`/api/compare?a=${encodeURIComponent(selectedIds[0])}&b=${encodeURIComponent(selectedIds[1])}`);
        const j = await r.json();
        if (!r.ok) {
          cmpPanel.style.display = "block";
          cmpPanel.innerHTML = `<div class="error-box">${esc(j.error || "Compare failed")}</div>`;
          return;
        }
        renderCompareResult(cmpPanel, j);
      });
    }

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
      ].map(([l, val, cls]) => `<div class="verdict-cell"><div class="label">${esc(l)}</div><div class="value ${esc(cls)}">${esc(val)}</div></div>`).join("");
      meta.textContent = `Backend: SQLite (${j.db?.path || "valkyrie.db"}) · Showing ${j.count} records`;

      if (!(j.items || []).length) {
        tbl.innerHTML = `<p class="muted">No matching analyses found. Submit a sample or run a demo on the Workbench.</p>`;
        return;
      }
      tbl.innerHTML = `
        <div class="table-wrap"><table class="table">
          <thead>
            <tr>
              <th>Cmp</th>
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
          <tbody>${j.items.map(it => {
            const aidEsc = esc(it.analysis_id);
            const aidEnc = encodeURIComponent(it.analysis_id);
            const checked = selectedIds.includes(it.analysis_id) ? "checked" : "";
            return `
            <tr>
              <td><input type="checkbox" class="cmp-chk" value="${aidEsc}" ${checked} /></td>
              <td>
                <a class="file-title-link" title="${esc(it.filename)}" href="/analysis.html?id=${aidEnc}"><strong>${esc(it.filename)}</strong></a>
                <span class="hash-sub">${esc((it.sha256 || "").slice(0, 16))}…</span>
              </td>
              <td class="nowrap"><span class="pill pill-${esc(it.verdict || "unknown")}">${esc((it.verdict || "unknown").toUpperCase())}</span></td>
              <td class="nowrap">${esc((it.severity || "unknown").toUpperCase())}</td>
              <td class="right nowrap">${esc(it.static_risk_score)}/100</td>
              <td class="right nowrap">${esc(it.ml_probability == null ? "—" : Math.round(it.ml_probability * 100) + "%")}</td>
              <td class="center nowrap">${esc(it.ioc_total)}</td>
              <td class="center nowrap">${esc(it.mitre_count)}</td>
              <td class="time-cell">${formatUtc(it.created_at)}</td>
              <td class="right">
                <div class="row-actions">
                  <a class="btn outline sm" href="/api/report/${aidEnc}" target="_blank">PDF</a>
                  <button class="btn danger sm" data-del="${aidEsc}">Del</button>
                </div>
              </td>
            </tr>`;
          }).join("")}
          </tbody>
        </table></div>`;
      tbl.querySelectorAll(".cmp-chk").forEach(chk => {
        chk.addEventListener("change", () => {
          const val = chk.value;
          if (chk.checked) {
            if (selectedIds.length >= 2) {
              chk.checked = false;
              return;
            }
            if (!selectedIds.includes(val)) selectedIds.push(val);
          } else {
            selectedIds = selectedIds.filter(x => x !== val);
          }
          updateCompareBtn();
        });
      });
      tbl.querySelectorAll("[data-del]").forEach(btn => {
        btn.addEventListener("click", async () => {
          await fetch(`/api/analysis/${encodeURIComponent(btn.dataset.del)}`, { method: "DELETE" });
          selectedIds = selectedIds.filter(x => x !== btn.dataset.del);
          updateCompareBtn();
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
              <td><a class="file-title-link" title="${esc(x.filename)}" href="/analysis.html?id=${encodeURIComponent(x.analysis_id)}">${esc(x.filename)}</a></td>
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

    updateCompareBtn();
    loadHistory();
    loadIocs();
  };
})();
