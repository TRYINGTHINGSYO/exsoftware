if (location.hash) {
  sessionStorage.setItem("access", location.hash.slice(1));
  history.replaceState(null, "", location.pathname);
}
const auth = () => ({Authorization: "Bearer " + sessionStorage.getItem("access")});
const state = {
  report: null,
  selectedFinding: null,
  selectedKind: null,
  selectedId: null,
  graphView: "map",
};

const drop = document.getElementById("dropzone");
const input = document.getElementById("file-input");
const statusEl = document.getElementById("status");
const reportEl = document.getElementById("report");

drop.onclick = () => input.click();
drop.addEventListener("dragover", (event) => {
  event.preventDefault();
  if (!input.disabled) drop.classList.add("drag");
});
drop.addEventListener("dragleave", () => drop.classList.remove("drag"));
drop.addEventListener("drop", (event) => {
  event.preventDefault();
  drop.classList.remove("drag");
  if (event.dataTransfer.files[0]) analyzeFile(event.dataTransfer.files[0]);
});
input.addEventListener("change", () => {
  if (input.files[0]) analyzeFile(input.files[0]);
});

const tabs = [...document.querySelectorAll(".tab")];
tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => showTab(tab.dataset.tab));
  tab.addEventListener("keydown", event => {
    const next = {
      ArrowLeft: (index + tabs.length - 1) % tabs.length,
      ArrowRight: (index + 1) % tabs.length, Home: 0, End: tabs.length - 1,
    }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    showTab(tabs[next].dataset.tab);
    tabs[next].focus();
  });
});

async function analyzeFile(file) {
  if (input.disabled) return;
  showWorkspace("inspect", { choose: true, moveFocus: false });
  progress(true, "Analyzing " + file.name);
  const body = new FormData();
  body.append("file", file, file.name);
  try {
    const response = await fetch("/api/analyze", { method: "POST", headers: auth(), body });
    if (!response.ok) throw new Error(await response.text() || response.statusText);
    recordResult("inspect", await response.json());
    statusEl.textContent = "Inspection ready";
  } catch (error) {
    showError("Inspection failed", error);
  } finally { progress(false); input.value = ""; }
}

function showTab(name) {
  for (const tab of tabs) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    const panel = byId(tab.getAttribute("aria-controls"));
    panel.hidden = !active;
    panel.classList.toggle("active", active);
  }
  if (name === "details" && !byId("panel-details").hasChildNodes()) renderDetails(state.report);
  if (name === "graph" && state.selectedId) updateGraphContext(state.report);
  else if (name === "evidence" && state.selectedFinding) findingContext(state.report, state.selectedFinding);
  else if (name === "composition" && state.componentId) artifactContext(state.report, state.componentId);
  else reportContext(state.report, { showControls: name !== "security" });
}

function render(report) {
  if (state.report !== report) {
    state.report = report;
    Object.assign(state, {
      selectedFinding: null, selectedKind: null, selectedId: null,
      componentId: null, graphView: "map", graphFilter: "dependencies", graphTerm: "", zoom: 100,
    });
  }
  renderIdentity(report);
  renderOverview(report);
  renderComposition(report);
  renderGraph(report);
  renderFindings(report);
  renderEvidence(report, state.selectedFinding);
  byId("panel-details").replaceChildren();
  reportSecurity(report);
  showTab("overview");
}

const indexes = new WeakMap();

function graphIndex(report) {
  if (indexes.has(report)) return indexes.get(report);
  const index = {
    artifacts: Object.fromEntries((report.artifacts || []).map((item) => [item.id, item])),
    relationships: Object.fromEntries((report.relationships || []).map((item) => [item.id, item])),
    observations: Object.fromEntries((report.observations || []).map((item) => [item.id, item])),
    evidence: Object.fromEntries((report.evidence || []).map((item) => [item.id, item])),
    findings: Object.fromEntries((report.findings || []).map((item) => [item.id, item])),
  };
  indexes.set(report, index);
  return index;
}

function artifactLabel(report, artifactId) {
  const artifact = graphIndex(report).artifacts[artifactId];
  if (!artifact) return artifactId || "";
  return artifact.names?.[0] || artifact.primary_name || artifact.id;
}

function selectGraph(kind, id, { switchTab = true } = {}) {
  state.selectedKind = kind;
  state.selectedId = id;
  if (kind === "artifacts" || kind === "artifact") state.graphView = "artifacts";
  else if (kind === "relationships" || kind === "relationship") state.graphView = "relationships";
  else if (kind === "observations" || kind === "observation") state.graphView = "observations";
  else if (kind === "evidence") state.graphView = "evidence";
  else if (kind === "findings" || kind === "finding") {
    const finding = (state.report.findings || []).find((item) => item.id === id);
    if (finding) {
      state.selectedFinding = finding;
      renderEvidence(state.report, finding);
      showTab("evidence");
      return;
    }
    state.graphView = "artifacts";
  }
  renderGraph(state.report);
  if (switchTab) {
    showTab("graph");
    byId("panel-graph").focus();
  }
}

function bindRefClicks(root) {
  root.querySelectorAll("[data-kind][data-id]").forEach((node) => {
    node.addEventListener("click", (event) => {
      event.preventDefault();
      selectGraph(node.dataset.kind, node.dataset.id);
    });
  });
}

function renderRefs(report, refs, title = "Provenance") {
  if (!refs) return "";
  const index = graphIndex(report);
  const groups = [
    ["Artifacts", refs.artifact_ids, "artifact", (id) => artifactLabel(report, id)],
    ["Relationships", refs.relationship_ids, "relationship", (id) => {
      const rel = index.relationships[id];
      return rel ? `${rel.type} ${artifactLabel(report, rel.source_id)} → ${artifactLabel(report, rel.target_id)}` : id;
    }],
    ["Observations", refs.observation_ids, "observation", (id) => index.observations[id]?.statement || id],
    ["Evidence", refs.evidence_ids, "evidence", (id) => index.evidence[id]?.summary || id],
    ["Findings", refs.finding_ids, "finding", (id) => index.findings[id]?.title || id],
    ["Rules", refs.rule_ids, null, (id) => id],
  ];
  const blocks = groups
    .map(([label, ids, kind, formatter]) => {
      const values = [...new Set(ids || [])].filter(Boolean);
      if (!values.length) return "";
      const items = values
        .slice(0, 12)
        .map((id) => {
          const text = esc(formatter(id));
          if (!kind) return `<li>${text}</li>`;
          return `<li><button type="button" class="ref-link" data-kind="${esc(kind)}" data-id="${esc(id)}">${text}</button></li>`;
        })
        .join("");
      return `<div class="ref-group"><div class="meta">${esc(label)}</div><ul>${items}</ul></div>`;
    })
    .join("");
  return blocks ? `<div class="refs"><div class="meta">${esc(title)}</div>${blocks}</div>` : "";
}

function _cryptoState(report) {
  const findings = report.findings || [];
  const validFinding = findings.some((item) => item.legacy_id === "signature.crypto-valid" || item.rule_id === "SIG.CRYPTO.VALID.001");
  const invalidFinding = findings.some((item) => item.legacy_id === "signature.crypto-invalid" || item.rule_id === "SIG.CRYPTO.INVALID.001");
  const rels = (report.relationships || []).filter((rel) => rel.type === "SIGNED_BY");
  if (validFinding || rels.some((rel) => rel.extra && rel.extra.crypto_valid === true)) return "valid";
  if (invalidFinding || rels.some((rel) => rel.extra && rel.extra.crypto_valid === false)) return "invalid";
  return "unknown";
}

function _signedLabel(ident, report) {
  if (ident.signed === "certificate_present") {
    const subject = ident.certificate_subject || "subject present";
    const crypto = _cryptoState(report || {});
    const cryptoBit =
      crypto === "valid"
        ? "embedded digest/CMS verify"
        : crypto === "invalid"
          ? "embedded digest/CMS did not verify"
          : "embedded crypto not established";
    return `certificate present (${subject}); ${cryptoBit}; Windows trust not verified`;
  }
  if (ident.signed === "none") return "no Authenticode table; catalog not checked";
  return "not applicable";
}

function renderIdentity(report) {
  const ident = report.identity;
  byId("identity-bar").innerHTML = '<div class="page-title"><div class="file-title"><span class="launch-icon">' +
    icon(fileIcon(ident.detected_type)) + '</span><div><h1>' + esc(ident.name) +
    '</h1><p>' + esc(ident.description || formatName(ident)) + '</p></div></div>' +
    '<div class="toolbar"><button type="button" id="download-json">' + icon("download") +
    'Save JSON</button><button type="button" id="plain">Save text</button></div></div>';
  byId("download-json").onclick = () => save(ident.name + ".exsoftware.json", JSON.stringify(report, null, 2));
  byId("plain").onclick = () => save("inspection.txt", [
    report.overview, JSON.stringify(report.hashes, null, 2),
    "Containment", JSON.stringify(report.limits.isolation.capabilities, null, 2),
    "Coverage", ...(report.composition?.gaps || []).map(item => item.statement), "Findings",
    ...report.findings.map(item => item.title + " — " + item.summary),
  ].join("\n\n"));
}

function renderOverview(report) {
  const comp = report.composition || {};
  const complete = comp.completeness || {};
  const ident = report.identity;
  const observations = comp.important_observations || [];
  const capabilities = comp.capabilities || [];
  const stats = comp.stats || {};
  const bytes = report.limits;
  const measurements = [
    ["file", "File size", byteLabel(ident.size)],
    ["code", "Detected format", formatName(ident)],
    ["archive", "Contained components", stats.contained_entries ?? "—"],
    ["details", "Findings", report.findings.length],
    ["activity", "Analyzed bytes", byteLabel(bytes.analyzed_bytes)],
  ];
  const metrics = measurements.map(([symbol, label, value]) =>
    '<div class="metric"><span class="metric-label">' + icon(symbol) + esc(label) +
    '</span><strong>' + esc(value) + '</strong></div>'
  ).join("");
  const childCount = stats.contained_entries || 0;
  const dependencyCount = comp.dependencies?.length || 0;
  const summary = [
    childCount ? countLabel(childCount, "contained entry") + " recorded." : "",
    dependencyCount ? countLabel(dependencyCount, "dependency record") + " observed." : "",
    capabilities.length ? countLabel(capabilities.length, "capability") + " inferred from the available evidence." : "",
  ].filter(Boolean).join(" ");
  const lines = [...observations.slice(0, 4).map(item => [item, "Report note", "blue"]),
    ...capabilities.slice(0, 2).map(item => [item, "Inferred", "violet"])];
  const highlights = lines.map(([item, label, tone]) => '<li>' + badge(label, tone) +
    '<div><strong>' + esc(item.title) + '</strong><p class="muted">' + esc(item.summary || item.statement) +
    '</p></div></li>').join("");
  byId("panel-overview").innerHTML = '<div class="surface"><h2>Executive summary</h2>' +
    '<p class="summary-copy">' + esc(summary || ident.description || "Review the recorded identity and coverage below.") + '</p>' +
    (ident.extension_matches === false ? '<p class="notice">The filename extension disagrees with the detected format.</p>' : '') +
    (bytes.truncated ? '<p class="notice">Only a prefix of the submitted file was analyzed.</p>' : '') +
    '</div><div class="metrics">' + metrics + '</div>' +
    '<div class="stack"><section class="surface"><div class="bar"><h2>Key evidence</h2>' +
    '<button class="text-button" type="button" id="overview-findings">View findings ' + icon("arrow") + '</button></div>' +
    (highlights ? '<ul class="summary-rows">' + highlights + '</ul>' :
      '<p class="summary-copy">No key observations or capabilities were recorded beyond file identity.</p>') + '</section>' +
    '<section class="surface"><h2>Analysis coverage</h2><p class="summary-copy">' +
    esc(coverageLabel({coverage: complete.state})) + ' · ' + esc(byteLabel(bytes.analyzed_bytes)) + ' of ' +
    esc(byteLabel(bytes.file_size)) + ' analyzed</p><div class="chip-row coverage-row">' +
    badge((complete.completed ?? 0) + " completed", "blue") +
    badge((complete.unsupported ?? 0) + " unsupported", "amber") +
    badge((complete.failed ?? 0) + " failed", complete.failed ? "red" : "") +
    '</div><details><summary>Coverage limitations</summary><p class="muted">' + esc(complete.explanation || "") + '</p>' +
    '<ul class="next">' + (comp.gaps || []).map(gap => '<li>' + esc(gap.statement) + '</li>').join("") +
    '</ul></details></section></div>';
  byId("overview-findings").onclick = () => { showTab("findings"); byId("search").focus(); };
}

function renderComposition(report) {
  const comp = report.composition || {};
  const ident = comp.identity || {};
  const stats = comp.stats || {};
  const tree = (comp.component_tree || [])[0];
  const caps = comp.capabilities || [];
  const deps = comp.dependencies || [];
  const gaps = comp.gaps || [];
  const important = comp.important_observations || [];
  const complete = comp.completeness || {};
  const notable = comp.notable_components || [];
  const refs = comp.external_references || {};
  const panel = document.getElementById("panel-composition");
  panel.innerHTML = `
    <div class="split">
    <section class="surface"><h2>File explorer</h2>
      <div class="filter"><label>Search files <input type="search" id="component-filter" placeholder="Search by name" ${tree ? "" : "disabled"}></label>
      <label>File type <select id="component-type" ${tree ? "" : "disabled"}><option value="">All types</option></select></label></div>
      <div id="component-tree" class="tree-scroll">${tree ? "" : '<p class="muted">No components were recorded.</p>'}</div>
      <p id="component-count" role="status"></p>
    </section>
    <div class="compose surface">
      <h2>What this is</h2>
      <p>${esc(ident.category_label || "")}. ${esc(ident.description || "")}</p>
      <p class="muted">${esc(comp.behavior_disclaimer || "")}</p>
      <div class="kv">
        <span>SHA-256</span><span>${esc(ident.sha256 || "")}</span>
        <span>Extension</span><span>${ident.extension_agrees === false ? "does not match detected type" : ident.extension_agrees === true ? "matches" : "not used as a strong hint"}</span>
        <span>Signed</span><span>${esc(_signedLabel(ident, report))}</span>
        <span>Platform trust</span><span>${ident.trust_verified === true ? "Verified" : "Unverified"}</span>
        <span>Coverage</span><span>${esc(coverageLabel({coverage: complete.state}))} · completed ${complete.completed ?? "n/a"} · unsupported ${complete.unsupported ?? "n/a"} · failed ${complete.failed ?? "n/a"} · timeout ${complete.timeout ?? "n/a"} · encrypted ${complete.encrypted_members ?? "n/a"} · limit-rejected ${complete.limit_rejected ?? "n/a"}</span>
      </div>
      <h2>Composition</h2>
      <p>${esc(_statsLine(stats))}</p>
      ${notable.length ? `<p>Notable components: ${notable.map((item) => esc(item.label)).join("; ")}</p>` : ""}
      <h2>Inferred capabilities</h2>
      <p class="muted">${esc(comp.behavior_disclaimer || "")}</p>
      ${caps.map((cap) => `
        <article class="finding low">
          <div class="meta">${esc(cap.id)} · ${esc(cap.family)} · ${esc(cap.certainty)}${cap.confidence ? ` · ${esc(cap.confidence)}` : ""}</div>
          <h3>${esc(cap.title)}</h3>
          <p>${esc(cap.statement)}</p>
          ${(cap.evidence || []).length ? `<div class="chips">${cap.evidence.slice(0, 8).map((item) => `<span class="chip">${esc(item)}</span>`).join("")}</div>` : ""}
          <p class="muted">Not established: ${esc(cap.not_established)}</p>
          ${renderRefs(report, cap.refs, "Capability provenance")}
        </article>`).join("") || "<p>None derived.</p>"}
      <h2>Important observations</h2>
      ${important.map((item) => `
        <article class="finding ${esc(item.severity || "info")}">
          <div class="meta">${esc(item.id)}</div>
          <h3>${esc(item.title)}</h3>
          <p>${esc(item.summary)}</p>
          <p class="muted">Why surfaced: ${esc(item.why_surfaced)}</p>
          ${renderRefs(report, item.refs, "Observation provenance")}
        </article>`).join("") || "<p>None beyond identity.</p>"}
      <h2>Dependencies</h2>
      <ul class="next">${deps.slice(0, 40).map((dep) => `
        <li>[${esc(dep.group)}] ${esc(dep.name)} · ${esc(dep.relationship_type || "")}
          ${renderRefs(report, dep.refs, "")}
        </li>`).join("") || "<li>None observed.</li>"}</ul>
      ${_externalHtml(refs)}
      <h2>Analysis gaps</h2>
      <p class="muted">${esc(complete.explanation || "")}</p>
      ${gaps.map((gap) => `<article class="finding info"><p>${esc(gap.statement)}</p>${renderRefs(report, gap.refs, "Gap provenance")}</article>`).join("")}
    </div></div>
  `;
  componentExplorer(report, tree);
  bindRefClicks(panel);
}

function _externalHtml(refs) {
  const groups = [
    ["urls", "URLs (strings; not fetched)"],
    ["ips", "IP literals (strings; not contacted)"],
    ["registry_paths", "Registry path strings"],
    ["domains", "Domains (strings; not contacted)"],
    ["imported_modules", "Imported modules"],
    ["referenced_libraries", "Referenced libraries"],
  ];
  const blocks = groups
    .map(([key, title]) => {
      const values = refs[key] || [];
      if (!values.length) return "";
      return `<h2>${esc(title)}</h2><ul class="next">${values.slice(0, 12).map((item) => `<li>${esc(item.value || item)}</li>`).join("")}</ul>`;
    })
    .join("");
  return blocks;
}

function _statsLine(stats) {
  const roles = Object.entries(stats.by_role || {}).map(([k, v]) => `${v} ${k.replaceAll("_", " ")}`);
  const extra = stats.contained_entries
    ? `Contained entries ${stats.contained_entries}; unique content ${stats.unique_content_artifacts}; duplicate occurrences ${stats.duplicate_occurrences}.`
    : "No contained file components.";
  return (roles.join("; ") ? roles.join("; ") + ". " : "") + extra;
}

function componentExplorer(report, tree) {
  const panel = byId("panel-composition");
  const root = panel.querySelector("#component-tree");
  if (!root || !tree) return;
  const search = byId("component-filter");
  const format = byId("component-type");
  const index = graphIndex(report);
  const nodeLabel = node => node.label || node.summary || node.artifact_id || "";
  const nodeType = node => index.artifacts[node.artifact_id]?.detected_type || node.role || "";
  const types = new Set();
  const collectTypes = node => {
    if (nodeType(node)) types.add(nodeType(node));
    (node.children || []).forEach(collectTypes);
  };
  collectTypes(tree);
  for (const type of [...types].sort()) format.add(new Option(type, type));
  const draw = () => {
    const term = search.value.trim().toLowerCase();
    let count = 0;
    const drawNode = (node, depth) => {
      const nested = (node.children || []).map(child => drawNode(child, depth + 1)).filter(Boolean);
      const label = nodeLabel(node);
      const matches = (!term || label.toLowerCase().includes(term)) && (!format.value || nodeType(node) === format.value);
      if (!matches && !nested.length) return "";
      if (matches) count++;
      const button = node.artifact_id ? '<button type="button" class="file-node" data-artifact="' +
        esc(node.artifact_id) + '" aria-pressed="' + (state.componentId === node.artifact_id) + '">' +
        icon(fileIcon(nodeType(node))) + '<span>' + esc(label) + '</span></button>' : esc(label);
      if (!nested.length) return '<li>' + button + '</li>';
      return '<li><details ' + (depth === 0 || term || format.value ? "open" : "") +
        '><summary>' + esc(label) + '</summary><ul><li>' + button + '</li>' + nested.join("") + '</ul></details></li>';
    };
    const content = drawNode(tree, 0);
    root.innerHTML = content ? '<ul class="tree-list">' + content + '</ul>' : '<p class="muted">No matching components.</p>';
    byId("component-count").textContent = countLabel(count, "matching component");
  };
  search.oninput = draw;
  format.onchange = draw;
  root.onclick = event => {
    const button = event.target.closest("[data-artifact]");
    if (!button) return;
    state.componentId = button.dataset.artifact;
    root.querySelectorAll("[data-artifact]").forEach(item =>
      item.setAttribute("aria-pressed", String(item.dataset.artifact === state.componentId)));
    artifactContext(report, state.componentId);
  };
  draw();
}

function updateGraphContext(report) {
  if (!state.selectedId) {
    reportContext(report);
    return;
  }
  setContext("Graph selection", _graphDetail(report));
  bindRefClicks(byId("context-panel"));
}

function renderGraph(report) {
  const views = [
    ["map", "Dependency map"], ["artifacts", "Artifacts"], ["relationships", "Relationships"],
    ["observations", "Observations"], ["evidence", "Evidence"],
  ];
  const panel = byId("panel-graph");
  panel.innerHTML = '<section class="surface"><div class="bar"><h2>Investigation graph</h2>' +
    badge("Recorded relationships", "blue") + '</div><div class="filter" aria-label="Graph views">' +
    views.map(([id, title]) => '<button type="button" class="action graph-filter" data-view="' + id + '">' + title + '</button>').join("") +
    '</div><div class="filter" id="map-tools"><label>Search nodes<input id="graph-search" type="search" placeholder="Name or relationship"></label>' +
    '<label>Relationship<select id="graph-filter"><option value="dependencies">Dependencies</option>' +
    '<option value="all">All relationships</option><option value="contains">Contains</option><option value="references">Other evidence</option></select></label>' +
    '<label>Zoom<select id="graph-zoom"><option value="80">80%</option><option value="100">100%</option>' +
    '<option value="125">125%</option><option value="150">150%</option><option value="175">175%</option></select></label></div>' +
    '<div id="graph-body"></div></section>';
  const search = byId("graph-search");
  const filter = byId("graph-filter");
  const zoom = byId("graph-zoom");
  search.value = state.graphTerm;
  filter.value = state.graphFilter;
  zoom.value = String(state.zoom);

  const body = byId("graph-body");
  const selectedIndex = (Array.isArray(report[state.graphView]) ? report[state.graphView] : []).findIndex(item => item.id === state.selectedId);
  let page = Math.floor(Math.max(0, selectedIndex) / 200);
  const draw = () => {
    panel.querySelectorAll("[data-view]").forEach(button => {
      const active = button.dataset.view === state.graphView;
      button.classList.toggle("selected", active);
      button.setAttribute("aria-pressed", String(active));
    });
    byId("map-tools").hidden = state.graphView !== "map";
    body.innerHTML = state.graphView === "map" ? dependencyMap(report) :
      '<div class="graph-table-wrap">' + _graphTable(report, state.graphView, page) + '</div>';
    if (state.graphView === "map") byId("graph-map").dataset.zoom = String(state.zoom);
  };
  panel.querySelectorAll("[data-view]").forEach(button => {
    button.onclick = () => { state.graphView = button.dataset.view; page = 0; draw(); };
  });
  search.oninput = () => { state.graphTerm = search.value; draw(); };
  filter.onchange = () => { state.graphFilter = filter.value; draw(); };
  zoom.onchange = () => { state.zoom = Number(zoom.value); byId("graph-map").dataset.zoom = zoom.value; };
  body.onclick = event => {
    const step = event.target.closest("[data-page]");
    if (step) {
      page = Number(step.dataset.page);
      draw();
      body.querySelector("[role=status]")?.focus();
      return;
    }
    const target = event.target.closest("[data-graph-kind]");
    if (!target) return;
    state.selectedKind = target.dataset.graphKind;
    state.selectedId = target.dataset.graphId;
    body.querySelectorAll("[data-graph-kind]").forEach(node => {
      const selected = node.dataset.graphId === state.selectedId && node.dataset.graphKind === state.selectedKind;
      node.setAttribute("aria-pressed", String(selected));
      node.closest("tr")?.classList.toggle("selected", selected);
    });
    updateGraphContext(report);
  };
  draw();
}

function dependencyMap(report) {
  const index = graphIndex(report);
  const term = state.graphTerm.toLowerCase().trim();
  const selected = state.selectedId;
  const matchType = rel => {
    const dependency = ["IMPORTS", "DEPENDS_ON"].includes(rel.type);
    if (state.graphFilter === "dependencies") return dependency;
    if (state.graphFilter === "contains") return rel.type === "CONTAINS";
    if (state.graphFilter === "references") return !dependency && rel.type !== "CONTAINS";
    return true;
  };
  const matches = (report.relationships || []).filter(edge => matchType(edge) &&
    (!term || [artifactLabel(report, edge.source_id), artifactLabel(report, edge.target_id), edge.type]
      .some(value => value.toLowerCase().includes(term))));
  const groups = new Map();
  for (const edge of matches.slice(0, 80)) {
    if (!groups.has(edge.source_id)) groups.set(edge.source_id, []);
    groups.get(edge.source_id).push(edge);
  }
  const node = id => {
    const title = artifactLabel(report, id);
    const type = index.artifacts[id]?.detected_type || index.artifacts[id]?.kind;
    return '<button type="button" class="graph-node" data-graph-kind="artifact" data-graph-id="' +
      esc(id) + '" title="' + esc(title) + '" aria-pressed="' + (state.selectedKind === "artifact" && selected === id) + '">' +
      icon(fileIcon(type)) + '<span>' + esc(title) + '</span></button>';
  };
  const lanes = [...groups.entries()].map(([source, edges]) =>
    '<div class="graph-group"><div class="graph-source">' + node(source) + '</div><div class="graph-targets">' +
    edges.map(edge => '<div class="graph-branch"><button type="button" class="graph-edge" data-graph-kind="relationship" data-graph-id="' +
      esc(edge.id) + '" aria-pressed="' + (state.selectedKind === "relationship" && selected === edge.id) + '">' +
      esc(edge.type.replaceAll("_", " ")) + icon("arrow") + '</button>' + node(edge.target_id) + '</div>').join("") +
    '</div></div>').join("");
  return '<div class="graph-canvas" tabindex="0" role="region" aria-label="Scrollable dependency map"><div class="graph-map" id="graph-map">' +
    (lanes ? '<div class="graph-legend"><span>Source artifact</span><span>Recorded relationship → target</span></div>' + lanes :
      '<p class="muted">No matching relationships. Try another filter or open the Artifacts view.</p>') +
    '</div></div><p id="graph-count" role="status">' + num(Math.min(matches.length, 80)) + ' of ' + num(matches.length) + ' relationships</p>';
}

function _graphTable(report, view, page = 0) {
  const rows = {
    artifacts: (report.artifacts || []).map((item) => [
      item.id,
      item.kind,
      (item.names || []).slice(0, 2).join(", ") || item.id,
      item.detected_type || "",
    ]),
    relationships: (report.relationships || []).map((item) => [
      item.id,
      item.type,
      artifactLabel(report, item.source_id),
      artifactLabel(report, item.target_id),
    ]),
    observations: (report.observations || []).map((item) => [
      item.id,
      item.kind,
      item.statement || "",
      artifactLabel(report, item.artifact_id),
    ]),
    evidence: (report.evidence || []).map((item) => [
      item.id,
      item.kind,
      item.summary || "",
      item.value || "",
    ]),
  };
  const headers = {
    artifacts: ["Id", "Kind", "Name", "Type"],
    relationships: ["Id", "Type", "Source", "Target"],
    observations: ["Id", "Kind", "Statement", "Artifact"],
    evidence: ["Id", "Kind", "Summary", "Value"],
  };
  const kind = view.replace(/s$/, "") === "evidence" ? "evidence" : view.replace(/s$/, "");
  const body = (rows[view] || [])
    .slice(page * 200, (page + 1) * 200)
    .map((cols) => {
      const selected = (state.selectedKind === kind || state.selectedKind === view) && state.selectedId === cols[0];
      return `<tr class="${selected ? "selected" : ""}"><td><button type="button" class="text-button" data-graph-kind="${esc(kind)}" data-graph-id="${esc(cols[0])}" aria-pressed="${Boolean(selected)}" title="${esc(cols[0])}">${esc(cols[0].length > 32 ? cols[0].slice(0, 29) + "…" : cols[0])}</button></td>${cols.slice(1).map(col => `<td>${esc(col)}</td>`).join("")}</tr>`;
    })
    .join("");
  return `
    <table class="graph-table">
      <thead><tr>${(headers[view] || []).map((col) => `<th>${esc(col)}</th>`).join("")}</tr></thead>
      <tbody>${body || `<tr><td colspan="4">None in this report.</td></tr>`}</tbody>
    </table>
    ${(rows[view] || []).length > 200 ? `<div class="filter">
      <button type="button" class="action" data-page="${page - 1}" ${page === 0 ? "disabled" : ""}>Previous</button>
      <span role="status" tabindex="-1">Page ${page + 1} of ${Math.ceil(rows[view].length / 200)}</span>
      <button type="button" class="action" data-page="${page + 1}" ${(page + 1) * 200 >= rows[view].length ? "disabled" : ""}>Next</button></div>` : ""}
  `;
}

function _graphDetail(report) {
  if (!state.selectedId) {
    return `<p class="muted">Select a row to inspect the object and its connected relationships.</p>`;
  }
  const index = graphIndex(report);
  const kind = state.selectedKind;
  if (kind === "artifact") {
    const item = index.artifacts[state.selectedId];
    if (!item) return "<p>Unknown artifact.</p>";
    const rels = (report.relationships || []).filter((rel) => rel.source_id === item.id || rel.target_id === item.id);
    return `
      <h3>${esc(item.names?.[0] || item.id)}</h3>
      <div class="kv">
        <span>Id</span><span>${esc(item.id)}</span>
        <span>Kind</span><span>${esc(item.kind)}</span>
        <span>Type</span><span>${esc(item.detected_type || "")}</span>
        <span>Complete</span><span>${esc(String(item.complete))}</span>
      </div>
      <div class="ref-group"><div class="meta">Relationships</div><ul>${
        rels.slice(0, 24).map((rel) => `<li><button type="button" class="ref-link" data-kind="relationship" data-id="${esc(rel.id)}">${esc(rel.type)} ${esc(artifactLabel(report, rel.source_id))} → ${esc(artifactLabel(report, rel.target_id))}</button></li>`).join("") || "<li>None.</li>"
      }</ul></div>
    `;
  }
  if (kind === "relationship") {
    const rel = index.relationships[state.selectedId];
    if (!rel) return "<p>Unknown relationship.</p>";
    const extra = rel.extra || {};
    return `
      <h3>${esc(rel.type)}</h3>
      <div class="kv">
        <span>Id</span><span>${esc(rel.id)}</span>
        <span>Certainty</span><span>${esc(rel.certainty)}</span>
        <span>Source</span><span><button type="button" class="ref-link" data-kind="artifact" data-id="${esc(rel.source_id)}">${esc(artifactLabel(report, rel.source_id))}</button></span>
        <span>Target</span><span><button type="button" class="ref-link" data-kind="artifact" data-id="${esc(rel.target_id)}">${esc(artifactLabel(report, rel.target_id))}</button></span>
        <span>trust_validated</span><span>${esc(String(extra.trust_validated ?? "n/a"))}</span>
        <span>crypto_valid</span><span>${esc(String(extra.crypto_valid ?? "n/a"))}</span>
      </div>
    `;
  }
  if (kind === "observation") {
    const item = index.observations[state.selectedId];
    if (!item) return "<p>Unknown observation.</p>";
    return `
      <h3>${esc(item.kind)}</h3>
      <p>${esc(item.statement || "")}</p>
      <div class="kv">
        <span>Certainty</span><span>${esc(item.certainty || "")}</span>
        <span>Artifact</span><span><button type="button" class="ref-link" data-kind="artifact" data-id="${esc(item.artifact_id || "")}">${esc(artifactLabel(report, item.artifact_id))}</button></span>
      </div>
      ${renderRefs(report, { evidence_ids: item.evidence_ids || [] }, "Backing evidence")}
    `;
  }
  if (kind === "evidence") {
    const item = index.evidence[state.selectedId];
    if (!item) return "<p>Unknown evidence.</p>";
    return `
      <h3>${esc(item.kind)}</h3>
      <p>${esc(item.summary || "")}</p>
      <div class="kv">
        <span>Value</span><span>${esc(item.value || "")}</span>
        <span>Location</span><span>${esc(item.location || "")}</span>
      </div>
    `;
  }
  return "";
}

function renderFindings(report) {
  const items = report.findings
    .map(
      (finding, index) => `
      <button type="button" class="finding ${esc(finding.severity)}" data-index="${index}">
        <span class="meta">${esc(finding.severity)} · ${esc(finding.confidence)} confidence · ${esc(finding.certainty || "derived")} · ${esc(finding.category)} · ${esc(finding.analyzer)}${finding.artifact_id ? ` · ${esc(artifactLabel(report, finding.artifact_id))}` : ""}</span>
        <span class="finding-title">${esc(finding.title)}</span>
        <span class="finding-summary">${esc(finding.summary)}</span>
      </button>`
    )
    .join("");
  document.getElementById("panel-findings").innerHTML = `
    <label>Search findings <input type="search" id="search"></label><p class="muted">Select a finding to jump to its evidence. Search titles and supporting evidence. Severity describes review priority.</p><p id="finding-count" class="muted" role="status"></p>
    ${items || "<p>No findings.</p>"}
  `;
  const findings = [...document.querySelectorAll("#panel-findings .finding")];
  const index = graphIndex(report);
  const searchText = findings.map((button, position) => {
    const finding = report.findings[position];
    const evidence = (finding.evidence || []).map(item =>
      [item.summary, item.location, item.value || index.evidence[item.id]?.value]
        .map(value => typeof value === "object" ? JSON.stringify(value) : value).join(" "));
    return [button.textContent, ...evidence].join(" ").toLowerCase();
  });
  byId("search").oninput = event => {
    const term = event.target.value.trim().toLowerCase();
    let count = 0;
    findings.forEach((node, position) => {
      node.hidden = !searchText[position].includes(term);
      if (!node.hidden) count++;
    });
    byId("finding-count").textContent = count ? countLabel(count, "matching finding") : "No matching findings.";
  };
  findings.forEach((node) => {
    node.addEventListener("click", () => {
      state.selectedFinding = report.findings[Number(node.dataset.index)];
      renderEvidence(report, state.selectedFinding);
      showTab("evidence");
      byId("panel-evidence").focus();
    });
  });
}

function renderEvidence(report, selected) {
  const findings = selected ? [selected] : report.findings.filter((item) => item.severity !== "info");
  const index = graphIndex(report);
  const blocks = findings
    .map((finding) => {
      const rows = (finding.evidence || [])
        .map((item) => {
          const store = item.id && index.evidence[item.id];
          return `
          <tr>
            <td>${item.id ? `<button type="button" class="ref-link" data-kind="evidence" data-id="${esc(item.id)}">${esc(item.kind)}</button>` : esc(item.kind)}</td>
            <td>${esc(item.location || "")}</td>
            <td>${esc(item.summary)}</td>
            <td>${esc(item.value || (store && store.value) || "")}</td>
          </tr>`;
        })
        .join("");
      return `
        <div class="evidence-block">
          <div class="meta">${esc(finding.rule_id || finding.legacy_id || finding.id)} · ${esc(finding.certainty || "derived")}${finding.artifact_id ? ` · ${esc(artifactLabel(report, finding.artifact_id))}` : ""}</div>
          <h3>${esc(finding.title)}</h3>
          <p class="muted">${esc(finding.summary)}</p>
          <div class="evidence-table-wrap"><table>
            <thead><tr><th>Kind</th><th>Location</th><th>Summary</th><th>Value</th></tr></thead>
            <tbody>${rows || "<tr><td colspan='4'>No structured evidence attached.</td></tr>"}</tbody>
          </table></div>
          ${renderRefs(report, { observation_ids: finding.observation_ids || [], evidence_ids: finding.evidence_ids || [], artifact_ids: finding.artifact_id ? [finding.artifact_id] : [] }, "Finding provenance")}
        </div>`;
    })
    .join("");
  const panel = document.getElementById("panel-evidence");
  panel.innerHTML = `
    <p class="muted">${selected ? "Showing evidence for the selected finding." : "Showing evidence for non-info findings. Select one from Findings to focus."}</p>
    ${blocks || "<p>No evidence to show.</p>"}
  `;
  bindRefClicks(panel);
}

function renderDetails(report) {
  const analyzers = (report.analyzers || [])
    .map((section) => {
      const err = (section.errors || [])
        .map((item) => `<div class="err">${esc(item.exception_type || "error")}: ${esc(item.message)}</div>`)
        .join("");
      const skip = section.skipped ? `<p class="muted">Skipped: ${esc(section.skip_reason || "")}</p>` : "";
      return `
        <details class="analyzer">
          <summary>${esc(section.title)} · ${esc(section.name)} · ${section.duration_ms} ms · ${section.finding_count} finding(s)</summary>
          ${skip}${err}
          <pre>${esc(JSON.stringify(section.details, null, 2))}</pre>
        </details>`;
    })
    .join("");
  const runs = (report.analyzer_runs || [])
    .map((run) => `<li>${esc(run.analyzer_id)} · ${esc(run.status)} · ${esc(artifactLabel(report, run.artifact_id))}</li>`)
    .join("");
  document.getElementById("panel-details").innerHTML = `
    <details class="analyzer"><summary>Engine summary</summary><p class="muted">${esc(report.overview)}</p></details>
    ${analyzers || "<p>No analyzer output.</p>"}
    <h2 class="compose">Analyzer runs</h2>
    <ul class="next">${runs || "<li>None.</li>"}</ul>
  `;
}



function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
