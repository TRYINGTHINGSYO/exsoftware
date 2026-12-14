const iconPaths = {
  logo: '<path d="M12 2.7 20 7v10l-8 4.3L4 17V7z"/><path d="m4 7 8 4.5L20 7M12 11.5v9.8M8 5l8 4.5"/>',
  overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  file: '<path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10z"/><path d="M13 3v7h7M8 15h8m-8 3h5"/>',
  archive: '<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M12 4v3m0 2v2m0 2v2m0 2h2v3"/>',
  code: '<path d="m8 6-6 6 6 6m8-12 6 6-6 6m-2-15-4 18"/>',
  compare: '<path d="M4 7h16l-4-4m4 14H4l4 4M20 7l-4 4m-12 6 4-4"/>',
  history: '<path d="M3 12a9 9 0 1 1 2.7 6.4M3 16v-4h4m5-5v5l3 2"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M10 3h4l1 3 3 .5 2 3-1.5 2.5 1.5 2.5-2 3-3 .5-1 3h-4l-1-3-3-.5-2-3 1.5-2.5L4 9.5l2-3L9 6z"/>',
  book: '<path d="M12 5c-2-2-6-2-9-1v15c3-1 7-1 9 1 2-2 6-2 9-1V4c-3-1-7-1-9 1zm0 0v15"/>',
  shield: '<path d="m12 3 8 3v6c0 4-4 7-8 9-4-2-8-5-8-9V6z"/><path d="m9 12 2 2 4-5"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  theme: '<path d="M19 14A8 8 0 0 1 10 5a8 8 0 1 0 9 9Z"/><path d="M17 3v6m-3-3h6"/>',
  upload: '<path d="M12 16V3m-5 5 5-5 5 5M4 16v4h16v-4"/>',
  arrow: '<path d="M4 12h16m-5-5 5 5-5 5"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8h.01"/>',
  activity: '<path d="M3 12h4l3-6 4 12 3-6h4"/>',
  details: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M14 4v16M6 9h5m-5 4h5"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
  download: '<path d="M12 3v13m-5-5 5 5 5-5M4 17v4h16v-4"/>',
  graph: '<circle cx="5" cy="12" r="3"/><circle cx="18" cy="5" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8 11 7-5m-7 7 7 5"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  folder: '<path d="M3 6a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
};

function icon(name) {
  return '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    (iconPaths[name] || iconPaths.file) + '</svg>';
}

document.querySelectorAll("[data-icon]").forEach(node => { node.innerHTML = icon(node.dataset.icon); });

const pageNames = {
  home: "Overview", inspect: "Inspect File", compare: "Compare Versions", lab: "Function Lab",
  history: "Analysis History", settings: "Settings", docs: "Documentation",
};
const recentReports = [];
const currentReports = { inspect: null, compare: null };
let workspacePage = "home";

function setContext(title, content) {
  const panel = byId("context-panel");
  panel.hidden = !title;
  byId("context-jump").hidden = !title;
  byId("workspace-layout").classList.toggle("has-context", Boolean(title));
  panel.innerHTML = title
    ? '<div class="context-title">' + icon("details") + esc(title) + '</div><div class="context-body">' + content + '</div>'
    : "";
}

function showWorkspace(page, { choose = false, moveFocus = true, clearError = true } = {}) {
  const ready = !choose && currentReports[page];
  workspacePage = page;
  if (clearError) byId("operation-error").hidden = true;
  for (const button of document.querySelectorAll("[data-page]")) {
    if (button.dataset.page === page) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  setContext(null);
  byId("breadcrumb").textContent = pageNames[page];
  const current = byId("current-file");
  current.hidden = !ready;
  current.textContent = ready?.label || "";
  byId("home").hidden = !(page === "home" || (["inspect", "compare"].includes(page) && !ready));
  const title = byId("home-title");
  title.textContent = { inspect: "Inspect a file", compare: "Compare versions" }[page] || "Inspect software locally";
  title.nextElementSibling.textContent = {
    inspect: "Choose a file to inspect its structure, dependencies, and recorded evidence.",
    compare: "Choose the original file and its update to review recorded differences.",
  }[page] || "See what a file contains or review what changed between two versions.";
  byId("intake").hidden = byId("home").hidden;
  byId("home-notes").hidden = page !== "home";
  byId("inspect-tile").hidden = page === "compare";
  byId("compare-tile").hidden = page === "inspect";
  byId("intake").firstElementChild.classList.toggle("single", page !== "home");
  byId("versions").hidden = page !== "compare";
  byId("open-compare").hidden = page === "compare";
  byId("history-view").hidden = page !== "history";
  byId("lab").hidden = page !== "lab";
  byId("settings-view").hidden = page !== "settings";
  byId("docs-view").hidden = page !== "docs";
  reportEl.hidden = !(page === "inspect" && ready);
  review.hidden = !(page === "compare" && ready);
  if (!reportEl.hidden) render(ready.report);
  if (!review.hidden) displayComparison(ready.report);
  if (page === "history") renderHistory();
  closeMenu();
  if (moveFocus) {
    const target = ready ? (page === "inspect" ? reportEl : review)
      : byId(page + "-title") || title;
    target.focus();
  }
}

function recordResult(kind, result) {
  const label = kind === "inspect" ? result.identity.name : result.before.name + " → " + result.after.name;
  const entry = { kind, label, report: result, time: new Date() };
  currentReports[kind] = entry;
  recentReports.unshift(entry);
  recentReports.splice(6);
  if (kind === workspacePage) showWorkspace(kind);
  else if (workspacePage === "history") renderHistory();
}

function renderHistory() {
  byId("history-list").innerHTML = recentReports.length
    ? '<div class="surface history-list">' + recentReports.map((row, index) =>
      '<div class="history-row"><div><span class="meta">' + esc(pageNames[row.kind]) + ' · ' +
      esc(row.time.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })) +
      '</span><h2>' + esc(row.label) + '</h2></div><button type="button" data-history="' + index + '">Open</button></div>'
    ).join("") + "</div>"
    : '<div class="surface"><h2>No recent analyses</h2><p class="muted">Completed inspections and comparisons appear here.</p></div>';
}

byId("history-list").onclick = event => {
  const button = event.target.closest("[data-history]");
  if (!button) return;
  const row = recentReports[Number(button.dataset.history)];
  currentReports[row.kind] = row;
  showWorkspace(row.kind);
};
byId("clear-history").onclick = () => {
  recentReports.length = 0;
  statusEl.textContent = "Analysis history cleared";
};
document.querySelectorAll("[data-page]").forEach(node => {
  node.onclick = () => showWorkspace(node.dataset.page);
});
const compareEntry = byId("open-compare");
compareEntry.onclick = () => showWorkspace("compare", { choose: true });
compareEntry.ondragover = event => {
  event.preventDefault();
  if (!input.disabled) compareEntry.classList.add("drag");
};
compareEntry.ondragleave = () => compareEntry.classList.remove("drag");
compareEntry.ondrop = event => {
  event.preventDefault();
  compareEntry.classList.remove("drag");
  if (input.disabled || !event.dataTransfer.files.length) return;
  showWorkspace("compare", { choose: true });
  ["before", "after"].forEach((side, index) => {
    const file = event.dataTransfer.files[index];
    if (!file) return;
    const field = byId("versions").elements[side];
    const transfer = new DataTransfer();
    transfer.items.add(file);
    field.files = transfer.files;
    field.dispatchEvent(new Event("change"));
  });
};
document.querySelector(".skip").onclick = event => {
  event.preventDefault();
  byId("workspace").focus();
};
byId("new-analysis").onclick = () => {
  showWorkspace(workspacePage === "compare" ? "compare" : "inspect", { choose: true });
  const field = workspacePage === "compare" ? byId("versions").elements.before : drop;
  field.focus();
};

function closeMenu() {
  byId("sidebar").classList.remove("open");
  byId("menu").setAttribute("aria-expanded", "false");
}
byId("context-jump").onclick = () => {
  const panel = byId("context-panel");
  panel.focus({ preventScroll: true });
  panel.scrollIntoView({ block: "start" });
};
byId("menu").onclick = () => {
  const open = byId("sidebar").classList.toggle("open");
  byId("menu").setAttribute("aria-expanded", String(open));
  if (open) byId("sidebar").querySelector("[aria-current]").focus();
};
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && byId("sidebar").classList.contains("open")) {
    closeMenu();
    byId("menu").focus();
  }
});

const systemTheme = matchMedia("(prefers-color-scheme: light)");
const themePreference = byId("theme-preference");
function setTheme(preference) {
  const choice = ["dark", "light", "system"].includes(preference) ? preference : "system";
  const mode = choice === "system" ? (systemTheme.matches ? "light" : "dark") : choice;
  document.documentElement.dataset.theme = mode;
  themePreference.value = choice;
  theme.setAttribute("aria-label", "Switch to " + (mode === "dark" ? "light" : "dark") + " theme");
  theme.title = theme.getAttribute("aria-label");
  localStorage.theme = choice;
}
theme.onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
themePreference.onchange = () => setTheme(themePreference.value);
systemTheme.addEventListener("change", () => { if (themePreference.value === "system") setTheme("system"); });
setTheme(localStorage.theme);

function showError(prefix, error) {
  let detail = error.message || String(error);
  try { detail = JSON.parse(detail).detail || detail; } catch { /* The server can also return plain text. */ }
  if (typeof detail !== "string") detail = "Check the selected file and try again.";
  const alert = byId("operation-error");
  alert.textContent = prefix + " · " + detail;
  alert.hidden = false;
  statusEl.textContent = prefix;
}

for (const slot of document.querySelectorAll(".slot")) {
  const field = slot.querySelector("input");
  const updateName = () => {
    slot.querySelector(".slot-name").textContent = field.files[0]?.name ||
      (field.name === "before" ? "Drop or choose the original" : "Drop or choose the update");
  };
  field.addEventListener("change", updateName);
  slot.ondragover = event => {
    if (field.disabled) return;
    event.preventDefault();
    slot.classList.add("drag");
  };
  slot.ondragleave = () => slot.classList.remove("drag");
  slot.ondrop = event => {
    event.preventDefault();
    slot.classList.remove("drag");
    if (field.disabled || !event.dataTransfer.files.length) return;
    const dropped = new DataTransfer();
    dropped.items.add(event.dataTransfer.files[0]);
    field.files = dropped.files;
    updateName();
  };
}

function badge(label, tone = "") {
  return '<span class="badge" data-tone="' + esc(tone) + '">' + esc(label) + '</span>';
}

function copyHash(value, name = "SHA-256") {
  return value ? '<button type="button" class="copy-hash" data-copy="' + esc(value) +
    '" title="Copy ' + esc(name) + '" aria-label="Copy ' + esc(name) + '">' + icon("copy") + '</button>' : "";
}
document.addEventListener("click", async event => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    statusEl.textContent = "Hash copied to clipboard";
  } catch {
    statusEl.textContent = "Clipboard unavailable. Select the hash to copy it manually.";
  }
});

function fileIcon(type) {
  if (/zip|archive|tar|rar|gzip|7z/i.test(type || "")) return "archive";
  if (/python|script|json|module|elf|macho|pe\b/i.test(type || "")) return "code";
  return "file";
}

function byteLabel(size) {
  if (!Number.isFinite(size)) return "Unavailable";
  if (size < 1024) return num(size) + " B";
  return (size / (size < 1048576 ? 1024 : 1048576)).toLocaleString(undefined, { maximumFractionDigits: 1 }) +
    (size < 1048576 ? " KiB" : " MiB");
}

function formatName(ident) {
  const tag = ident.detected_type || ident.type || "Unknown";
  return ["pe", "elf", "zip", "pdf", "ole"].includes(tag) ? tag.toUpperCase() : tag;
}

function isolationControls(info = {}) {
  const tones = { enforced: "green", degraded: "amber", failed: "red", unsupported: "blue" };
  const states = Object.entries(info.capabilities || {});
  if (!states.length) return '<p class="muted">No control evidence in this report.</p>';
  return '<dl class="control-list">' + states.map(([key, value]) =>
    '<div><dt>' + esc(key.replaceAll("_", " ")) + '</dt><dd>' + badge(value, tones[value]) + '</dd></div>'
  ).join("") + "</dl>";
}

function reportContext(report, { showControls = true } = {}) {
  const ident = report.identity;
  const hash = report.hashes.sha256;
  const complete = report.composition?.completeness || {};
  setContext("File details",
    '<h3>' + esc(ident.name) + '</h3>' + badge(formatName(ident), "blue") +
    '<div class="kv"><span>File size</span><span>' + esc(byteLabel(ident.size)) +
    '</span><span>Coverage</span><span>' + esc(coverageLabel({coverage: complete.state})) +
    '</span><span>Signature</span><span>' + esc(_signedLabel(report.composition?.identity || {}, report)) +
    '</span></div><p class="meta">SHA-256 ' + copyHash(hash) + '</p><p><code>' + esc(hash || "Unavailable") + '</code></p>' +
    (showControls ? isolationInfo(report.limits.isolation, { compact: true }) +
      '<button type="button" class="text-button" id="context-security">View security details ' + icon("arrow") + '</button>' : '')
  );
  const security = byId("context-security");
  if (security) security.onclick = () => { showTab("security"); byId("panel-security").focus(); };
}

function artifactContext(report, id) {
  const item = graphIndex(report).artifacts[id];
  if (!item) return;
  const hash = item.hashes?.sha256;
  setContext("Selected file or reference", '<h3>' + esc(item.names?.[0] || item.id) + '</h3>' +
    badge(item.detected_type || item.kind, "blue") +
    '<div class="kv"><span>Size</span><span>' + esc(byteLabel(item.size)) +
    '</span><span>Record</span><span>' + (item.complete ? "Content recorded" : "Partial or reference only") +
    '</span></div><p class="meta">SHA-256 ' + copyHash(hash) + '</p><p><code>' + esc(hash || "Unavailable") + '</code></p>' +
    '<button type="button" id="artifact-graph">View provenance ' + icon("arrow") + '</button>');
  byId("artifact-graph").onclick = () => { selectGraph("artifact", id); byId("panel-graph").focus(); };
}

function findingContext(report, finding) {
  setContext("Selected finding", '<h3>' + esc(finding.title) + '</h3>' +
    badge(finding.certainty || "derived", finding.certainty === "observed" ? "blue" : "violet") +
    '<p>' + esc(finding.summary) + '</p><div class="kv"><span>Confidence</span><span>' + esc(finding.confidence) +
    '</span><span>Category</span><span>' + esc(finding.category) +
    '</span><span>Source</span><span>' + esc(artifactLabel(report, finding.artifact_id) || "Report") + '</span></div>');
}

function reportSecurity(report) {
  const panel = byId("panel-security");
  panel.innerHTML = '<div class="stack"><div class="surface"><h2>Parser security controls</h2>' +
    '<p class="summary-copy">These are the controls reported for this analysis. File safety is outside the scope of static inspection.</p>' +
    isolationInfo(report.limits.isolation, { controls: true }) +
    '</div><div class="surface"><h2>Verification scope</h2><p class="summary-copy">Windows lab evidence covers tested UDP flows within one guest. Routed traffic between separate Windows machines remains unverified. Linux network restriction and full process-creation denial remain unresolved in the verified WSL2 environment.</p>' +
    '<p class="summary-copy">Enforced describes a reported control. Unsupported, degraded, and failed states remain visible in the report.</p></div></div>';
}

showWorkspace("home", { moveFocus: false });
