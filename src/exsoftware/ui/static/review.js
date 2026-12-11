const byId = id => document.getElementById(id);
const review = byId("comparison");
const theme = byId("theme");


let stagePoll = null;
function progress(active, phase = "Analysis in progress") {
  byId("new-analysis").disabled = active;
  drop.disabled = active;
  byId("open-compare").disabled = active;
  byId("progress-panel").hidden = !active;
  byId("compare-button").disabled = active;
  byId("versions").querySelectorAll('input[type="file"]').forEach(field => { field.disabled = active; });
  input.disabled = active;
  if (stagePoll) {
    stagePoll.abort();
    stagePoll = null;
  }
  if (!active) return;
  const controller = new AbortController();
  stagePoll = controller;
  const started = performance.now();
  byId("progress-phase").textContent = phase;
  statusEl.textContent = phase;
  byId("elapsed").textContent = "";
  const poll = async () => {
    if (controller.signal.aborted) return;
    byId("elapsed").textContent = `${Math.floor((performance.now() - started) / 1000)} s elapsed`;
    try {
      const response = await fetch("/api/progress", {headers: auth(), signal: controller.signal});
      if (response.ok) {
        const {stage} = await response.json();
        if (stage && !controller.signal.aborted && stage !== statusEl.textContent) {
          statusEl.textContent = stage;
          byId("progress-phase").textContent = stage;
        }
      }
    } catch { /* The next poll can still recover progress. */ }
    if (!controller.signal.aborted) setTimeout(poll, 700);
  };
  setTimeout(poll, 350);
}
function save(name, text) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type:"application/octet-stream"}));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
function isolationInfo(info = {}, { compact = false, controls = false } = {}) {
  const states = Object.entries(info.capabilities || {});
  const weak = states.filter(([, value]) => value !== "enforced");
  const mechanism = info.mechanism === "appcontainer" ? "AppContainer" : (info.mechanism || "Unknown");
  const fallback = info.fallback_used === true ? "Fallback used" :
    info.fallback_used === false ? "No fallback reported" : "Fallback status unknown";
  const description = weak.length ? weak.map(([key, value]) => key.replaceAll("_", " ") + " " + value).join(" · ") :
    states.length ? "All listed controls reported enforced" : "No control evidence";
  const failed = info.failed_worker_count ?? "Unknown";
  let tone = "green";
  if (!states.length || weak.length) tone = weak.some(([, value]) => value === "failed") ? "red" : "amber";
  const status = !states.length ? "Evidence unavailable" : weak.length ? "Review limits" : "Controls reported enforced";
  return '<div class="safety"><div class="bar"><strong>' + icon("shield") + 'Parser containment</strong>' +
    badge(status, tone) + '</div><p><strong>' + esc(mechanism) + '</strong> · ' + esc(description) + '</p>' +
    '<p>' + esc(failed) + ' failed workers · ' + fallback + '</p>' +
    (info.reused_worker_count ? '<p>' + num(info.reused_worker_count) + ' contained results reused.</p>' : '') +
    (compact ? '' : controls ? isolationControls(info) : '<details><summary>All controls</summary>' +
      isolationControls(info) + '</details>') + '</div>';
}

const identityLabels = {
  same_sha256: "Matching full-file SHA-256",
  different_sha256: "Different full-file SHA-256",
  unverified: "Full-file hash comparison unavailable"
};
const archiveLabels = {
  content_changed: "Modified",
  before_only: "Before only",
  after_only: "After only",
  records_changed: "Records differ"
};
const num = value => Number(value || 0).toLocaleString();
const countLabel = (value, unit) => num(value) + " " + (Number(value) === 1 ? unit :
  /[^aeiou]y$/.test(unit) ? unit.slice(0, -1) + "ies" : unit + "s");
const coverageLabel = side => ({
  complete_for_supported_static_analysis: "Supported analyzers completed",
  partially_analyzed: "Partial analysis",
  partial: "Partial analysis",
  significantly_incomplete: "Significantly incomplete"
})[side.coverage] || "Coverage unavailable";

function card(label, side) {
  const gapList = side.gaps.map(gap => `<li>${esc(gap)}</li>`).join("");
  return `<article class="version"><small>${label}</small><h2>${esc(side.name)}</h2>
    <p class="version-meta">${esc(side.type.toUpperCase())} · ${num(side.size)} bytes · ${esc(coverageLabel(side))}</p>
    <details><summary>Hashes and coverage</summary>
      <dl class="hash-list">${Object.entries(side.hashes).map(([key, value]) =>
        `<dt>${esc(key)}</dt><dd><code>${esc(value)}</code> ${copyHash(value, key.toUpperCase())}</dd>`).join("")}</dl>
      ${side.truncated ? "<p>Only a prefix was analyzed.</p>" : ""}
      <ul>${gapList}</ul></details>
    ${isolationInfo(side.isolation)}</article>`;
}

function rowTitle(group, value) {
  if (group === "Dependencies" && !Array.isArray(value)) return value.name;
  if (group === "Inferred capabilities") return value.statement || value.id;
  if (Array.isArray(value) && value.length === 2) {
    const detail = value[1];
    if (detail && typeof detail === "object") return detail.url || detail.value || detail.name || JSON.stringify(detail);
    return String(detail);
  }
  return JSON.stringify(value);
}

function sourceText(source) {
  if (!source || source === "root") return "Root file";
  if (Array.isArray(source)) return source.join(" · ");
  if (typeof source === "object") return source.path + " · " + num(source.occurrences) + " paths";
  return source;
}

function appendEvidence(container, group, rows, offset = 0) {
  const page = rows.slice(offset, offset + 20);
  container.insertAdjacentHTML("beforeend", page.map(row => {
    const value = row.value;
    const source = Array.isArray(value) ? value[0] : value.source;
    const label = rowTitle(group, value);
    return `<details class="evidence-row"><summary>${esc(String(label).slice(0,220))}${row.count > 1 ? ` × ${num(row.count)}` : ""}</summary>
      <p class="muted">${esc(sourceText(source))}${value.confidence ? ` · ${esc(value.confidence)} confidence` : ""}</p>
      <pre>${esc(JSON.stringify({value:row.value, refs:row.refs},null,2))}</pre></details>`;
  }).join(""));
  if (offset + page.length < rows.length) {
    const more = document.createElement("button");
    more.type = "button";
    more.textContent = "Show 20 more";
    more.onclick = () => { more.remove(); appendEvidence(container, group, rows, offset + page.length); };
    container.append(more);
  }
}

function initGroups(groups) {
  review.querySelectorAll("[data-group]").forEach(panel => {
    const populate = () => {
      if (!panel.open || panel.dataset.ready) return;
      panel.dataset.ready = "true";
      const group = groups[Number(panel.dataset.group)];
      for (const side of ["before","after"]) {
        const list = panel.querySelector("[data-side=" + side + "]");
        if (group[side].length) appendEvidence(list, group.group, group[side]);
        else list.textContent = "No corresponding record";
      }
    };
    panel.addEventListener("toggle", populate);
    populate();
  });
}

function entryLabel(entry) {
  const [before, after] = [entry.before, entry.after].map(records => records[0]?.value);
  if (entry.state === "records_changed" && entry.before.length === 1 && entry.after.length === 1 &&
      before?.extracted && after?.extracted && before.sha256 && before.sha256 === after.sha256) {
    return "Same bytes · records differ";
  }
  return archiveLabels[entry.state] || entry.state;
}

function archiveView(entries) {
  return '<section class="archive-review comparison-section" id="comparison-files" aria-labelledby="archive-title">' +
    '<div class="bar"><h2 id="archive-title" tabindex="-1">Archive changes</h2>' +
    (entries.length ? badge(countLabel(entries.length, "recorded path"), "blue") : '') + '</div>' +
    (!entries.length ? '<p class="summary-copy">No changed archive paths were recorded. Review version coverage for any missing entries.</p>'
      : '<div class="split"><div><div class="filter"><label>Search change tree<input type="search" id="archive-filter" placeholder="Filter paths"></label>' +
        '<label>Change state<select id="archive-state"><option value="">All changes</option><option value="content_changed">Modified</option>' +
        '<option value="after_only">After only</option><option value="before_only">Before only</option>' +
        '<option value="records_changed">Records differ</option></select></label></div>' +
        '<div id="archive-entries" class="tree-scroll"></div><p id="archive-count" role="status"></p>' +
        '<button type="button" id="archive-more" hidden>Show more paths</button></div>' +
        '<div id="archive-selection"></div></div>') +
    '<p class="notice">An entry listed on one side may reflect incomplete coverage. Unlisted paths are outside this change view.</p></section>';
}

function entryDetails(entry) {
  const side = (label, rows) => '<div><small>' + label + '</small>' + (rows.map(({value, ref}) =>
    '<p>' + esc(byteLabel(value.size)) + ' · ' + esc(value.extracted ? "Extracted" : value.reason || "Unverified") +
    '</p><code>' + esc(value.sha256 || "SHA-256 unavailable") + '</code> ' + copyHash(value.sha256) +
    '<p class="muted">Evidence ' + esc(ref) + '</p>').join("") ||
    '<p class="muted">No listed entry for this version.</p>') + '</div>';
  return '<div class="bar"><h3>' + esc(entry.path.join(" › ")) + '</h3><span class="entry-state" data-state="' +
    esc(entry.state) + '">' + esc(entryLabel(entry)) + '</span></div><div class="pair entry-detail">' +
    side("Before", entry.before) + side("After", entry.after) + '</div>';
}

function initArchive(entries) {
  if (!entries.length) return;
  const field = byId("archive-filter");
  const kind = byId("archive-state");
  const list = byId("archive-entries");
  const selection = byId("archive-selection");
  const more = byId("archive-more");
  let shown = 30;
  const first = entries.findIndex(entry => entry.path.length > 1 && entry.state === "content_changed");
  let selected = first < 0 ? 0 : first;
  const select = index => {
    selected = index;
    const entry = entries[index];
    selection.innerHTML = entryDetails(entry);
    list.querySelectorAll("[data-entry]").forEach(button =>
      button.setAttribute("aria-pressed", String(Number(button.dataset.entry) === selected)));
    setContext("Selected archive path", '<h3>' + esc(entry.path.at(-1)) + '</h3><p class="muted">' +
      esc(entry.path.slice(0, -1).join(" › ") || "Root archive") + '</p>' +
      '<span class="entry-state" data-state="' + esc(entry.state) + '">' + esc(entryLabel(entry)) + '</span>' +
      '<dl class="control-list"><div><dt>Before</dt><dd>' + countLabel(entry.before.length, "record") +
      '</dd></div><div><dt>After</dt><dd>' + countLabel(entry.after.length, "record") +
      '</dd></div></dl><p class="muted">Record counts reflect what the parsers could list.</p>');
  };
  const render = () => {
    const term = field.value.trim().toLowerCase();
    const matches = entries.map((entry, index) => [entry, index]).filter(([entry]) =>
      (!kind.value || entry.state === kind.value) && (!term || entry.path.join(" › ").toLowerCase().includes(term)));
    const visible = matches.slice(0, shown);
    const tree = new Map();
    for (const [entry, index] of visible) {
      let parent = { children: tree };
      for (const part of entry.path) {
        if (!parent.children.has(part)) parent.children.set(part, { children: new Map(), index: null });
        parent = parent.children.get(part);
      }
      parent.index = index;
    }
    const draw = branch => Array.from(branch, ([name, node]) => {
      const index = node.index;
      const entry = index === null ? null : entries[index];
      const label = entry ? '<button type="button" class="file-node" data-entry="' + index + '" aria-pressed="' +
        (index === selected) + '">' + icon(fileIcon(name.split(".").at(-1))) +
        '<span class="entry-path">' + esc(name) + '</span><span class="entry-state" data-state="' + esc(entry.state) +
        '">' + esc(entryLabel(entry)) + '</span></button>' : "";
      if (!node.children.size) return '<li class="archive-entry">' + label + '</li>';
      return '<li><details open><summary>' + icon("folder") + ' ' + esc(name) + '</summary><ul>' +
        (label ? '<li class="archive-entry">' + label + '</li>' : '') + draw(node.children) + '</ul></details></li>';
    }).join("");
    list.innerHTML = visible.length ? '<ul class="change-tree">' + draw(tree) + '</ul>' : '<p class="muted">No matching paths.</p>';
    byId("archive-count").textContent = num(visible.length) + " of " + num(matches.length) + " paths";
    more.hidden = shown >= matches.length;
    if (visible.length) select(visible.some(([,index]) => index === selected) ? selected : visible[0][1]);
    else {
      setContext(null);
      selection.innerHTML = '<p class="muted">Clear the filters to select a changed path.</p>';
    }
  };
  field.oninput = kind.onchange = () => { shown = 30; render(); };
  more.onclick = () => { shown += 30; render(); };
  list.onclick = event => {
    const button = event.target.closest("[data-entry]");
    if (button) select(Number(button.dataset.entry));
  };
  render();
}

function displayComparison(diff) {
  const groups = diff.changes;
  const entries = diff.archive_changes || [];
  const summary = diff.summary || {};
  const identity = identityLabels[summary.identity] || identityLabels.unverified;
  const delta = summary.size_delta ?? diff.after.size - diff.before.size;
  const reported = groups.filter(group => group.kind === "reported");
  const inferred = groups.filter(group => group.kind === "inferred");
  const dependency = groups.find(group => group.group === "Dependencies");
  const names = rows => [...new Set(rows.map(row => row.value.name).filter(Boolean))].slice(0, 4).join(", ");
  const newDeps = names(dependency?.after || []);
  const oldDeps = names(dependency?.before || []);
  const panels = kind => groups.map((group, index) => {
    if (group.kind !== kind) return "";
    return '<details class="change" data-group="' + index + '" ' + (["Dependencies", "Inferred capabilities"].includes(group.group) ? "open" : "") +
      '><summary>' + esc(group.group) + ' <span class="muted">· ' + num(group.before.length) + ' before / ' +
      num(group.after.length) + ' after</span></summary><div class="pair"><div><small>Before</small>' +
      '<div data-side="before"></div></div><div><small>After</small><div data-side="after"></div></div></div></details>';
  }).join("") || '<p class="summary-copy">No recorded changes in this category.</p>';
  const fileMessage = summary.identity === "same_sha256" ? "The full-file hashes match. The submitted file bytes are unchanged." :
    countLabel(entries.length, "archive path") + " with changed records. The update is " +
    (delta === 0 ? "the same size." : num(Math.abs(delta)) + " bytes " + (delta > 0 ? "larger." : "smaller."));
  const depMessage = [oldDeps && "Before-only dependency records: " + oldDeps + ".",
    newDeps && "After-only dependency records: " + newDeps + "."].filter(Boolean).join(" ");
  review.innerHTML = '<div class="page-title"><div class="file-title"><span class="launch-icon">' + icon("compare") +
    '</span><div><h1>Version comparison</h1><p>' + esc(diff.before.name) + ' → ' + esc(diff.after.name) + '</p></div></div>' +
    '<div class="toolbar"><button type="button" id="export-diff">' + icon("download") + 'Save JSON</button>' +
    '<button type="button" id="export-text">Save text</button></div></div>' +
    '<section class="comparison-summary"><div class="bar"><h2>' + esc(identity) + '</h2>' +
    '<div class="chip-row">' + badge(countLabel(reported.length, "evidence group"), "blue") +
    badge(countLabel(inferred.length, "inference group"), "violet") + '</div></div>' +
    '<p>' + esc(fileMessage) + ' ' + esc(depMessage) + '</p></section>' +
    '<div class="pair">' + card("Before", diff.before) + card("After", diff.after) + '</div>' +
    archiveView(entries) +
    '<section class="comparison-section" aria-label="Reported evidence"><h2>Observed evidence and metadata</h2>' +
    panels("reported") + '</section><section class="comparison-section" aria-label="Inferred capabilities"><h2>Inferred capabilities</h2>' +
    '<p class="summary-copy">Inferences describe what the recorded evidence suggests.</p>' + panels("inferred") +
    '</section><p class="notice">' + esc(diff.notice) + '</p>';
  initArchive(entries);
  if (!entries.length) {
    setContext("Comparison coverage", '<div class="stack">' + isolationInfo(diff.before.isolation, { compact: true }) +
      isolationInfo(diff.after.isolation, { compact: true }) + '</div>');
  }
  initGroups(groups);
  byId("export-diff").onclick = () => save("comparison.json", JSON.stringify(diff, null, 2));
  byId("export-text").onclick = () => save("comparison.txt", ["ExSoftware / Version comparison", identity, diff.notice,
    ...["before", "after"].map(key => key.toUpperCase() + "\n" + JSON.stringify(diff[key], null, 2)),
    ...entries.map(entry => entryLabel(entry) + " / " + entry.path.join(" > ")),
    ...groups.map(group => group.kind + " / " + group.group + "\n" + JSON.stringify(group, null, 2))].join("\n\n"));
}

byId("versions").onsubmit = async event => {
  event.preventDefault();
  if (input.disabled) return;
  const body = new FormData(event.currentTarget);
  showWorkspace("compare", { choose: true, moveFocus: false });
  progress(true, "Inspecting both versions locally");
  try {
    const response = await fetch("/api/compare", { method: "POST", headers: auth(), body });
    if (!response.ok) throw new Error(await response.text() || response.statusText);
    const diff = await response.json();
    stagePoll?.abort();
    statusEl.textContent = "Opening the comparison";
    await new Promise(resolve => requestAnimationFrame(() => setTimeout(resolve, 0)));
    recordResult("compare", diff);
    statusEl.textContent = "Comparison ready";
  } catch (error) {
    showError("Comparison failed", error);
  } finally { progress(false); }
};
