// Independent, transient evidence. Never attach provider claims to a binary.
function setupComparisonEvidence(el, api, task) {
  const lab = document.getElementById("lab"), picker = el("results-file");
  const open = el("results"), list = el("matches"), size = 64;
  const search = el("find"), filter = el("filter");
  const labels = {pair:"Reported pair",best:"Best",partial:"Partial",unreliable:"Unreliable",
    multimatch:"Multiple matches",primary:"Primary only",secondary:"Secondary only"};
  let report, entries = [], matches = [], start = 0;
  const title = side => side && (side[1] || side[0]);
  const percent = value => value == null ? "Not supplied" :
    (value*100).toLocaleString(undefined,{maximumFractionDigits:3})+"%";
  function status(row) {
    if (row[6]) return "Ambiguous";
    if (!row[1] || !row[2]) return "Unmatched";
    if (row[0]==="partial" || row[0]==="unreliable") return "Uncertain";
    return "Unverified";
  }

  function side(label, data) {
    const body = data
      ? `<h3>${esc(data[1] || "Unnamed")}</h3><code>${esc(data[0])}</code>
        ${data[2] == null ? "" : `<p>${data[2].toLocaleString()} reported nodes</p>`}`
      : "<p>No counterpart reported.</p>";
    return `<section class="lab-column"><div class="lab-label">${label}</div><div class="ev-data">${body}</div></section>`;
  }

  function select(index) {
    const row = matches[index]?.row;
    for (const button of list.querySelectorAll("button")) {
      button.setAttribute("aria-pressed",String(Number(button.dataset.result) === index));
    }
    const pane = el("pair");
    if (!row) {
      pane.innerHTML = '<div class="lab-empty">No results in this selection.</div>';
      return;
    }
    const [kind, left, right, score, confidence, description, ambiguous] = row;
    const note = ambiguous ? "Multiple assignments were reported or an endpoint occurs more than once. No unique match is established."
      : !left || !right ? "An unpaired function may have escaped discovery. An addition or removal is not established."
      : "The provider proposed this pair. A score alone cannot verify an instruction change or identical behavior.";
    pane.innerHTML = `<div class="lab-label">${esc(report.provider)} · ${labels[kind]}</div>
      <div class="ev-sides">${side("Primary",left)}${side("Secondary",right)}</div>
      <div class="ev-scores">
        <div>${report.provider==="BinDiff"?"Similarity":"Ratio"}<b>${percent(score)}</b></div>
        <div>Provider confidence<b>${percent(confidence)}</b></div>
        <div>Review status<b class="ev-flag">${status(row)}</b></div>
      </div>
      <div class="ev-data"><p>${note}</p>
        ${description ? `<p><strong>Provider description</strong><br>${esc(description)}</p>` : ""}
      </div>`;
  }

  function page(offset) {
    start = offset;
    const end = Math.min(start+size,matches.length);
    el("range-ev").textContent = matches.length ? `${start+1}–${end} of ${matches.length.toLocaleString()}` : "0 results";
    el("back").disabled = !start;
    el("forward").disabled = end >= matches.length;
    list.innerHTML = matches.slice(start,end).map(({row},i) => {
      const text = [title(row[1]),title(row[2])].filter(Boolean).join(" ↔ ");
      return `<button data-result="${start+i}"><b>${esc(text)}</b>
        <span>${labels[row[0]]} · ${status(row)}${row[3]==null?"":" · "+percent(row[3])}</span></button>`;
    }).join("");
    list.scrollTop = 0;
    select(start);
  }

  function find() {
    const query = search.value.trim().toLowerCase(), choice = filter.value;
    matches = entries.filter(({row, text}) => text.includes(query) &&
      (!choice || row[0]===choice || status(row)===choice));
    page(0);
  }

  function show(result) {
    report = result;
    entries = result.rows.map(row => ({
      row, text:[row[1]?.[0],row[1]?.[1],row[2]?.[0],row[2]?.[1],row[5],
        labels[row[0]],status(row)].join(" ").toLowerCase()
    }));
    const counts = new Map();
    for (const {row} of entries) {
      for (const key of [row[0],status(row)]) counts.set(key,(counts.get(key)||0)+1);
    }
    filter.replaceChildren(new Option("All reported functions",""));
    for (const [key,count] of counts) filter.add(new Option(`${labels[key]||key} (${count.toLocaleString()})`,key));
    search.value = "";
    el("source").textContent = result.provider+" report";
    el("coverage").textContent = entries.length.toLocaleString()+" rows · "+result.sha256.slice(0,12)+" · Read only";
    el("digest").textContent = "Report SHA-256 · "+result.sha256;
    const network = result.isolation.capabilities.network_restriction;
    el("warning").textContent = (result.truncated ?
      "Partial import. Additional rows were omitted. Search and ambiguity checks cover the imported subset only. " : "")+
      "External evidence · Unverified against binaries · Network verification "+network;
    lab.classList.add("show-report");
    el("evidence").hidden = false;
    find();
  }

  function load(files) {
    task(async()=>{
      if (files.length!==1 || !files[0].size || files[0].size>4*1024*1024)
        throw Error("Choose one standalone BinDiff or Diaphora results database up to 4 MiB.");
      try {
        show(await api("comparison",files[0]));
      } catch (error) {
        if (report) throw Error(error.message+" Previous report retained.");
        throw error;
      }
    });
  }
  open.onclick = () => picker.click();
  picker.onchange = () => {
    const files = [...picker.files];
    picker.value = "";
    if (files.length) load(files);
  };
  open.ondragover = event => {event.preventDefault();open.classList.add("ev-drop")};
  open.ondragleave = () => open.classList.remove("ev-drop");
  open.ondrop = event => {
    event.preventDefault();
    open.classList.remove("ev-drop");
    load([...event.dataTransfer.files]);
  };
  list.onclick = event => {
    const button = event.target.closest("[data-result]");
    if (button) select(Number(button.dataset.result));
  };
  search.oninput = filter.onchange = find;
  el("back").onclick = () => page(Math.max(0,start-size));
  el("forward").onclick = () => page(start+size);
  el("return").onclick = () => {
    entries = []; matches = []; report = null;
    lab.classList.remove("show-report");
    el("evidence").hidden = true;
    for (const id of ["matches","pair","source","coverage","digest","warning","filter","range-ev","banner","meter"]) el(id).replaceChildren();
    search.value = "";
    open.focus();
  };
}
