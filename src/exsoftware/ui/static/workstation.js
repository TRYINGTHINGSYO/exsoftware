// The lab owns its two selections. Core v1 reports are never augmented.
(() => {
  const el = name => document.getElementById("lab-" + name);
  const base = "/api/workstation/";
  let a, b, fn, ins, mode = "Code", intent, working = false, side = 0;
  let pageVersion = 0, pageTimer, currentQuery = "", reopened = false;
  const decoded = f => !!f?.instructions?.length;
  const empty = msg => `<div class="lab-empty">${esc(msg)}</div>`;
  const byVA = (r,v) => r?.functions.find(f=>f.start===v);
  const code = (r,f) => r?.documents.find(d=>d.schema==="exsoftware.ghidra")?.functions.find(x=>x.address===f?.start)?.code?.trim();
  const badge = r => `${esc(r.name)} · ${r.sha256.slice(0,10)}`;
  const anchor = (r,f) => ["symbol","export"].includes(f.source) && r.functions.filter(s=>s.name===f.name).length===1;
  function match(f) {
    if (!b || a.view || b.view || a.arch!==b.arch || !anchor(a,f)) return;
    const g=b.functions.find(x=>x.name===f.name);
    if (g && anchor(b,g)) return g;
  }
  function state(f) {
    const g=match(f);
    if (!g) return "Unmatched";
    if (f.partial || g.partial) return "Partial";
    return f.signature===g.signature ? "Same bytes" : "Changed";
  }
  let job = null;
  el("cancel").onclick=async()=>{
    const id=job;
    if(!id)return;
    el("cancel").disabled=true;
    el("meter").textContent="Cancelling…";
    try{
      await api("cancel/"+id,null,true);
    }catch(e){
      if(job===id){
        el("cancel").disabled=false;
        el("meter").textContent=e.message;
      }
    }
  };
  async function api(path,file,post=false) {
    const cfg={headers:auth()};
    if(file || post) cfg.method="POST";
    if(file){cfg.body=new FormData();cfg.body.append("file",file)}
    const controlled=path.startsWith("analyze?")||path.startsWith("decode/")||path==="comparison";
    if(controlled){
      job=crypto.randomUUID().replaceAll("-","");
      path+=(path.includes("?")?"&":"?")+"job="+job;
      el("cancel").disabled=false;
      el("cancel").hidden=false;
    }
    try{
      const res=await fetch(base+path,cfg);
      if(!res.ok) throw new Error((await res.json().catch(()=>({}))).detail || "Local service unavailable");
      return await res.json();
    }finally{
      if(controlled){job=null;el("cancel").hidden=true}
    }
  }
  async function task(job) {
    if (working) return;
    working=true;
    const started=performance.now();
    el("banner").textContent="";
    el("meter").textContent="Working…";
    const poll=setInterval(async()=>{
      try {
        const x=await api("resources");
        if(working) el("meter").textContent=[x.stage,((performance.now()-started)/1000).toFixed(1)+" s",
          x.rss_mib && x.rss_mib+" MiB · "+x.children+" child processes"].filter(Boolean).join(" · ");
      } catch {}
    },200);
    el("evidence").inert=true;
    el("body").inert=true;
    try {await job()}
    catch(e){el("banner").textContent=e.message}
    finally {
      clearInterval(poll);working=false;el("body").inert=false;el("evidence").inert=false;
      el("meter").textContent=(el("banner").textContent?"Stopped after ":"Finished in ")+((performance.now()-started)/1000).toFixed(2)+" s";
    }
  }
  setupComparisonEvidence(el, api, task);
  function open(which) {
    if(working)return;
    intent=which;
    el("file").value="";
    el("file").click();
  }
  el("open").onclick=()=>open("primary");
  el("compare").onclick=()=>open("compare");
  el("import").onclick=()=>open("import");
  el("history").onclick=()=>task(async()=>{
    const items=await api("sessions");
    el("saved").hidden=false;
    el("saved").innerHTML='<option value="">'+(items.length?"Select a saved review":"No saved reviews")+'</option>'+
      items.map(x=>`<option value="${esc(x.id)}">${esc(x.name)} · ${esc(x.created.slice(0,19))} UTC</option>`).join("");
  });
  el("saved").onchange=()=>task(async()=>{
    if(!el("saved").value)return;
    a=await api("sessions/"+el("saved").value);b=null;reset(true);
  });
  el("file").onchange=()=>task(async()=>{
    const files=[...el("file").files], docs=files.filter(f=>/\.json$/i.test(f.name));
    const programs=files.filter(f=>!docs.includes(f));
    if(docs.length>2 || programs.length!==(intent==="import"?0:1)) throw Error("Select one executable and up to two JSON documents, or use Import evidence for JSON alone.");
    let r=a;
    if(programs.length){
      r=await api("analyze?save="+el("save").checked,programs[0]);
      if(intent==="compare" && r.view)throw Error("Comparison needs two fully loaded reviews. Use Open binary to browse this paged index.");
      if(intent==="compare"){b=r;mode="Compare";el("note").innerHTML="";render()}
      else {a=r;b=null;reset()}
    }
    for(const file of docs){
      const x=await api("document?sha="+r.sha256+(r.session?"&session="+r.session:""),file);
      r.documents=r.documents.filter(d=>d.schema!==x.document.schema).concat(x.document);
      r.session=x.session;
      render();
    }
  });
  function reset(fromSession=false){
    clearTimeout(pageTimer);
    pageVersion++;
    currentQuery="";
    reopened=fromSession;
    el("list").inert=false;
    el("list").removeAttribute("aria-busy");
    el("list").scrollTop=0;
    el("pages").hidden=!a.view;
    const search=el("search");
    search.value="";
    search.placeholder=a.view?"Find name or address":"Find function or code";
    search.setAttribute("aria-label",a.view?"Search all candidate names and addresses":"Search names, addresses and instructions");
    if(a.view)search.maxLength=128;else search.removeAttribute("maxlength");
    mode="Code";side=0;
    if(a.view)return select(a.functions.find(f=>decoded(f)&&!f.saved_detail));
    select(a.functions.find(f=>f.instructions.some(i=>i.kind==="call" && i.target) && f.instructions.some(i=>i.kind==="branch")) || a.functions[0]);
  }
  function choose(f,va){
    if(el("list").inert || !f)return;
    side=0;
    if(!a.view || (decoded(f) && (f.isolation || (!f.saved_detail && (!f.partial || reopened)))))return select(f,va);
    task(async()=>{
      if(reopened&&!f.saved_detail)throw Error("Open the original binary with saving enabled to decode more candidates.");
      const full=await api(`decode/${a.view}?va=${encodeURIComponent(f.start)}`,null,true);
      if(full.start!==f.start || full.id!==f.id || !decoded(full))throw Error("No matching instruction evidence returned.");
      Object.assign(f,full);
      select(f,va);
    });
  }
  function select(f,va){
    fn=f;ins=f?.instructions.find(i=>i.va===va)||f?.instructions[0];
    el("note").innerHTML="";render();
    if(va)el("content").querySelector('[aria-pressed=true]')?.scrollIntoView({block:"nearest"});
  }
  function list(){
    const q=el("search").value.toLowerCase();
    el("list").innerHTML=a.functions.map((f,n)=>{
      if(!a.view && q && ![f.name,f.start,f.id].some(x=>x.toLowerCase().includes(q)) &&
        !f.instructions.some(i=>(i.va+" "+i.op+" "+i.args).toLowerCase().includes(q)))return "";
      const label=b?state(f):f.saved_detail?"Saved detail":decoded(f)?f.size+" B"+(f.partial?" · partial":""):f.source;
      return `<button data-idx="${n}" aria-pressed="${fn===f}">${esc(f.name)}<span>${f.start} · ${esc(label)}</span></button>`;
    }).join("") || empty("No matching functions");
    if(a.view){
      const end=a.offset+a.functions.length;
      el("count").textContent=(currentQuery?"Matches":"Candidates")+" · "+a.matches.toLocaleString();
      el("range").textContent=a.matches?`${a.offset+1}–${end}`:"0";
      el("prev").disabled=!a.offset;
      el("next").disabled=end>=a.matches;
      return;
    }
    el("count").textContent="Functions · "+el("list").querySelectorAll("button").length+" / "+a.functions.length;
  }
  function requestPage(offset,delay=0){
    clearTimeout(pageTimer);
    const version=++pageVersion, q=el("search").value;
    el("prev").disabled=el("next").disabled=true;
    el("list").inert=true;
    el("list").setAttribute("aria-busy","true");
    el("count").textContent=delay?"Searching…":"Loading page…";
    el("banner").textContent="";
    pageTimer=setTimeout(async()=>{
      try{
        const page=await api(`page/${a.view}?${new URLSearchParams({offset,q})}`);
        if(version!==pageVersion)return;
        Object.assign(a,page);
        currentQuery=q;
        el("list").scrollTop=0;
        mode="Code";
        select(a.functions.find(f=>decoded(f)&&!f.saved_detail));
      }catch(e){
        if(version!==pageVersion)return;
        el("search").value=currentQuery;
        el("banner").textContent=e.message;
        list();
      }finally{
        if(version===pageVersion){
          el("list").inert=false;
          el("list").removeAttribute("aria-busy");
        }
      }
    },delay);
  }
  el("search").oninput=()=>a.view?requestPage(0,180):list();
  el("prev").onclick=()=>requestPage(Math.max(0,a.offset-a.page_size));
  el("next").onclick=()=>requestPage(a.offset+a.page_size);
  function pane(title,content){
    return `<section class="lab-column"><div class="lab-label">${title}</div>${content}</section>`;
  }
  const pair=(left,right)=>`<div class="lab-split">${left}${right}</div>`;
  function assembly(f,peer,other=false){
    const prior=new Map((peer?.instructions||[]).map(i=>[BigInt(i.va)-BigInt(peer.start),i.raw]));
    return '<div class="lab-scroll">'+f.instructions.map((i,n)=>{
      const changed=peer && prior.get(BigInt(i.va)-BigInt(f.start))!==i.raw;
      return `<button class="lab-instruction ${changed?(other?"lab-new":"lab-old"):""}" data-ins="${n}" data-side="${other?1:0}" aria-pressed="${i===ins}"><code>${i.va}</code><b>${esc(i.op)}</b><span>${esc(i.args)}</span></button>`;
    }).join("")+'</div>';
  }
  function pseudo(r,f){
    const value=code(r,f);
    if(!value)return empty("No matched pseudocode. Import a Ghidra JSON export for this binary.");
    const lines=value.split("\n");
    return "<pre>"+lines.map((l,n)=>`<span>${String(n+1).padStart(2)}  </span>${esc(l)}`).join("\n")+"</pre>";
  }
  function refs(){
    const calls=fn.instructions.filter(i=>i.kind==="call" && i.target);
    const incoming=a.functions.filter(decoded).flatMap(f=>f.instructions.filter(i=>i.target===fn.start).map(i=>({f,i})));
    return {calls,incoming};
  }
  function graph(){
    const {calls,incoming}=refs(), nodes=[],links=[];
    const left=incoming.slice(0,16),right=calls.slice(0,16);
    const h=86*Math.max(2,left.length,right.length);
    const node=(x,y,label,va,action,active=false)=>{
      const attr=action?`role="button" tabindex="0" ${action}`:"";
      nodes.push(`<g ${attr} class="${active?"selected":""}"><title>${esc(label)} · ${va}</title><rect x="${x}" y="${y-26}" width="176" height="52" rx="7"/><text x="${x+10}" y="${y-4}">${esc(label.slice(0,19))}</text><text x="${x+10}" y="${y+15}">${va}</text></g>`);
    };
    node(252,h/2,fn.name,fn.start,"",true);
    for(const [col,items] of [left,right].entries())items.forEach((v,n)=>{
      const y=h/2+(n-(items.length-1)/2)*80;
      const addr=col?v.target:v.f.start, target=byVA(a,addr);
      node(col?494:10,y,target?.name||"Unresolved",addr,target?`data-idx="${a.functions.indexOf(target)}"`:"");
      const x=col?428:186, y1=col?h/2:y, y2=col?y:h/2;
      links.push(`<path d="M${x} ${y1} C${x+35} ${y1},${x+31} ${y2},${x+66} ${y2} m-6 -4 l6 4 -6 4"/>`);
    });
    return pane("Incoming references → selected function → direct calls · up to 16 per side"+
      (a.view?" · Incoming edges from decoded rows on this page only. Search other targets by address.":""),
      `<div class="lab-scroll"><svg class="lab-graph" viewBox="0 0 680 ${h}" aria-label="Call graph">${links.join("")+nodes.join("")}</svg></div>`);
  }
  function flow(){
    const rows=fn.instructions;
    const starts=new Set([fn.start]);
    rows.forEach((i,n)=>{
      if(i.kind==="branch")starts.add(i.target);
      if((i.kind==="branch"||!i.falls)&&rows[n+1])starts.add(rows[n+1].va);
    });
    const groups=[];
    rows.forEach((i,n)=>{
      if(starts.has(i.va))groups.push({i,n,rows:[]});
      groups.at(-1).rows.push(i);
    });
    const link=(va,kind)=>{
      const n=rows.findIndex(i=>i.va===va);
      return n>=0?`<button data-ins="${n}">${kind} → ${va}</button>`:esc(va||"Unresolved");
    };
    return pane("Control flow · basic blocks and outgoing edges",'<div class="lab-scroll">'+groups.map(g=>{
      const last=g.rows.at(-1), next="0x"+(BigInt(last.va)+BigInt(last.raw.length/2)).toString(16);
      return `<div class="lab-block"><button data-ins="${g.n}">${g.i.va}</button> · ${g.rows.length} instructions · ${esc(last.op)}<div class="lab-links">${last.kind==="branch"?link(last.target,"Branch"):""}${last.falls?link(next,"Next"):last.kind==="return"?"Exit":""}</div></div>`;
    }).join("")+"</div>");
  }
  function evidence(){
    const {incoming}=refs();
    const query=`<div class="lab-links">${incoming.slice(0,32).map(({f,i})=>`<button data-idx="${a.functions.indexOf(f)}" data-va="${i.va}">From ${esc(f.name)} · ${i.va}</button>`).join("")}</div>`;
    const r=side?b:a;
    const isolation=(!side && fn.isolation)||r.isolation;
    const target=byVA(r,ins.target), local=fn.instructions.findIndex(i=>i.va===ins.target);
    const jump=side?"":target?`<button data-idx="${a.functions.indexOf(target)}">Go to ${esc(target.name)} →</button>`:
      local>=0?`<button data-ins="${local}">Follow branch → ${ins.target}</button>`:"";
    const h=r.documents.find(d=>d.schema==="haxy.citation");
    const id=r.documents.find(d=>d.schema==="exsoftware.ghidra");
    el("reference").innerHTML=`<div class="lab-row"><strong>Instruction evidence · ${side?"After":b?"Before":"Selected"}</strong><code>${ins.va} &nbsp; / &nbsp; file +0x${ins.offset.toString(16)} &nbsp; / &nbsp; ${ins.raw.match(/../g).join(" ")}</code>${jump}</div>
    <p>${esc(ins.op+" "+ins.args)} · ${ins.kind} · ${incoming.length} incoming references to ${esc(fn.name)} ${a.view?"from decoded rows on this page":"in primary build"}</p>${query}
    <details><summary>Provenance and evidence IDs</summary><p>Instruction &nbsp; ${ins.id}<br>Function &nbsp; ${(side?match(fn):fn).id}<br>Binary &nbsp; ${r.sha256}<br>Run &nbsp; ${r.id}<br>Capstone package ${esc(r.config.package)} · binding ${esc(r.binding)} · ${esc(isolation.mechanism)} · network verification ${esc(isolation.capabilities.network_restriction)}<br>${id?`Ghidra ${esc(id.engine)} · matched by digest and entry address · external isolation unknown · ${id.document_sha256}`:"No Ghidra export"}</p></details>
    ${h?`<details open><summary>Haxy · ${esc(h.repository)} · ${h.archived?"archived":"imported"} · build association unverified</summary><p>${esc(h.source.path)} · lines ${h.source.lines.join("–")} · parent ${h.source.parent_index} · ${h.source.snapshot_commit}</p><pre>${esc(h.excerpt)}</pre></details>`:""}
    ${a.session&&!a.view?`<details><summary>Local explanation</summary><p>Send up to 24 instructions per side to local Ollama with qwen3.5:4b. Function explanations sample entry, exit and control flow; change explanations retain the initial rows. Samples may omit critical logic. Only saved reviews are eligible. No automatic downloads.</p><div class="lab-links"><label><input type="checkbox" id="lab-gpu"> Partial GPU</label><button id="lab-ask">${b?.session&&match(fn)?"Explain change":"Explain function"}</button></div></details>`:""}`;
  }
  function reportLine(r,n){
    const amount=r.view?r.total.toLocaleString()+" candidates":r.functions.length+" functions";
    const gaps=r.gaps.map(esc).join(" · ");
    const coverage=r.view?`<span class="lab-coverage"><strong>Partial coverage</strong> · Boundaries are uncertain. Comparison is unavailable for paged reviews.
      ${reopened?"Open the original binary with saving enabled to decode more candidates.":"Select a candidate to decode it."}
      ${gaps?"<br>"+gaps:""}</span>`:gaps;
    return `<div class="lab-info"><strong>${n}${badge(r)}</strong><b>${r.format} · ${r.arch}</b><span>${amount}</span><span>Capstone ${esc(r.config.package)}${r.documents.filter(x=>x.engine).map(x=>" + Ghidra "+esc(x.engine)).join("")}</span><span>${r.session?r.cached?"Saved · reused":"Saved":"In memory"}</span><span class="lab-warning">Network verification ${esc(r.isolation.capabilities.network_restriction)}</span>${coverage}</div>`;
  }
  function render(){
    el("start").hidden=true;el("body").hidden=false;
    el("compare").disabled=!!a.view;
    el("import").disabled=false;
    el("summary").innerHTML=reportLine(a,b?"Before · ":"")+(b?reportLine(b,"After · ")+
      `<div class="lab-row"><p>${a.functions.filter(f=>state(f)==="Changed").length} changed · ${a.functions.filter(f=>!match(f)).length} unmatched before · ${b.functions.length-a.functions.filter(match).length} unmatched after</p><div class="lab-row"><button id="lab-swap">Swap sides</button><button id="lab-close">Close comparison</button></div></div>`:"");
    list();
    if(!fn){
      const prompt=reopened?"Select a saved detail or open the matching binary to inspect new candidates.":"Select a candidate to see its assembly and instruction evidence.";
      el("focus").innerHTML=empty(a.view && a.total?(a.matches?prompt:"Try another name or address."):"No function candidates. Inspect the original with Inspect File for format details.");
      for(const id of ["views","content","reference"])el(id).innerHTML="";return}
    const g=match(fn);
    if(!g || mode!=="Compare" || !g.instructions.includes(ins)){
      side=0;if(!fn.instructions.includes(ins))ins=fn.instructions[0];
    }
    el("focus").innerHTML=`<div class="lab-row"><h2>${esc(fn.name)}</h2><code>${fn.start}</code></div><p>${fn.source} · ${fn.instructions.length} instructions · ${fn.size} decoded bytes${fn.declared?" · "+fn.declared+" declared":""}${fn.partial?" · partial coverage":""}${b?" · "+state(fn):""}</p>`;
    if(fn.saved_detail)el("focus").insertAdjacentHTML("beforeend",'<p>Saved detail · '+(fn.reused?"reused from the original analysis":"recorded locally")+'</p>');
    if(fn.gaps?.length)el("focus").insertAdjacentHTML("beforeend",`<p>${fn.gaps.map(esc).join(" · ")}</p>`);
    el("views").innerHTML=["Code","Hex","Calls","Control flow","Symbols",...(b?["Compare"]:[])].map(v=>`<button data-view="${v}" aria-pressed="${v===mode}">${v}</button>`).join("");
    let out;
    if(mode==="Code")out=pair(pane("Assembly · Capstone",assembly(fn)),pane("Pseudocode · inferred",pseudo(a,fn)));
    if(mode==="Calls")out=graph();
    if(mode==="Control flow")out=flow();
    if(mode==="Symbols")out=pair(...["imports","exports"].map(k=>pane(k+" · "+a[k].length,
      a[k].length?"<pre>"+a[k].map(esc).join("\n")+"</pre>":empty("None recorded"))));
    if(mode==="Hex")out=pane("File offsets · instruction bytes · ASCII",'<div class="lab-scroll">'+fn.instructions.map((i,n)=>
      `<button class="lab-instruction" data-ins="${n}" aria-pressed="${i===ins}"><code>${i.offset.toString(16).padStart(8,"0")}</code><b>${i.raw.match(/../g).map(x=>{const c=parseInt(x,16);return c>=32&&c<127?esc(String.fromCharCode(c)):"."}).join("")}</b><span>${i.raw.match(/../g).join(" ")}</span></button>`).join("")+"</div>");
    if(mode==="Compare")out=g?pair(pane("Before · "+badge(a),assembly(fn,g)+pseudo(a,fn)),
        pane("After · "+badge(b),assembly(g,fn,true)+pseudo(b,g)))+
        empty("Unique symbol match · markers show different bytes at the same relative offset. A byte difference alone does not establish a behavior change."):
        empty("No unique named counterpart with the same architecture. Swap sides to inspect unmatched candidates.");
    el("content").innerHTML=out;
    evidence();
  }
  el("body").addEventListener("keydown",e=>{
    if(e.target.matches('g[role=button]') && ["Enter"," "].includes(e.key)){e.preventDefault();e.target.dispatchEvent(new MouseEvent("click",{bubbles:true}))}
  });
  document.getElementById("lab").onclick=e=>{
    const x=e.target.closest("button,g[role=button]");if(!x||working)return;
    const d=x.dataset;
    if(d.idx!=null)choose(a.functions[Number(d.idx)],d.va);
    if(d.view){mode=d.view;render()}
    if(d.ins!=null){
      side=Number(d.side||0);ins=(side?match(fn):fn).instructions[Number(d.ins)];
      if(mode==="Control flow"){mode="Code";render();el("content").querySelector('[aria-pressed=true]')?.scrollIntoView({block:"nearest"})}
      else{
        el("content").querySelectorAll("[data-ins]").forEach(btn=>btn.setAttribute("aria-pressed",String(btn.dataset.ins===d.ins && Number(btn.dataset.side||0)===side)));
        if(!el("content").contains(x))el("content").querySelector('[aria-pressed=true]')?.scrollIntoView({block:"nearest"});
        evidence();
      }
    }
    if(x.id==="lab-close"){b=null;mode="Code";el("note").innerHTML="";render()}
    if(x.id==="lab-swap"){const next=fn&&match(fn);[a,b]=[b,a];el("search").value="";select(next||a.functions[0])}
    if(x.id==="lab-ask")task(async()=>{
      const other=b?.session && match(fn)?b.session:"";
      const result=await api(`explain?session=${a.session}&symbol=${fn.id}&other=${other}&gpu=${el("gpu").checked}`,null,true);
      const coverage=(result.coverage||[]).map(c=>`${c.side===0?"Selected/Before":"After"}: ${c.provided}/${c.decoded} decoded instructions${c.partial?" (partial decoding)":""}`).join(" · ");
      el("note").innerHTML=`<strong>Local interpretation · ${esc(result.model)}</strong><p>Evidence context: ${esc(coverage)}</p><p>${esc(result.inference)}</p>
        <p>Uncertainty · ${esc(result.uncertainty)}</p><p>Observed instructions · citations checked, interpretation unverified</p><div class="lab-links">`+
        result.sources.map(s=>{
          const f=s.side?match(fn):fn, n=f.instructions.findIndex(i=>i.id===s.id);
          return `<button data-cite="${n}" data-side="${s.side}">${s.side?"After":b?"Before":"Source"} · ${f.instructions[n].va}</button>`;
        }).join("")+"</div>";
    });
    if(d.cite!=null){
      mode=b?"Compare":"Code";side=Number(d.side);ins=(side?match(fn):fn).instructions[Number(d.cite)];
      render();el("content").querySelector('[aria-pressed=true]')?.scrollIntoView({block:"nearest"});
    }
  };
})();
