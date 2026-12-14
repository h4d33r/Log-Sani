"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const fields = ["caseTitle","caseStatus","caseSeverity","caseOwner","assessment","nextAction"];
  const defaults = Object.fromEntries(fields.map(id=>[id,$(id).value]));
  const types = [...$("entryType").options].map(option=>option.value);
  const state = () => Object.fromEntries(fields.map(id=>[id,$(id).value]));
  const draft = () => ({text:$("entryText").value,type:$("entryType").value,pin:$("entryPin").checked});
  const urgent = e => (e.type === "Task" || e.type === "Question") && !e.done;
  let entries = [], editing = null, dirty = false;
  const hasNotes = () => entries.length || draft().text || fields.some(id=>$(id).value !== defaults[id]);
  function changed() {
    dirty = !!hasNotes();
    $("saveState").textContent = dirty ? "Unsaved · in memory only" : "In memory only";
  }
  for (const id of [...fields,"entryText","entryPin","entryType"]) $(id).addEventListener("input",changed);
  window.addEventListener("beforeunload",event=>{
    if (dirty) { event.preventDefault(); event.returnValue = true; }
  });
  function fillDraft(item = {text:"",type:"Finding",pin:false}) {
    $("entryText").value = item.text;
    $("entryType").value = item.type;
    $("entryPin").checked = item.pin;
    $("entryTitle").textContent = editing ? "Edit entry" : "Add an entry";
    $("addEntry").textContent = editing ? "Update entry" : "Add entry";
    $("cancelEntry").classList.toggle("hidden",!editing);
  }
  function resetFilter() { $("findEntry").value = ""; $("entryFilter").selectedIndex = 0; }
  function replaceCase(data = {fields:defaults,entries:[]}) {
    for (const id of fields) $(id).value = data.fields[id];
    entries = data.entries;
    editing = null;
    fillDraft();
    resetFilter();
    render();
    $("previewHandoff").textContent = "";
    $("includeHistory").checked = false;
    dirty = false;
    $("saveState").textContent = hasNotes() ? "Opened from file" : "In memory only";
  }
  document.addEventListener("reset-investigation",()=>replaceCase());
  $("resetNotes").onclick = () => {
    if (confirm("Remove all notes and the draft from this tab? Saved files remain on disk.")) replaceCase();
  };
  function add(text,type,pin) {
    entries.unshift({text,type,pin,done:false,time:new Date().toISOString()});
    resetFilter();
    changed();
    render();
  }
  document.addEventListener("capture-result",event=>{
    if (!event.detail.trim()) return;
    add(event.detail,"Evidence",false);
    $("notesTab").click();
    $("saveState").textContent = "Evidence added · unsaved";
  });
  $("addEntry").onclick = () => {
    const value = draft();
    if (!value.text.trim()) { $("entryText").focus(); return; }
    if (editing) {
      if (value.type !== editing.type) editing.done = false;
      Object.assign(editing,value);
      editing = null;
      resetFilter();
      changed();
      render();
    } else add(value.text,value.type,value.pin);
    fillDraft();
    $("entryText").focus();
  };
  $("entryText").onkeydown = event=>{
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      $("addEntry").click();
    }
  };
  $("cancelEntry").onclick = () => { editing = null; fillDraft(); changed(); };
  const time = item => item.time.slice(0,19).replace("T"," ") + " UTC";
  function element(tag,text) {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  }
  function render() {
    const query = $("findEntry").value.trim().toLowerCase();
    const filter = [()=>true, e=>e.pin, urgent, e=>e.type==="Indicator", e=>e.type==="Evidence"][$("entryFilter").selectedIndex];
    const visible = entries.filter(e=>filter(e) && (e.type+" "+time(e)+" "+e.text).toLowerCase().includes(query)).sort((a,b)=>Number(b.pin)-Number(a.pin));
    $("tally").textContent = visible.length+"/"+entries.length+" · "+entries.filter(urgent).length+" open";
    const list = $("entries");
    list.replaceChildren();
    if (!visible.length) list.append(element("p",entries.length ? "No matching entries." : "Use Add to notes in Sanitizer to capture evidence here."));
    for (const item of visible) {
      const row = document.createElement("article");
      row.className = "caseCard"+(item.pin?" pinned":"");
      const bar = document.createElement("div");
      bar.className = "caseBar";
      bar.append(element("strong",item.type),element("small",time(item)));
      function action(label,fn) {
        const button = element("button",label);
        button.onclick = fn;
        bar.append(button);
      }
      if (["Task","Question"].includes(item.type)) action(item.done?"Reopen":"Mark done",()=>{
        item.done = !item.done;
        changed(); render();
      });
      action(item.pin?"Unpin":"Pin",()=>{
        item.pin = !item.pin;
        if (editing === item) $("entryPin").checked = item.pin;
        changed(); render();
      });
      action("Edit",()=>{
        if (draft().text && !confirm("Replace the current draft with this entry?")) return;
        editing = item;
        fillDraft(item);
        $("entryText").focus();
      });
      action("Delete",()=>{
        if (!confirm("Delete this entry?")) return;
        if (editing === item) { editing = null; fillDraft(); }
        entries = entries.filter(e=>e!==item);
        changed(); render();
      });
      if (item.done) bar.firstChild.textContent += " · Done";
      row.append(bar,element("pre",item.text));
      list.append(row);
    }
  }
  $("findEntry").oninput = $("entryFilter").onchange = render;
  function preview() {
    const data = state();
    const lines = [data.caseTitle || "Investigation handoff",data.caseSeverity+" · "+data.caseStatus,
      "Owner: "+(data.caseOwner || "Unassigned"),"","ASSESSMENT",data.assessment || "Not recorded",
      "","NEXT ACTION",data.nextAction || "Not recorded"];
    function group(name,items) {
      if (!items.length) return;
      lines.push("",name);
      for (const e of items) lines.push("- "+time(e)+" · "+e.type+(e.done?" (done)":"")+" — "+e.text.replace(/\n/g,"\n  "));
    }
    group("OPEN TASKS AND QUESTIONS",entries.filter(urgent));
    group("PINNED FINDINGS AND EVIDENCE",entries.filter(e=>e.pin && !urgent(e)));
    const remaining = entries.filter(e=>!e.pin && !urgent(e));
    if ($("includeHistory").checked) group("OTHER ACTIVITY",remaining);
    $("handoffStatus").textContent = $("includeHistory").checked ? "All entries included" : remaining.length+" other entries excluded";
    if (entries.filter(e=>e.type === "Evidence" && (e.pin || $("includeHistory").checked)).length > 1) {
      lines.push("", "Check masked references against their source. Identical tokens in separate excerpts may represent different values.");
    }
    $("previewHandoff").textContent = lines.join("\n");
  }
  function ready() {
    if (!draft().text.trim() && !editing) return true;
    $("saveState").textContent = "Add or update the draft first. Clear it to discard.";
    $("entryText").focus();
    return false;
  }
  $("handoff").onclick = () => {
    if (!ready()) return;
    $("includeHistory").checked = false;
    preview();
    $("handoffBox").showModal();
  };
  $("includeHistory").onchange = preview;
  $("closeHandoff").onclick = ()=>$("handoffBox").close();
  $("handoffBox").onclose = ()=>{ $("previewHandoff").textContent = ""; };
  $("copyHandoff").onclick = async () => {
    if (!confirm("Copy this handoff exactly as shown? It may contain sensitive information.")) return;
    try {
      await navigator.clipboard.writeText($("previewHandoff").textContent);
      $("handoffStatus").textContent = "Copied as shown";
    } catch { $("handoffStatus").textContent = "Clipboard blocked. Select and copy the preview manually."; }
  };
  $("sanitizeHandoff").onclick = () => {
    if ($("input").value && !confirm("Replace the sanitizer input? Your notes will stay in this tab.")) return;
    $("input").value = $("previewHandoff").textContent;
    $("input").dispatchEvent(new Event("input",{bubbles:true}));
    $("handoffBox").close();
    $("sanitizerTab").click();
    $("sanitizeBtn").click();
  };

  // User-initiated file transfer only. Neither the passphrase nor the key is stored.
  const encoder = new TextEncoder();
  const magic = "log-sani-notes-v1";
  const limit = 8*1024*1024;
  let pending = null, busy = false;
  function base64(bytes) {
    let binary = "";
    for (let i=0;i<bytes.length;i+=16384) binary += String.fromCharCode(...bytes.subarray(i,i+16384));
    return btoa(binary);
  }
  const bytes = text=>Uint8Array.from(atob(text),ch=>ch.charCodeAt(0));
  async function keyFor(password,salt) {
    const seed = await crypto.subtle.importKey("raw",encoder.encode(password),"PBKDF2",false,["deriveKey"]);
    return crypto.subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",iterations:600000,salt},seed,
      {name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
  }
  function valid(data) {
    return data && data.fields && fields.every(id=>typeof data.fields[id]==="string" &&
      ($(id).tagName !== "SELECT" || [...$(id).options].some(o=>o.value===data.fields[id]))) &&
      Array.isArray(data.entries) && data.entries.every(e=>e && types.includes(e.type) &&
      typeof e.text==="string" && typeof e.time==="string" && typeof e.pin==="boolean" && typeof e.done==="boolean");
  }
  function lock(file) {
    if (!crypto.subtle) { $("saveState").textContent = "This browser does not support local encryption."; return; }
    pending = file;
    $("lockForm").reset();
    $("lockError").textContent = "";
    $("lockTitle").textContent = file ? "Open encrypted notes" : "Save encrypted notes";
    $("submitLock").textContent = file ? "Open" : "Save";
    $("repeatLabel").classList.toggle("hidden",!!file);
    $("lockHint").textContent = file ? "Opening replaces this tab’s notes. Start in a fresh tab for a different investigation." :
      "Use at least 12 characters. A lost passphrase cannot be recovered. The file contains notes only, without sanitizer keys or source logs.";
    $("lockBox").showModal();
    $("pass").focus();
  }
  $("saveCase").onclick = ()=>{ if (ready()) lock(null); };
  $("openCase").onclick = ()=>$("caseFile").click();
  $("caseFile").onchange = () => {
    const file = $("caseFile").files[0];
    $("caseFile").value = "";
    if (!file || (hasNotes() && !confirm("Replace these notes, including any unsaved changes, after opening the file?"))) return;
    lock(file);
  };
  $("lockBox").oncancel = event=>{ if (busy) event.preventDefault(); };
  $("cancelLock").onclick = ()=>$("lockBox").close();
  $("lockBox").onclose = ()=>{ pending = null; $("lockForm").reset(); };
  $("lockForm").onsubmit = async event=>{
    event.preventDefault();
    if (busy) return;
    const pass = $("pass").value;
    if (!pending && (pass.length<12 || pass !== $("repeatPass").value)) {
      $("lockError").textContent = "Use matching passphrases of at least 12 characters.";
      return;
    }
    busy = $("cancelLock").disabled = $("submitLock").disabled = true;
    try {
      if (pending) {
        if (pending.size>limit*1.5) throw Error();
        const file = JSON.parse(await pending.text());
        if (file.format!==magic) throw Error();
        const salt = bytes(file.salt), iv = bytes(file.iv);
        if (salt.length!==16 || iv.length!==12) throw Error();
        const raw = await crypto.subtle.decrypt({name:"AES-GCM",iv},await keyFor(pass,salt),bytes(file.data));
        const data = JSON.parse(new TextDecoder().decode(raw));
        if (!valid(data)) throw Error();
        replaceCase(data);
      } else {
        const raw = encoder.encode(JSON.stringify({fields:state(),entries}));
        if (raw.length>limit) { $("lockError").textContent = "Notes exceed 8 MiB. Shorten large evidence entries."; return; }
        const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
        const encrypted = await crypto.subtle.encrypt({name:"AES-GCM",iv},await keyFor(pass,salt),raw);
        const file = {format:magic,salt:base64(salt),iv:base64(iv),data:base64(new Uint8Array(encrypted))};
        const link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([JSON.stringify(file)],{type:"application/json"}));
        link.download = "investigation-notes.json";
        link.click();
        setTimeout(()=>URL.revokeObjectURL(link.href),30000);
        $("saveState").textContent = "Encrypted download requested · verify before closing";
      }
      $("lockBox").close();
    } catch { $("lockError").textContent = pending ? "Check the passphrase and notes file. Current notes are unchanged." : "Could not encrypt these notes."; }
    finally { busy = $("cancelLock").disabled = $("submitLock").disabled = false; }
  };
  for (const field of $("notesView").querySelectorAll("textarea, input:not([type=password])")) {
    field.autocomplete = "off";
    field.spellcheck = false;
  }
  render();
})();
