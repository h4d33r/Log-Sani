"use strict";
(() => {
  const get = id => document.getElementById(id);
  let formatted = "";
  let headingRanges = [], styles = [], selectedRange = null;
  const headingColors = {blue: "#8acbfa", green: "#9be7b5", amber: "#ffd166", plain: ""};
  function pieces() {
    const cuts = new Set([0, formatted.length]);
    for (const range of [...headingRanges, ...styles]) { cuts.add(range.start); cuts.add(range.end); }
    const sorted = [...cuts].sort((a, b) => a - b);
    let heading = 0;
    return sorted.slice(0, -1).map((start, i) => {
      const end = sorted[i + 1];
      while (heading < headingRanges.length && headingRanges[heading].end <= start) heading++;
      return {text: formatted.slice(start, end),
        heading: heading < headingRanges.length && headingRanges[heading].start <= start && headingRanges[heading].end >= end,
        bold: styles.some(r => r.type === "bold" && r.start <= start && r.end >= end),
        highlight: styles.some(r => r.type === "highlight" && r.start <= start && r.end >= end)};
    });
  }
  function render() {
    const fragment = document.createDocumentFragment();
    for (const part of pieces()) {
      const span = document.createElement("span");
      span.textContent = part.text;
      if (part.heading) span.classList.add("formatted-heading", "heading-" + get("formatterHeadingColor").value);
      if (part.bold) span.classList.add("formatted-bold");
      if (part.highlight) span.classList.add("formatted-highlight");
      fragment.appendChild(span);
    }
    get("formatterOutput").replaceChildren(fragment);
  }
  function captureSelection() {
    const selection = window.getSelection();
    const output = get("formatterOutput");
    if (!selection || !selection.rangeCount || selection.isCollapsed) return;
    const range = selection.getRangeAt(0);
    if (!output.contains(range.startContainer) || !output.contains(range.endContainer)) return;
    const before = range.cloneRange();
    before.selectNodeContents(output);
    before.setEnd(range.startContainer, range.startOffset);
    const start = before.toString().length;
    selectedRange = {start, end: start + range.toString().length};
  }
  function applyStyle(type) {
    captureSelection();
    if (!formatted || !selectedRange) { status("Select some text in the formatted result first."); return; }
    const { start, end } = selectedRange;
    if (type === "clear") {
      styles = styles.flatMap(range => {
        if (range.end <= start || range.start >= end) return [range];
        const remaining = [];
        if (range.start < start) remaining.push({...range, end: start});
        if (range.end > end) remaining.push({...range, start: end});
        return remaining;
      });
    } else styles.push({start, end, type});
    render();
    status("Appearance updated. Copy with styling keeps bold, highlights and heading colors in apps that support rich text.");
  }
  for (const [id, type] of [["boldFormattedBtn", "bold"], ["highlightFormattedBtn", "highlight"], ["clearFormattedStyleBtn", "clear"]]) {
    get(id).addEventListener("mousedown", event => { captureSelection(); event.preventDefault(); });
    get(id).addEventListener("click", () => applyStyle(type));
  }
  get("formatterOutput").addEventListener("mouseup", captureSelection);
  get("formatterOutput").addEventListener("keyup", captureSelection);
  get("formatterHeadingColor").addEventListener("change", render);
  get("resetFormattedStylesBtn").addEventListener("click", () => {
    styles = []; selectedRange = null;
    get("formatterHeadingColor").value = "blue";
    render();
    status("Appearance reset. Text is unchanged.");
  });
  const views = ["sanitizer","formatter","notes"];
  function show(view) {
    for (const name of views) {
      get(name+"View").classList.toggle("hidden",name !== view);
      get(name+"Tab").setAttribute("aria-pressed",String(name === view));
    }
  }
  for (const name of views) get(name+"Tab").addEventListener("click",()=>show(name));
  const refreshHeading = () => {
    const input = get("formatterInput");
    const selected = input.value.slice(input.selectionStart,input.selectionEnd).trim();
    get("addHeading").classList.toggle("hidden", !["auto","fields"].includes(get("formatterMode").value) ||
      !selected || selected.length > 150 || selected.includes("\n"));
  };
  get("formatterInput").addEventListener("select",refreshHeading);
  get("formatterInput").addEventListener("selectionchange",refreshHeading);
  get("formatterInput").addEventListener("input",refreshHeading);
  get("richTools").addEventListener("change",()=>{
    const enabled = get("richTools").checked;
    for (const id of ["styleBar","copyStyledFormattedBtn"]) get(id).classList.toggle("hidden",!enabled);
    if (!enabled) { styles = []; selectedRange = null; render(); }
  });
  function showExtras(values) {
    get("extras").open = false;
    get("extras").classList.toggle("hidden",!values.length);
    get("extrasTitle").textContent = "Additional summary values ("+values.length+") · excluded from result";
    get("extraValues").textContent = values.join("\n");
  }
  const status = text => { get("formatterStatus").textContent = text; };
  const explanations = {
    list: "Split a plain list literally. Each item gets its own line. Quoted separators also split.",
    auto: "Paste an IP list, a timeline, device report, field list or tab-separated table. Automatic chooses the layout.",
    device: "Device details keeps empty fields, multiline values and timestamps together. Check unassigned lines before sharing.",
    table: "Paste a tab-separated table with the column names on the first line.",
    fields: "Field / value details — joins headings to their values, keeping multiline descriptions, commands and JSON together. Use for expanded alert/event details. Known headings and likely CamelCase/snake_case headings are recognized; uncertain text is kept.",
    rows: "Table rows — for copied results containing values but no column titles, such as Entra sign-in lists. Each full timestamp starts a record. Enter headings in copied column order, or leave them empty for Value 1, Value 2, etc. Check the Entra preset against your view.",
    timeline: "Timeline — groups events under their date and time. Explicit [PID] + executable lines become Process entries; commands and detail fields stay underneath. Use for Defender process/activity timelines, not ordinary field/value lists.",
    alternating: "Alternating field / value lines — line 1 is a heading, line 2 its value, line 3 the next heading, and so on. Example: AppId ↵ 123 becomes AppId: 123. Use when EVERY value is exactly one line; a multiline description or missing empty-value line will shift all later pairs."
  };
  function explainMode() { get("formatterModeHelp").textContent = explanations[get("formatterMode").value]; }
  explainMode();
  function invalidate() {
    showExtras([]);
    formatted = "";
    get("formatReport").textContent = "";
    headingRanges = []; styles = []; selectedRange = null;
    get("formatterOutput").textContent = "";
    status("Input or options changed. Select Format text.");
  }
  get("formatterInput").addEventListener("input", invalidate);
  get("formatterColumns").addEventListener("input", invalidate);
  get("formatterIcons").addEventListener("change", invalidate);
  for (const id of ["extraHeadings","literalDelimiter","collapseSummary"]) get(id).addEventListener("input", invalidate);
  get("delimiter").addEventListener("change", () => {
    get("literalDelimiter").classList.toggle("hidden",get("delimiter").value !== "custom");
    invalidate();
  });
  get("addHeading").addEventListener("click", () => {
    const input = get("formatterInput");
    const label = input.value.slice(input.selectionStart,input.selectionEnd).trim();
    if (!label || label.length > 150 || label.includes("\n")) {
      status("Highlight a single field name in Original log first.");
      return;
    }
    const box = get("extraHeadings");
    const names = box.value.split("\n").map(v=>v.trim()).filter(Boolean);
    if (!names.some(v=>v.toLowerCase()===label.toLowerCase())) names.push(label);
    if (names.join("\n").length > 16000) return status("Heading list is full.");
    box.value = names.join("\n");
    get("fieldOptions").open = true;
    get("formatterMode").value = "fields";
    get("formatterMode").dispatchEvent(new Event("change"));
    get("formatBtn").click();
  });
  get("formatterMode").addEventListener("change", () => {
    explainMode();
    const mode = get("formatterMode").value;
    get("listOptions").classList.toggle("hidden",mode !== "list");
    get("fieldOptions").classList.toggle("hidden",!["auto","fields"].includes(mode));
    refreshHeading();
    get("formatterColumnsPanel").classList.toggle("hidden", get("formatterMode").value !== "rows");
    invalidate();
  });
  get("entraColumnsBtn").addEventListener("click", () => {
    get("formatterColumns").value = "Time\nRecord ID\nUser\nApplication\nStatus\nError code\nIP address\nLocation\nConditional access\nAgentic status\nAuthentication requirement";
    invalidate();
  });
  get("formatBtn").addEventListener("click", () => {
    if (!get("formatterInput").value.trim()) { status("Paste text first."); return; }
    const result = LogFormatter.format(get("formatterInput").value, {
      mode: get("formatterMode").value,
      columns: get("formatterColumns").value,
      headings: get("extraHeadings").value,
      collapse: get("collapseSummary").checked,
      separator: get("delimiter").value === "custom" ? get("literalDelimiter").value :
        get("delimiter").value === "tab" ? "\t" : get("delimiter").value,
      removeIcons: get("formatterIcons").checked
    });
    showExtras(result.extras || []);
    formatted = result.text;
    headingRanges = result.headingRanges || [];
    styles = []; selectedRange = null;
    render();
    const layout = {list:"One per line",device:"Device details",table:"Table with headings",timeline:"Timeline",fields:"Field / value",rows:"Table rows",alternating:"Alternating lines"};
    get("formatReport").textContent = [layout[result.mode], ...result.warnings].join(" · ");
    status("Formatted locally. Check the result before copying or sending to the sanitizer.");
  });
  get("copyFormattedBtn").addEventListener("click", async () => {
    if (!formatted) { status("Format text first."); return; }
    try { await navigator.clipboard.writeText(formatted); status("Formatted text copied."); }
    catch (_) {
      const helper = document.createElement("textarea");
      helper.value = formatted;
      helper.className = "clipboard-helper";
      document.body.appendChild(helper);
      helper.select();
      const success = document.execCommand("copy");
      helper.remove();
      status(success ? "Formatted text copied." : "Copy was blocked. Select the result and copy it manually.");
    }
  });
  get("copyStyledFormattedBtn").addEventListener("click", async () => {
    if (!formatted) { status("Format text first."); return; }
    const escape = text => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    const color = headingColors[get("formatterHeadingColor").value];
    const html = '<pre style="white-space:pre-wrap;background:#050a0e;color:#c5e4e1;padding:14px;font-family:Consolas,monospace">' + pieces().map(part => {
      const rules = [];
      if (part.bold || part.heading && color) rules.push("font-weight:700");
      if (part.heading && color) rules.push("color:" + color);
      if (part.highlight) rules.push("background-color:#ffe28a", "color:#1c1605");
      return '<span style="' + rules.join(";") + '">' + escape(part.text) + '</span>';
    }).join("") + '</pre>';
    try {
      await navigator.clipboard.write([new ClipboardItem({
        "text/plain": new Blob([formatted], {type: "text/plain"}),
        "text/html": new Blob([html], {type: "text/html"})
      })]);
      status("Copied with styling. Paste into an app that supports rich text; plain-text apps receive the same text without styling.");
    } catch (_) {
      status("Rich-text copy is unavailable in this browser or local-page context. Select and copy the styled result manually, or use Copy plain text.");
    }
  });
  get("sendFormattedBtn").addEventListener("click", () => {
    if (!formatted) { status("Format text first."); return; }
    if (get("input").value && get("input").value !== formatted && !window.confirm("Replace the current sanitizer input with the formatted text?")) return;
    get("input").value = formatted;
    get("input").dispatchEvent(new Event("input", { bubbles: true }));
    show("sanitizer");
    get("status").textContent = "Formatted text added. Select Sanitize to mask it.";
    get("input").focus();
  });
  get("clearFormatterBtn").addEventListener("click", () => {
    get("formatterInput").value = "";
    get("formatterColumns").value = "";
    invalidate();
    status("Formatter cleared.");
  });
})();
