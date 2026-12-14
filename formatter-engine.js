"use strict";

/* Formatting only: never executes commands, resolves addresses, or masks values. */
const LogFormatter = (() => {
  const labels = new Set((
    "TimeGenerated|_ResourceId|Activity|Channel|Correlation|description|DeviceName|DeviceId|parent_process|FirstSeen [UTC]|LastSeen [UTC]|ExecCount|source_cmd_line|ParentCommandLine|source_user_list|SuspParentAny|SuspContentAny|HighConfidence|source_host|device_id|source_user|ruleset|mitre_tactic|mitre_technique|use_case|signature|severity|priority|Sid|Log on id|Aad user object id|Aad user UPN|Name|Job Title|Department|Email|Command line|Process id|Execution details|Image file path|Image file SHA1|Image file creation time|Image file last modification time|IsRemote|Remote session initiator device name|Mitre techniques|Signer|Issuer|VirusTotal detection ratio|PE metadata|User|Data description|Operation type|Plain text data size|AccountName|AccountDomain|ActionType|Timestamp|RemoteIP|RemotePort|LocalIP|LocalPort|FileName|FolderPath|ProcessCommandLine|InitiatingProcessCommandLine|AdditionalFields|Entities|ExtendedProperties|AlertName|AlertSeverity|Status|ResultType|ResultDescription|IPAddress|UserPrincipalName|AppDisplayName|ConditionalAccessStatus|AuthenticationRequirement"
  ).split("|").map(value => value.toLowerCase()));
  for (const name of ["DetectionTime", "AppId", "AppName", "ThreatScore", "AlertTitle", "AlertDescription", "AlertDetails", "IsPoisonedBaseline", "BaselineDrift", "IsCumulativeExtraction", "IsPersistentRecon", "CumulativeHighRiskRequests", "HighRiskDays", "TotalRequests", "ReconCategories", "HighRiskRequests", "LongTermAnomalyRatio", "IsNewIdentity", "CategoriesAccessed", "graphApiEndpoints", "IPs", "UserAgents"]) labels.add(name.toLowerCase());
  for (const name of ["TimeGenerated [UTC]","metadata.event_timestamp","metadata.event_type","metadata.product_name","principal.hostname","target.hostname","principal.ip","target.ip","target.port","UserPrincipalName","ResultType","ResultDescription","AppDisplayName","ClientAppUsed","ResourceDisplayName","LocationDetails","AuthenticationDetails","ConditionalAccessStatus"]) labels.add(name.toLowerCase());
  for (const name of ["Action","Classification","IDS_Sev","msg_original","Protocol","Resource","SigName","Signature","SourceIP","SourcePort","Target","TargetPort","DestinationIP","DestinationPort","SourceAddress","DestinationAddress","Source","SeverityLevel","RuleName","DeviceAction","Message","EventID","Computer","Account","User","Port","TimeGenerated [UTC]"]) labels.add(name.toLowerCase());
  const fullTime = /^(?:[A-Za-z]{3,9}\s+\d{1,2},\s+\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s*(?:AM|PM)?|\d{1,2}\.\s*\d{1,2}\.\s*\d{4}\s+\d{1,2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)$/i;
  const dateOnly = /^\d{1,2}\/\d{1,2}\/\d{4}$/;
  const timeOnly = /^\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s*(?:AM|PM)?$/i;
  const isKey = line => labels.has(line.trim().toLowerCase());

  function headingIndexes(lines, custom = new Set()) {
    const keys = new Set(), inferred = new Set();
    let depth = 0, quoted = false, escaped = false, valueDue = false;
    const identifier = line => line === line.trim() && line.length <= 100 && (
      /^[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+$/.test(line) ||
      /^(?:_)?[A-Za-z][A-Za-z0-9]*$/.test(line) && /[a-z][A-Z]/.test(line)
    );
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const known = isKey(line) || custom.has(line.trim().toLowerCase());
      // A standalone heading followed by a scalar/container can recover after
      // truncated JSON. Indented and quoted JSON content is never a heading.
      if ((depth || quoted) && known && line === line.trim() && i + 1 < lines.length && /^(?:true|false|null|-?\d+(?:\.\d+)?|[\[{].*)$/.test(lines[i + 1].trim())) {
        depth = 0; quoted = false; escaped = false;
      }
      // The first line after a heading is a value even if it looks like CamelCase.
      // JSON/array bodies are data, including strings that happen to be field names.
      if (!depth && !quoted && (known || (!valueDue && identifier(line) && i + 1 < lines.length))) {
        keys.add(i);
        if (!known) inferred.add(i);
        valueDue = true;
        continue;
      }
      valueDue = false;
      // Track only JSON-looking values, not quotes/brackets inside command lines.
      if (depth || quoted || /^\s*[\[{]/.test(line)) {
        const trimmed = line.trim();
        // Balanced-looking one-line JSON is kept opaque even when its syntax
        // is broken (for example, an unquoted URL copied from a truncated cell).
        if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
          depth = 0; quoted = false; escaped = false; continue;
        }
        for (const ch of line) {
          if (escaped) { escaped = false; continue; }
          if (quoted && ch === "\\") { escaped = true; continue; }
          if (ch === '"') { quoted = !quoted; continue; }
          if (!quoted && (ch === "{" || ch === "[")) depth++;
          if (!quoted && (ch === "}" || ch === "]")) depth = Math.max(0, depth - 1);
        }
      }
    }
    if (keys.size === inferred.size && inferred.size < 2) {
      for (const index of inferred) keys.delete(index);
      inferred.clear();
    }
    return { keys, inferred };
  }

  function fields(lines, alternating = false, custom = new Set()) {
    if (alternating) {
      const output = [];
      for (let i = 0; i < lines.length; i += 2) output.push(lines[i] + ":" + (i + 1 < lines.length ? " " + lines[i + 1] : ""));
      return { text: output.join("\n"), warnings: lines.length % 2 ? ["The last field has no value. It was kept empty."] : [] };
    }
    const output = [];
    const { keys, inferred } = headingIndexes(lines,custom);
    let count = 0;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!keys.has(i)) { output.push(line); continue; }
      const value = [];
      while (i + 1 < lines.length && !keys.has(i + 1)) value.push(lines[++i]);
      count++;
      if (!value.length || value.every(part => !part.trim())) output.push(line.trim() + ":");
      else output.push(line.trim() + ": " + value[0], ...value.slice(1).map(part => part ? "  " + part : ""));
    }
    const warnings = count ? [] : ["No recognized field headings found. Text was preserved; choose Table rows or Alternating lines if appropriate."];
    if (inferred.size) warnings.push(inferred.size + " additional CamelCase/snake_case heading(s) inferred from the pasted structure. Review their pairing.");
    return { text: output.join("\n"), warnings };
  }

  function timeline(lines) {
    const result = [], warnings = [];
    let date = "", body = [], title = "";
    const flush = () => {
      if (!title && !body.length) return;
      const processLines = [];
      for (let i = 0; i < body.length; i++) {
        const pid = body[i].trim().match(/^\[(\d+)\]$/);
        if (pid && i + 1 < body.length && /\.exe$/i.test(body[i + 1].trim())) {
          processLines.push("Process: " + body[++i].trim() + " (PID: " + pid[1] + ")");
        } else processLines.push(body[i]);
      }
      const formatted = fields(processLines);
      result.push((title ? "Time: " + title + (body.length ? "\n" : "") : "") + formatted.text);
      body = [];
    };
    let events = 0;
    for (const line of lines) {
      const clean = line.trim();
      if (dateOnly.test(clean)) { flush(); title = ""; date = clean; result.push("Date: " + date); continue; }
      const prev = body.length ? body[body.length - 1] : "";
      // A timestamp following a field label is its value, not a new event.
      if ((fullTime.test(clean) || timeOnly.test(clean)) && !isKey(prev)) {
        flush(); title = date && timeOnly.test(clean) ? date + " " + clean : clean; events++; continue;
      }
      body.push(line);
    }
    flush();
    if (!events) warnings.push("No event timestamps found; field/value formatting was used where possible.");
    if (events && !lines.some(isKey)) warnings.push("This timeline has no copied field headings. Unlabelled values were kept in order. Use Table rows with your column headings to label them.");
    return { text: result.join("\n\n"), warnings };
  }

  function rows(lines, columns) {
    const records = [];
    let current = [];
    for (const line of lines) {
      if (fullTime.test(line.trim()) && current.length) { records.push(current); current = []; }
      current.push(line);
    }
    if (current.length) records.push(current);
    const warnings = [];
    if (!columns.length) warnings.push("Column headings were not copied. Values are numbered rather than assigned guessed field names.");
    if (columns.length && records.some(row => row.length !== columns.length)) warnings.push("Some records do not match the heading count. Extra values were numbered; missing values were left empty. Check the column order.");
    return {
      text: records.map((row, index) => "Record " + (index + 1) + "\n" + Array.from({length: Math.max(row.length, columns.length)}, (_, i) => (columns[i] || "Value " + (i + 1)) + ": " + (row[i] ?? "")).join("\n")).join("\n\n"),
      warnings
    };
  }

  // Defender may put a whole timeline on one clipboard line. Preserve source order,
  // including identical timestamps, repeated accounts and truncated events.
  function inlineTimeline(lines, removeIcons) {
    const stamp = /(?:^|(?<=\s))(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{1,2}, \d{4} \d{1,2}:\d{2}:\d{2}(?:\.\d+)? (?:AM|PM)(?=\s|$)/gi;
    const blocks = [];
    let removed = 0;
    for (const raw of lines) {
      const line = raw.trim();
      if (!line) continue;
      const times = Array.from(line.matchAll(stamp));
      if (!times.length || times[0].index || fullTime.test(line)) return null;
      if (times.length === 1 && !/[\uE000-\uF8FF]/.test(line)) return null;
      times.forEach((time,i) => {
        const parts = ["Time: " + time[0]];
        const body = line.slice(time.index + time[0].length, times[i+1]?.index).trim();
        const sections = body.split(/(?:^|\s+)\uE77B(?=\s|$)/);
        let event = sections.shift();
        if (removeIcons) event = event.replace(/^[\uE000-\uF8FF](?:\s+|$)/, () => { removed++; return ""; });
        if (event) parts.push("Event: " + event);
        for (const section of sections) {
          const value = section.trim();
          const account = value.match(/^((?:nt authority|nt service|[^\s\\]+)\\\S+|\S+@\S+)(?:\s+(.+))?$/i);
          const icon = removeIcons ? "" : "\uE77B ";
          if (removeIcons) removed++;
          if (!account) { parts.push("Details: " + icon + value); continue; }
          parts.push("Account: " + icon + account[1]);
          if (account[2]) parts.push((account[2].includes(" > ") ? "Chain: " : "Details: ") + account[2]);
        }
        blocks.push(parts.join("\n"));
      });
    }
    if (!blocks.length) return null;
    const warnings = [blocks.length + " events in pasted order. Check timestamp boundaries before sharing."];
    if (removed) warnings.push(removed + " interface icons removed.");
    return {text: blocks.join("\n\n"), warnings};
  }

  // Device pages have section labels, optional values and timestamps embedded as data.
  // Keep this vocabulary local so common words cannot change ordinary log parsing.
  const deviceLabels = new Set((
    "Category|Type|Subtype|Discovery sources|Domain|OS|OS version|SAM name|Security operations|Health state|Data sensitivity|IP addresses|MAC address|First seen|Last seen|Resources|Asset group|Device AAD id|Device id|Device name|Entra device ID|Microsoft Entra device ID|Defender engine version|Defender Mocamp version|Sense client version|Endpoint DLP status|Valid user|Advanced classifation bandwidth usage exceeded|Advanced classification bandwidth usage exceeded|Device role|Vendor|Model|DLP policy sync details|Last sync|Configuration status|Confuration status|Email|Real time protection/RTP|Real-time protection/RTP|Behavior monitoring/BM|Cloud resource details|Resource type|Device group|Risk level|Exposure level|Onboarding status|Sensor health state|Managed by|Tags|Logged on users|Machine group|OS build|Device value|Device type|Antivirus status|Public IP|Private IP|Serial number|Manufacturer"
  ).toLowerCase().split("|"));
  const sections = new Set(["resources","dlp policy sync details","cloud resource details"]);
  function deviceReport(lines, forced) {
    const markdown = lines.filter(l => /\\\s*$/.test(l)).length >= 3 && lines.some(l => /^\s*(?:&#x20;|- )/i.test(l));
    const clean = lines.map(raw => {
      let line = raw.trim().replace(/^(?:&#x20;\s*)+/i,"");
      if (markdown) line = line.replace(/\\$/,"").trimEnd();
      const label = line.replace(/^[-•*]\s+/,"").replace(/:$/,"").trim();
      return deviceLabels.has(label.toLowerCase()) ? label : line;
    });
    const keys = new Set(clean.map(s=>s.toLowerCase()).filter(s=>deviceLabels.has(s)));
    const anchors = ["device aad id","device id","security operations","endpoint dlp status","sam name","asset group","health state","sensor health state","mac address","last seen","first seen","dlp policy sync details"];
    if (!forced && (keys.size < 3 || !anchors.some(k=>keys.has(k)))) return null;
    const output = [], warnings = [], headings = new Set();
    let key = "", values = [], missing = 0, damaged = 0, loose = 0, pages = 0;
    function flush() {
      if (!key) return;
      headings.add(key);
      if (!values.length) missing++;
      output.push(key + ":" + (values.length ? " " + values.join("\n  ") : ""));
      key = "";
      values = [];
    }
    for (const line of clean) {
      if (!line) continue;
      const name = line.toLowerCase();
      if (/[\uE000-\uF8FF]/.test(line)) damaged++;
      if (deviceLabels.has(name)) {
        flush();
        if (sections.has(name)) {
          headings.add(line);
          output.push("",line+":");
        } else key = line;
        continue;
      }
      // Never assign copied print headers, page URLs or action links to a field.
      if (/^(?:\d{1,2}\/\d{1,2}\/\d{2,4},?\s+\d{1,2}:\d{2}|\[?https?:\/\/.*\s+\d+\/\d+$|See IP addresses info$|View all policies on this device$|\/$)/i.test(line)) {
        flush();
        pages++;
      }
      if (key) values.push(line);
      else {
        headings.add("Unassigned");
        output.push("Unassigned: " + line);
        loose++;
      }
    }
    flush();
    if (missing) warnings.push(missing + " empty fields left blank.");
    if (loose) warnings.push(loose + " unassigned lines retained" + (pages ? ", including possible page or interface text." : "."));
    if (damaged) warnings.push(damaged + " lines contain possible damaged characters. Check the original.");
    if (!keys.size) warnings.push("No device headings recognized. Try another layout.");
    return {text:output.join("\n").trim(),warnings,headings};
  }

  function tableReport(lines,forced) {
    const columns = lines[0]?.split("\t").map(c=>c.trim()) || [];
    const known = columns.some(c=>isKey(c) || deviceLabels.has(c.toLowerCase()) ||
      /^(TimeGenerated(?: \[UTC\])?|UserPrincipalName|ResultType|IPAddress|metadata\.event_timestamp|principal\.hostname)$/i.test(c));
    if (columns.length < 2 || !columns.every(Boolean) || lines.length < 2 || (!known && !forced)) return null;
    const records = lines.slice(1).filter(line=>line.length).map(line=>line.split("\t"));
    if (new Set(columns.map(c=>c.toLowerCase())).size !== columns.length) {
      return {text:lines.join("\n"),warnings:["Duplicate column names. Original table retained to avoid ambiguous fields."]};
    }
    if (!records.length || records.some(row=>row.length !== columns.length) || lines.some(l=>/(?:^|\t)"/.test(l))) {
      return {text:lines.join("\n"),warnings:["Quoted cells or inconsistent columns. Original rows retained for review."]};
    }
    const text = records.map((row,i)=>"Record "+(i+1)+"\n"+columns.map((c,j)=>c+": "+row[j]).join("\n")).join("\n\n");
    return {text,headings:new Set(columns),warnings:[records.length+" records · "+columns.length+" columns."]};
  }

  function splitList(source, separator) {
    const text = String(source).trim();
    if (!separator) return {text, warnings:["Enter a separator to split the list."]};
    // Literal split only. Never sort or deduplicate evidence.
    const items = text.split("\n").flatMap(line => line.split(separator)).map(v=>v.trim());
    const empty = items.filter(v=>!v).length;
    const warnings = [items.length + " items in original order. Duplicates retained."];
    if (empty) warnings.push(empty+" empty positions kept as blank lines.");
    return {text:items.join("\n"),warnings};
  }

  function ipList(source) {
    if (!/[,;]/.test(source)) return null;
    const items = source.trim().split(/[,;\s]+/).filter(Boolean);
    const valid = value => {
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)) return value.split(".").every(n=>Number(n)<=255);
      if (!/^[\da-f:.]+$/i.test(value) || !value.includes(":")) return false;
      try { return !!new URL("http://["+value+"]/").hostname; } catch { return false; }
    };
    if (items.length < 2 || !items.every(valid) || /[,;]\s*[,;]/.test(source)) return null;
    return {text:items.join("\n"), warnings:[items.length+" IPs · original order and duplicates retained."]};
  }

  // An expanded results row can follow the same values copied without headings.
  // Suppress a preview only after matching every labelled value in sequence.
  function expandedRow(lines, custom, collapse) {
    const start = lines.findIndex(line=>/^TimeGenerated(?: \[UTC\])?$/i.test(line.trim()));
    if (start < 1 || !fullTime.test(lines[0].trim()) || lines[start+1]?.trim() !== lines[0].trim()) return null;
    const detail = lines.slice(start);
    const values = [];
    for (let i=0; i+1<detail.length; i+=2) {
      if (!isKey(detail[i]) && !custom.has(detail[i].trim().toLowerCase())) break;
      values.push(detail[i+1].trim());
    }
    // A matching timestamp alone is insufficient to hide a preceding event.
    if (values.length < 3 || values.slice(1).filter((value,i)=>value && value===lines[i+1]?.trim()).length < 2) return null;
    const match = values.length <= start &&
      values.every((v,i)=>v === lines[i].trim());
    const result = fields(detail,false,custom);
    const prefix = lines.slice(match && collapse ? values.length : 0,start);
    if (match && collapse) result.warnings.push(values.length+" repeated summary values hidden. Original input unchanged.");
    if (prefix.length) {
      result.extras = prefix;
      result.warnings.push("Additional values are shown separately and excluded from copies.");
    }
    return result;
  }

  function format(source, options = {}) {
    let lines = String(source).replace(/\r\n?/g, "\n").split("\n");
    let mode = options.mode || "auto";
    const list = mode === "list" ? splitList(lines.join("\n"),options.separator ?? ",") :
      mode === "auto" ? ipList(lines.join("\n")) : null;
    if (list) return {...list, mode:"list", headingRanges:[]};
    const custom = new Set(String(options.headings || "").split("\n").map(v=>v.trim().toLowerCase()).filter(Boolean));
    let removed = 0;
    if (options.removeIcons !== false && mode !== "alternating" && mode !== "rows") lines = lines.filter(line => {
      if (/^[\s\uE000-\uF8FF]+$/.test(line) && /[\uE000-\uF8FF]/.test(line)) { removed++; return false; }
      return true;
    });
    if (mode !== "alternating" && mode !== "rows") {
      const first = lines.findIndex(line => line.trim());
      lines = first < 0 ? [] : lines.slice(first);
      while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
    }
    const columns = String(options.columns || "").split("\n").map(item => item.trim()).filter(Boolean);
    const expanded = (mode === "auto" || mode === "fields") && expandedRow(lines,custom,options.collapse !== false);
    if (expanded || (mode === "auto" && lines.some(line=>custom.has(line.trim().toLowerCase())))) mode = "fields";
    const table = (mode === "auto" || mode === "table") && tableReport(lines,mode === "table");
    const device = !table && (mode === "auto" || mode === "device") && deviceReport(lines,mode === "device");
    if (table) mode = "table";
    if (device) mode = "device";
    const flat = (mode === "auto" || mode === "timeline") && inlineTimeline(lines, options.removeIcons !== false);
    if (flat) mode = "timeline";
    if (mode === "auto") {
      const nonblank = lines.filter(line => line.trim());
      if (nonblank.some((line,i) => (dateOnly.test(line.trim()) || timeOnly.test(line.trim())) && !(i && isKey(nonblank[i-1])))) mode = "timeline";
      else if (nonblank.length && fullTime.test(nonblank[0].trim())) mode = "timeline";
      else mode = "fields";
    }
    let result;
    if (expanded) result = expanded;
    else if (mode === "table") result = table || {text:lines.join("\n"),warnings:["Expected a tab-separated header and rows. Original text retained."]};
    else if (device) result = device;
    else if (mode === "rows") result = rows(lines, columns);
    else if (mode === "timeline") result = flat || timeline(lines);
    else result = fields(lines, mode === "alternating",custom);
    if (removed) result.warnings.unshift(removed + " icon-only line(s) removed. Inline symbols and all values were preserved.");
    if (lines.some(line => /^(?:\s*[\[{])/.test(line) && !/[\]}]\s*$/.test(line))) result.warnings.push("Some JSON-like text may be multiline or incomplete. It was kept as pasted; missing content cannot be recovered.");
    const malformed = lines.some(line => {
      const value = line.trim();
      if (!((value.startsWith("{") && value.endsWith("}")) || (value.startsWith("[") && value.endsWith("]")))) return false;
      try { JSON.parse(value); return false; } catch (_) { return true; }
    });
    if (malformed) result.warnings.push("Malformed JSON-like text was preserved, not repaired. Field detection continues after it.");
    const names = result.headings || new Set([...headingIndexes(lines,custom).keys].map(i => lines[i].trim()));
    for (const name of columns) names.add(name);
    for (const name of ["Time", "Date", "Process", "Event", "Account", "Chain", "Details"]) names.add(name);
    const headingRanges = [];
    let offset = 0;
    for (const line of result.text.split("\n")) {
      const colon = line.indexOf(":");
      const name = colon >= 0 ? line.slice(0, colon) : "";
      if (names.has(name) || /^Value \d+$/.test(name)) headingRanges.push({start: offset, end: offset + colon + 1});
      offset += line.length + 1;
    }
    return { text: result.text, warnings: result.warnings, mode, headingRanges, extras: result.extras || [] };
  }
  return Object.freeze({ format });
})();
