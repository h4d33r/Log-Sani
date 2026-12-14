"use strict";

/* Formatting only: never executes commands, resolves addresses, or masks values. */
const LogFormatter = (() => {
  const labels = new Set((
    "TimeGenerated|_ResourceId|Activity|Channel|Correlation|description|DeviceName|DeviceId|parent_process|FirstSeen [UTC]|LastSeen [UTC]|ExecCount|source_cmd_line|ParentCommandLine|source_user_list|SuspParentAny|SuspContentAny|HighConfidence|source_host|device_id|source_user|ruleset|mitre_tactic|mitre_technique|use_case|signature|severity|priority|Sid|Log on id|Aad user object id|Aad user UPN|Name|Job Title|Department|Email|Command line|Process id|Execution details|Image file path|Image file SHA1|Image file creation time|Image file last modification time|IsRemote|Remote session initiator device name|Mitre techniques|Signer|Issuer|VirusTotal detection ratio|PE metadata|User|Data description|Operation type|Plain text data size|AccountName|AccountDomain|ActionType|Timestamp|RemoteIP|RemotePort|LocalIP|LocalPort|FileName|FolderPath|ProcessCommandLine|InitiatingProcessCommandLine|AdditionalFields|Entities|ExtendedProperties|AlertName|AlertSeverity|Status|ResultType|ResultDescription|IPAddress|UserPrincipalName|AppDisplayName|ConditionalAccessStatus|AuthenticationRequirement"
  ).split("|").map(value => value.toLowerCase()));
  for (const name of ["DetectionTime", "AppId", "AppName", "ThreatScore", "AlertTitle", "AlertDescription", "AlertDetails", "IsPoisonedBaseline", "BaselineDrift", "IsCumulativeExtraction", "IsPersistentRecon", "CumulativeHighRiskRequests", "HighRiskDays", "TotalRequests", "ReconCategories", "HighRiskRequests", "LongTermAnomalyRatio", "IsNewIdentity", "CategoriesAccessed", "graphApiEndpoints", "IPs", "UserAgents"]) labels.add(name.toLowerCase());
  const fullTime = /^(?:[A-Za-z]{3,9}\s+\d{1,2},\s+\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s*(?:AM|PM)?|\d{1,2}\.\s*\d{1,2}\.\s*\d{4}\s+\d{1,2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)$/i;
  const dateOnly = /^\d{1,2}\/\d{1,2}\/\d{4}$/;
  const timeOnly = /^\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\s*(?:AM|PM)?$/i;
  const isKey = line => labels.has(line.trim().toLowerCase());

  function headingIndexes(lines) {
    const keys = new Set(), inferred = new Set();
    let depth = 0, quoted = false, escaped = false, valueDue = false;
    const identifier = line => line === line.trim() && line.length <= 100 && (
      /^[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+$/.test(line) ||
      /^(?:_)?[A-Za-z][A-Za-z0-9]*$/.test(line) && /[a-z][A-Z]/.test(line)
    );
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const known = isKey(line);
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

  function fields(lines, alternating = false) {
    if (alternating) {
      const output = [];
      for (let i = 0; i < lines.length; i += 2) output.push(lines[i] + ":" + (i + 1 < lines.length ? " " + lines[i + 1] : ""));
      return { text: output.join("\n"), warnings: lines.length % 2 ? ["The last field has no value. It was kept empty."] : [] };
    }
    const output = [];
    const { keys, inferred } = headingIndexes(lines);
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

  function format(source, options = {}) {
    let lines = String(source).replace(/\r\n?/g, "\n").split("\n");
    let removed = 0;
    if (options.removeIcons !== false) lines = lines.filter(line => {
      if (/^[\s\uE000-\uF8FF]+$/.test(line) && /[\uE000-\uF8FF]/.test(line)) { removed++; return false; }
      return true;
    });
    while (lines.length && !lines[0].trim()) lines.shift();
    while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
    const columns = String(options.columns || "").split("\n").map(item => item.trim()).filter(Boolean);
    let mode = options.mode || "auto";
    if (mode === "auto") {
      const nonblank = lines.filter(line => line.trim());
      if (nonblank.some(line => dateOnly.test(line.trim()) || timeOnly.test(line.trim()))) mode = "timeline";
      else if (nonblank.length && fullTime.test(nonblank[0].trim())) mode = "timeline";
      else mode = "fields";
    }
    let result;
    if (mode === "rows") result = rows(lines, columns);
    else if (mode === "timeline") result = timeline(lines);
    else result = fields(lines, mode === "alternating");
    if (removed) result.warnings.unshift(removed + " icon-only line(s) removed. Inline symbols and all values were preserved.");
    if (lines.some(line => /^(?:\s*[\[{])/.test(line) && !/[\]}]\s*$/.test(line))) result.warnings.push("Some JSON-like text may be multiline or incomplete. It was kept as pasted; missing content cannot be recovered.");
    const malformed = lines.some(line => {
      const value = line.trim();
      if (!((value.startsWith("{") && value.endsWith("}")) || (value.startsWith("[") && value.endsWith("]")))) return false;
      try { JSON.parse(value); return false; } catch (_) { return true; }
    });
    if (malformed) result.warnings.push("Malformed JSON-like text was preserved, not repaired. Field detection continues after it.");
    const names = new Set([...headingIndexes(lines).keys].map(i => lines[i].trim()));
    for (const name of columns) names.add(name);
    for (const name of ["Time", "Date", "Process"]) names.add(name);
    const headingRanges = [];
    let offset = 0;
    for (const line of result.text.split("\n")) {
      const colon = line.indexOf(":");
      const name = colon >= 0 ? line.slice(0, colon) : "";
      if (names.has(name) || /^Value \d+$/.test(name)) headingRanges.push({start: offset, end: offset + colon + 1});
      offset += line.length + 1;
    }
    return { ...result, mode, headingRanges };
  }
  return Object.freeze({ format });
})();
