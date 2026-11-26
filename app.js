  "use strict";

  (() => {
    const $ = id => document.getElementById(id);
    const ui = {
      input: $("input"), output: $("output"), status: $("status"), progress: $("progress"),
      inputSize: $("inputSize"), outputSize: $("outputSize"),
      sanitizeBtn: $("sanitizeBtn"), maskSelectionBtn: $("maskSelectionBtn"),
      removeSelectionBtn: $("removeSelectionBtn"), removeAllMatchesBtn: $("removeAllMatchesBtn"),
      searchText: $("searchText"), searchPreviousBtn: $("searchPreviousBtn"), searchNextBtn: $("searchNextBtn"), searchSummary: $("searchSummary"),
      copyBtn: $("copyBtn"), restoreBtn: $("restoreBtn"),
      loadFileBtn: $("loadFileBtn"), downloadBtn: $("downloadBtn"),
      downloadMappingBtn: $("downloadMappingBtn"), loadMappingBtn: $("loadMappingBtn"),
      clearBtn: $("clearBtn"), fileInput: $("fileInput"), mappingInput: $("mappingInput"),
      countInternal: $("countInternal"), countIdentity: $("countIdentity"),
      countDomain: $("countDomain"), countSecret: $("countSecret"), countPublic: $("countPublic"),
      clientDomains: $("clientDomains"), netbiosDomains: $("netbiosDomains"),
      iocAllowlist: $("iocAllowlist"), customRuleName: $("customRuleName"),
      customRuleType: $("customRuleType"), customRuleValue: $("customRuleValue"),
      customRuleReplacement: $("customRuleReplacement"), customRuleIgnoreCase: $("customRuleIgnoreCase"),
      addCustomRuleBtn: $("addCustomRuleBtn"), clearCustomRulesBtn: $("clearCustomRulesBtn"),
      customRulesEmpty: $("customRulesEmpty"), customRulesTable: $("customRulesTable"), customRulesBody: $("customRulesBody"),
      exportConfigBtn: $("exportConfigBtn"), importConfigBtn: $("importConfigBtn"),
      configInput: $("configInput"), testsBtn: $("testsBtn"), testsResult: $("testsResult"),
      reviewPanel: $("reviewPanel"), reviewSummary: $("reviewSummary"), reviewBody: $("reviewBody"),
      copyReviewBtn: $("copyReviewBtn"), suggestionsPanel: $("suggestionsPanel"),
      suggestionsSummary: $("suggestionsSummary"), suggestionsBody: $("suggestionsBody"),
      selectAllSuggestionsBtn: $("selectAllSuggestionsBtn"), maskSuggestionsBtn: $("maskSuggestionsBtn"),
      ignoreSuggestionsBtn: $("ignoreSuggestionsBtn")
    };

    let state = SanitizerEngine.createState();
    let outputText = "";
    let currentReviewRows = [];
    let currentSuggestions = [];
    const reviewDecisions = new Map();
    const manualMasks = new Map();
    const unmaskOverrides = new Map();
    let customRules = [];
    let replacementRules = [];
    let searchMatches = [];
    let searchIndex = -1;
    let working = false;

    function setStatus(message, type = "normal") {
      ui.status.textContent = message;
      ui.status.classList.toggle("status-error", type === "error");
      ui.status.classList.toggle("status-success", type === "success");
    }

    function optionsFromUI() {
      return {
        internalIPs: true,
        identities: true,
        clientDomains: true,
        secrets: true,
        publicIPs: false
      };
    }

    function configFromUI() {
      return SanitizerEngine.validateConfig({
        clientDomains: SanitizerEngine.parseList(ui.clientDomains.value),
        netbiosDomains: SanitizerEngine.parseList(ui.netbiosDomains.value),
        iocAllowlist: SanitizerEngine.parseList(ui.iocAllowlist.value),
        customRules
      });
    }

    function configJSON() {
      const config = configFromUI();
      return {
        format: "log-sani-config",
        version: 1,
        exportedAt: new Date().toISOString(),
        replacementRules,
        ...config
      };
    }

    function applyConfig(config) {
      const clean = SanitizerEngine.validateConfig(config);
      const replacements = validateReplacementRules(config.replacementRules || []);
      ui.clientDomains.value = clean.clientDomains.join("\n");
      ui.netbiosDomains.value = clean.netbiosDomains.join("\n");
      ui.iocAllowlist.value = clean.iocAllowlist.join("\n");
      customRules = clean.customRules.slice();
      replacementRules = replacements;
      renderCustomRules();
    }

    function validateReplacementRules(rules) {
      if (!Array.isArray(rules) || rules.length > 500) throw new Error("Replacement rules must be a list of at most 500 entries.");
      const clean = rules.map(rule => {
        if (!rule || typeof rule.original !== "string" || typeof rule.replacement !== "string" || !rule.original || !rule.replacement.trim() || rule.original.length > 5000 || rule.replacement.length > 200 || /[\r\n\0<>]/.test(rule.replacement)) throw new Error("Each replacement needs original text and a replacement of 1–200 characters without line breaks or angle brackets.");
        if (rule.original === rule.replacement) throw new Error("Replacement must differ from the original value.");
        return { original: rule.original, replacement: rule.replacement };
      });
      if (new Set(clean.map(rule => rule.original)).size !== clean.length) throw new Error("Each original can have only one replacement rule.");
      clean.forEach((rule, index) => {
        clean.forEach((other, otherIndex) => {
          if (index !== otherIndex && (rule.replacement.includes(other.replacement) || other.replacement.includes(rule.replacement))) throw new Error("Replacement values must be distinct and cannot contain one another.");
          if (other.original.includes(rule.replacement)) throw new Error("A replacement cannot occur inside an original rule value.");
        });
      });
      return clean;
    }

    function applyReplacementRules(text) {
      let result = text;
      for (const rule of replacementRules) {
        if (ui.input.value.includes(rule.replacement)) throw new Error("Replacement already exists in the input: " + rule.replacement + ". Choose another value to keep restoration unambiguous.");
        const entries = state.entries.filter(entry => entry.original === rule.original && result.includes(entry.token));
        if (!entries.length && result.includes(rule.original)) {
          result = SanitizerEngine.applyManualValues(result, [rule.original], state);
          entries.push(...state.entries.filter(entry => entry.original === rule.original && result.includes(entry.token)));
        }
        if (!entries.length) continue;
        const first = entries[0];
        if (first.token === rule.replacement) continue;
        if (state.entries.some(entry => !entries.includes(entry) && (entry.token.includes(rule.replacement) || rule.replacement.includes(entry.token)))) throw new Error("Replacement conflicts with another masked value.");
        for (const entry of entries) {
          result = result.split(entry.token).join(rule.replacement);
          state.byToken.delete(entry.token);
          state.byValue.set(SanitizerEngine.entryKey(entry.category, entry.original), rule.replacement);
        }
        first.token = rule.replacement;
        first.label = "Custom replacement";
        state.entries = state.entries.filter(entry => !entries.includes(entry) || entry === first);
        state.byToken.set(first.token, first);
      }
      return result;
    }

    async function changeReplacement(entry, value) {
      try {
        const rules = replacementRules.filter(rule => rule.original !== entry.original);
        if (value.trim()) rules.push({ original: entry.original, replacement: value.trim() });
        const clean = validateReplacementRules(rules);
        if (value.trim() && ui.input.value.includes(value.trim())) throw new Error("That replacement already exists in the original text. Choose a different value.");
        replacementRules = clean;
        renderReplacementRules();
        await sanitize();
      } catch (error) { setStatus(error.message, "error"); }
    }

    function renderCustomRules() {
      renderReplacementRules();
      ui.customRulesBody.replaceChildren();
      customRules.forEach((rule, index) => {
        const tr = document.createElement("tr");
        const name = document.createElement("td");
        const match = document.createElement("td");
        const replacement = document.createElement("td");
        const action = document.createElement("td");
        const matchCode = document.createElement("code");
        const replacementCode = document.createElement("code");
        const remove = document.createElement("button");
        name.textContent = rule.name;
        matchCode.textContent = rule.matchType === "exact" ? "Exact: " + rule.text : "Regex: " + rule.regex;
        replacementCode.textContent = rule.replacement;
        match.appendChild(matchCode);
        replacement.appendChild(replacementCode);
        remove.type = "button";
        remove.textContent = "Remove";
        remove.setAttribute("aria-label", "Remove custom rule " + rule.name);
        remove.addEventListener("click", () => {
          customRules.splice(index, 1);
          renderCustomRules();
          setStatus("Custom rule removed.", "success");
        });
        action.appendChild(remove);
        tr.append(name, match, replacement, action);
        ui.customRulesBody.appendChild(tr);
      });
      ui.customRulesEmpty.classList.toggle("hidden", customRules.length > 0);
      ui.customRulesTable.classList.toggle("hidden", customRules.length === 0);
      ui.clearCustomRulesBtn.disabled = customRules.length === 0;
    }

    function renderReplacementRules() {
      const container = $("replacementRulesList");
      container.replaceChildren();
      replacementRules.forEach(rule => {
        const row = document.createElement("div");
        const label = document.createElement("code");
        label.textContent = rule.original + " → " + rule.replacement;
        const remove = document.createElement("button");
        remove.type = "button";
        remove.textContent = "Remove replacement";
        remove.addEventListener("click", async () => {
          replacementRules = replacementRules.filter(item => item !== rule);
          renderReplacementRules();
          if (ui.input.value) await sanitize();
        });
        row.append(label, remove);
        container.appendChild(row);
      });
    }

    function addCustomRule() {
      const name = ui.customRuleName.value.trim() || "Custom rule";
      const matchType = ui.customRuleType.value === "regex" ? "regex" : "exact";
      const value = ui.customRuleValue.value;
      const replacement = ui.customRuleReplacement.value.trim();
      if (!value) { setStatus("Enter the text or pattern this rule should match.", "error"); return; }
      if (!replacement) { setStatus("Enter a replacement token.", "error"); return; }
      const flags = ui.customRuleIgnoreCase.checked ? "gi" : "g";
      const candidate = matchType === "exact"
        ? { name, matchType, text: value, replacement, flags }
        : { name, matchType, regex: value, replacement, flags };
      try {
        const validated = SanitizerEngine.validateConfig({ clientDomains: [], netbiosDomains: [], iocAllowlist: [], customRules: [candidate] }).customRules[0];
        customRules.push(validated);
        renderCustomRules();
        ui.customRuleName.value = "";
        ui.customRuleValue.value = "";
        setStatus("Custom rule added. It will run the next time you sanitize.", "success");
      } catch (error) { setStatus(error.message, "error"); }
    }

    function renderReview(text) {
      const labels = {
        internalIPs: "Internal IP", identities: "Identity", clientDomains: "Client domain",
        emails: "Email", phones: "Phone number", addresses: "Postal address",
        secrets: "Secret", cookies: "Cookie header", connections: "Connection string",
        structuredIDs: "Structured identifier", deviceAddresses: "MAC address", urls: "URL",
        cloudResources: "Cloud resource ID", publicIPs: "Public IP", manual: "Manual selection", custom: "Custom rule"
      };
      const rows = state.entries.map(entry => {
        let occurrences = 0;
        let at = 0;
        while ((at = text.indexOf(entry.token, at)) !== -1) {
          occurrences += 1;
          at += entry.token.length || 1;
        }
        return { entry, occurrences };
      }).filter(row => row.occurrences > 0);
      currentReviewRows = rows;

      ui.reviewBody.replaceChildren();
      for (const row of rows) {
        const tr = document.createElement("tr");
        const type = document.createElement("td");
        const original = document.createElement("td");
        const replacement = document.createElement("td");
        const times = document.createElement("td");
        const action = document.createElement("td");
        const originalCode = document.createElement("code");
        const replacementCode = document.createElement("code");
        const copyValueButton = document.createElement("button");
        const unmaskValueButton = document.createElement("button");
        type.textContent = row.entry.label || labels[row.entry.category] || row.entry.category;
        originalCode.textContent = row.entry.original;
        replacementCode.textContent = row.entry.token;
        original.appendChild(originalCode);
        const replacementInput = document.createElement("input");
        replacementInput.type = "text";
        replacementInput.className = "replacement-input";
        replacementInput.maxLength = 200;
        replacementInput.placeholder = "Replace with…";
        replacementInput.value = replacementRules.find(rule => rule.original === row.entry.original)?.replacement || "";
        replacementInput.setAttribute("aria-label", "Custom replacement for " + row.entry.original);
        const applyButton = document.createElement("button");
        applyButton.type = "button";
        applyButton.textContent = "Apply";
        applyButton.addEventListener("click", () => changeReplacement(row.entry, replacementInput.value));
        const resetButton = document.createElement("button");
        resetButton.type = "button";
        resetButton.textContent = "Use mask";
        resetButton.addEventListener("click", () => changeReplacement(row.entry, ""));
        replacement.append(replacementCode, replacementInput, applyButton, resetButton);
        times.textContent = String(row.occurrences);
        copyValueButton.type = "button";
        copyValueButton.className = "copy-value";
        copyValueButton.textContent = "Copy";
        copyValueButton.setAttribute("aria-label", "Copy " + type.textContent + " value");
        copyValueButton.addEventListener("click", () => copyText(row.entry.original, "Value copied."));
        unmaskValueButton.type = "button";
        unmaskValueButton.className = "unmask-value";
        unmaskValueButton.textContent = "Unmask";
        unmaskValueButton.setAttribute("aria-label", "Unmask " + type.textContent + " everywhere");
        unmaskValueButton.addEventListener("click", () => unmaskReviewValue(row.entry));
        action.className = "row-actions";
        action.append(copyValueButton, unmaskValueButton);
        tr.append(type, original, replacement, times, action);
        ui.reviewBody.appendChild(tr);
      }
      const replacements = rows.reduce((sum, row) => sum + row.occurrences, 0);
      ui.reviewSummary.textContent = rows.length + " unique value" + (rows.length === 1 ? "" : "s") + ", " + replacements + " replacement" + (replacements === 1 ? "" : "s");
      ui.reviewPanel.classList.toggle("hidden", rows.length === 0);

      const categoryGroups = [
        ["internalIPs"],
        ["identities", "emails", "phones", "addresses"],
        ["clientDomains"],
        ["secrets", "cookies", "connections"]
      ];
      const badges = [ui.countInternal, ui.countIdentity, ui.countDomain, ui.countSecret];
      categoryGroups.forEach((categories, index) => {
        const categoryRows = rows.filter(row => categories.includes(row.entry.category));
        const categoryOccurrences = categoryRows.reduce((sum, row) => sum + row.occurrences, 0);
        badges[index].textContent = String(categoryRows.length);
        badges[index].title = categoryRows.length + " unique; " + categoryOccurrences + " total replacements";
      });
      updateIocCount();
      updateCategoryVisuals();
    }

    function updateIocCount() {
      const maskedIocs = currentReviewRows.filter(row => ["publicIPs", "structuredIDs", "deviceAddresses", "urls", "cloudResources"].includes(row.entry.category)).length;
      const totalIocs = maskedIocs + currentSuggestions.length;
      ui.countPublic.textContent = String(totalIocs);
      ui.countPublic.title = maskedIocs + " reviewed and masked; " + currentSuggestions.length + " waiting for review";
      updateCategoryVisuals();
    }

    function updateCategoryVisuals() {
      [ui.countInternal, ui.countIdentity, ui.countDomain, ui.countSecret, ui.countPublic].forEach(badge => {
        const category = badge.closest(".category");
        if (category) category.classList.toggle("has-results", Number(badge.textContent) > 0);
      });
    }

    function renderSuggestions() {
      ui.suggestionsBody.replaceChildren();
      currentSuggestions.forEach((suggestion, index) => {
        const tr = document.createElement("tr");
        const selectCell = document.createElement("td");
        const valueCell = document.createElement("td");
        const typeCell = document.createElement("td");
        const timesCell = document.createElement("td");
        const checkbox = document.createElement("input");
        const valueCode = document.createElement("code");
        selectCell.className = "suggestion-check";
        checkbox.type = "checkbox";
        checkbox.dataset.index = String(index);
        checkbox.setAttribute("aria-label", "Select " + suggestion.type + " " + suggestion.value);
        valueCode.textContent = suggestion.value;
        valueCell.appendChild(valueCode);
        typeCell.textContent = suggestion.type;
        timesCell.textContent = String(suggestion.occurrences);
        selectCell.appendChild(checkbox);
        tr.append(selectCell, valueCell, typeCell, timesCell);
        ui.suggestionsBody.appendChild(tr);
      });
      const total = currentSuggestions.reduce((sum, item) => sum + item.occurrences, 0);
      ui.suggestionsSummary.textContent = currentSuggestions.length + " possible value" + (currentSuggestions.length === 1 ? "" : "s") + ", " + total + " occurrence" + (total === 1 ? "" : "s");
      ui.suggestionsPanel.classList.toggle("hidden", currentSuggestions.length === 0);
      updateIocCount();
      ui.selectAllSuggestionsBtn.textContent = "Select all";
    }

    function selectedSuggestions() {
      return Array.from(ui.suggestionsBody.querySelectorAll('input[type="checkbox"]:checked'))
        .map(checkbox => currentSuggestions[Number(checkbox.dataset.index)])
        .filter(Boolean);
    }

    function maskSelectedSuggestions() {
      const selected = selectedSuggestions();
      if (!selected.length) { setStatus("Select at least one suggested value first.", "error"); return; }
      selected.forEach(item => reviewDecisions.set(item.key, "mask"));
      const selectedKeys = new Set(selected.map(item => item.key));
      const updated = applyReplacementRules(SanitizerEngine.applySuggestions(outputText, selected, state));
      currentSuggestions = currentSuggestions.filter(item => !selectedKeys.has(item.key));
      renderOutput(updated);
      renderSuggestions();
      setStatus(selected.length + " suggested value" + (selected.length === 1 ? " was" : "s were") + " masked.", "success");
    }

    function ignoreSelectedSuggestions() {
      const selected = selectedSuggestions();
      if (!selected.length) { setStatus("Select at least one suggested value first.", "error"); return; }
      selected.forEach(item => reviewDecisions.set(item.key, "ignore"));
      const selectedKeys = new Set(selected.map(item => item.key));
      currentSuggestions = currentSuggestions.filter(item => !selectedKeys.has(item.key));
      renderSuggestions();
      setStatus(selected.length + " suggested value" + (selected.length === 1 ? " was" : "s were") + " left unchanged.", "success");
    }

    function toggleAllSuggestions() {
      const checkboxes = Array.from(ui.suggestionsBody.querySelectorAll('input[type="checkbox"]'));
      const shouldSelect = checkboxes.some(checkbox => !checkbox.checked);
      checkboxes.forEach(checkbox => { checkbox.checked = shouldSelect; });
      ui.selectAllSuggestionsBtn.textContent = shouldSelect ? "Clear selection" : "Select all";
    }

    async function maskSelectedInputText() {
      const start = ui.input.selectionStart;
      const end = ui.input.selectionEnd;
      const value = ui.input.value.slice(start, end);
      if (!value) { setStatus("Highlight text in the left panel first. You can select part of a word.", "error"); return; }
      if (value.length > 5000) { setStatus("The selected text is too long. Select a shorter section.", "error"); return; }
      for (const [key, item] of unmaskOverrides) {
        if (item.original === value) unmaskOverrides.delete(key);
      }
      manualMasks.set(value, value);
      await sanitize();
    }

    async function removeSelectedInputText(removeAll = false) {
      const start = ui.input.selectionStart;
      const end = ui.input.selectionEnd;
      const value = ui.input.value.slice(start, end);
      if (!value) { setStatus("Highlight the exact characters to remove first. Spaces and symbols are supported.", "error"); return; }
      const source = ui.input.value;
      const occurrences = source.split(value).length - 1;
      ui.input.value = removeAll ? source.split(value).join("") : source.slice(0, start) + source.slice(end);
      const cursor = removeAll ? Math.min(start, ui.input.value.length) : start;
      ui.input.setSelectionRange(cursor, cursor);
      updateInputSize();
      updateSearchMatches();
      if (outputText && ui.input.value) await sanitize();
      else {
        renderOutput("");
        setStatus(removeAll ? occurrences + " exact occurrence" + (occurrences === 1 ? " was" : "s were") + " removed." : "The selected characters were removed.", "success");
      }
    }

    function updateSearchMatches() {
      const query = ui.searchText.value;
      searchMatches = [];
      searchIndex = -1;
      if (query) {
        const source = ui.input.value.toLocaleLowerCase();
        const needle = query.toLocaleLowerCase();
        let at = 0;
        while ((at = source.indexOf(needle, at)) !== -1) {
          searchMatches.push(at);
          at += Math.max(needle.length, 1);
        }
      }
      ui.searchSummary.textContent = searchMatches.length + " match" + (searchMatches.length === 1 ? "" : "es");
      ui.searchPreviousBtn.disabled = searchMatches.length === 0;
      ui.searchNextBtn.disabled = searchMatches.length === 0;
    }

    function moveSearch(direction) {
      if (!searchMatches.length) { updateSearchMatches(); }
      if (!searchMatches.length) return;
      searchIndex = (searchIndex + direction + searchMatches.length) % searchMatches.length;
      const start = searchMatches[searchIndex];
      const end = start + ui.searchText.value.length;
      ui.input.focus();
      ui.input.setSelectionRange(start, end);
      ui.searchSummary.textContent = (searchIndex + 1) + " of " + searchMatches.length;
    }

    function unmaskReviewValue(entry) {
      const key = SanitizerEngine.entryKey(entry.category, entry.original);
      unmaskOverrides.set(key, { category: entry.category, original: entry.original });
      outputText = SanitizerEngine.unmaskValues(outputText, state, [key]);
      renderOutput(outputText);
      setStatus("Unmasked " + (entry.label || "value") + " everywhere. This choice is remembered in this tab.", "success");
    }

    function renderOutput(text) {
      outputText = String(text);
      if (!outputText) {
        ui.output.textContent = "";
      } else {
        const tokens = state.entries.map(e => e.token).filter(token => outputText.includes(token)).sort((a, b) => b.length - a.length);
        if (!tokens.length) {
          ui.output.textContent = outputText;
        } else {
          const re = new RegExp("(" + tokens.map(token => token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "g");
          const fragment = document.createDocumentFragment();
          outputText.split(re).forEach(part => {
            const entry = state.byToken.get(part);
            if (entry) {
              const mark = document.createElement("mark");
              mark.className = "token" + (entry.category === "manual" ? " manual-token" : entry.reviewed ? " review-token" : "");
              mark.textContent = part;
              fragment.appendChild(mark);
            } else {
              fragment.appendChild(document.createTextNode(part));
            }
          });
          ui.output.replaceChildren(fragment);
        }
      }
      ui.outputSize.textContent = outputText.length.toLocaleString() + " characters";
      renderReview(outputText);
    }

    function updateInputSize() {
      ui.inputSize.textContent = ui.input.value.length.toLocaleString() + " characters";
    }

    function setWorking(value) {
      working = value;
      document.querySelectorAll("button").forEach(button => { button.disabled = value; });
      if (!value) {
        if (customRules.length === 0) ui.clearCustomRulesBtn.disabled = true;
        updateSearchMatches();
      }
      ui.progress.classList.toggle("hidden", !value);
      if (!value) ui.progress.value = 0;
    }

    function yieldToUI() {
      return new Promise(resolve => setTimeout(resolve, 0));
    }

    function makeChunks(text, targetSize = 64000) {
      if (!text) return [""];
      const chunks = [];
      let start = 0;
      while (start < text.length) {
        let end = Math.min(start + targetSize, text.length);
        if (end < text.length) {
          const newline = text.lastIndexOf("\n", end);
          if (newline > start + Math.floor(targetSize * .5)) end = newline + 1;
        }
        chunks.push(text.slice(start, end));
        start = end;
      }
      return chunks;
    }

    async function sanitize() {
      if (working) return;
      const source = ui.input.value;
      if (!source) { setStatus("Paste or load text first.", "error"); return; }
      let config;
      try { config = configFromUI(); }
      catch (error) { setStatus(error.message, "error"); return; }
      const options = optionsFromUI();
      const chunks = makeChunks(source);
      state = SanitizerEngine.createState();
      setWorking(true);
      setStatus("Discovering identities…");
      try {
        for (let i = 0; i < chunks.length; i += 1) {
          SanitizerEngine.discoverIdentities(chunks[i], config, state, options.identities);
          ui.progress.value = Math.round(((i + 1) / chunks.length) * 25);
          if (i % 3 === 0) await yieldToUI();
        }
        const result = [];
        setStatus("Sanitizing locally…");
        for (let i = 0; i < chunks.length; i += 1) {
          result.push(SanitizerEngine.sanitizeChunk(chunks[i], config, options, state));
          ui.progress.value = 25 + Math.round(((i + 1) / chunks.length) * 75);
          if (i % 2 === 0) await yieldToUI();
        }
        let sanitizedText = result.join("");
        if (manualMasks.size) sanitizedText = SanitizerEngine.applyManualValues(sanitizedText, Array.from(manualMasks.values()), state);
        sanitizedText = applyReplacementRules(sanitizedText);
        const detectedSuggestions = SanitizerEngine.detectSuggestions(sanitizedText, config).filter(item => !replacementRules.some(rule => rule.replacement.includes(item.value)));
        const rememberedMasks = detectedSuggestions.filter(item => reviewDecisions.get(item.key) === "mask");
        if (rememberedMasks.length) sanitizedText = SanitizerEngine.applySuggestions(sanitizedText, rememberedMasks, state);
        sanitizedText = applyReplacementRules(sanitizedText);
        if (unmaskOverrides.size) sanitizedText = SanitizerEngine.unmaskValues(sanitizedText, state, unmaskOverrides.keys());
        currentSuggestions = detectedSuggestions.filter(item => !reviewDecisions.has(item.key));
        renderOutput(sanitizedText);
        renderSuggestions();
        const hiddenValues = state.entries.filter(entry => sanitizedText.includes(entry.token)).length;
        const suggestionText = currentSuggestions.length ? " " + currentSuggestions.length + " possible value" + (currentSuggestions.length === 1 ? " needs" : "s need") + " review." : " No uncertain values need review.";
        const rememberedText = rememberedMasks.length ? " " + rememberedMasks.length + " saved review choice" + (rememberedMasks.length === 1 ? " was" : "s were") + " applied." : "";
        setStatus("Sanitized locally. " + hiddenValues + " unique value" + (hiddenValues === 1 ? " was" : "s were") + " hidden." + rememberedText + suggestionText, "success");
      } catch (error) {
        setStatus("Sanitization failed: " + error.message, "error");
      } finally {
        setWorking(false);
      }
    }

    async function restoreInput() {
      if (working) return;
      if (!ui.input.value) { setStatus("Paste tokenized text into Input first.", "error"); return; }
      if (!state.entries.length) { setStatus("No restore key is loaded in this tab.", "error"); return; }
      setWorking(true);
      setStatus("Restoring from the private key held in this tab…");
      await yieldToUI();
      try {
        currentSuggestions = [];
        renderSuggestions();
        renderOutput(SanitizerEngine.restore(ui.input.value, state));
        setStatus("Original values restored using the key held in this tab.", "success");
      } catch (error) {
        setStatus("Restore failed: " + error.message, "error");
      } finally { setWorking(false); }
    }

    function downloadFile(filename, content, type) {
      const blob = new Blob([content], { type });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function readLocalFile(file, maxBytes = 50 * 1024 * 1024) {
      return new Promise((resolve, reject) => {
        if (!file) return reject(new Error("No file selected."));
        if (file.size > maxBytes) return reject(new Error("File exceeds the 50 MB safety limit."));
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(new Error("The local file could not be read."));
        reader.readAsText(file);
      });
    }

    async function copyText(text, successMessage) {
      try {
        await navigator.clipboard.writeText(text);
        setStatus(successMessage, "success");
      } catch (_) {
        const helper = document.createElement("textarea");
        helper.value = text;
        helper.setAttribute("readonly", "");
        helper.className = "clipboard-helper";
        document.body.appendChild(helper);
        helper.select();
        const copied = document.execCommand("copy");
        helper.remove();
        setStatus(copied ? successMessage : "Copy was blocked by the browser.", copied ? "success" : "error");
      }
    }

    async function copyOutput() {
      if (!outputText) { setStatus("There is no output to copy.", "error"); return; }
      await copyText(outputText, "Sanitized text copied.");
    }

    async function copyAllReviewValues() {
      if (!currentReviewRows.length) { setStatus("There are no masked values to copy.", "error"); return; }
      const values = currentReviewRows.map(row => row.entry.original).join("\n");
      await copyText(values, currentReviewRows.length + " masked value" + (currentReviewRows.length === 1 ? "" : "s") + " copied.");
    }

    function clearAll() {
      ui.input.value = "";
      ui.searchText.value = "";
      state = SanitizerEngine.createState();
      currentSuggestions = [];
      reviewDecisions.clear();
      manualMasks.clear();
      unmaskOverrides.clear();
      renderOutput("");
      renderSuggestions();
      updateInputSize();
      updateSearchMatches();
      ui.testsResult.className = "tests hidden";
      ui.testsResult.textContent = "";
      setStatus("Cleared. Text, restore key and review choices were removed from memory.", "success");
    }

    ui.input.addEventListener("input", () => { updateInputSize(); updateSearchMatches(); });
    ui.searchText.addEventListener("input", updateSearchMatches);
    ui.searchText.addEventListener("keydown", event => {
      if (event.key === "Enter") { event.preventDefault(); moveSearch(event.shiftKey ? -1 : 1); }
    });
    ui.searchPreviousBtn.addEventListener("click", () => moveSearch(-1));
    ui.searchNextBtn.addEventListener("click", () => moveSearch(1));
    ui.sanitizeBtn.addEventListener("click", sanitize);
    ui.maskSelectionBtn.addEventListener("click", maskSelectedInputText);
    ui.removeSelectionBtn.addEventListener("click", () => removeSelectedInputText(false));
    ui.removeAllMatchesBtn.addEventListener("click", () => removeSelectedInputText(true));
    ui.restoreBtn.addEventListener("click", restoreInput);
    ui.copyBtn.addEventListener("click", copyOutput);
    ui.copyReviewBtn.addEventListener("click", copyAllReviewValues);
    ui.selectAllSuggestionsBtn.addEventListener("click", toggleAllSuggestions);
    ui.maskSuggestionsBtn.addEventListener("click", maskSelectedSuggestions);
    ui.ignoreSuggestionsBtn.addEventListener("click", ignoreSelectedSuggestions);
    ui.clearBtn.addEventListener("click", clearAll);
    ui.loadFileBtn.addEventListener("click", () => ui.fileInput.click());
    ui.loadMappingBtn.addEventListener("click", () => ui.mappingInput.click());
    ui.importConfigBtn.addEventListener("click", () => ui.configInput.click());
    ui.addCustomRuleBtn.addEventListener("click", addCustomRule);
    ui.customRuleType.addEventListener("change", () => {
      ui.customRuleValue.placeholder = ui.customRuleType.value === "regex" ? "\\bCASE-[0-9]+\\b" : "CLIENT-CASE-123";
    });
    ui.clearCustomRulesBtn.addEventListener("click", () => {
      customRules = [];
      renderCustomRules();
      setStatus("Custom rules cleared from this tab.", "success");
    });

    ui.downloadBtn.addEventListener("click", () => {
      if (!outputText) { setStatus("There is no output to download.", "error"); return; }
      downloadFile("log-sani-output.txt", outputText, "text/plain;charset=utf-8");
      setStatus("Output download created locally.", "success");
    });

    ui.downloadMappingBtn.addEventListener("click", () => {
      if (!state.entries.length) { setStatus("There is no restore key to save.", "error"); return; }
      downloadFile("log-sani-restore-key.json", JSON.stringify(SanitizerEngine.mappingJSON(state), null, 2), "application/json");
      setStatus("Restore key saved. Protect it because it contains the original values.", "success");
    });

    ui.exportConfigBtn.addEventListener("click", () => {
      try {
        downloadFile("log-sani-config.json", JSON.stringify(configJSON(), null, 2), "application/json");
        setStatus("Configuration exported.", "success");
      } catch (error) { setStatus(error.message, "error"); }
    });

    ui.fileInput.addEventListener("change", async event => {
      try {
        ui.input.value = await readLocalFile(event.target.files[0]);
        updateInputSize();
        updateSearchMatches();
        setStatus("File loaded locally. It has not been uploaded.", "success");
      } catch (error) { setStatus(error.message, "error"); }
      event.target.value = "";
    });

    ui.mappingInput.addEventListener("change", async event => {
      try {
        const parsed = JSON.parse(await readLocalFile(event.target.files[0], 20 * 1024 * 1024));
        if (parsed.format !== "log-sani-mapping" || parsed.version !== 1 || !Array.isArray(parsed.mappings)) throw new Error("Not a supported Log-Sani mapping file.");
        state = SanitizerEngine.createState(parsed);
        renderOutput(outputText);
        setStatus("Restore key loaded with " + state.entries.length + " original values.", "success");
      } catch (error) { setStatus("Restore-key load failed: " + error.message, "error"); }
      event.target.value = "";
    });

    ui.configInput.addEventListener("change", async event => {
      try {
        const parsed = JSON.parse(await readLocalFile(event.target.files[0], 2 * 1024 * 1024));
        if (parsed.format && parsed.format !== "log-sani-config") throw new Error("Not a supported Log-Sani config file.");
        applyConfig(parsed);
        setStatus("Configuration imported.", "success");
      } catch (error) { setStatus("Config import failed: " + error.message, "error"); }
      event.target.value = "";
    });

    ui.testsBtn.addEventListener("click", () => {
      const results = SanitizerEngine.runTests();
      const passed = results.filter(result => result.pass).length;
      ui.testsResult.textContent = results.map(result => (result.pass ? "PASS  " : "FAIL  ") + result.name).join("\n") + "\n\n" + passed + "/" + results.length + " tests passed.";
      ui.testsResult.className = "tests " + (passed === results.length ? "pass" : "fail");
      setStatus(passed === results.length ? "All self-tests passed." : "One or more self-tests failed.", passed === results.length ? "success" : "error");
    });

    updateInputSize();
    updateSearchMatches();
    renderCustomRules();
    renderOutput("");
    renderSuggestions();
  })();
