# Log-Sani User Manual

## Formatter tab

Start with **Automatic** and choose **Format text**. Read the detected layout and warnings below the editors. Formatting keeps the result unmasked. Choose **Send to sanitizer** and review the sanitized result before sharing.

- **Device details** groups known headings with their values, keeps empty fields blank, and marks loose lines as Unassigned. Check for damaged text, copied page URLs and unknown fields. Layout detection is heuristic.
- **Table with headings** formats tab-separated rows. Automatic looks for familiar column names. Quoted cells or uneven column counts leave the table intact for manual review.
- **Timeline** supports flattened English month-name timestamps with AM/PM and separates recognizable account and chain markers. Repeated events stay in the original order. Check timestamp-like text inside commands.
- **Field / value details** also recognizes common Chronicle dotted fields. Review uncertain pairings against the left pane.

Open **Tools & settings** in any tab to change the reading size from 12 to 24 px, choose heading color or enable rich-text controls. Bold and Highlight work on selected formatted text. Only **Copy with styling** retains them in compatible applications. Manual styling resets on formatting. Export settings from Sanitizer to reuse display preferences.

Expanded rows keep leftover summary values in a separate disclosure. Inspect this before sharing. Only the result pane is copied or sent to the sanitizer.

Paste copied Defender or Sentinel text in Formatter and select Format text. Automatic recognizes common detail headings and timestamps. Field / value preserves multiline values below their heading. Timeline groups events by their copied timestamps and combines explicit bracketed process IDs with executable names.

For headerless tables, choose Table rows, then enter the column names in order or select the editable 11-column Entra sample preset. Records are separated by full timestamps. Without headings, values are numbered; field names are never guessed. Review warnings about mismatched rows. Alternating lines is available only for strictly alternating one-line keys and values. Blank lines are meaningful in this mode.

Automatic and Timeline recognize single-line Defender timelines with English month names and AM/PM timestamps. Remove interface icons strips standalone icons and inline event and account markers. Check event boundaries against the original. Copy formatted text copies only the formatted result. Send to sanitizer transfers it to the sanitizer input and asks before replacing existing text. Choose Sanitize afterward. The tools keep independent text in the same tab without browser storage. Truncated source text remains truncated; export from the portal if you need the complete value.

Quick cleanup on the Sanitizer tab previews simpler changes to the original text. New investigation clears both tools and all notes, including unsaved work.

## 1. Start the application

1. Extract the entire `Log-Sani.zip` file.
2. Keep all extracted files and the `assets` folder together.
3. Double-click `index.html` to open it in a current version of Chrome, Edge, or Firefox.

Log-Sani runs locally in that browser tab. It does not require installation, a web server, or an internet connection.

Select **How to use** in the application header, or open `help.html`, for the separate in-app guide.

## 2. Sanitize

1. Paste the original log, alert, timeline, or ticket text into the left panel.
2. Select **Sanitize**.
3. Read the sanitized result in the right panel.
4. Check **Review suggestions** for uncertain values.
5. Select the suggestions you want to hide and choose **Mask selected**. Use **Ignore selected** for values you intentionally want to preserve.
6. Review the **Masked values** table.
7. Select **Copy sanitized text** when the result is ready.

Always read the final result before sharing it. Automatic detection cannot understand every organization-specific name or data format.

## 3. Automatic masks and review suggestions

Log-Sani automatically masks high-confidence sensitive values, including:

- private, loopback, link-local, and CGNAT IP addresses;
- Windows `DOMAIN\username` accounts, SIDs, user-profile names, and supported standalone identities;
- complete normal and defanged email addresses;
- international phone numbers beginning with `+`;
- high-confidence postal-address lines;
- configured client domains and NetBIOS domains;
- common credentials, access tokens, bearer tokens, JWTs, and private keys;
- authorization and cookie headers, plus labelled database and connection-string fields.

Potential investigation evidence is placed in **Review suggestions** instead of being changed automatically. This includes public IP addresses, URLs, MAC addresses, cloud resource IDs, structured identifiers, unknown domains, likely hostnames, and some standalone usernames.

Token colors indicate the category. Click a token to find its original text.

## 4. Mask any word or phrase

1. Highlight the exact characters in the left input panel. You may select part of a word, punctuation, or whitespace.
2. Select **Mask all matches**.

The selected characters are replaced everywhere as `<MASK_n>`. Matching is case-sensitive and does not require a complete word.

## 5. Search and remove text

- Use **Search original text** with **Previous** and **Next** to move through exact text, spaces, or symbols.
- **Remove selected** deletes only the highlighted occurrence.
- **Remove all matches** deletes every exact occurrence of the highlighted characters.

Removal works with ordinary text, spaces, line breaks, namespaces, and unusual symbols such as ``.

## 6. Unmask one value

To use your own replacement, type it in the Replacement column and click Apply. It changes every matching occurrence. Use mask returns to the normal numbered token. Rules are saved with Save settings; Open settings reuses them automatically. Settings contain original values and should be kept private. Replacements must be unique and must not already occur in the original input, to keep restoration unambiguous.

In the **Masked values** table, select **Unmask** beside the value you want to restore.

That unique value is restored in every occurrence. Other masked values stay masked. The choice is remembered while the tab remains open and is reapplied if you sanitize the text again.

Select **Clear text & key** to reset masking, review, and unmask choices.

## 7. Save or restore sanitized text

Open **Tools & settings** and expand **Files, restore keys and detection settings** to use these functions:

- **Open a local log file** reads a supported text file into the page.
- **Save sanitized text** downloads the current sanitized result.
- **Save restore key** downloads the token-to-original mapping.
- **Open restore key** loads a mapping saved during an earlier session.
- **Restore original text** restores tokenized text using the mapping currently held in the tab.

The restore-key JSON file contains the original sensitive values. Treat it as confidential and never send it with sanitized text.

## 8. Configure detection

Open **Tools & settings** to edit custom masking rules. Detection lists and file actions are inside the optional section.

- **Client domain list:** DNS domains that should be masked automatically. Enter one per line.
- **Client NetBIOS domain list:** account prefixes such as `EUR` in `EUR\username`.
- **IOC allowlist:** public IPs, domains, or CIDR ranges that should remain visible.
- **Custom masking rules:** organization-specific exact text or JavaScript regular expressions.

To add a custom rule:

1. Enter a short rule name.
2. Choose **Exact text** for an ordinary literal value, or **Regular expression** for a pattern.
3. Enter the text or pattern and the replacement token. Use `{n}` to add a unique number, for example `<CASE_{n}>`.
4. Choose **Add rule** and sanitize the text again.

Rules are listed below the form and can be removed individually. They exist only in the current tab unless you save the settings file.

Use **Save settings** to download a configuration file and **Open settings** to load it later.

Only load configuration and restore-key files that you created or trust. A badly designed custom regular expression can make processing slow or cause the tab to stop responding.

## 9. Built-in safety tests

Open **Tools & settings**, expand **Files, restore keys and detection settings** and select **Run safety tests**. A release should show every test as `PASS` before use.

## 10. Troubleshooting

- If the page has no design or buttons do not work, extract the whole ZIP again and keep the files together.
- If copying is blocked, use **Save sanitized text** or allow clipboard access for the local page.
- If a value is missed, highlight it and use **Mask all matches**, or add a carefully tested custom rule.
- If legitimate evidence is masked, use **Unmask** for that row.
- If the tab becomes slow, reduce the input size and remove complex custom regular expressions.

## 11. Privacy checklist before sharing

1. Review every amber suggestion.
2. Search the result for client names, usernames, email addresses, phone numbers, and public IPs that may be sensitive.
3. Confirm that timestamps, process names, hashes, MITRE IDs, and other needed evidence are still present.
4. Copy or download only the sanitized result.
5. Keep the restore key private or delete it when it is no longer needed.

## Workspace controls in the development build

- Sanitize all detects sensitive data automatically and flags uncertain matches for review. Highlight a passage to sanitize and copy only that excerpt. Use full log clears the selection. Mask all matches masks the selected literal everywhere and runs detection on the full log.
- **New tab** opens a blank isolated investigation. **New investigation** clears the current log, undo history, mappings, decisions, and replacement rules. Detection lists and custom masking rules remain. **Clear text & key** retains replacement rules as well.
- Use Ctrl+Enter to sanitize, Ctrl+M to mask all matches in the full log, Ctrl+F to find text and Ctrl+Shift+C to request a copy. The browser may reserve shortcuts. Escape exits focus or hidden-originals mode.
- Turn Wrap off for line numbers up to 50,000 lines. Sync scroll links relative vertical positions. Drag the divider, double-click to reset it, or use its arrow keys.
- Clicking a token highlights matching output tokens and selects the first matching input occurrence. Use Next to inspect others. Category counters filter masked values. Copy all originals includes every page and category.
- Undo and Redo cover recent removal and formatting operations within a 12-step, four-million-character limit per stack. Editing the input directly clears these stacks. Use normal browser undo for typing.
- Format JSON keeps number literals and duplicate keys. Format KQL only splits simple pipelines. Check the result before using it. Formatting changes input and requires another sanitization.
- Changing input or detection settings clears stale output. Restored output cannot be exported with the sanitized buttons. Unresolved suggestions or active unmask overrides prompt before copying or saving. Manual selections and browser clipboard actions remain under your control.
- Hide originals hides the input and review tables. It does not redact the visible result. Resolve suggestions and unmask overrides first. Never assume every sensitive value was detected.

## Reusing formats

- Automatic splits comma- or semicolon-separated IP lists into individual lines, preserving order and duplicates. Paste the list by itself.
- For other plain lists, choose **One per line** and a separator. **Custom** accepts a literal string. Quoting does not protect delimiters in this layout.
- For expanded firewall results beginning with a copied summary and a matching TimeGenerated field, Automatic groups the labelled details and hides verified repeated summary values. Unpaired summary values stay visible. Disable this under **Custom headings & repeated summaries** to inspect both copies.
- Highlight a field name on its own line and choose **Use selection as field name**. The result refreshes using Field / value details. Edit or remove names under **Custom headings & repeated summaries**. Automatic also uses these names on subsequent logs.
- Headings remain in memory across investigations in this tab. To reuse them after closing the tab, switch to Sanitizer, open Tools & settings and select Save settings. Use Open settings to reload them. This file may include sensitive original values from replacement rules. Keep it private.

## Investigation notes

Keep one case per browser tab. Add the case reference, severity, owner, assessment and next action. Use **Add to notes** on reviewed sanitizer output to capture the whole result or an excerpt selected in the output. Each capture becomes an evidence entry. Separate runs can assign the same token to different originals. Never correlate solely by token number.

Choose an entry type, type a note and press Ctrl+Enter. Timestamps record entry creation in UTC. Include the event time and source in your note. Search entry text or use filters for open tasks, pinned entries, evidence and indicators. Mark tasks and questions done or reopen them. Pin entries for the next analyst.

**Prepare handoff** includes the case summary, open tasks and questions, and pinned entries. Search filters do not affect it. Include remaining activity if needed. **Copy as shown** sends the preview to the clipboard without masking. **Review in sanitizer** replaces sanitizer input after confirmation and runs a new sanitization, which replaces its current restore mapping.

Use **Save encrypted notes** to download a passphrase-protected file, then verify the download. Save after each change. Save settings does not include notes. The notes file contains committed entries and case fields only. Add unfinished drafts first. Use **Open notes** in a fresh tab to resume. Opening replaces notes only. Source logs and keys are separate. No passphrase recovery is possible. Clear notes and New investigation do not erase downloaded files or the clipboard.

### Managing multiple entries

Use each timestamp row to select an entry or select all visible entries. The shared toolbar pins, edits or deletes the selection. With a single entry selected, Edit opens its full text. Bulk edit changes type, owner or UTC deadline across multiple entries. Blank fields leave previous values alone. Changing type resets completion. Filter or search changes clear selection. Deletion requires confirmation and has no undo.

Use Owner and due date while recording a task or question. Overdue shows open tasks and questions past their UTC deadline when the list is rendered. Due first sorts entries by deadline. These fields are included in encrypted notes and in the handoff for included entries. There are no background reminders.
