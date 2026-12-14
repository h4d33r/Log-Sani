# Log-Sani

Log-Sani is a local-only browser tool for sanitizing SOC timelines, logs, ticket notes, and other text before sharing it.

**Current version: v1.2.0-dev.5**

Custom replacements: edit the Replacement column beside a masked value, then Apply. Save settings exports reusable original-to-replacement rules; keep this file private because it contains original values.

## Paste a log

Open **Formatter**, leave **Automatic** selected and choose **Format text**. The report below the editors identifies the layout and any uncertainties. Review the result, then choose **Send to sanitizer**. Formatter copies contain unmasked values.

Use **Sanitize all** for a complete log or select an excerpt and choose **Sanitize selection** to produce only that excerpt. Check the output before sharing. **Mask all matches** applies the highlighted literal everywhere in the full log.

## Use it

1. Extract the complete ZIP. Keep `index.html`, the JavaScript files, `styles.css`, and the `assets` folder together.
2. Open `index.html` in a modern browser.
3. Paste text and select **Sanitize**.
4. Clearly sensitive values are masked automatically. Review uncertain values and choose whether to mask them.
5. Highlight any exact characters, including part of a word, and select **Mask all matches** to mask them everywhere.
6. Use the removal actions for unwanted text, whitespace, line breaks, namespaces, or symbols.
7. To restore one masked value, select **Unmask** beside it in the **Masked values** table.

No server, installation, build step, or internet connection is required.

See `USER_MANUAL.md` for complete usage instructions.

## Project files

- `index.html` — page structure and security policy
- `help.html` — separate in-app usage guide
- `styles.css` — interface design
- `sanitizer-engine.js` — detection, masking, restoration, and self-tests
- `app.js` — interface behavior and local file handling
- `assets/log-sani-eye.webp` — local logo artwork
- `USER_MANUAL.md` — end-user instructions
- `SECURITY.md` — security design, limitations, and release notes
- `LICENSE` — MIT license

## What it masks

- RFC1918, loopback, link-local, and CGNAT IPv4 addresses
- IPv6 ULA (`fc00::/7`), link-local (`fe80::/10`), and loopback (`::1`) addresses
- Usernames, dotted names, complete standard emails such as `name@example.com`, defanged emails such as `name@example[.]com`, SIDs, and usernames reused in paths or elsewhere in the text
- International phone numbers with a `+` country prefix
- High-confidence single-line postal addresses containing a street number, postal code, city, and country
- NetBIOS account prefixes and configured client DNS domains
- Common API tokens, bearer tokens, JWTs, private keys, and secret-like key/value fields
- Authorization headers, cookie headers, and labelled database or connection-string fields
- Selected review suggestions such as public IPs, URLs, MAC addresses, cloud resource IDs, structured identifiers, unknown domains, hostnames, and contextual standalone usernames
- User-defined exact-text or JavaScript regular-expression rules
- Any exact characters manually selected in the original text, including part of a longer word

Account parts are pseudonymized separately. For example, `EUR\\analyst` becomes `<NETBIOS_1>\\<USER_1>`, and the same username later in `C:\\Users\\analyst` becomes `C:\\Users\\<USER_1>`.

By default, Log-Sani preserves timestamps, timeline formatting, ports, PIDs, MITRE technique IDs, process and file names, command lines, GUIDs, and hexadecimal hashes.

## Automatic detection and review

High-confidence values—internal IP addresses, account identities, complete emails, international phone numbers, postal addresses, SIDs, secrets, NetBIOS account prefixes, and configured client domains—are masked automatically.

Values that may be investigation evidence are not changed automatically. Public IPs, URLs, MAC addresses, cloud resource IDs, structured identifiers, unknown domains, likely hostnames, and contextual standalone usernames appear under **Review suggestions**. Select only the values you want to hide, then choose **Mask selected**. Allowlisted IOCs do not appear as suggestions.

An email such as `jakub.kadasi@something.com` is masked completely as one `<EMAIL_n>` token. If `jakub.kadasi` also appears separately in the text, that standalone identity receives its own `<USER_n>` token. A dotted name with no supporting identity context is shown for review instead of being masked automatically.

Click a category to highlight matches in place. Click it again to clear the filter. Needs review opens uncertain matches without leaving the editors.

Review choices are remembered in the current tab. Running sanitization again automatically reapplies earlier **Mask selected** and **Ignore selected** decisions. Selecting **Clear text & key** or closing the tab resets them.

Individual **Unmask** choices are also remembered in the current tab. Unmasking restores that original value everywhere in the sanitized result and removes it from the restore key while leaving every other masked value unchanged. Selecting **Clear text & key** or closing the tab resets these choices.

## Privacy and security

- The Content Security Policy blocks network access and allows scripts, styles, and images only from the extracted local project folder.
- There is no `fetch`, XHR, WebSocket, beacon, analytics, or remote asset code.
- Input, output, mappings, and configuration are never written to browser storage or cookies.
- Everything remains in page memory and disappears when the tab closes or **Clear text & key** is selected.
- Mapping/config files are created or read only after an explicit download/upload action.
- User-controlled log text and imported values are rendered with DOM text nodes, not HTML parsing.
- Imported files and configuration structures have size and count limits.

Downloaded mapping files contain original sensitive values and should be protected accordingly.

See `SECURITY.md` for the security model and limitations. Log-Sani reduces accidental disclosure but is not a substitute for reviewing the final output before sharing it.

## Restore and mappings

Sanitization creates a reversible in-memory mapping. To restore text during the same session, paste its tokenized form into the input pane and select **Restore original text**. Use **Save restore key** and **Open restore key** when restoration must happen in a later session.

The **Unmask** button in the **Masked values** table is different: it restores only the selected unique value, across all of its occurrences, without restoring the rest of the text.

## Custom rules

Open **Tools & settings** to find **Custom masking rules**. Enter a name, choose **Exact text** or **Regular expression**, enter the value to match, choose a replacement token, and select **Add rule**.

Use `{n}` in the replacement to generate unique reversible tokens. **Exact text** treats punctuation literally and is the safer default. **Regular expression** uses JavaScript syntax without surrounding slash characters; complex expressions can make the tab slow. Rules stay only in the current tab unless you select **Save settings**.

## Self-tests

Open **Tools & settings** and select **Run safety tests**. The built-in fixtures cover IPv4/IPv6 classification, field-aware secrets, automatic account masking, partial-text masking, consistent path reuse, Windows and registry-path protection, built-in account protection, allowlisting, hash and filename false-positive protection, emails, phone numbers, postal addresses, infrastructure review suggestions, custom rules, and restoration.

## License

MIT

## Developer checks

Run `python tests/workspace.py` with Python Playwright and its Chromium browser installed. Set the CHROMIUM environment variable for a different Chromium executable. These dependencies are only for automated tests. The application still opens directly from disk.

## Investigation notes

Use Add to notes on a reviewed result. Pin findings, track open questions and tasks, and prepare a shift handoff. Notes stay in memory until you explicitly download an encrypted notes file. Save before closing. See USER_MANUAL.md for export and handoff behavior. Run Python Playwright tests in tests/notes.py for the case workflow.
