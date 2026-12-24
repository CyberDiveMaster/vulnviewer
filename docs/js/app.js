const NONE_SENTINEL = "__none__";

// kevs shares its own filter/sort/column state via a "?s=" URL param (same
// idea as this page's own "?state=" param -- see getShareableState below).
// Building that param directly links straight into kevs pre-filtered to one
// CVE, instead of dropping the user on its unfiltered home page.
const KEVS_BASE_URL = "https://cyberdivemaster.github.io/kevs/";

function buildKevsCrossCatalogUrl(cveId) {
  const url = new URL(KEVS_BASE_URL);
  url.searchParams.set("s", JSON.stringify({ filters: { cve_id: cveId } }));
  return url.toString();
}

const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

// Formatters below build HTML strings that Tabulator inserts directly into
// the cell, so any value coming from the (externally-sourced) Vulnrichment
// data must be escaped here rather than trusted as-is.
function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);
}

function naFormatter(cell) {
  const v = cell.getValue();
  if (v === null || v === undefined || v === "") {
    return '<span class="na-cell">N/A</span>';
  }
  return escapeHtml(v);
}

// A handful of Vendor/Product values are pathologically long (e.g. one CVE
// lists 100+ individual product model numbers, 130k+ characters joined
// together) which would otherwise force that column absurdly wide under
// fitDataStretch sizing. Truncate for display; the full value is still
// available via the tooltip and in CSV exports.
function truncateFormatter(maxLen) {
  return function (cell) {
    const v = cell.getValue();
    if (v === null || v === undefined || v === "") {
      return '<span class="na-cell">N/A</span>';
    }
    const str = String(v);
    return str.length <= maxLen ? escapeHtml(str) : escapeHtml(str.slice(0, maxLen)) + "…";
  };
}

function fullValueTooltip(e, cell) {
  return cell.getValue() || "";
}

// Links each CWE-NNN to its MITRE definitions page. Capped at a handful of
// links per cell -- most CVEs list one or two CWEs, but a few list dozens,
// and rendering every one as a full <a> tag would blow out the column width
// the same way uncapped Vendor/Product lists would (see truncateFormatter
// above). The full list is still available via the tooltip.
function cweFormatter(cell) {
  const ids = cell.getRow().getData().cwe_ids || [];
  if (ids.length === 0) return '<span class="na-cell">N/A</span>';

  const MAX_LINKS = 6;
  const links = ids.slice(0, MAX_LINKS).map((id) => {
    const match = /^CWE-(\d+)$/i.exec(id);
    if (!match) return escapeHtml(id);
    const href = `https://cwe.mitre.org/data/definitions/${match[1]}.html`;
    return `<a href="${href}" target="_blank" rel="noopener">${escapeHtml(id)}</a>`;
  });

  let html = links.join(", ");
  if (ids.length > MAX_LINKS) {
    html += `, <span class="na-cell">+${ids.length - MAX_LINKS} more</span>`;
  }
  return html;
}

function withVersionHint(cell, formattedValue) {
  const version = cell.getRow().getData().cvss_version;
  return version ? `${formattedValue} <span class="cvss-hint">v${escapeHtml(version)}</span>` : formattedValue;
}

function cvssScoreFormatter(cell) {
  const v = cell.getValue();
  if (v === null || v === undefined || v === "") {
    return '<span class="na-cell">N/A</span>';
  }
  return withVersionHint(cell, escapeHtml(v));
}

// Links the displayed percentage to FIRST.org's own EPSS API JSON for this
// specific CVE -- the primary source the score/percentile values come from
// -- so the number can always be checked against upstream directly.
function epssFormatter(cell) {
  const v = cell.getValue();
  if (v === null || v === undefined || v === "") {
    return '<span class="na-cell">N/A</span>';
  }
  const pct = escapeHtml((Number(v) * 100).toFixed(1)) + "%";
  const cveId = cell.getRow().getData().cve_id;
  const epssUrl = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveId)}`;
  return `<a href="${epssUrl}" target="_blank" rel="noopener">${pct}</a>`;
}

// Strips the sub-second fraction from an ISO timestamp (e.g.
// "2023-08-29T19:38:55.399Z" -> "2023-08-29T19:38:55Z") -- the millisecond
// precision comes straight from Vulnrichment's own timestamps and just adds
// visual clutter here; the trailing Z/offset (UTC) is kept.
function trimMillis(isoString) {
  return String(isoString).replace(/\.\d+(Z|[+-]\d{2}:?\d{2})$/, "$1");
}

function dateFormatter(cell) {
  const v = cell.getValue();
  if (v === null || v === undefined || v === "") {
    return '<span class="na-cell">N/A</span>';
  }
  return trimMillis(v);
}

// first_active_date/days_publish_to_active are historical milestones (from
// the first time Exploitation was EVER observed as "active") and stay set
// even if a later re-assessment walks the value back down to "poc"/"none"
// -- CISA does sometimes revise an active call (e.g. CVE-2023-51409,
// CVE-2025-9491). Only display them while the CVE's CURRENT status is
// still "active", so "Active Since"/"Days" can't show a stale milestone
// alongside an Exploitation value that no longer agrees with it; the
// underlying data/CSV export still carries the true historical values for
// anyone who wants them.
function activeSinceFormatter(cell) {
  const row = cell.getRow().getData();
  if (row.exploitation !== "active") {
    return '<span class="na-cell">N/A</span>';
  }
  return dateFormatter(cell);
}

function daysActiveFormatter(cell) {
  const row = cell.getRow().getData();
  if (row.exploitation !== "active") {
    return '<span class="na-cell">N/A</span>';
  }
  return naFormatter(cell);
}

// Sorting by the raw first_active_date/days_publish_to_active would place
// currently-inactive rows (displayed as N/A above) in the middle of the
// sorted list, using a value the user can no longer see -- confusing. Treat
// those rows as "empty" too, and pin them to the end regardless of asc/desc,
// mirroring Tabulator's own alignEmptyValues:"bottom" convention (see the
// built-in string/number sorters, which flip only when dir === "asc" for a
// "bottom" alignment). Shared by both "Active Since" and "Days" -- the
// comparison itself (a < b / a > b) works for either dates or numbers.
//
// Emptiness must be checked with === null/undefined/"", NOT a plain !a --
// Days can legitimately be 0 (published and assessed active the same day),
// and 0 is falsy in JS, so !a wrongly treated a real 0 as "no value" and
// pinned it to the bottom right along with actual N/A rows.
function activeOnlySorter(a, b, aRow, bRow, column, dir) {
  const isEmptyValue = (v) => v === null || v === undefined || v === "";
  const aEmpty = aRow.getData().exploitation !== "active" || isEmptyValue(a);
  const bEmpty = bRow.getData().exploitation !== "active" || isEmptyValue(b);
  let emptyAlign = 0;

  if (aEmpty) {
    emptyAlign = bEmpty ? 0 : -1;
  } else if (bEmpty) {
    emptyAlign = 1;
  } else {
    return a < b ? -1 : a > b ? 1 : 0;
  }

  if (dir === "asc") {
    emptyAlign *= -1;
  }
  return emptyAlign;
}

function exploitationFormatter(cell) {
  const v = cell.getValue();
  const text = (v === null || v === undefined || v === "")
    ? '<span class="na-cell">N/A</span>'
    : escapeHtml(v);
  const cveId = cell.getRow().getData().cve_id;
  let html = text;

  if (v === "active") {
    // Built directly from the CVE ID rather than trusting Vulnrichment's own
    // kev_reference field -- that field only gets populated once Vulnrichment
    // cross-references the KEV catalog itself, which can lag behind (a CVE
    // can be genuinely KEV-listed for days before Vulnrichment reflects it).
    // CISA's catalog page takes the CVE ID as a query filter directly, so this
    // link is accurate at click-time regardless of Vulnrichment's own lag.
    const cisaUrl = `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${encodeURIComponent(cveId)}`;
    html += ` <a href="${cisaUrl}" target="_blank" rel="noopener" ` +
      `class="vulnrichment-link" title="Check CISA KEV catalog for this CVE">&#x1F6A8;</a>`;
  }

  // Shown regardless of Vulnrichment's own Exploitation call -- unlike the
  // CISA-only link above, the point here is spotting CVEs CISA doesn't (yet)
  // flag as active but another catalog (ENISA/CIRCL/KEVIntel/VulnCheck)
  // already lists.
  const kevsUrl = buildKevsCrossCatalogUrl(cveId);
  html += ` <a href="${kevsUrl}" target="_blank" rel="noopener" ` +
    `class="vulnrichment-link kevs-link" title="Check KEV Cross-Catalog Viewer for this CVE">&#x1F50D;</a>`;
  return html;
}

function cveLinkFormatter(cell) {
  const v = cell.getValue();
  if (!v) return "";
  const cveOrgLink =
    `<a href="https://www.cve.org/CVERecord?id=${encodeURIComponent(v)}" target="_blank" rel="noopener">${escapeHtml(v)}</a>`;

  // raw_file_path (e.g. "2026/46xxx/CVE-2026-46817.json") comes from our
  // own ingestion, following the fixed CVE_PATH_RE shape, not arbitrary
  // external text -- safe to splice into a URL path without encoding.
  const rawPath = cell.getRow().getData().raw_file_path;
  if (!rawPath) return cveOrgLink;
  const vulnrichmentUrl = `https://github.com/cisagov/vulnrichment/blob/develop/${rawPath}`;
  return `${cveOrgLink} <a href="${vulnrichmentUrl}" target="_blank" rel="noopener" ` +
    `class="vulnrichment-link" title="View raw Vulnrichment JSON">📄</a>`;
}

// All multiselect panels across every column share this registry so that
// opening one can close the others -- each column's own click handler
// stops propagation (see below), so without this a document-level "click
// outside" listener registered per-column would never see clicks on a
// DIFFERENT column's trigger and would leave its own panel stuck open.
const multiSelectPanels = [];

document.addEventListener("click", (e) => {
  for (const { container, panel } of multiSelectPanels) {
    if (!container.contains(e.target)) panel.hidden = true;
  }
});

// Option labels are static strings we write ourselves (not external data),
// so they may contain simple markup (e.g. a faint version hint span) --
// rendered via innerHTML in the panel. The trigger button's summary text
// must stay plain, so it strips any markup back out here.
function stripHtml(html) {
  const tmp = document.createElement("div");
  tmp.innerHTML = html;
  return tmp.textContent;
}

// Checkbox-dropdown multi-select header filter (e.g. "everything except
// active" = check poc + none + (No assessment)). Native <select multiple>
// would technically work but requires a non-obvious ctrl/cmd-click gesture
// to pick more than one option, so this builds a small custom popup instead.
function multiSelectHeaderFilter(valuesMap) {
  const options = { [NONE_SENTINEL]: "(No assessment)", ...valuesMap };

  return function (cell, onRendered, success) {
    const container = document.createElement("span");
    container.classList.add("multiselect-filter");

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.classList.add("multiselect-trigger");
    trigger.textContent = "(All)";

    const panel = document.createElement("div");
    panel.classList.add("multiselect-panel");
    panel.hidden = true;
    multiSelectPanels.push({ container, panel });

    const selected = new Set();

    function refreshTrigger() {
      if (selected.size === 0) {
        trigger.textContent = "(All)";
        return;
      }
      const labels = Object.entries(options)
        .filter(([value]) => selected.has(value))
        .map(([, label]) => stripHtml(label));
      trigger.textContent = labels.join(", ");
      trigger.title = labels.join(", ");
    }

    for (const [value, label] of Object.entries(options)) {
      const row = document.createElement("label");
      row.classList.add("multiselect-option");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = value;
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) {
          selected.add(value);
        } else {
          selected.delete(value);
        }
        refreshTrigger();
        success(selected.size ? Array.from(selected) : "");
      });
      const labelSpan = document.createElement("span");
      labelSpan.innerHTML = " " + label;
      row.appendChild(checkbox);
      row.appendChild(labelSpan);
      panel.appendChild(row);
    }

    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      const opening = panel.hidden;

      // Close every other column's panel -- stopPropagation above means
      // the shared document click listener never sees this click, so each
      // trigger has to close its siblings itself.
      for (const other of multiSelectPanels) {
        if (other.panel !== panel) other.panel.hidden = true;
      }

      if (opening) {
        // .multiselect-panel is "position: fixed", but Tabulator applies
        // its own CSS transform to the root .tabulator element (a no-op
        // identity matrix, but a transform nonetheless) -- per spec, ANY
        // transform value on an ancestor makes IT the containing block for
        // fixed-position descendants instead of the viewport. So position
        // relative to that element's rect, not the raw viewport-relative
        // getBoundingClientRect() values.
        const tableRect = document.querySelector(".tabulator").getBoundingClientRect();
        const rect = trigger.getBoundingClientRect();
        panel.style.top = `${rect.bottom - tableRect.top}px`;
        panel.style.left = `${rect.left - tableRect.left}px`;
      }
      panel.hidden = !opening;
    });

    container.appendChild(trigger);
    container.appendChild(panel);
    return container;
  };
}

function multiSelectFilterFunc(headerValue, rowValue) {
  if (!headerValue || headerValue.length === 0) return true;
  const normalized = rowValue === null || rowValue === undefined || rowValue === "" ? NONE_SENTINEL : rowValue;
  return headerValue.includes(normalized);
}

function multiSelectEmptyCheck(value) {
  return !value || value.length === 0;
}

// Pipe-delimited OR substring match, e.g. "forti|palo|sonic" matches any
// row whose value contains at least one of the segments (case-insensitive,
// each segment still a partial/substring match -- same as Tabulator's own
// default "like" behavior, just OR'd across multiple terms).
function pipeOrFilterFunc(headerValue, rowValue) {
  if (!headerValue) return true;
  const needles = String(headerValue).split("|").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (needles.length === 0) return true;
  const haystack = String(rowValue || "").toLowerCase();
  return needles.some((n) => haystack.includes(n));
}

// CVSS Score's own header filter is by severity CATEGORY (Critical/High/
// Medium/Low/None), not a numeric range -- this filters on cvss_severity via
// rowData rather than the column's own cvss_score rowValue, while the column
// itself keeps displaying/sorting the raw number (see cvssScoreFormatter and
// the "CVSS Score" column def below). Effectively covers the same "show me
// the worst ones" and "just the mid-range" needs a numeric min/max range
// would, without adding a second cramped input to an already-narrow column.
// Ranges are CVSS v3.x/v4.0's own severity-rating table (the only versions
// that carry a baseSeverity at all -- see cvssSeverityFilterFunc's doc
// comment above on the handful of v2.0-primary CVEs this doesn't cover).
const CVSS_SEVERITY_SELECT_VALUES = {
  CRITICAL: 'Critical <span class="cvss-hint">9.0-10.0</span>',
  HIGH: 'High <span class="cvss-hint">7.0-8.9</span>',
  MEDIUM: 'Medium <span class="cvss-hint">4.0-6.9</span>',
  LOW: 'Low <span class="cvss-hint">0.1-3.9</span>',
  NONE: 'None <span class="cvss-hint">0.0</span>',
};

function cvssSeverityFilterFunc(headerValue, rowValue, rowData) {
  if (!headerValue || headerValue.length === 0) return true;
  const normalized = rowData.cvss_severity || NONE_SENTINEL;
  return headerValue.includes(normalized);
}

// epss_score is stored as a raw 0-1 probability but displayed as a
// percentage (see epssFormatter), so the filter compares against the same
// percentage a user sees rather than making them type a decimal.
function minEpssPercentFilterFunc(headerValue, rowValue) {
  if (headerValue === "" || headerValue === null || headerValue === undefined) return true;
  const minPercent = Number(headerValue);
  if (Number.isNaN(minPercent)) return true;
  return rowValue !== null && rowValue !== undefined && Number(rowValue) * 100 >= minPercent;
}

// --- Date range header filter, shared by Date Published / Active Since ---
// A single readonly text input backed by a Flatpickr range-mode calendar --
// click a start day then an end day, no typing. Flatpickr's own UI text is
// always English regardless of the browser's language, unlike a native
// <input type="date"> (which renders its calendar/format using the
// BROWSER's UI language -- e.g. a Japanese-language browser shows "年/月/日"
// regardless of this page's lang="en", and that isn't overridable).

function formatDateLocal(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function dateRangeHeaderFilter(cell, onRendered, success) {
  const container = document.createElement("span");
  container.classList.add("range-filter");

  const input = document.createElement("input");
  input.type = "text";
  input.readOnly = true;
  input.placeholder = "Select range...";

  const clearBtn = document.createElement("button");
  clearBtn.type = "button";
  clearBtn.textContent = "×";
  clearBtn.title = "Clear";
  clearBtn.classList.add("range-clear");

  container.appendChild(input);
  container.appendChild(clearBtn);

  // Flatpickr needs the input attached to the DOM (for positioning its
  // popup), which onRendered guarantees -- the filter function above only
  // builds detached elements.
  onRendered(() => {
    const fp = flatpickr(input, {
      mode: "range",
      dateFormat: "Y-m-d",
      onClose: (selectedDates) => {
        const [from, to] = selectedDates;
        success({
          from: from ? formatDateLocal(from) : "",
          to: to ? formatDateLocal(to) : "",
        });
      },
    });
    clearBtn.addEventListener("click", () => {
      fp.clear();
      success({ from: "", to: "" });
    });
  });

  return container;
}

function dateRangeFilterFunc(headerValue, rowValue) {
  if (!headerValue || (!headerValue.from && !headerValue.to)) return true;
  if (!rowValue) return false;
  const rowDate = String(rowValue).slice(0, 10);
  if (headerValue.from && rowDate < headerValue.from) return false;
  if (headerValue.to && rowDate > headerValue.to) return false;
  return true;
}

// Active Since displays N/A for any CVE that isn't CURRENTLY active (see
// activeSinceFormatter/activeOnlySorter above) even though the underlying
// first_active_date is still the true historical value. Filtering by that
// hidden value would let currently-inactive rows show up inside a date
// range the user can't actually see them in, so a range filter here should
// only match rows that are still displaying a real date.
function activeSinceFilterFunc(headerValue, rowValue, rowData) {
  if (!headerValue || (!headerValue.from && !headerValue.to)) return true;
  if (rowData.exploitation !== "active") return false;
  return dateRangeFilterFunc(headerValue, rowValue);
}

function dateRangeEmptyCheck(value) {
  return !value || (!value.from && !value.to);
}

// --- What each column is, shown when the mouse rests on its name ---
// Set as native title attributes once the table is built (see tableBuilt
// below). "\n" starts a new line in the tooltip.
//
// Between the two "shared column help" marks is the wording for the
// columns KEV Cross-Catalog Viewer has too. That page carries the same
// lines, character for character: change them here, change them there.
// >>> shared column help
const HELP_CVE_ID = "The CVE identifier. Links to the CVE record on cve.org.";
const HELP_DATE_PUBLISHED = "When the CVE record was published on cve.org.";
const HELP_CVSS_SCORE = "CVSS base score: how severe the flaw is, from 0.0 to 10.0 "
  + "(Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9).\n"
  + "Shows the highest CVSS version available for the CVE (v4.0 > v3.1 > v3.0 > v2.0). When both the CNA "
  + "(usually the vendor) and an ADP such as CISA give a score at that version, the CNA's is used.";
const HELP_VECTOR_SOURCE = "\nFrom the same CVSS vector as CVSS Score.";
const HELP_VECTOR = {
  AV: "Attack Vector (CVSS): from where the flaw can be exploited.\n"
    + "N = Network: remotely, over the network\n"
    + "A = Adjacent: only from the same local network (same subnet, Wi-Fi, Bluetooth)\n"
    + "L = Local: from a session on the machine itself, or by getting a user to open a malicious file\n"
    + "P = Physical: by touching the device" + HELP_VECTOR_SOURCE,
  AC: "Attack Complexity (CVSS): whether the attack works at will, or needs something more.\n"
    + "L = Low: no special conditions; the attacker can expect it to work every time\n"
    + "H = High: depends on conditions the attacker does not control, or on getting past built-in protections"
    + HELP_VECTOR_SOURCE,
  AT: "Attack Requirements (CVSS v4.0 only): whether the attack depends on how the vulnerable system happens "
    + "to be deployed or running.\n"
    + "N = None: no such condition\n"
    + "P = Present: needs one, for example winning a race condition or sitting on the network path\n"
    + "No value when the score is CVSS v3.x or older." + HELP_VECTOR_SOURCE,
  PR: "Privileges Required (CVSS): the access an attacker must already have before the attack.\n"
    + "N = None: no account or login\n"
    + "L = Low: an ordinary user account\n"
    + "H = High: administrator-level access" + HELP_VECTOR_SOURCE,
  UI: "User Interaction (CVSS): whether someone other than the attacker has to do something.\n"
    + "N = None: nobody has to do anything\n"
    + "R = Required: a user has to take some action (CVSS v3.x)\n"
    + "P = Passive: a user only has to use the system as usual, such as viewing a page (CVSS v4.0)\n"
    + "A = Active: a user has to do something specific, such as opening a file or dismissing a warning (CVSS v4.0)"
    + HELP_VECTOR_SOURCE,
};
const HELP_EPSS = "EPSS (Exploit Prediction Scoring System, by FIRST.org): the estimated probability that the CVE "
  + "will be exploited in the wild in the next 30 days.\n"
  + "Updated daily. Each value links to FIRST.org's own data for that CVE.";
const HELP_VENDOR = "The vendor of the affected product. Long values are cut short: rest the mouse on a cell to see all of it.\n"
  + 'In the filter, | means "or": forti|cisco matches either.';
const HELP_PRODUCT = "The affected product. Long values are cut short: rest the mouse on a cell to see all of it.\n"
  + 'In the filter, | means "or": fortios|pan-os matches either.';
// <<< shared column help

// The columns only this page has. KEV Cross-Catalog Viewer has a Days
// column too, but it counts to a different date (its First Listed), so the
// wording there differs in exactly that.
// The three SSVC lines follow the definitions of the decision points
// (https://certcc.github.io/SSVC/reference/decision_points/); the values
// are spelled the way Vulnrichment writes them.
const HELP_ACTIVE_SINCE = 'The day CISA\'s assessment of Exploitation last changed to "active", taken from '
  + 'Vulnrichment\'s commit history. Shown only while Exploitation is still "active".';
const HELP_DAYS = "Days from Date Published to Active Since -- how quickly this CVE was assessed as actively exploited "
  + 'after being published. 0 means it was already assessed "active" by the day it was published. '
  + 'Shown only while Exploitation is "active".';
const HELP_EXPLOITATION = "Exploitation (SSVC decision point, assessed by CISA): the present state of exploitation, "
  + "not a prediction.\n"
  + "none = no evidence of exploitation, and no public proof of concept\n"
  + "poc = a proof of concept is public, or the way to exploit it is well known\n"
  + "active = reliable evidence that attackers are using it in the wild";
const HELP_AUTOMATABLE = "Automatable (SSVC decision point, assessed by CISA): can an attacker reliably automate the "
  + "whole attack, from finding targets to exploiting them?\n"
  + "yes = all four steps can be automated: reconnaissance, weaponization, delivery, exploitation\n"
  + "no = at least one of them cannot";
const HELP_TECHNICAL_IMPACT = "Technical Impact (SSVC decision point, assessed by CISA): what exploiting the flaw "
  + "gives the attacker.\n"
  + "partial = limited control over the affected software, or exposure of some of its information\n"
  + "total = total control over the affected software, or disclosure of all information on the system";
const HELP_CWE = "CWE (Common Weakness Enumeration): the kind of flaw, for example CWE-352 is cross-site request "
  + "forgery (CSRF). Each ID links to its definition at MITRE.";
const HELP_LAST_UPDATED = "When the CVE record was last updated.";

function bodTierTooltip(exposed) {
  return `CISA BOD 26-04 remediation timeline (Appendix A, Table 1) assuming Publicly Exposed = ${exposed ? "Yes" : "No"}, ` +
    "computed from In KEV / Automatable / Technical Impact (from Vulnrichment). " +
    "N/A means Automatable or Technical Impact hasn't been assessed yet.";
}

// field -> hover text of the column's name.
const COLUMN_HELP = {
  cve_id: HELP_CVE_ID,
  date_published: HELP_DATE_PUBLISHED,
  first_active_date: HELP_ACTIVE_SINCE,
  days_publish_to_active: HELP_DAYS,
  epss_score: HELP_EPSS,
  exploitation: HELP_EXPLOITATION,
  automatable: HELP_AUTOMATABLE,
  technical_impact: HELP_TECHNICAL_IMPACT,
  cvss_score: HELP_CVSS_SCORE,
  cvss_av: HELP_VECTOR.AV,
  cvss_ac: HELP_VECTOR.AC,
  cvss_at: HELP_VECTOR.AT,
  cvss_pr: HELP_VECTOR.PR,
  cvss_ui: HELP_VECTOR.UI,
  vendor: HELP_VENDOR,
  product: HELP_PRODUCT,
  cwe: HELP_CWE,
  date_updated: HELP_LAST_UPDATED,
  bod_tier_exposed: bodTierTooltip(true),
  bod_tier_not_exposed: bodTierTooltip(false),
};

// --- CVSS vector component parsing (AV/AC/PR/UI), computed client-side ---
// Value vocabularies are fixed by the CVSS spec (v3.x and v4.0 both use
// AV/AC/PR; UI's value set differs -- v3 uses N/R, v4 adds P/A -- so the
// select for UI covers the union of both).

const VECTOR_SELECT_VALUES = {
  AV: { N: "N (Network)", A: "A (Adjacent)", L: "L (Local)", P: "P (Physical)" },
  AC: { L: "L (Low)", H: "H (High)" },
  // AT (Attack Requirements) is a CVSS v4.0-only metric -- v3.x vectors
  // have no AT component at all, so it's N/A (not just absent) for any CVE
  // whose primary vector is v3.x or earlier.
  AT: {
    N: 'N (None) <span class="cvss-hint">v4.0</span>',
    P: 'P (Present) <span class="cvss-hint">v4.0</span>',
  },
  PR: { N: "N (None)", L: "L (Low)", H: "H (High)" },
  // R only exists in CVSS v3.x; P/A only exist in v4.0 -- N is the only
  // value common to both, so it's the only one left without a version hint.
  UI: {
    N: "N (None)",
    R: 'R (Required) <span class="cvss-hint">v3.x</span>',
    P: 'P (Passive) <span class="cvss-hint">v4.0</span>',
    A: 'A (Active) <span class="cvss-hint">v4.0</span>',
  },
};

// CISA BOD 26-04 (Prioritizing Security Updates Based on Risk, June 2026),
// Appendix A Table 1 -- reproduced verbatim from the directive's own table
// image (16 combinations of 4 binary variables -> 5 remediation tiers).
// Key is "exposed,kev,automatable,total" using 1/0; see BOD_TIER_ORDER
// below for the human-readable tier strings this maps into.
const BOD_MATRIX = {
  "1,1,1,1": "3 days & forensic triage",
  "1,1,1,0": "3 days",
  "1,1,0,1": "3 days & forensic triage",
  "1,1,0,0": "14 days",
  "1,0,1,1": "3 days",
  "1,0,1,0": "14 days",
  "1,0,0,1": "14 days",
  "1,0,0,0": "60 days",
  "0,1,1,1": "3 days & forensic triage",
  "0,1,1,0": "14 days",
  "0,1,0,1": "14 days",
  "0,1,0,0": "14 days",
  "0,0,1,1": "60 days",
  "0,0,1,0": "60 days",
  "0,0,0,1": "Fix on system upgrade",
  "0,0,0,0": "Fix on system upgrade",
};

// Most to least urgent -- used both for the CSS class lookup and to give
// the header filter's checkboxes a sensible fixed order.
const BOD_TIER_ORDER = [
  "3 days & forensic triage",
  "3 days",
  "14 days",
  "60 days",
  "Fix on system upgrade",
];

// Publicly Exposed is asset-level (per the directive, answered via CISA's
// CDM/Cyber Hygiene programs), not something Vulnrichment's CVE-level data
// can ever supply. Rather than a runtime toggle (which would need to
// mutate and re-sort/re-filter/re-render all ~178k rows on every click --
// benchmarked at ~1s via replaceData, and outright hung via updateData),
// both possible answers are computed once at load time as two separate
// static columns (see bod_tier_exposed/bod_tier_not_exposed below).
//
// In KEV prefers kev_date_added (Vulnrichment's own cross-reference to the
// formal KEV catalog entry) when present -- it's never wrong when set, only
// sometimes missing -- and falls back to exploitation === "active" when
// it's absent. kev_date_added alone lags behind exploitation being assessed
// "active" by anywhere from days to several months (sometimes never
// catching up at all), since it depends on Vulnrichment's own, separate KEV
// cross-referencing pass; exploitation is Vulnrichment's more current
// signal for essentially the same underlying fact. Neither alone is a
// perfect stand-in for real KEV membership -- a small number of CVEs are
// assessed "active" without ever being formally KEV-listed (e.g.
// CVE-2022-21894) -- but this combination tracks CISA's real KEV additions
// more closely than either field would on its own. Automatable and
// Technical Impact come directly from Vulnrichment too (the directive
// explicitly defines all three this way in Appendix A note j).
function bodTierFor(row, assumeExposed) {
  if (row.automatable !== "yes" && row.automatable !== "no") return null;
  if (row.technical_impact !== "total" && row.technical_impact !== "partial") return null;
  const key = [
    assumeExposed ? "1" : "0",
    row.kev_date_added || row.exploitation === "active" ? "1" : "0",
    row.automatable === "yes" ? "1" : "0",
    row.technical_impact === "total" ? "1" : "0",
  ].join(",");
  return BOD_MATRIX[key];
}

function bodTierFormatter(cell) {
  const v = cell.getValue();
  if (!v) return '<span class="na-cell">N/A</span>';
  const tierIndex = BOD_TIER_ORDER.indexOf(v);
  return `<span class="bod-tier bod-t${tierIndex + 1}">${escapeHtml(v)}</span>`;
}

const BOD_DIRECTIVE_URL = "https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk";

// A column name that is, as a whole, a link out to a reference page (EPSS).
// Same function as KEV Cross-Catalog Viewer's. The link fills the whole
// title, so the column's hover text (see COLUMN_HELP) has to sit on the
// link itself to be seen at all. stopPropagation keeps a click on the link
// from also sorting the column.
function linkTitleFormatter(label, url, help) {
  return function () {
    const link = document.createElement("a");
    link.classList.add("header-link");
    link.href = url;
    link.target = "_blank";
    link.rel = "noopener";
    link.textContent = label;
    link.title = help || `About ${label}`;
    link.addEventListener("click", (e) => e.stopPropagation());
    return link;
  };
}

// Only the "BOD 26-04" part of the title links to the official directive
// -- the "(Exposed)"/"(Not Exposed)" suffix is plain text, rendered
// smaller/dimmer so the full title fits without wrapping or clipping.
// stopPropagation on the link's click keeps following it from also
// triggering Tabulator's click-to-sort behavior on the rest of the header.
function bodTitleFormatter(cell) {
  const fullTitle = cell.getValue();
  const match = /^(.*?)\s*(\(.*\))$/.exec(fullTitle);
  const main = match ? match[1] : fullTitle;
  const suffix = match ? match[2] : "";

  const container = document.createElement("span");

  const link = document.createElement("a");
  link.href = BOD_DIRECTIVE_URL;
  link.target = "_blank";
  link.rel = "noopener";
  link.title = "View the official BOD 26-04 directive on cisa.gov";
  link.addEventListener("click", (e) => e.stopPropagation());
  link.textContent = main;
  container.appendChild(link);

  if (suffix) {
    container.appendChild(document.createTextNode(" "));
    const suffixEl = document.createElement("span");
    suffixEl.classList.add("bod-title-suffix");
    suffixEl.textContent = suffix;
    container.appendChild(suffixEl);
  }
  return container;
}

// Same "always pin empty to the bottom regardless of sort direction"
// convention as activeOnlySorter -- rows with no SSVC assessment yet have
// no meaningful urgency ranking at all, not just a low one.
function bodTierSorter(a, b, aRow, bRow, column, dir) {
  const aEmpty = !a;
  const bEmpty = !b;
  let emptyAlign = 0;
  if (aEmpty) {
    emptyAlign = bEmpty ? 0 : -1;
  } else if (bEmpty) {
    emptyAlign = 1;
  } else {
    return BOD_TIER_ORDER.indexOf(a) - BOD_TIER_ORDER.indexOf(b);
  }
  if (dir === "asc") { emptyAlign *= -1; }
  return emptyAlign;
}

function parseVectorComponents(vector) {
  const result = {};
  if (!vector) return result;
  for (const part of vector.split("/")) {
    const idx = part.indexOf(":");
    if (idx === -1) continue;
    result[part.slice(0, idx)] = part.slice(idx + 1);
  }
  return result;
}

const columns = [
  { title: "CVE ID", field: "cve_id", headerFilter: "input", formatter: cveLinkFormatter, frozen: true },
  {
    title: "Date Published", field: "date_published", sorter: "string",
    sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: dateRangeHeaderFilter, headerFilterFunc: dateRangeFilterFunc,
    headerFilterEmptyCheck: dateRangeEmptyCheck, headerFilterLiveFilter: false,
    formatter: dateFormatter,
  },
  {
    title: "Active Since", field: "first_active_date", sorter: activeOnlySorter,
    headerFilter: dateRangeHeaderFilter, headerFilterFunc: activeSinceFilterFunc,
    headerFilterEmptyCheck: dateRangeEmptyCheck, headerFilterLiveFilter: false,
    formatter: activeSinceFormatter,
  },
  {
    title: "Days", field: "days_publish_to_active", sorter: activeOnlySorter,
    formatter: daysActiveFormatter,
  },
  {
    // Hidden by default: synced daily from FIRST.org on its own schedule,
    // separate from the 10-minute Vulnrichment poll (see fetch_epss.py) --
    // not everyone needs it, and it's not part of Vulnrichment's own data.
    title: "EPSS", field: "epss_score", visible: false,
    titleFormatter: linkTitleFormatter("EPSS", "https://www.first.org/epss/", HELP_EPSS),
    sorter: "number", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: "input", headerFilterFunc: minEpssPercentFilterFunc,
    headerFilterPlaceholder: "Min %", formatter: epssFormatter,
  },
  {
    // width matches Technical Impact below (its own natural content width)
    // so the three SSVC decision-point columns read as a visually
    // consistent group rather than each auto-sizing to its own text.
    title: "Exploitation", field: "exploitation", width: 141,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter({ none: "none", poc: "poc", active: "active" }),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
    formatter: exploitationFormatter,
  },
  {
    title: "Automatable", field: "automatable", width: 141,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter({ yes: "yes", no: "no" }),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
    formatter: naFormatter,
  },
  {
    title: "Technical Impact", field: "technical_impact", width: 141,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter({ partial: "partial", total: "total" }),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
    formatter: naFormatter,
  },
  {
    title: "CVSS Score", field: "cvss_score", sorter: "number",
    sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(CVSS_SEVERITY_SELECT_VALUES),
    headerFilterFunc: cvssSeverityFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
    formatter: cvssScoreFormatter,
  },
  {
    title: "AV", field: "cvss_av", formatter: naFormatter, visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(VECTOR_SELECT_VALUES.AV),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
  },
  {
    title: "AC", field: "cvss_ac", formatter: naFormatter, visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(VECTOR_SELECT_VALUES.AC),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
  },
  {
    title: "AT", field: "cvss_at", formatter: naFormatter, visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(VECTOR_SELECT_VALUES.AT),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
  },
  {
    title: "PR", field: "cvss_pr", formatter: naFormatter, visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(VECTOR_SELECT_VALUES.PR),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
  },
  {
    title: "UI", field: "cvss_ui", formatter: naFormatter, visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(VECTOR_SELECT_VALUES.UI),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
  },
  {
    title: "Vendor", field: "vendor", headerFilter: "input",
    headerFilterFunc: pipeOrFilterFunc, headerFilterPlaceholder: "e.g. forti|cisco|microsoft",
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    formatter: truncateFormatter(50), tooltip: fullValueTooltip,
  },
  {
    title: "Product", field: "product", headerFilter: "input",
    headerFilterFunc: pipeOrFilterFunc, headerFilterPlaceholder: "e.g. fortios|pan-os|windows",
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    formatter: truncateFormatter(50), tooltip: fullValueTooltip,
  },
  {
    title: "CWE", field: "cwe", headerFilter: "input", visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    formatter: cweFormatter, tooltip: fullValueTooltip,
  },
  {
    title: "Last Updated", field: "date_updated", sorter: "string", visible: false,
    sorterParams: { alignEmptyValues: "bottom" },
    formatter: dateFormatter,
  },
  {
    // Explicit (not auto-sized) width -- under fitDataStretch, Tabulator
    // measures each column's own actual content, and this one and its
    // sibling below don't always happen to contain the same longest tier
    // string, so auto-sizing alone can leave them a few pixels apart.
    title: "BOD 26-04 (Exposed)", field: "bod_tier_exposed", sorter: bodTierSorter, width: 180,
    titleFormatter: bodTitleFormatter,
    headerFilter: multiSelectHeaderFilter(Object.fromEntries(BOD_TIER_ORDER.map((t) => [t, t]))),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
    formatter: bodTierFormatter,
  },
  {
    // maxWidth caps it at the same width as its sibling above -- otherwise,
    // being the LAST column, fitDataStretch would grow only this one to
    // fill any leftover space on a wide window, leaving the pair visibly
    // mismatched.
    title: "BOD 26-04 (Not Exposed)", field: "bod_tier_not_exposed", sorter: bodTierSorter,
    width: 180, maxWidth: 180,
    titleFormatter: bodTitleFormatter,
    headerFilter: multiSelectHeaderFilter(Object.fromEntries(BOD_TIER_ORDER.map((t) => [t, t]))),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: multiSelectEmptyCheck,
    formatter: bodTierFormatter,
  },
];

const table = new Tabulator("#cve-table", {
  layout: "fitDataStretch",
  height: "75vh",
  columns,
  placeholder: "No data",
  columnDefaults: { headerFilterLiveFilter: true },
  initialSort: [{ column: "first_active_date", dir: "desc" }],
});

// Puts the current sort/filters/hidden-columns into a single `state` query
// param (via history.replaceState -- no reload, no new history entries) so
// copying the URL reproduces the exact view for someone else. Restoring on
// load only touches column headers/filter values, not the ~178k rows of
// data itself, so this costs the same as a user clicking/typing those same
// filters by hand -- it doesn't scale with row count.
function getShareableState() {
  return {
    sorters: table.getSorters().map((s) => ({ field: s.field, dir: s.dir })),
    filters: table.getHeaderFilters(),
    hidden: table.getColumns().map((c) => c.getField()).filter((f) => f && !table.getColumn(f).isVisible()),
  };
}

// dataFiltered/dataSorted both fire once as an intrinsic part of the
// initial setData() call, before restoreStateFromURL()'s own
// setHeaderFilterValue/setSort calls (made earlier, at tableBuilt time,
// before there was any data to filter/sort) have actually taken effect --
// without this guard, that first automatic firing would overwrite a
// shared URL's `state` param with an empty snapshot before the real
// restore ever got a chance to run.
let initialLoadComplete = false;

function updateURLFromState() {
  if (!initialLoadComplete) return;
  const state = getShareableState();
  const hasState = state.sorters.length > 0 || state.filters.length > 0 || state.hidden.length > 0;
  const url = new URL(location.href);
  if (hasState) {
    url.searchParams.set("state", JSON.stringify(state));
  } else {
    url.searchParams.delete("state");
  }
  history.replaceState(null, "", url);
}

// Custom header filter editors (multiselect-*, range-filter) keep their own
// DOM/selection state that setHeaderFilterValue() alone won't touch, so a
// restored filter would apply correctly but LOOK unset. Driving them
// through their own checkbox/flatpickr APIs keeps the visible control in
// sync with the filter it's actually applying, same as a user's own click.
function restoreStateFromURL() {
  const raw = new URLSearchParams(location.search).get("state");
  if (!raw) return;
  let state;
  try {
    state = JSON.parse(raw);
  } catch (err) {
    return;
  }

  // Every column's visibility is set explicitly (not just hiding whatever
  // is listed) -- several columns (AV/AC/AT/PR/UI, CWE, Last Updated)
  // default to hidden, so a column the sharer had un-hidden needs an
  // explicit show() here; leaving it untouched would keep it at its
  // built-in default instead of the shared state.
  const hidden = new Set(state.hidden || []);
  for (const col of table.getColumns()) {
    const field = col.getField();
    if (!field || field === "cve_id") continue;
    if (hidden.has(field)) col.hide(); else col.show();
  }

  for (const f of state.filters || []) {
    const col = table.getColumn(f.field);
    if (!col) continue;
    const headerEl = col.getElement();

    if (f.value && typeof f.value === "object" && !Array.isArray(f.value)) {
      // Date range: apply the filter FIRST -- setHeaderFilterValue turned
      // out to redraw/reset this custom editor's own DOM as a side effect,
      // which was silently wiping out Flatpickr's display when done in the
      // other order. Flatpickr initializes inside the header filter's
      // onRendered callback (not guaranteed to have run yet here in
      // tableBuilt) and setHeaderFilterValue's redraw is likewise not
      // guaranteed synchronous, so the display update retries briefly
      // rather than assuming either has already happened.
      table.setHeaderFilterValue(f.field, f.value);
      const dates = [f.value.from, f.value.to].filter(Boolean);
      (function setFlatpickrDate(attemptsLeft) {
        const input = headerEl.querySelector(".range-filter input");
        if (input && input._flatpickr) {
          input._flatpickr.setDate(dates, false);
        } else if (attemptsLeft > 0) {
          setTimeout(() => setFlatpickrDate(attemptsLeft - 1), 20);
        }
      })(15);
    } else if (Array.isArray(f.value)) {
      // Multi-select: check the matching boxes through their own change
      // event so the trigger button's label and the actual filter both
      // update exactly as if the user had clicked them.
      const checkboxes = headerEl.querySelectorAll(".multiselect-option input");
      for (const checkbox of checkboxes) {
        if (f.value.includes(checkbox.value) && !checkbox.checked) {
          checkbox.checked = true;
          checkbox.dispatchEvent(new Event("change"));
        }
      }
    } else {
      // Plain built-in "input" editors (Vendor/Product/CVE ID/CWE/Min
      // score) -- Tabulator keeps these in sync on its own.
      table.setHeaderFilterValue(f.field, f.value);
    }
  }

  if (state.sorters && state.sorters.length) {
    // getSorters() returns {field, dir}; setSort() takes {column, dir} --
    // an asymmetric API, not a typo.
    table.setSort(state.sorters.map((s) => ({ column: s.field, dir: s.dir })));
  }
}

// Native title attributes, not Tabulator's headerTooltip -- that module
// tracks one shared popup across all columns and doesn't reliably hide it
// when the mouse moves directly from a tooltipped header to a
// non-tooltipped one (when CVSS Score was the only column with a text, it
// leaked onto AV/AC/AT/PR/UI). A native tooltip is scoped to its exact
// element by the browser itself.
table.on("tableBuilt", () => {
  // Before the column-toggle checkboxes are built below, so their checked
  // state already reflects any columns a shared URL hid.
  restoreStateFromURL();

  // Say on hover what each column is (see COLUMN_HELP). Most of a
  // BOD 26-04 name is a link, and over a link the browser shows the link's
  // own title, not the name's: so the link gets the column's text too,
  // followed by what it already said about itself. The EPSS name is a
  // link that was made with the column's text as its title (see
  // linkTitleFormatter), and is left as it is.
  for (const [field, help] of Object.entries(COLUMN_HELP)) {
    const helpTitleEl = table.getColumn(field).getElement().querySelector(".tabulator-col-title");
    if (!helpTitleEl) continue;
    helpTitleEl.title = help;
    const link = helpTitleEl.querySelector("a[title]");
    if (link && link.title !== help) link.title = `${help}\n${link.title}`;
  }

  // Lets a user hide columns they don't care about, on any screen size --
  // a manual alternative to Tabulator's own device-width-driven
  // responsiveLayout, which fought badly with fitDataStretch on resize
  // (see git history). CVE ID is left out since it's frozen/always needed
  // to identify a row at all.
  const columnTogglePanel = document.getElementById("column-toggle-panel");
  for (const col of table.getColumns()) {
    const field = col.getField();
    if (!field || field === "cve_id") continue;
    const label = document.createElement("label");
    label.classList.add("column-toggle-option");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = col.isVisible();
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) col.show(); else col.hide();
      updateURLFromState();
    });
    label.appendChild(checkbox);
    label.appendChild(document.createTextNode(" " + col.getDefinition().title));
    // The same hover text as on the column's name: the columns with an
    // abbreviation for a name (EPSS, AV, AC, ...) start hidden, so this
    // list is where a visitor first meets them.
    if (COLUMN_HELP[field]) label.title = COLUMN_HELP[field];
    columnTogglePanel.appendChild(label);
  }

  // "No data" (the placeholder set above) is meant for a genuinely empty
  // result -- e.g. filters that match nothing -- not for "hasn't loaded
  // yet", which looks identical and reads as the site being broken.
  // table.alert() is a separate overlay that can cover that first-load
  // window without touching the placeholder's own meaning. Cleared once
  // setData succeeds (or replaced with an error message on failure) below.
  table.alert("Loading data…");
});

// A plain reload with no `state` query param already goes through the
// exact same path a fresh visit takes -- no need to hand-roll code to
// clear every filter/sorter/hidden column individually.
document.getElementById("reset-view-btn").addEventListener("click", () => {
  location.href = location.pathname;
});

// Reads location.href fresh at click time (not a static href baked in
// ahead of time) so sharing also carries along whatever filtered/sorted
// view is currently active via ?state=, same link a user would get from
// the address bar itself.
const SHARE_TEXT = "Vulnrichment Viewer -- filter CISA's Vulnrichment CVE data by exploitation status and CVSS, with BOD 26-04 remediation deadlines.";

function setupShareLink(id, buildUrl) {
  const el = document.getElementById(id);
  if (!el) return;
  el.addEventListener("click", (e) => {
    e.preventDefault();
    window.open(buildUrl(location.href, SHARE_TEXT), "_blank", "noopener");
  });
}

setupShareLink("share-x", (url, text) =>
  `https://twitter.com/intent/tweet?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`);
setupShareLink("share-linkedin", (url) =>
  `https://www.linkedin.com/sharing/share-offsite/?url=${encodeURIComponent(url)}`);
setupShareLink("share-reddit", (url, text) =>
  `https://www.reddit.com/submit?url=${encodeURIComponent(url)}&title=${encodeURIComponent(text)}`);
setupShareLink("share-whatsapp", (url, text) =>
  `https://wa.me/?text=${encodeURIComponent(text + " " + url)}`);
// The link LINE documents for a share button with an icon of one's own:
// https://developers.line.biz/en/docs/line-social-plugins/install-guide/using-line-share-buttons/
setupShareLink("share-line", (url, text) =>
  `https://social-plugins.line.me/lineit/share?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`);
// The two ways to share that Facebook documents need its script loaded on
// the page (Share Button) or a registered app id (Share Dialog). This
// plain link needs neither, and is not in those documents. Like LinkedIn
// it takes only the URL: the preview text comes from the og: tags.
setupShareLink("share-facebook", (url) =>
  `https://www.facebook.com/sharer/sharer.php?u=${encodeURIComponent(url)}`);

const columnToggleBtn = document.getElementById("column-toggle-btn");
const columnTogglePanelEl = document.getElementById("column-toggle-panel");
columnToggleBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  columnTogglePanelEl.hidden = !columnTogglePanelEl.hidden;
});
document.addEventListener("click", (e) => {
  if (!columnTogglePanelEl.hidden && !columnTogglePanelEl.contains(e.target) && e.target !== columnToggleBtn) {
    columnTogglePanelEl.hidden = true;
  }
});

let totalRowCount = 0;
const filterCountEl = document.getElementById("filter-count");

// Fires on every header-filter change (and once on initial load) with the
// full set of rows currently passing all filters -- not just the visible
// page -- so this always matches what "Export CSV" would actually export.
table.on("dataFiltered", (filters, rows) => {
  filterCountEl.textContent = rows.length === totalRowCount
    ? `${totalRowCount.toLocaleString()} rows`
    : `${rows.length.toLocaleString()} / ${totalRowCount.toLocaleString()} rows match`;
  updateURLFromState();
});

table.on("dataSorted", () => {
  updateURLFromState();
});

// No cap on how many rows can be exported. Until 2026-12-16 there was one
// (5,000 rows) -- a guard against exporting the whole dataset by accident,
// not a technical limit. Measured that day on the live page (240,095 rows,
// desktop Edge): 5,000 rows take 0.1s, 50,000 about 1s, and all of them
// 5-6s for a 40MB file (55MB with every column shown); about ten times as
// long with the CPU throttled 4x.
//
// table.download() builds the whole file in one go, and the page cannot
// repaint until it returns. So the button first says what is happening and
// is switched off, and the download starts only once the browser has
// painted that: two animation frames, because the first callback runs
// before the paint and the second after it.
//
// The button stays off for a moment after the file has been handed to the
// browser. Clicks made while the page was frozen are only delivered once
// it is free again, and each would otherwise start the same export over.
const exportButton = document.getElementById("export-csv");
const EXPORT_BUTTON_LABEL = exportButton.textContent;   // "Export CSV", as index.html has it
const EXPORT_BUTTON_BUSY_LABEL = "Exporting…";

exportButton.addEventListener("click", () => {
  // Hold the button at the width it has now, so the buttons beside it do
  // not move while its label is different.
  exportButton.style.width = `${exportButton.getBoundingClientRect().width}px`;
  exportButton.disabled = true;
  exportButton.textContent = EXPORT_BUTTON_BUSY_LABEL;

  requestAnimationFrame(() => requestAnimationFrame(() => {
    try {
      // Exports the rows currently passing all header filters, in their
      // current sort order -- not just the ones drawn on screen.
      table.download("csv", "vulnviewer-export.csv");
    } finally {
      setTimeout(() => {
        exportButton.textContent = EXPORT_BUTTON_LABEL;
        exportButton.disabled = false;
        exportButton.style.width = "";
      }, 500);
    }
  }));
});

// >>> shared CVE list
// =====================================================================
// The visitor's own list of CVE IDs
//
// "Paste CVE list" in the toolbar opens a dialog. Any text pasted there
// (a scanner report, say) is searched for CVE IDs, and the table is then
// limited to those CVEs -- on top of whatever the header filters do; they
// are left alone.
//
// The list is not sent anywhere. It is written after the # of the link in
// the address bar, so that the link shows the same list to whoever opens
// it, just as it shows them the same filters (see "The list in the link"
// below). A browser does not send that part of a link to the site: the
// list goes only to the people the link is given to. (As first published,
// on 2026-12-22, the list was kept out of the link.)
//
// Vulnrichment Viewer and KEV Cross-Catalog Viewer carry the same code
// between the two "shared CVE list" marks, character for character,
// except for what sits between the "this page" marks: change the rest
// here, change it there.
// =====================================================================
const cveListControlsEl = document.getElementById("cve-list-controls");
const cveListOpenBtn = document.getElementById("cve-list-open");
const cveListChipEl = document.getElementById("cve-list-chip");
const cveListEditBtn = document.getElementById("cve-list-edit");
const cveListRemoveBtn = document.getElementById("cve-list-remove");
const cveListDialog = document.getElementById("cve-list-dialog");
const cveListForm = document.getElementById("cve-list-form");
const cveListInput = document.getElementById("cve-list-input");
const cveListSummaryEl = document.getElementById("cve-list-summary");
const cveListCopyBtn = document.getElementById("cve-list-copy-missing");
const cveListCancelBtn = document.getElementById("cve-list-cancel");
const cveListApplyBtn = document.getElementById("cve-list-apply");
const cveListWhereEl = document.getElementById("cve-list-where");

// Used only when all of it is there: the markup (index.html), its rules
// (style.css sets --cve-list-ready on the dialog) and a browser that has
// <dialog>. Right after a deploy this script can meet the previous
// index.html or style.css in a returning visitor's browser (GitHub Pages
// lets it keep each file for 10 minutes); the button then stays hidden.
const cveListAvailable = Boolean(
  cveListControlsEl && cveListOpenBtn && cveListChipEl && cveListEditBtn && cveListRemoveBtn
  && cveListDialog && typeof cveListDialog.showModal === "function"
  && cveListForm && cveListInput && cveListSummaryEl && cveListCopyBtn && cveListCancelBtn && cveListApplyBtn
  && getComputedStyle(cveListDialog).getPropertyValue("--cve-list-ready").trim() === "1");

// Putting the list in the link came later, and is checked for on its own,
// for the same reason. The index.html from before it says in the dialog
// that the list is not part of the link: with that one, the list is then
// kept out of the link, and a list in a link is not read. The index.html
// that goes with this script leaves that sentence to this script (the
// empty #cve-list-where).
const cveListLinkAvailable = Boolean(cveListAvailable && cveListWhereEl);

// >>> this page
// The order the table is put in when a list is applied: BOD 26-04 deadline
// for a publicly exposed asset, most urgent first; within one deadline, the
// most recently exploited first. (Tabulator takes the sorter that matters
// most last.) null would leave the order as it is.
const CVE_LIST_SORT = [{ column: "first_active_date", dir: "desc" }, { column: "bod_tier_exposed", dir: "asc" }];

// After the counts in the dialog: why an ID may be missing from the table.
const CVE_LIST_MISSING_NOTE = "Vulnrichment does not cover every CVE.";

// Whether the link this page was opened with says how the table is sorted
// (a list that came in the same link then leaves the order to it, and
// CVE_LIST_SORT is not applied).
const CVE_LIST_LINK_HAS_SORT = new URLSearchParams(location.search).has("state");
// <<< this page

// A Set of CVE IDs while a list is applied, null otherwise. The filter is
// attached to the table for good and keeps every row while there is no
// list; Tabulator combines it with the header filters.
let cveListIds = null;
let cveListInLink = false;      // whether that list is also written into the link

function cveListFilter(rowData) {
  return !cveListIds || cveListIds.has(rowData.cve_id);
}

table.on("tableBuilt", () => table.addFilter(cveListFilter));

// Every CVE ID in a text, each once, in the standard spelling and in the
// order they first appear. Takes any letter case, the dashes that word
// processors and PDFs put where a hyphen was, and underscores (file
// names). An ID must not run on from a letter or a digit before it.
const CVE_ID_RE = /(?:^|[^A-Za-z0-9])CVE[-_\u2010-\u2015\u2212\uFF0D](\d{4})[-_\u2010-\u2015\u2212\uFF0D](\d{4,})/gi;

function extractCveIds(text) {
  const ids = new Set();
  for (const match of String(text).matchAll(CVE_ID_RE)) ids.add(`CVE-${match[1]}-${match[2]}`);
  return Array.from(ids);
}

// ---- The list in the link ------------------------------------------------
// Written after the # of the link, as "#cves=<list>~<check>".
//
// <list>: the IDs by year, the years joined by "~". A year is "2024-" and
// then its numbers, smallest first, joined by ".": the first number as it
// is, each later one as its distance from the one before, all in base 36.
// CVE-2024-3400, CVE-2024-21887 and CVE-2026-0708 make
// "2024-2mg.e9j~2026-jo". Only characters that nothing has to escape in a
// link, and far fewer of them: measured on the two viewers' data
// (2026-12-22), 100 IDs with numbers close to each other take 222 to 279
// characters and 1,000 IDs about 2,500, where the IDs spelled out take
// 1,400 and 14,000. (A number written with more zeros in front than an
// ID has, as in CVE-2024-00123, keeps them: each is a "0" in front of its
// step.)
//
// <check>: 4 characters worked out from <list>. A link that was cut off
// or changed on its way does not pass, and is then not applied at all:
// part of a list would look like the answer for the whole of it.
//
// A link written by hand may spell the IDs out instead
// ("#cves=CVE-2024-3400,CVE-2026-0708"). Those carry no check.
const CVE_LIST_LINK_KEY = "cves";
const CVE_LIST_LINK_MAX = 1000;   // the most IDs a list may have to be put in the link

function cveListCheck(list) {
  let sum = 0;
  for (let i = 0; i < list.length; i++) sum = (sum * 31 + list.charCodeAt(i)) % 1679616;   // 36^4
  return sum.toString(36).padStart(4, "0");
}

// "" when there is nothing to write. (A number of 16 digits or more is
// left out: no CVE ID is that long, and it could not be counted exactly.)
function encodeCveList(ids) {
  const byYear = new Map();
  for (const id of ids) {
    const m = /^CVE-(\d{4})-(\d{4,15})$/.exec(id);
    if (!m) continue;
    const n = Number(m[2]);
    const zeros = m[2].length - String(n).padStart(4, "0").length;   // more zeros in front than the ID has
    if (!byYear.has(m[1])) byYear.set(m[1], []);
    byYear.get(m[1]).push({ n, zeros });
  }
  if (byYear.size === 0) return "";
  const list = Array.from(byYear.keys()).sort().map((year) => {
    let before = 0;
    const steps = byYear.get(year).sort((a, b) => a.n - b.n || a.zeros - b.zeros).map(({ n, zeros }) => {
      const step = "0".repeat(zeros) + (n - before).toString(36);
      before = n;
      return step;
    });
    return `${year}-${steps.join(".")}`;
  }).join("~");
  return `${list}~${cveListCheck(list)}`;
}

// The IDs of a list as a link has it, or null when it is not whole.
function decodeCveList(value) {
  if (/^\s*CVE/i.test(value)) {
    const spelled = extractCveIds(value);
    return spelled.length ? spelled : null;
  }
  const text = value.trim().toLowerCase();
  const cut = text.lastIndexOf("~");
  if (cut < 1 || cveListCheck(text.slice(0, cut)) !== text.slice(cut + 1)) return null;
  const ids = [];
  for (const group of text.slice(0, cut).split("~")) {
    const m = /^(\d{4})-([0-9a-z]+(?:\.[0-9a-z]+)*)$/.exec(group);
    if (!m) return null;
    let n = 0;
    for (const step of m[2].split(".")) {
      // A step of nothing but zeros is 0, with one zero fewer in front.
      const zeros = /^0+$/.test(step) ? step.length - 1 : step.length - step.replace(/^0+/, "").length;
      n += parseInt(step.slice(zeros), 36);
      if (!Number.isSafeInteger(n)) return null;
      ids.push(`CVE-${m[1]}-${"0".repeat(zeros)}${String(n).padStart(4, "0")}`);
    }
  }
  return ids;
}

// What the link says about a list: null (nothing), { ids } or
// { damaged: true }.
function readCveListFromUrl() {
  const prefix = `#${CVE_LIST_LINK_KEY}=`;
  if (!location.hash.startsWith(prefix)) return null;
  let ids = null;
  try {
    ids = decodeCveList(decodeURIComponent(location.hash.slice(prefix.length)));
  } catch (err) {
    // not even text: damaged
  }
  return ids ? { ids } : { damaged: true };
}

// Puts the list into the link, or takes it out. The rest of the link (the
// view: filters, sort order, columns) is not touched here, and the code
// that writes the view leaves the part after # as it finds it.
function writeCveListToUrl(value) {
  const url = new URL(location.href);
  if (!value && !url.hash.startsWith(`#${CVE_LIST_LINK_KEY}=`)) return;   // nothing of ours there
  url.hash = value ? `${CVE_LIST_LINK_KEY}=${value}` : "";
  history.replaceState(null, "", url);
}

let cveListRows = null;         // the table's data, as the page handed it over (see cveListReady)
let knownIds = null;            // every CVE ID in it; built when first needed (cveListKnown)
let dialogIds = [];             // the IDs in the dialog's text at the moment
let dialogMissing = [];         // those of them that are not in the table's data
let sortBeforeCveList = null;   // the sort order from before the list was applied
let cveListLinkDamaged = false; // the link the page was opened with has a list that is not whole

// Every CVE ID in the table's data. Read from the rows the page loaded,
// not from table.getData(): that one hands out a copy of every row, which
// on Vulnrichment Viewer's 240,000 rows took 4 seconds, where this takes
// about 0.1 (measured 2026-12-22). Those 4 seconds used to pass between
// the first press of "Paste CVE list" and the dialog.
function cveListKnown() {
  if (!knownIds) knownIds = new Set(cveListRows.map((row) => row.cve_id));
  return knownIds;
}

// In the dialog, after index.html's "Your list is not sent anywhere.":
// where the list does go.
const CVE_LIST_IN_LINK_NOTE = "It becomes part of the link in the address bar, which the Share buttons also use: "
  + "whoever gets the link sees the list.";
const CVE_LIST_NOT_IN_LINK_NOTE = `It is too long to put in the link (a link carries up to ${CVE_LIST_LINK_MAX.toLocaleString()} CVE IDs), `
  + "so it stays in this browser tab only.";
const CVE_LIST_LINK_DAMAGED = "The CVE list in this link is damaged or cut off, so it was not applied. "
  + "Ask for the link again, or paste the list here.";

// A list in the link the page is opened with is taken before the data
// arrives: the table is then limited to it from its first drawing on. The
// chip follows once the data is in (cveListReady). Until then nothing else
// can have set a list -- the button is still off.
function takeCveListFromUrl() {
  const linked = cveListLinkAvailable ? readCveListFromUrl() : null;
  cveListIds = linked && linked.ids ? new Set(linked.ids) : null;
  cveListInLink = Boolean(cveListIds);
  cveListLinkDamaged = Boolean(linked && linked.damaged);
}

takeCveListFromUrl();

function refreshCveListSummary() {
  dialogIds = extractCveIds(cveListInput.value);
  // The table's IDs are only asked for once there is an ID to look up: the
  // dialog itself then opens at once, and the moment it takes to collect
  // them (see cveListKnown) falls where text has just been pasted.
  const known = dialogIds.length ? cveListKnown() : null;
  dialogMissing = known ? dialogIds.filter((id) => !known.has(id)) : [];
  const total = dialogIds.length;
  const missing = dialogMissing.length;
  if (total === 0) {
    cveListSummaryEl.textContent = cveListInput.value.trim() ? "No CVE IDs in this text." : "No CVE IDs yet.";
  } else {
    cveListSummaryEl.textContent = `${total.toLocaleString()} CVE ${total === 1 ? "ID" : "IDs"} found: `
      + `${(total - missing).toLocaleString()} in this table, ${missing.toLocaleString()} not. ${CVE_LIST_MISSING_NOTE}`;
  }
  cveListApplyBtn.disabled = total === 0;
  cveListCopyBtn.hidden = missing === 0;
  cveListCopyBtn.textContent = `Copy the ${missing.toLocaleString()} not in this table`;
  if (cveListLinkAvailable) {
    cveListWhereEl.textContent = total > CVE_LIST_LINK_MAX ? CVE_LIST_NOT_IN_LINK_NOTE : CVE_LIST_IN_LINK_NOTE;
  }
}

function openCveListDialog() {
  cveListInput.value = cveListIds ? Array.from(cveListIds).join("\n") : "";
  refreshCveListSummary();
  cveListDialog.showModal();
  cveListInput.focus();
}

// A link with a list that is not whole: said in the dialog, where a list
// can be pasted in its place. The table shows every CVE.
function showDamagedCveListLink() {
  if (!cveListDialog.open) openCveListDialog();
  cveListSummaryEl.textContent = CVE_LIST_LINK_DAMAGED;
}

function sortersNow() {
  return table.getSorters().map((s) => ({ column: s.field, dir: s.dir }));
}

// setSort() writes into the objects it is given (each column name becomes
// the column itself), so it always gets copies: the lists passed here are
// compared and used again.
function setSorters(sorters) {
  table.setSort(sorters.map((s) => ({ column: s.column, dir: s.dir })));
}

// The button while there is no list, the chip while there is one. (The
// has-list class is for style.css: on a narrow screen the button is not
// shown, but the chip is.) The chip says where the list is: "List in
// link" while the link carries it -- which is also what someone who
// opened such a link reads -- and "Your list" while it is in this page
// only (a list too long for a link).
function refreshCveListChip() {
  const applied = Boolean(cveListIds);
  cveListOpenBtn.hidden = applied;
  cveListChipEl.hidden = !applied;
  cveListControlsEl.classList.toggle("has-list", applied);
  if (!applied) return;
  const known = cveListKnown();
  let found = 0;
  for (const id of cveListIds) if (known.has(id)) found++;
  cveListEditBtn.textContent = `${cveListInLink ? "List in link" : "Your list"}: `
    + `${found.toLocaleString()} of ${cveListIds.size.toLocaleString()} found`;
}

// Limits the table to the CVEs of the list and puts it in CVE_LIST_SORT
// order, in one refresh of the table. The header filters stay as they are.
// The list is also written into the link, unless it is too long for one
// (a list that was in the link is then taken out). fromLink: the list was
// read from the link, which is left as it is.
function applyCveList(ids, fromLink) {
  if (!cveListIds) sortBeforeCveList = sortersNow();
  cveListIds = new Set(ids);
  const forLink = !fromLink && cveListLinkAvailable && cveListIds.size <= CVE_LIST_LINK_MAX ? encodeCveList(cveListIds) : "";
  cveListInLink = Boolean(fromLink) || forLink !== "";
  table.blockRedraw();
  try {
    table.refreshFilter();
    if (CVE_LIST_SORT) setSorters(CVE_LIST_SORT);
  } finally {
    table.restoreRedraw();
  }
  refreshCveListChip();
  if (!fromLink) writeCveListToUrl(forLink);
}

// Back to every CVE, and the list out of the link. The sort order returns
// to what it was, unless the visitor has chosen another one since. (For a
// list that came in a link there is no "what it was": the order stays.)
function removeCveList() {
  if (!cveListIds) return;
  cveListIds = null;
  cveListInLink = false;
  table.blockRedraw();
  try {
    table.refreshFilter();
    if (CVE_LIST_SORT && sortBeforeCveList && JSON.stringify(sortersNow()) === JSON.stringify(CVE_LIST_SORT)) {
      setSorters(sortBeforeCveList);
    }
  } finally {
    table.restoreRedraw();
  }
  refreshCveListChip();
  writeCveListToUrl("");
}

function copyText(text, done) {
  // For a browser without the clipboard API, or one that refuses it: a
  // selection inside the dialog, copied the old way.
  const fallback = () => {
    const holder = document.createElement("textarea");
    holder.value = text;
    cveListForm.appendChild(holder);
    holder.select();
    try {
      if (document.execCommand("copy")) done();
    } finally {
      holder.remove();
    }
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, fallback);
  } else {
    fallback();
  }
}

if (cveListAvailable) {
  cveListOpenBtn.addEventListener("click", openCveListDialog);
  cveListEditBtn.addEventListener("click", openCveListDialog);
  cveListRemoveBtn.addEventListener("click", removeCveList);
  cveListCancelBtn.addEventListener("click", () => cveListDialog.close());
  // The dialog element itself is only ever hit on its backdrop (its
  // padding is on the form inside it): a click there closes it.
  cveListDialog.addEventListener("click", (e) => {
    if (e.target === cveListDialog) cveListDialog.close();
  });

  // Counting as the text changes, but not on every keystroke of a paste
  // that can be megabytes long.
  let summaryTimer = 0;
  cveListInput.addEventListener("input", () => {
    clearTimeout(summaryTimer);
    summaryTimer = setTimeout(refreshCveListSummary, 150);
  });

  cveListCopyBtn.addEventListener("click", () => {
    copyText(dialogMissing.join("\n"), () => { cveListCopyBtn.textContent = "Copied"; });
  });

  cveListForm.addEventListener("submit", (e) => {
    e.preventDefault();
    clearTimeout(summaryTimer);
    refreshCveListSummary();   // the text may be newer than the last count
    if (dialogIds.length === 0) return;
    const ids = dialogIds;
    cveListDialog.close();
    // Narrowing the table can keep the page busy for a moment (Vulnrichment
    // Viewer has 240,000 rows): let the browser paint the closed dialog
    // first. Two frames, because the first callback runs before the paint.
    requestAnimationFrame(() => requestAnimationFrame(() => applyCveList(ids)));
  });

  if (cveListLinkAvailable) {
    // The part of the link after # changed while the page stayed: the
    // visitor opened another link to this page, or edited the address.
    // (Not this script's own writing of it: replaceState does not come
    // here.)
    window.addEventListener("hashchange", () => {
      if (!cveListRows) {   // the data is not in yet: as when the page was opened
        takeCveListFromUrl();
        return;
      }
      const linked = readCveListFromUrl();
      if (linked && linked.ids) applyCveList(linked.ids, true);
      else if (linked) showDamagedCveListLink();
      else if (cveListInLink) removeCveList();
    });
  }

  // The button is shown from the start, and switched on once the data is
  // in (cveListReady).
  cveListControlsEl.hidden = false;
}

// Called once the data is in the table, with the rows that were loaded:
// there is now something to check a list against.
function cveListReady(rows) {
  if (!cveListAvailable) return;
  cveListRows = rows;
  cveListOpenBtn.disabled = false;
  if (cveListIds) {
    // A list that came in the link (takeCveListFromUrl): the table is
    // already limited to it.
    if (CVE_LIST_SORT && !CVE_LIST_LINK_HAS_SORT) {
      sortBeforeCveList = sortersNow();
      setSorters(CVE_LIST_SORT);
    }
    refreshCveListChip();
  } else if (cveListLinkDamaged) {
    showDamagedCveListLink();
  }
}
// <<< shared CVE list

// A shard line carries only the keys that have a value (see public_row in
// scripts/export_json.py): a CVE with no CVSS has no cvss_* keys at all, and
// only an actively exploited one has first_active_date. completeRow() turns
// such a line into the row the table works with: every key this page reads,
// always in the same order, with the empty value the page has always seen
// where the line had nothing (null; "" for the three text columns; an empty
// list for cwe_ids). So nothing below has to care whether a key was written
// as null or left out, and all the row objects share one shape -- which is
// what keeps sorting and filtering 245k of them quick.
//
// It also derives AV/AC/AT/PR/UI from the primary CVSS vector and both BOD
// 26-04 timelines here, client-side (no backend/schema change needed for
// either).
//
// Shards written before the keys were trimmed (every key present, null when
// empty, plus several the page never read) give the same rows: the unread
// keys are simply not copied.
const NO_CWE_IDS = Object.freeze([]);

function completeRow(line) {
  const comp = parseVectorComponents(line.cvss_vector);
  const row = {
    cve_id: line.cve_id,
    date_published: line.date_published ?? null,
    date_updated: line.date_updated ?? null,
    first_active_date: line.first_active_date ?? null,
    days_publish_to_active: line.days_publish_to_active ?? null,
    kev_date_added: line.kev_date_added ?? null,
    epss_score: line.epss_score ?? null,
    exploitation: line.exploitation ?? null,
    automatable: line.automatable ?? null,
    technical_impact: line.technical_impact ?? null,
    cvss_score: line.cvss_score ?? null,
    cvss_severity: line.cvss_severity ?? null,
    cvss_version: line.cvss_version ?? null,
    cvss_vector: line.cvss_vector ?? null,
    cvss_av: comp.AV || null,
    cvss_ac: comp.AC || null,
    cvss_at: comp.AT || null,
    cvss_pr: comp.PR || null,
    cvss_ui: comp.UI || null,
    vendor: line.vendor ?? "",
    product: line.product ?? "",
    cwe: line.cwe ?? "",
    cwe_ids: line.cwe_ids ?? NO_CWE_IDS,
    raw_file_path: line.raw_file_path ?? null,
    bod_tier_exposed: null,
    bod_tier_not_exposed: null,
  };
  row.bod_tier_exposed = bodTierFor(row, true);
  row.bod_tier_not_exposed = bodTierFor(row, false);
  return row;
}

function parseJsonLines(text) {
  const rows = [];
  for (const line of text.split("\n")) {
    if (line) rows.push(completeRow(JSON.parse(line)));
  }
  return rows;
}

function fetchJsonl(path) {
  return fetch(path, { cache: "no-cache" }).then((res) => {
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${path}`);
    return res.text();
  }).then(parseJsonLines);
}

// "no-cache" (not "no-store") -- forces a revalidation request every load
// rather than trusting GitHub Pages' CDN cache headers blindly, but still
// lets the server return a cheap 304 when the data hasn't changed since the
// last fetch. The data updates automatically every few minutes; without
// this, a long-lived cached copy could silently show stale CVE data after a
// plain reload.
//
// The dataset is split across cves-0.jsonl .. cves-N.jsonl (see
// export_json.py -- one file per hash shard, kept under GitHub's 100MB
// per-file limit and each committed uncompressed so git can delta-compress
// between runs). GitHub Pages' CDN gzips them over the wire on its own, so
// fetch()/text() already receive plain text -- no manual
// DecompressionStream handling needed here.
fetch("data/meta.json", { cache: "no-cache" })
  .then((res) => {
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  })
  .then((meta) => {
    document.getElementById("status").textContent =
      `${meta.cve_count.toLocaleString()} records / last updated: ${trimMillis(meta.generated_at)}`;
    totalRowCount = meta.cve_count;

    const shardFetches = [];
    for (let i = 0; i < meta.shard_count; i++) {
      shardFetches.push(fetchJsonl(`data/cves-${i}.jsonl`));
    }
    return Promise.all(shardFetches);
  })
  .then((shardRowArrays) => {
    // Each row is already complete (completeRow, as its shard was parsed):
    // every key the table reads, the AV/AC/AT/PR/UI and BOD 26-04 values
    // included.
    const rows = shardRowArrays.flat();

    // dataFiltered/dataSorted fire internally as part of setData's own
    // rendering, before the promise it returns resolves -- initialLoadComplete
    // must flip only after that settles, or the guard in updateURLFromState()
    // above wouldn't actually catch that first automatic firing.
    table.setData(rows).then(() => {
      table.clearAlert();
      initialLoadComplete = true;
      cveListReady(rows);
    });
  })
  .catch((err) => {
    document.getElementById("status").textContent = `Failed to load data: ${err.message}`;
    table.alert(`Failed to load data: ${escapeHtml(err.message)}`, "error");
  });
