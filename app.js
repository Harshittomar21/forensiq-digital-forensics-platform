const state = { dashboard: null, showAllEvidence: false, evidenceVisible: 5, showAllEvents: false, query: "", transferEvidenceId: null, showAudit: false, analysisEvidenceId: null, timelineFilter: "all", timelineFrom: "", timelineTo: "", evidenceType: "all", evidenceView: "table", chartRange: "24H", previewEvidenceId: null };
const $ = (selector) => document.querySelector(selector);
const elements = {
  activeCaseId: $("#activeCaseId"), activeCaseTitle: $("#activeCaseTitle"), caseSelect: $("#caseSelect"), caseMenu: $("#caseMenu"),
  breadcrumbCase: $("#breadcrumbCase"), caseTitle: $("#caseTitle"), casePriority: $("#casePriority"), caseStatus: $("#caseStatus"), caseSummary: $("#caseSummary"),
  riskScore: $("#riskScore"), integrityScore: $("#integrityScore"), integrityCaption: $("#integrityCaption"), evidenceNavCount: $("#evidenceNavCount"), evidenceTitleCount: $("#evidenceTitleCount"), ringCount: $("#ringCount"), vaultIntegrity: $("#vaultIntegrity"), verifiedCount: $("#verifiedCount"), queuedCount: $("#queuedCount"), notificationCount: $("#notificationCount"), scanMessage: $("#scanMessage"), lastScan: $("#lastScan"),
  stagedTransfer: $("#stagedTransfer"), stagedTransferCaption: $("#stagedTransferCaption"), linkedEntityCount: $("#linkedEntityCount"), linkedEntityCaption: $("#linkedEntityCaption"),
  timelineList: $("#timelineList"), timelineFilterBtn: $("#timelineFilterBtn"), evidenceRows: $("#evidenceRows"), evidenceTableWrap: $("#evidenceTableWrap"), evidenceCards: $("#evidenceCards"), evidenceViewToggle: $("#evidenceViewToggle"), evidenceFilterBtn: $("#evidenceFilterBtn"), tableMessage: $("#tableMessage"), taskList: $("#taskList"), custodyList: $("#custodyList"), openTaskCount: $("#openTaskCount"), findingList: $("#findingList"), findingCount: $("#findingCount"), noteList: $("#noteList"),
  searchInput: $("#searchInput"), acquireDialog: $("#acquireDialog"), acquireForm: $("#acquireForm"), evidenceFile: $("#evidenceFile"), fileHint: $("#fileHint"), caseDialog: $("#caseDialog"), caseForm: $("#caseForm"), taskDialog: $("#taskDialog"), taskForm: $("#taskForm"), transferDialog: $("#transferDialog"), transferForm: $("#transferForm"), transferArtifact: $("#transferArtifact"), reportDialog: $("#reportDialog"), reportTitle: $("#reportTitle"), reportContent: $("#reportContent"),
  statusDialog: $("#statusDialog"), statusForm: $("#statusForm"), findingDialog: $("#findingDialog"), findingForm: $("#findingForm"), noteDialog: $("#noteDialog"), noteForm: $("#noteForm"), identityScreen: $("#identityScreen"), identityClose: $("#identityClose"), loginForm: $("#loginForm"), logoutBtn: $("#logoutBtn"), selectedIdentityLabel: $("#selectedIdentityLabel"), graphDialog: $("#graphDialog"), graphEntityList: $("#graphEntityList"), importFeedBtn: $("#importFeedBtn"), importDialog: $("#importDialog"), importForm: $("#importForm"), packageBtn: $("#packageBtn"), commentDialog: $("#commentDialog"), commentForm: $("#commentForm"),
  detailDrawer: $("#detailDrawer"), drawerContent: $("#drawerContent"), toast: $("#toast"), runAnalysisBtn: $("#runAnalysisBtn"), changeStatusBtn: $("#changeStatusBtn"), addFindingBtn: $("#addFindingBtn"), addNoteBtn: $("#addNoteBtn"), downloadPdf: $("#downloadPdf"), userMenu: $("#userMenu"),
  notificationsDialog: $("#notificationsDialog"), notificationList: $("#notificationList"), ackNotifications: $("#ackNotifications"), previewDialog: $("#previewDialog"), previewTitle: $("#previewTitle"), previewContent: $("#previewContent"), settingsDialog: $("#settingsDialog"), settingsForm: $("#settingsForm"), downloadBackup: $("#downloadBackup"),
};

function escapeHtml(value) { return String(value == null ? "" : value).replace(/[&<>\"]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[char])); }
function collectIndicatorValues(indicators) {
  const values = [];
  Object.keys(indicators || {}).forEach((kind) => {
    const group = indicators[kind];
    if (Array.isArray(group)) group.forEach((value) => values.push(value));
  });
  return values;
}
function iconFor(kind) {
  const common = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 3h7l4 4v14H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Z"/>';
  if (kind === "Disk image") return '<svg viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="6" rx="6.5" ry="2.5"/><path d="M5.5 6v6c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5V6M5.5 12v6c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5v-6"/></svg>';
  if (kind === "Network capture") return '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="6" cy="7" r="2"/><circle cx="18" cy="6" r="2"/><circle cx="17" cy="18" r="2"/><path d="m7.8 7 8.2-.7M7.4 8.5l8 8"/></svg>';
  if (kind === "Memory image") return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 3v3m3-3v3m3-3v3M9 18v3m3-3v3m3-3v3M3 9h3m-3 3h3m-3 3h3m12-6h3m-3 3h3m-3 3h3"/></svg>';
  return `${common}<path d="M14 3v5h5M9 13h6M9 17h4"/></svg>`;
}
async function request(url, options = {}) { const response = await fetch(url, { headers: { "Content-Type": "application/json", ...(options.headers || {}) }, ...options }); const data = await response.json().catch(() => ({})); if (!response.ok) { const error = new Error(data.error || "The request could not be completed."); error.status = response.status; throw error; } return data; }
function statusClass(status) { return status === "Verified" ? "" : status === "Integrity alert" ? "alert" : "queued"; }
function priorityClass(priority) { return priority === "Critical" ? "critical" : priority === "High" ? "high" : priority === "Low" ? "low" : "medium"; }

function renderCase(data) {
  const c = data.case;
  elements.activeCaseId.textContent = c.id; elements.activeCaseTitle.textContent = c.title; elements.breadcrumbCase.textContent = c.id; elements.caseTitle.textContent = c.title; elements.caseSummary.textContent = c.summary;
  elements.casePriority.className = `status-chip ${priorityClass(c.priority)}`; elements.casePriority.innerHTML = `<i></i>${escapeHtml(c.priority)}`; elements.caseStatus.textContent = c.status;
  elements.evidenceNavCount.textContent = c.evidence_count; elements.evidenceTitleCount.textContent = `(${c.evidence_count})`; elements.ringCount.textContent = c.evidence_count; elements.vaultIntegrity.textContent = `${data.metrics.integrity}%`;
  const currentUser = (data.auth && data.auth.user) || data.auth;
  $("#deleteCaseBtn").hidden = !currentUser || currentUser.role !== "Administrator";
  if (currentUser) { const userCard = document.querySelector(".user-card"); if (userCard) { const name = userCard.querySelector("strong"), role = userCard.querySelector("span"); if (name) name.textContent = currentUser.display_name; if (role) role.textContent = currentUser.role; } elements.downloadBackup.hidden = currentUser.role !== "Administrator"; }
}
function renderMetrics(data) {
  elements.riskScore.textContent = data.metrics.risk_score; $("#riskDial strong").textContent = data.metrics.risk_score; $("#riskDial").style.background = `conic-gradient(#ff7c82 0 ${Math.max(2, Math.min(360, data.metrics.risk_score * 3.6))}deg, #343850 0)`;
  elements.integrityScore.textContent = `${data.metrics.integrity}%`; elements.integrityCaption.textContent = `${data.metrics.fingerprinted} of ${data.metrics.evidence_total} artifacts hashed`;
  const verified = data.evidence.filter((item) => item.status === "Verified").length;
  elements.verifiedCount.textContent = verified; elements.queuedCount.textContent = data.evidence.length - verified; elements.notificationCount.textContent = data.notifications; elements.notificationCount.style.display = data.notifications ? "grid" : "none";
  elements.scanMessage.textContent = data.scan_message; elements.lastScan.textContent = data.last_scan; elements.stagedTransfer.textContent = data.metrics.staged_transfer; elements.stagedTransferCaption.textContent = data.metrics.staged_transfer_caption; elements.linkedEntityCount.textContent = data.metrics.linked_entities; elements.linkedEntityCaption.textContent = `${data.metrics.linked_entities} recorded investigation entities`;
  const retention = data.retention || {};
  $("#legalHoldCount").textContent = retention.legal_hold || 0;
  $("#retentionCount").textContent = retention.expiring || 0;
  $("#triageCount").textContent = retention.suspicious || 0;
  const score = Number(data.metrics.risk_score || 0);
  const riskLabel = score >= 75 ? "High review priority" : score >= 40 ? "Elevated review priority" : "Routine review priority";
  const riskCaption = $("#riskScore") && $("#riskScore").parentElement.querySelector("p");
  if (riskCaption) riskCaption.textContent = riskLabel;
  const pulseLabel = document.querySelector(".pulse-score > div:last-child strong");
  const pulseCaption = document.querySelector(".pulse-score > div:last-child p");
  if (pulseLabel) pulseLabel.textContent = riskLabel;
  if (pulseCaption) pulseCaption.textContent = "Rule-based case review signal";
  const insight = document.querySelector(".pulse-insight p");
  if (insight) insight.textContent = `${(data.relationships || []).length} recorded relationships · ${(data.analysis_runs || []).length} recent artifact analyses. Open the graph to inspect supporting entities.`;
  renderEvidencePulse(data);
}
function renderEvidencePulse(data) {
  const rangeHours = { "24H": 24, "7D": 168, "30D": 720 }[state.chartRange] || 24;
  const rangeMs = rangeHours * 60 * 60 * 1000;
  const opened = String((data.case && data.case.opened) || "");
  const openedDate = /^\d{4}-\d{2}-\d{2}/.test(opened) ? opened.slice(0, 10) : "";
  const datedEvents = (data.timeline || []).map((event) => {
    let timestamp = Date.parse(event.timestamp || "");
    const clock = /^(\d{1,2}):(\d{2})$/.exec(String(event.time || ""));
    if (!Number.isFinite(timestamp) && openedDate && clock) timestamp = Date.parse(`${openedDate}T${clock[1].padStart(2, "0")}:${clock[2]}:00Z`);
    return { event, timestamp };
  }).filter((item) => Number.isFinite(item.timestamp));
  const latest = datedEvents.reduce((maximum, item) => Math.max(maximum, item.timestamp), 0);
  const cutoff = latest - rangeMs;
  const bucketCount = 12;
  const counts = new Array(bucketCount).fill(0);
  let total = 0;
  datedEvents.forEach((item) => {
    if (item.timestamp < cutoff || item.timestamp > latest) return;
    const index = Math.min(bucketCount - 1, Math.floor(((item.timestamp - cutoff) / rangeMs) * bucketCount));
    counts[index] += 1;
    total += 1;
  });
  const maximum = Math.max(1, ...counts);
  const points = counts.map((count, index) => ({ x: (index / (bucketCount - 1)) * 570, y: 156 - (count / maximum) * 132 }));
  const linePath = points.map((point, index) => `${index ? "L" : "M"}${point.x.toFixed(1)} ${point.y.toFixed(1)}`).join(" ");
  const areaPath = `${linePath} L570 178 L0 178 Z`;
  const chart = $("#pulseChart");
  const line = chart && chart.querySelector(".line");
  const area = chart && chart.querySelector(".area");
  const marker = chart && chart.querySelector("circle");
  const cursor = chart && chart.querySelector(".cursor");
  if (line) line.setAttribute("d", linePath);
  if (area) area.setAttribute("d", areaPath);
  if (marker) { marker.setAttribute("cx", points[points.length - 1].x.toFixed(1)); marker.setAttribute("cy", points[points.length - 1].y.toFixed(1)); }
  if (cursor) { cursor.setAttribute("x1", points[points.length - 1].x.toFixed(1)); cursor.setAttribute("x2", points[points.length - 1].x.toFixed(1)); }
  if (chart) chart.setAttribute("aria-label", `${total} timeline events in the selected ${state.chartRange} window.`);
  const totalLabel = $("#pulseRangeTotal");
  if (totalLabel) totalLabel.textContent = `${total} event${total === 1 ? "" : "s"}`;
  const labels = state.chartRange === "24H" ? ["−24h", "−18h", "−12h", "−6h", "Now"] : state.chartRange === "7D" ? ["−7d", "−5d", "−3d", "−1d", "End"] : ["−30d", "−21d", "−14d", "−7d", "End"];
  document.querySelectorAll(".chart-axis span").forEach((label, index) => { if (labels[index]) label.textContent = labels[index]; });
}
function renderCaseMenu(data) { elements.caseMenu.innerHTML = data.cases.map((item) => `<button type="button" data-case="${escapeHtml(item.id)}" ${item.id === data.case.id ? "aria-current='true'" : ""}><b>${escapeHtml(item.id)}</b><span>${escapeHtml(item.title)} · ${escapeHtml(item.status)}</span></button>`).join(""); }
function renderTimeline(data) {
  const filterKinds = { all: null, evidence: ["evidence"], alerts: ["alert"], artifacts: ["artifact"], network: ["network"] };
  const categoryMatching = state.timelineFilter === "bookmarks" ? data.timeline.filter((item) => item.bookmarked) : (filterKinds[state.timelineFilter] ? data.timeline.filter((item) => filterKinds[state.timelineFilter].includes(item.kind)) : data.timeline);
  const matching = categoryMatching.filter((item) => { const stamp = String(item.timestamp || item.time || ""); const datePart = /^\d{4}-\d{2}-\d{2}/.test(stamp) ? stamp.slice(0, 10) : ""; return (!state.timelineFrom || (datePart && datePart >= state.timelineFrom)) && (!state.timelineTo || (datePart && datePart <= state.timelineTo)); });
  const timeline = state.showAllEvents ? matching : matching.slice(0, 5);
  elements.timelineList.innerHTML = timeline.length ? timeline.map((item) => `<article class="timeline-item"><time class="timeline-time">${escapeHtml(item.time)}</time><span class="timeline-rail"><i class="timeline-dot ${escapeHtml(item.kind)}"></i></span><div class="timeline-content"><strong>${escapeHtml(item.title)}</strong><p>${escapeHtml(item.detail)}</p></div><button class="timeline-bookmark ${item.bookmarked ? "is-bookmarked" : ""}" type="button" data-bookmark="${escapeHtml(item.event_key)}" aria-label="${item.bookmarked ? "Remove timeline bookmark" : "Bookmark timeline event"}">${item.bookmarked ? "★" : "☆"}</button></article>`).join("") : '<p class="empty-state">No case events match this timeline view.</p>';
  $("#showAllEvents").innerHTML = state.showAllEvents ? 'Collapse timeline <span>↑</span>' : 'Show full timeline <span>↓</span>';
  if (elements.timelineFilterBtn) elements.timelineFilterBtn.querySelector("span").textContent = ({ all: "All events", evidence: "Evidence", alerts: "Alerts", artifacts: "Artifacts", network: "Network", bookmarks: "Bookmarked" }[state.timelineFilter] || "All events");
}
function filteredEvidence(data) { const query = state.query.trim().toLowerCase(); return data.evidence.filter((item) => { const indicators = collectIndicatorValues(item.indicators); const matchesQuery = !query || [item.id, item.name, item.kind, item.source, item.hash, item.custodian, ...(item.tags || []), ...indicators].join(" ").toLowerCase().includes(query); const matchesType = state.evidenceType === "all" || item.kind === state.evidenceType; return matchesQuery && matchesType; }); }
function renderEvidence(data) {
  const filtered = filteredEvidence(data), visible = filtered.slice(0, state.showAllEvidence ? state.evidenceVisible : 5);
  const rows = visible.map((item) => { const tags = (item.tags || []).slice(0, 2).map((tag) => `<span class="tag">${escapeHtml(tag)}</span>`).join(""); const triage = item.suspicious ? `<small class="triage-flag">Review · ${Number(item.triage_score || 0)}/100</small>` : ""; return `<tr data-evidence="${escapeHtml(item.id)}"><td><div class="artifact-name"><span class="file-icon">${iconFor(item.kind)}</span><div><b>${escapeHtml(item.name)}</b><span>${escapeHtml(item.id)} · ${escapeHtml(item.kind)}</span>${triage}</div></div></td><td>${escapeHtml(item.source)}${tags}</td><td class="mono">${escapeHtml(item.collected)}</td><td class="mono">${escapeHtml(item.hash)}</td><td><span class="integrity-tag ${statusClass(item.status)}">${escapeHtml(item.status)}</span></td><td><button type="button" class="row-menu" aria-label="View ${escapeHtml(item.name)}">•••</button></td></tr>`; }).join("");
  elements.evidenceRows.innerHTML = rows || '<tr><td colspan="6" class="no-results">No artifacts match this search.</td></tr>';
  elements.evidenceCards.innerHTML = visible.length ? visible.map((item) => `<article class="evidence-card" data-evidence="${escapeHtml(item.id)}"><div class="evidence-card-top"><span class="file-icon">${iconFor(item.kind)}</span><div><b>${escapeHtml(item.name)}</b><small>${escapeHtml(item.id)} · ${escapeHtml(item.kind)}</small></div><span class="integrity-tag ${statusClass(item.status)}">${escapeHtml(item.status)}</span></div><p>${escapeHtml(item.source)} · ${escapeHtml(item.collected)}</p><span class="mono">${escapeHtml(item.hash)}</span></article>`).join("") : '<p class="empty-state">No artifacts match this search.</p>';
  elements.evidenceTableWrap.hidden = state.evidenceView === "cards"; elements.evidenceCards.hidden = state.evidenceView !== "cards";
  elements.evidenceViewToggle.classList.toggle("active", state.evidenceView === "table"); elements.evidenceViewToggle.setAttribute("aria-label", state.evidenceView === "table" ? "Switch to card view" : "Switch to table view");
  const filterLabel = state.evidenceType === "all" ? "All types" : state.evidenceType;
  elements.evidenceFilterBtn.querySelector("span").textContent = filterLabel;
  elements.tableMessage.textContent = state.query || state.evidenceType !== "all" ? `Showing ${visible.length} of ${filtered.length} matching artifact${filtered.length === 1 ? "" : "s"}` : `Showing ${visible.length} of ${data.case.evidence_count} registered artifacts`;
  const hasMore = visible.length < filtered.length;
  $("#showAllEvidence").innerHTML = hasMore ? `Load more · ${filtered.length - visible.length} remaining <span>↓</span>` : (state.showAllEvidence ? 'Show sampled register <span>↑</span>' : 'Evidence register ready <span>✓</span>');
}
function renderTasks(data) {
  const tasks = data.tasks || [], open = tasks.filter((task) => task.state !== "Done").length;
  elements.openTaskCount.textContent = `(${open} open)`;
  elements.taskList.innerHTML = tasks.length ? tasks.map((task) => `<article class="task-item ${task.state === "Done" ? "done" : ""}"><button class="task-check" type="button" data-task="${escapeHtml(task.id)}" ${task.state === "Done" ? "disabled" : ""} aria-label="Mark ${escapeHtml(task.title)} complete">${task.state === "Done" ? "✓" : ""}</button><div><strong>${escapeHtml(task.title)}</strong><p>${escapeHtml(task.owner)} · ${escapeHtml(task.due)}</p></div><span>${escapeHtml(task.state)}</span></article>`).join("") : '<p class="empty-state">No tasks yet. Add the next examination step.</p>';
}
function renderFindings(data) {
  const findings = data.findings || [], notes = data.notes || [];
  elements.findingCount.textContent = `(${findings.length})`;
  const canReview = ["Reviewer", "Administrator"].includes((data.auth && data.auth.role) || (data.auth && data.auth.user && data.auth.user.role));
  elements.findingList.innerHTML = findings.length ? findings.map((finding) => `<article class="finding-item"><div class="finding-top"><strong>${escapeHtml(finding.title)}</strong><span class="finding-severity ${escapeHtml(String(finding.severity || "Medium").toLowerCase())}">${escapeHtml(finding.severity || "Medium")}</span></div><p>${escapeHtml(finding.description)}</p><small>${escapeHtml(finding.status || "Open")} · ${escapeHtml(finding.author || "Examiner")}${finding.evidence_id ? ` · ${escapeHtml(finding.evidence_id)}` : ""}${finding.reviewed_by ? ` · reviewed by ${escapeHtml(finding.reviewed_by)}` : ""}</small><div class="finding-actions">${canReview ? `<button type="button" class="plain-link" data-finding-review="approve" data-finding="${escapeHtml(finding.id)}">Approve</button><button type="button" class="plain-link" data-finding-review="reject" data-finding="${escapeHtml(finding.id)}">Reject</button>` : ""}<button type="button" class="plain-link" data-finding-comment="${escapeHtml(finding.id)}">Comment</button></div></article>`).join("") : '<p class="empty-state">No findings recorded yet. Capture a reviewable conclusion after examining an artifact.</p>';
  elements.noteList.innerHTML = notes.length ? notes.slice().reverse().map((note) => `<article class="note-item"><p>${escapeHtml(note.content)}</p><small>${escapeHtml(note.author || "Examiner")} · ${escapeHtml(note.time || "Now")}${note.evidence_id ? ` · ${escapeHtml(note.evidence_id)}` : ""}</small></article>`).join("") : '<p class="empty-state">No examiner notes yet. Record decisions and observations here.</p>';
}
function renderCustody(data) {
  const entries = state.showAudit ? data.audit : data.custody;
  $("#viewAuditBtn").innerHTML = state.showAudit ? 'Show custody <span>←</span>' : 'Audit history <span>→</span>';
  elements.custodyList.innerHTML = entries.length ? entries.slice(0, 6).map((entry) => {
    const timestamp = entry.time && entry.time.includes("T") ? new Date(entry.time).toLocaleString() : (entry.time || "—");
    const title = state.showAudit ? `${entry.action}${entry.signature ? " · signed" : " · legacy"}` : `${entry.action} · ${entry.ref}`;
    const detail = state.showAudit ? `${entry.actor} · ${entry.detail}` : `${entry.actor}${entry.receiver ? ` → ${entry.receiver}` : ""}${entry.location ? ` · ${entry.location}` : ""}`;
    return `<article class="custody-item"><span class="custody-seal">${escapeHtml(entry.seal || "LOG")}</span><div><strong>${escapeHtml(title)}</strong><p>${escapeHtml(detail)}</p></div><time>${escapeHtml(timestamp)}</time></article>`;
  }).join("") : '<p class="empty-state">No custody or audit entries for this case.</p>';
}
function renderGraphDialog(data) {
  const entities = data.entities || [];
  const relationships = data.relationships || [];
  const entityMarkup = entities.length ? entities.map((entity, index) => `<article class="graph-entity"><span class="graph-entity-index">${String(index + 1).padStart(2, "0")}</span><div><strong>${escapeHtml(entity.label || entity.name)}</strong><small>${escapeHtml(entity.type)}</small></div></article>`).join("") : '<p class="empty-state">No entities have been linked to this case yet.</p>';
  const relationshipMarkup = relationships.length ? `<h3 class="graph-modal-subhead">Recorded relationships</h3>${relationships.slice(-40).reverse().map((link) => `<article class="graph-relationship"><b>${escapeHtml(link.source)}</b><span>${escapeHtml(link.relation || "associated with")}</span><b>${escapeHtml(link.target)}</b><small>${escapeHtml(link.time || "")}${link.source_feed ? ` · ${escapeHtml(link.source_feed)}` : ""}</small></article>`).join("")}` : '<p class="graph-no-links">No explicit entity relationships have been recorded yet. Imported event fields and extracted indicators will add links.</p>';
  elements.graphEntityList.innerHTML = `<h3 class="graph-modal-subhead">Linked entities · ${entities.length}</h3>${entityMarkup}${relationshipMarkup}`;
}
function renderRelationshipGraph(data) {
  if (window.ForensiqGraph) { window.ForensiqGraph.render(data); return; }
  const visible = (data.entities || []).slice(-7);
  const center = { x: 290, y: 145 };
  const points = visible.map((entity, index) => { const angle = -Math.PI / 2 + (Math.PI * 2 * index / Math.max(visible.length, 1)); return { entity, x: center.x + Math.cos(angle) * 205, y: center.y + Math.sin(angle) * 96 }; });
  const positions = new Map(points.map((point) => [point.entity.name, point]));
  const associationEdges = points.map((point) => `<line class="graph-case-edge" x1="${center.x}" y1="${center.y}" x2="${point.x.toFixed(1)}" y2="${point.y.toFixed(1)}"><title>Entity recorded in active case</title></line>`).join("");
  const relationshipEdges = (data.relationships || []).slice(-40).map((link) => { const source = positions.get(link.source), target = positions.get(link.target); if (!source || !target) return ""; return `<line class="graph-observed-edge" x1="${source.x.toFixed(1)}" y1="${source.y.toFixed(1)}" x2="${target.x.toFixed(1)}" y2="${target.y.toFixed(1)}"><title>${escapeHtml(link.relation || "Observed relationship")}</title></line>`; }).join("");
  const nodes = points.map(({ entity, x, y }) => { const type = String(entity.type || "entity").toLowerCase().replace(/[^a-z0-9_-]/g, ""); const name = entity.label || entity.name; const shortName = String(name).length > 20 ? `${String(name).slice(0, 18)}…` : name; return `<g class="dynamic-graph-node ${type}"><title>${escapeHtml(name)} · ${escapeHtml(entity.type || "Entity")}</title><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="24"></circle><text class="dynamic-node-label" x="${x.toFixed(1)}" y="${(y + 42).toFixed(1)}" text-anchor="middle">${escapeHtml(shortName)}</text><text class="dynamic-node-type" x="${x.toFixed(1)}" y="${(y + 56).toFixed(1)}" text-anchor="middle">${escapeHtml(entity.type || "Entity")}</text></g>`; }).join("");
  const centerLabel = String(data.case.id).length > 18 ? String(data.case.id).slice(-18) : data.case.id;
  const svg = `<svg viewBox="0 0 580 280" role="img" aria-label="Live entity map for ${escapeHtml(data.case.id)}"><g>${associationEdges}${relationshipEdges}</g>${nodes}<g class="dynamic-graph-case"><circle cx="${center.x}" cy="${center.y}" r="34"></circle><text x="${center.x}" y="${center.y - 1}" text-anchor="middle">CASE</text><text x="${center.x}" y="${center.y + 13}" text-anchor="middle">${escapeHtml(centerLabel)}</text></g></svg><div class="graph-legend"><span><i class="legend-edge active"></i>Recorded event relationship</span><span><i class="legend-edge"></i>Entity in active case</span></div>`;
  $("#graphCanvas").innerHTML = svg;
}
$("#graphCanvas").addEventListener("click", event => {
  const button = event.target.closest("button[data-evidence]");
  if (button) openDetail(button.dataset.evidence);
});
function applyPreferences(preferences) {
  const prefs = preferences || {};
  document.body.dataset.theme = prefs.theme || "obsidian";
  document.body.classList.toggle("compact-evidence", Boolean(prefs.compact));
  document.body.classList.toggle("reduce-motion", Boolean(prefs.motion));
  if (elements.settingsForm) {
    elements.settingsForm.elements.theme.value = prefs.theme || "obsidian";
    elements.settingsForm.elements.compact.checked = Boolean(prefs.compact);
    elements.settingsForm.elements.motion.checked = Boolean(prefs.motion);
  }
}
function loadPreferences() {
  try { applyPreferences(JSON.parse(localStorage.getItem("forensiq.preferences") || "{}")); }
  catch (_) { applyPreferences({}); }
}
function loadSavedSearches() {
  let searches = [];
  try { searches = JSON.parse(localStorage.getItem("forensiq.savedSearches") || "[]"); } catch (_) { searches = []; }
  if (!Array.isArray(searches)) searches = [];
  $("#savedSearches").innerHTML = searches.filter((item) => typeof item === "string").map((item) => `<option value="${escapeHtml(item)}"></option>`).join("");
}
function renderNotifications(items) {
  const notifications = Array.isArray(items) ? items : [];
  elements.notificationList.innerHTML = notifications.length ? notifications.map((item) => `<article class="notification-item ${item.read ? "is-read" : ""}"><span class="notification-severity ${escapeHtml(item.severity || "info")}"></span><div><b>${escapeHtml(item.title)}</b><p>${escapeHtml(item.detail)}</p><small>${escapeHtml(item.time || "")}${item.read ? " · Read" : " · Unread"}</small></div></article>`).join("") : '<p class="empty-state">No notifications for this case.</p>';
}
async function openNotifications() {
  try {
    const result = await request("/api/notifications");
    renderNotifications(result.notifications || []);
    elements.notificationsDialog.showModal();
  } catch (error) { showToast(error.message); }
}
async function openEvidencePreview(evidenceId) {
  elements.previewTitle.textContent = `Preview · ${evidenceId}`;
  elements.previewContent.innerHTML = '<p class="empty-state">Loading bounded artifact preview…</p>';
  elements.previewDialog.showModal();
  try {
    const result = await request(`/api/evidence/${encodeURIComponent(evidenceId)}/preview`);
    const metadata = result.metadata || {};
    const summary = [metadata.format, metadata.media_type, metadata.byte_size != null ? `${metadata.byte_size.toLocaleString()} bytes` : "", metadata.entropy != null ? `entropy ${metadata.entropy}` : ""].filter(Boolean).join(" · ");
    const indicators = metadata.indicators || {};
    const indicatorChips = Object.keys(indicators).reduce((chips, kind) => {
      const values = Array.isArray(indicators[kind]) ? indicators[kind].slice(0, 8) : [];
      values.forEach((value) => chips.push(`<span class="preview-chip"><small>${escapeHtml(kind)}</small>${escapeHtml(value)}</span>`));
      return chips;
    }, []).join("");
    let preview = result.preview ? `<pre class="preview-text">${escapeHtml(result.preview)}</pre>` : '<p class="empty-state">No printable text preview is available.</p>';
    if (result.preview_data && result.preview_type && result.preview_type.startsWith("image/")) preview = `<img class="artifact-image-preview" src="data:${escapeHtml(result.preview_type)};base64,${result.preview_data}" alt="Read-only preview of ${escapeHtml(result.artifact)}" />`;
    if (result.preview_data && result.preview_type === "application/pdf") preview = `<iframe class="artifact-pdf-preview" sandbox="" title="Read-only PDF preview" src="data:application/pdf;base64,${result.preview_data}"></iframe>`;
    const archive = (metadata.archive_entries || []).length ? `<details class="preview-archive"><summary>Archive contents · ${Number(metadata.archive_count || 0)}</summary><ul>${metadata.archive_entries.slice(0, 60).map((entry) => `<li><span>${escapeHtml(entry.name)}</span><small>${Number(entry.size || 0).toLocaleString()} B</small></li>`).join("")}</ul></details>` : "";
    elements.previewTitle.textContent = `Preview · ${result.artifact || evidenceId}`;
    elements.previewContent.innerHTML = `<p class="preview-meta">${escapeHtml(summary || "Metadata-only evidence record")}</p>${preview}${indicatorChips ? `<div class="preview-indicators"><b>Extracted indicators</b><div>${indicatorChips}</div></div>` : ""}${archive}<p class="preview-disclaimer">${escapeHtml(result.disclaimer || "Read-only triage preview.")}</p>`;
  } catch (error) {
    elements.previewContent.innerHTML = `<p class="empty-state">${escapeHtml(error.message)}</p>`;
  }
}
function render(data) { state.dashboard = data; renderCase(data); renderMetrics(data); renderCaseMenu(data); renderTimeline(data); renderEvidence(data); renderTasks(data); renderFindings(data); renderCustody(data); renderGraphDialog(data); renderRelationshipGraph(data); }
function showToast(message) { elements.toast.textContent = message; elements.toast.classList.add("show"); window.clearTimeout(showToast.timer); showToast.timer = window.setTimeout(() => elements.toast.classList.remove("show"), 3400); }

const identityLabels = { "Lead examiner": "Lead examiner", Reviewer: "Peer reviewer", Administrator: "Administrator" };
function renderIdentityDirectory(users, demoAccess) {
  const roleDescriptions = { "Lead examiner": "Collect, analyze, and manage evidence", Reviewer: "Approve findings and validate conclusions", Administrator: "Govern cases, access, and workspace policy" };
  const avatar = { "Lead examiner": "LE", Reviewer: "RV", Administrator: "AD" };
  const cssClass = { "Lead examiner": "analyst-avatar", Reviewer: "reviewer-avatar", Administrator: "admin-avatar" };
  const roleOrder = { "Lead examiner": 0, Reviewer: 1, Administrator: 2 };
  const directory = (Array.isArray(users) ? users : []).slice().sort((left, right) => (roleOrder[left.role] == null ? 3 : roleOrder[left.role]) - (roleOrder[right.role] == null ? 3 : roleOrder[right.role]) || String(left.username).localeCompare(String(right.username)));
  const roles = directory.map((user) => `<button type="button" class="identity-role" data-identity-role="${escapeHtml(user.role)}" data-username="${escapeHtml(user.username)}" aria-pressed="false"><span class="role-avatar ${cssClass[user.role] || "admin-avatar"}">${avatar[user.role] || "ID"}</span><span><b>${escapeHtml(identityLabels[user.role] || user.role)}</b><small>${escapeHtml(user.display_name)} · ${escapeHtml(roleDescriptions[user.role] || "Permission-scoped workspace access")}</small></span><i>→</i></button>`).join("");
  document.querySelector(".identity-roles").innerHTML = roles || '<p class="empty-state">No active workspace identities are configured.</p>';
  document.querySelectorAll("[data-identity-role]").forEach((card) => card.addEventListener("click", () => selectIdentity(card)));
  const note = document.querySelector(".identity-demo-note span:last-child");
  if (note) note.textContent = demoAccess ? "Educational demo identities are local to this project; use the credentials in the README." : "Use the account credentials configured for this workspace.";
  if (roles) selectIdentity(document.querySelector("[data-identity-role]"));
}
async function loadIdentityDirectory() {
  try { const status = await request("/api/auth/status"); const demoAccess = status.demo_access === undefined ? Boolean(status.user && status.user.demo_access) : status.demo_access; renderIdentityDirectory(status.users, demoAccess); }
  catch (_) { /* The sign-in form remains available if the optional directory request fails. */ }
}
function selectIdentity(card) {
  document.querySelectorAll("[data-identity-role]").forEach((item) => {
    const selected = item === card;
    item.classList.toggle("is-selected", selected);
    item.setAttribute("aria-pressed", String(selected));
  });
  if (!card) return;
  elements.loginForm.elements.username.value = card.dataset.username;
  elements.loginForm.elements.password.value = "";
  elements.selectedIdentityLabel.textContent = identityLabels[card.dataset.identityRole] || card.dataset.identityRole;
}
function openIdentityScreen() {
  elements.identityScreen.hidden = false;
  document.body.classList.add("identity-open");
  elements.identityClose.hidden = !(state.dashboard && state.dashboard.auth && state.dashboard.auth.authenticated);
  elements.logoutBtn.hidden = elements.identityClose.hidden;
  const currentRole = state.dashboard && state.dashboard.auth && state.dashboard.auth.role;
  const currentCard = Array.from(document.querySelectorAll("[data-identity-role]")).find((card) => card.dataset.identityRole === currentRole) || document.querySelector("[data-identity-role]");
  selectIdentity(currentCard);
  elements.identityScreen.scrollTop = 0;
  // Avoid opening the phone keyboard and scrolling past the login heading.
  if (window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
    window.setTimeout(() => elements.loginForm.elements.username.focus({ preventScroll: true }), 0);
  }
}
function closeIdentityScreen() {
  if (!state.dashboard || !state.dashboard.auth || !state.dashboard.auth.authenticated) return;
  elements.identityScreen.hidden = true;
  document.body.classList.remove("identity-open");
  if (window.location.hash === "#login") window.location.hash = "overview";
}

function openDetail(id) {
  const item = state.dashboard && state.dashboard.evidence ? state.dashboard.evidence.find((evidence) => evidence.id === id) : null; if (!item) return;
  const fullHash = item.hash_full || `${item.algorithm} fingerprint recorded at ingest`;
  const analysisRuns = state.analysisResult && state.analysisResult.dashboard && state.analysisResult.dashboard.analysis_runs;
  const analysisSummary = (state.analysisResult && state.analysisResult.summary) || (analysisRuns && analysisRuns[0] && analysisRuns[0].summary) || "Analysis complete";
  const analysisSignals = state.analysisResult ? [...(state.analysisResult.ips || []), ...(state.analysisResult.emails || []), ...(state.analysisResult.domains || []), ...(state.analysisResult.urls || []), ...(state.analysisResult.hashes || []), ...(state.analysisResult.keywords || [])] : [];
  const analysis = state.analysisEvidenceId === item.id && state.analysisResult ? `<div class="analysis-result"><span>Artifact analysis</span><b>${escapeHtml(analysisSummary)}</b><p>${escapeHtml(analysisSignals.join(" · ") || "No high-signal indicators extracted.")}</p></div>` : "";
  const meta = item.metadata || {};
  const metaSummary = [meta.format, meta.byte_size != null ? `${meta.byte_size.toLocaleString()} bytes` : "", meta.entropy != null ? `entropy ${meta.entropy}` : "", meta.image && meta.image.width ? `${meta.image.width} × ${meta.image.height}` : "", meta.image && meta.image.make ? meta.image.make : "", meta.image && meta.image.model ? meta.image.model : "", meta.image && meta.image.datetime ? meta.image.datetime : "", meta.image && meta.image.gps_coordinates ? `GPS ${meta.image.gps_coordinates.join(", ")}` : "", meta.archive_count != null ? `${meta.archive_count} archive entries` : ""].filter(Boolean).join(" · ");
  const flags = item.suspicious ? `<div class="triage-banner"><b>Examiner review suggested · ${Number(item.triage_score || 0)}/100</b><p>${escapeHtml((item.suspicious_reasons || []).join(" · "))}</p></div>` : "";
  const controls = `<div class="drawer-actions"><button class="button secondary" type="button" data-drawer-action="preview" data-evidence="${escapeHtml(item.id)}">Preview artifact</button><button class="button secondary" type="button" data-drawer-action="analyze" data-evidence="${escapeHtml(item.id)}">Analyze artifact</button><button class="button secondary" type="button" data-drawer-action="verify" data-evidence="${escapeHtml(item.id)}">Verify SHA-256</button><button class="button secondary" type="button" data-drawer-action="transfer" data-evidence="${escapeHtml(item.id)}">Transfer custody</button>${item.file_available ? `<button class="button primary" type="button" data-drawer-action="download" data-evidence="${escapeHtml(item.id)}">Download copy</button>` : ""}</div>`;
  elements.drawerContent.innerHTML = `<div class="drawer-field"><span>Artifact</span><b>${escapeHtml(item.name)}</b></div><div class="drawer-field"><span>Evidence reference</span><b class="mono">${escapeHtml(item.id)}</b></div><div class="drawer-field"><span>Origin</span><b>${escapeHtml(item.source)}</b></div><div class="drawer-field"><span>Fingerprint</span><b class="mono hash-value">${escapeHtml(item.algorithm)} · ${escapeHtml(fullHash)}</b></div><div class="drawer-field"><span>Custodian</span><b>${escapeHtml(item.custodian)}</b></div><div class="drawer-field"><span>Acquisition</span><b>${escapeHtml(item.acquisition_method || "Not recorded")}</b><p>${item.legal_hold ? "Legal hold is active." : "No legal hold applied."}${item.retention_until ? ` Retention until ${escapeHtml(item.retention_until)}.` : ""}</p></div><div class="drawer-field"><span>Vault record</span><b>${escapeHtml(item.storage || "Demo evidence vault")}</b><p>${item.file_available ? "A local classroom copy is available for download." : "Metadata-only record. No original file was uploaded."}</p></div><div class="drawer-field"><span>Safety triage</span><b>${escapeHtml(item.scan_status || "not_scanned")} · score ${Number(item.triage_score || 0)}/100</b><p>${escapeHtml(item.scan_message || "Awaiting vault scan")}${item.duplicate_of ? ` Duplicate of ${escapeHtml(item.duplicate_of)}.` : ""}</p></div>${flags}<div class="drawer-field"><span>Artifact metadata</span><p>${escapeHtml(metaSummary || "No file metadata available yet.")}</p></div><div class="drawer-field"><span>Examiner note</span><p>${escapeHtml(item.note)}</p></div>${analysis}${controls}`;
  elements.detailDrawer.classList.add("open"); elements.detailDrawer.setAttribute("aria-hidden", "false");
}
function closeDrawer() { elements.detailDrawer.classList.remove("open"); elements.detailDrawer.setAttribute("aria-hidden", "true"); }
async function loadDashboard() { try { const data = await request("/api/dashboard"); render(data); if (data.auth && data.auth.authenticated === false) openIdentityScreen(); } catch (error) { if (error.status === 401) openIdentityScreen(); showToast(error.message); } }
async function base64File(file) {
  if (!file) return {}; if (file.size > 15_000_000) throw new Error("ForensiQ classroom vault accepts files up to 15 MB.");
  const dataUrl = await new Promise((resolve, reject) => { const reader = new FileReader(); reader.onload = () => resolve(reader.result); reader.onerror = () => reject(new Error("The selected file could not be read.")); reader.readAsDataURL(file); });
  return { file_name: file.name, file_size: formatFileSize(file.size), mime_type: file.type || "application/octet-stream", file_content: String(dataUrl).split(",")[1] };
}
function formatFileSize(bytes) { return bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`; }

elements.caseSelect.addEventListener("click", () => { const opening = elements.caseMenu.hidden; elements.caseMenu.hidden = !opening; elements.caseSelect.setAttribute("aria-expanded", String(opening)); });
elements.caseMenu.addEventListener("click", async (event) => { const button = event.target.closest("button[data-case]"); const activeCaseId = state.dashboard && state.dashboard.case && state.dashboard.case.id; if (!button || button.dataset.case === activeCaseId) return; elements.caseMenu.hidden = true; elements.caseSelect.setAttribute("aria-expanded", "false"); try { state.showAllEvidence = false; state.showAllEvents = false; state.showAudit = false; state.timelineFilter = "all"; state.evidenceType = "all"; state.evidenceView = "table"; render(await request("/api/cases/active", { method: "POST", body: JSON.stringify({ case_id: button.dataset.case }) })); showToast(`Opened ${button.dataset.case}.`); } catch (error) { showToast(error.message); } });
document.addEventListener("click", (event) => { if (!$("#casePicker").contains(event.target)) { elements.caseMenu.hidden = true; elements.caseSelect.setAttribute("aria-expanded", "false"); } });
elements.searchInput.addEventListener("input", (event) => { state.query = event.target.value; state.showAllEvidence = false; state.evidenceVisible = 5; if (state.dashboard) renderEvidence(state.dashboard); });
document.addEventListener("keydown", (event) => { if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); elements.searchInput.focus(); } if (event.key === "Escape") closeDrawer(); });
$("#showAllEvidence").addEventListener("click", () => { const matching = state.dashboard ? filteredEvidence(state.dashboard).length : 0; if (!state.showAllEvidence) { state.showAllEvidence = true; state.evidenceVisible = 10; } else if (state.evidenceVisible < matching) { state.evidenceVisible += 10; } else { state.showAllEvidence = false; state.evidenceVisible = 5; } renderEvidence(state.dashboard); });
$("#showAllEvents").addEventListener("click", () => { state.showAllEvents = !state.showAllEvents; renderTimeline(state.dashboard); });
elements.timelineFilterBtn.addEventListener("click", () => { const filters = ["all", "evidence", "alerts", "artifacts", "network", "bookmarks"]; state.timelineFilter = filters[(filters.indexOf(state.timelineFilter) + 1) % filters.length]; state.showAllEvents = true; renderTimeline(state.dashboard); showToast(`Timeline filter: ${elements.timelineFilterBtn.querySelector("span").textContent}.`); });
$("#timelineFrom").addEventListener("change", (event) => { state.timelineFrom = event.target.value; state.showAllEvents = true; renderTimeline(state.dashboard); });
$("#timelineTo").addEventListener("change", (event) => { state.timelineTo = event.target.value; state.showAllEvents = true; renderTimeline(state.dashboard); });
elements.timelineList.addEventListener("click", async (event) => { const button = event.target.closest("button[data-bookmark]"); if (!button) return; button.disabled = true; try { render(await request("/api/timeline/bookmark", { method: "POST", body: JSON.stringify({ event_key: button.dataset.bookmark }) })); showToast("Timeline bookmark updated and added to the audit history."); } catch (error) { showToast(error.message); } finally { button.disabled = false; } });
elements.evidenceRows.addEventListener("click", (event) => { const row = event.target.closest("tr[data-evidence]"); if (row) openDetail(row.dataset.evidence); });
elements.evidenceCards.addEventListener("click", (event) => { const card = event.target.closest("article[data-evidence]"); if (card) openDetail(card.dataset.evidence); });
elements.evidenceViewToggle.addEventListener("click", () => { state.evidenceView = state.evidenceView === "table" ? "cards" : "table"; renderEvidence(state.dashboard); });
elements.evidenceFilterBtn.addEventListener("click", () => { const types = ["all", ...new Set(((state.dashboard && state.dashboard.evidence) || []).map((item) => item.kind))]; state.evidenceType = types[(types.indexOf(state.evidenceType) + 1) % types.length]; state.showAllEvidence = false; state.evidenceVisible = 5; renderEvidence(state.dashboard); showToast(`Evidence filter: ${state.evidenceType === "all" ? "All types" : state.evidenceType}.`); });
$("#saveSearchBtn").addEventListener("click", () => { const value = elements.searchInput.value.trim(); if (!value) { showToast("Enter a search term before saving it."); elements.searchInput.focus(); return; } let searches = []; try { searches = JSON.parse(localStorage.getItem("forensiq.savedSearches") || "[]"); } catch (_) { searches = []; } if (!Array.isArray(searches)) searches = []; if (!searches.includes(value)) searches.unshift(value); searches = searches.slice(0, 12); try { localStorage.setItem("forensiq.savedSearches", JSON.stringify(searches)); loadSavedSearches(); showToast("Search saved in this browser."); } catch (_) { showToast("Browser storage is unavailable; this search could not be saved."); } });
elements.taskList.addEventListener("click", async (event) => { const button = event.target.closest("button[data-task]"); if (!button) return; try { render(await request(`/api/tasks/${button.dataset.task}/complete`, { method: "POST", body: "{}" })); showToast("Task marked complete and added to the case timeline."); } catch (error) { showToast(error.message); } });

$("#newCaseBtn").addEventListener("click", () => elements.caseDialog.showModal()); $("#addEvidenceBtn").addEventListener("click", () => elements.acquireDialog.showModal()); $("#addTaskBtn").addEventListener("click", () => elements.taskDialog.showModal()); elements.importFeedBtn.addEventListener("click", () => elements.importDialog.showModal());
document.querySelectorAll("[data-close]").forEach((button) => button.addEventListener("click", () => $(`#${button.dataset.close}`).close())); $("#closeDialog").addEventListener("click", () => elements.acquireDialog.close()); $("#cancelDialog").addEventListener("click", () => elements.acquireDialog.close());
elements.evidenceFile.addEventListener("change", () => { const file = elements.evidenceFile.files[0]; if (!file) { elements.fileHint.textContent = "Optional: choose a file to store a local classroom copy and calculate SHA-256."; return; } if (!elements.acquireForm.elements.name.value) elements.acquireForm.elements.name.value = file.name; elements.fileHint.textContent = `${file.name} · ${formatFileSize(file.size)} · SHA-256 will be calculated on intake`; });
elements.acquireForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.acquireForm.querySelector('[type="submit"]'), form = Object.fromEntries(new FormData(elements.acquireForm)); if (!form.name && !elements.evidenceFile.files[0]) { showToast("Enter an artifact name or choose a file."); return; } submit.textContent = "Registering…"; submit.disabled = true; try { const file = await base64File(elements.evidenceFile.files[0]); const data = await request("/api/evidence/acquire", { method: "POST", body: JSON.stringify({ ...form, ...file }) }); elements.acquireDialog.close(); elements.acquireForm.reset(); elements.fileHint.textContent = "Optional: choose a file to store a local classroom copy and calculate SHA-256."; state.showAllEvidence = true; render(data); showToast(file.file_content ? "Evidence file preserved and fingerprinted in the classroom vault." : "Artifact registered in the custody ledger."); } catch (error) { showToast(error.message); } finally { submit.textContent = "Register artifact"; submit.disabled = false; } });
elements.importForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.importForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request("/api/import", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.importForm))) })); elements.importDialog.close(); elements.importForm.reset(); showToast("Connector feed imported into the case timeline."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.caseForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.caseForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request("/api/cases", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.caseForm))) })); elements.caseDialog.close(); elements.caseForm.reset(); showToast("New case created and opened."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.taskForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.taskForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request("/api/tasks", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.taskForm))) })); elements.taskDialog.close(); elements.taskForm.reset(); showToast("Task added to the investigation workflow."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.transferForm.addEventListener("submit", async (event) => { event.preventDefault(); if (!state.transferEvidenceId) return; const submit = elements.transferForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request(`/api/evidence/${state.transferEvidenceId}/transfer`, { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.transferForm))) })); elements.transferDialog.close(); elements.transferForm.reset(); const transferred = state.transferEvidenceId; state.transferEvidenceId = null; openDetail(transferred); showToast("Custody transfer recorded and audited."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.drawerContent.addEventListener("click", async (event) => { const button = event.target.closest("button[data-drawer-action]"); if (!button) return; const { drawerAction, evidence } = button.dataset; if (drawerAction === "download") { window.location.assign(`/api/evidence/${encodeURIComponent(evidence)}/download`); return; } if (drawerAction === "preview") { openEvidencePreview(evidence); return; } if (drawerAction === "transfer") { state.transferEvidenceId = evidence; const item = state.dashboard.evidence.find((entry) => entry.id === evidence); elements.transferArtifact.textContent = `Record the next custodian and destination for ${(item && item.name) || evidence}.`; elements.transferDialog.showModal(); return; } if (drawerAction === "verify") { button.disabled = true; try { render(await request(`/api/evidence/${evidence}/verify`, { method: "POST", body: "{}" })); openDetail(evidence); showToast("SHA-256 integrity check passed and was added to custody."); } catch (error) { showToast(error.message); } finally { button.disabled = false; } } });
elements.drawerContent.addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-drawer-action=analyze]");
  if (!button) return;
  button.disabled = true;
  button.textContent = "Analyzing…";
  try {
    const result = await request("/api/analysis/artifact", { method: "POST", body: JSON.stringify({ evidence_id: button.dataset.evidence }) });
    state.analysisEvidenceId = button.dataset.evidence;
    state.analysisResult = result;
    render(result.dashboard);
    openDetail(button.dataset.evidence);
    showToast("Artifact analysis complete; extracted signals were added to the case record.");
  } catch (error) { showToast(error.message); } finally { button.disabled = false; }
});
elements.runAnalysisBtn.addEventListener("click", async () => { const original = elements.runAnalysisBtn.innerHTML; elements.runAnalysisBtn.innerHTML = "<span>Analyzing…</span>"; elements.runAnalysisBtn.disabled = true; try { render(await request("/api/analysis/run", { method: "POST", body: "{}" })); showToast("Correlation pass complete. A new review path was added."); } catch (error) { showToast(error.message); } finally { elements.runAnalysisBtn.innerHTML = original; elements.runAnalysisBtn.disabled = false; } });

let pendingDeleteCaseId = null;
$("#deleteCaseBtn").addEventListener("click", () => {
  if (!state.dashboard) return;
  const c = state.dashboard.case;
  pendingDeleteCaseId = c.id;
  $("#deleteCaseForm").reset();
  $("#deleteCaseSummary").textContent = `Remove ${c.id} — ${c.title}?`;
  $("#deleteCaseDialog").showModal();
});
$("#deleteCaseBackup").addEventListener("click", () => { window.location.assign("/api/admin/backup"); });
$("#deleteCaseForm").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget, button = form.querySelector('[type="submit"]');
  button.disabled = true;
  try {
    const data = await request("/api/cases/delete", {method:"POST",body:JSON.stringify({case_id:pendingDeleteCaseId,confirmation:form.elements.confirmation.value,acknowledged:form.elements.acknowledged.checked})});
    render(data); $("#deleteCaseDialog").close(); closeDrawer(); window.location.hash = "overview";
    showToast("Case removed from active workspaces. Preserved records and evidence retained.");
  } catch(error) { showToast(error.message); } finally { button.disabled = false; }
});
elements.changeStatusBtn.addEventListener("click", () => { elements.statusForm.elements.status.value = (state.dashboard && state.dashboard.case && state.dashboard.case.status) || "Investigation"; elements.statusDialog.showModal(); });
elements.statusForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.statusForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request("/api/cases/status", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.statusForm))) })); elements.statusDialog.close(); showToast("Case status updated and signed in the audit history."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.addFindingBtn.addEventListener("click", () => elements.findingDialog.showModal());
elements.findingForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.findingForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request("/api/findings", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.findingForm))) })); elements.findingDialog.close(); elements.findingForm.reset(); showToast("Finding recorded for examiner review."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.findingList.addEventListener("click", async (event) => { const review = event.target.closest("[data-finding-review]"); const comment = event.target.closest("[data-finding-comment]"); if (comment) { elements.commentForm.elements.finding_id.value = comment.dataset.findingComment; elements.commentDialog.showModal(); return; } if (!review) return; try { render(await request(`/api/findings/${encodeURIComponent(review.dataset.finding)}/review`, { method: "POST", body: JSON.stringify({ decision: review.dataset.findingReview }) })); showToast(`Finding ${review.dataset.findingReview} action recorded.`); } catch (error) { showToast(error.message); } });
elements.addNoteBtn.addEventListener("click", () => elements.noteDialog.showModal());
elements.noteForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.noteForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request("/api/notes", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.noteForm))) })); elements.noteDialog.close(); elements.noteForm.reset(); showToast("Examiner note saved to the case record."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.commentForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.commentForm.querySelector('[type="submit"]'); submit.disabled = true; try { render(await request("/api/comments", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.commentForm))) })); elements.commentDialog.close(); elements.commentForm.reset(); showToast("Review comment saved to the case record."); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });
elements.userMenu.addEventListener("click", openIdentityScreen);
elements.identityClose.addEventListener("click", closeIdentityScreen);
document.querySelectorAll("[data-identity-role]").forEach((card) => card.addEventListener("click", () => selectIdentity(card)));
elements.loginForm.addEventListener("submit", async (event) => { event.preventDefault(); const submit = elements.loginForm.querySelector('[type="submit"]'); submit.disabled = true; try { const response = await request("/api/auth/login", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(elements.loginForm))) }); render(await request("/api/dashboard")); closeIdentityScreen(); showToast(`Signed in as ${response.user.display_name} · ${response.user.role}.`); } catch (error) { showToast(error.message); } finally { submit.disabled = false; } });

function previewReport() { const data = state.dashboard; if (!data) return; elements.reportTitle.textContent = `${data.case.id} · Investigation brief`; elements.reportContent.innerHTML = `<p><b>${escapeHtml(data.case.title)}</b></p><p><span>Status</span> ${escapeHtml(data.case.status)} · <span>Priority</span> ${escapeHtml(data.case.priority)}</p><h3>Scope</h3><p>${escapeHtml(data.case.summary)}</p><h3>Current observation</h3><p>${escapeHtml(data.scan_message)}</p><h3>Evidence register</h3><p>${data.evidence.length} registered artifact${data.evidence.length === 1 ? "" : "s"}; ${data.metrics.hash_verified} currently verified.</p><h3>Review state</h3><p>${(data.findings || []).length} open finding${(data.findings || []).length === 1 ? "" : "s"}; ${(data.notes || []).length} examiner note${(data.notes || []).length === 1 ? "" : "s"}; ${(data.analysis_runs || []).length} stored analysis run${(data.analysis_runs || []).length === 1 ? "" : "s"}.</p><h3>Case notice</h3><p class="report-note">For educational use only. Validate all findings and follow institutional evidence-handling procedures.</p>`; elements.reportDialog.showModal(); }
function downloadReport(format) { window.location.assign(`/api/report${format ? `?format=${encodeURIComponent(format)}` : ""}`); }
$("#exportBtn").addEventListener("click", previewReport); $("#reportBtn").addEventListener("click", previewReport); $("#downloadMarkdown").addEventListener("click", () => downloadReport("markdown")); $("#downloadHtml").addEventListener("click", () => downloadReport("html")); $("#downloadDocx").addEventListener("click", () => downloadReport("docx")); elements.downloadPdf.addEventListener("click", () => downloadReport("pdf"));
elements.packageBtn.addEventListener("click", () => { window.location.assign("/api/export/package"); showToast("Signed case package download started."); });
$("#focusTimeline").addEventListener("click", () => { window.location.hash = "timeline"; }); $("#inspectCorrelation").addEventListener("click", () => { window.location.hash = "graph"; }); $("#viewCustodyBtn").addEventListener("click", () => { window.location.hash = "custody"; });
$("#viewAuditBtn").addEventListener("click", () => { state.showAudit = !state.showAudit; renderCustody(state.dashboard); });
$("#expandGraph").addEventListener("click", () => { renderGraphDialog(state.dashboard); elements.graphDialog.showModal(); });
$("#notifyBtn").addEventListener("click", openNotifications);
elements.ackNotifications.addEventListener("click", async () => { try { const data = await request("/api/notifications/read", { method: "POST", body: "{}" }); render(data); renderNotifications(data.notifications_feed || []); showToast("Notifications marked as read."); } catch (error) { showToast(error.message); } });
$("#settingsBtn").addEventListener("click", () => { loadPreferences(); elements.settingsDialog.showModal(); });
elements.settingsForm.addEventListener("submit", (event) => { event.preventDefault(); const preferences = { theme: elements.settingsForm.elements.theme.value, compact: elements.settingsForm.elements.compact.checked, motion: elements.settingsForm.elements.motion.checked }; try { localStorage.setItem("forensiq.preferences", JSON.stringify(preferences)); } catch (_) { showToast("Browser storage is unavailable; these preferences may not persist."); } applyPreferences(preferences); elements.settingsDialog.close(); showToast("Display preferences saved in this browser."); });
elements.downloadBackup.addEventListener("click", () => { window.location.assign("/api/admin/backup"); showToast("Full workspace backup download started."); });
$("#closeDrawer").addEventListener("click", closeDrawer); $(".mobile-menu").addEventListener("click", () => $(".sidebar").classList.toggle("mobile-open"));
document.querySelectorAll(".range-tabs button").forEach((button) => button.addEventListener("click", () => { state.chartRange = button.dataset.range; document.querySelectorAll(".range-tabs button").forEach((item) => item.classList.toggle("active", item === button)); if (state.dashboard) renderEvidencePulse(state.dashboard); showToast(`Evidence pulse now shows ${state.chartRange} of timeline activity.`); }));
elements.logoutBtn.addEventListener("click", async () => { try { await request("/api/auth/logout", { method: "POST", body: "{}" }); state.dashboard = null; state.analysisResult = null; closeDrawer(); await loadIdentityDirectory(); openIdentityScreen(); showToast("Signed out. Sign in to open your workspace."); } catch (error) { showToast(error.message); } });
function syncNavWithHash() {
  const pages = { overview: "Overview", evidence: "Evidence", timeline: "Timeline", graph: "Entity graph", workflow: "Workflow", custody: "Chain of custody", findings: "Findings & notes", reports: "Reports" };
  const requested = window.location.hash.slice(1) || "overview";
  if (requested === "login") { openIdentityScreen(); return; }
  const page = Object.prototype.hasOwnProperty.call(pages, requested) ? requested : "overview";
  if (requested !== page) window.history.replaceState(null, "", "#overview");
  document.body.dataset.page = page;
  document.title = `${pages[page]} · ForensiQ`;
  $(".breadcrumb b").textContent = pages[page];
  document.querySelectorAll(".nav-stack a").forEach((item) => {
    const active = item.getAttribute("href") === `#${page}`;
    item.classList.toggle("active", active);
    if (active) item.setAttribute("aria-current", "page"); else item.removeAttribute("aria-current");
  });
  $(".sidebar").classList.remove("mobile-open");
  closeDrawer();
  window.scrollTo({ top: 0, behavior: "instant" });
}
document.querySelectorAll(".nav-stack a").forEach((link) => link.addEventListener("click", () => window.setTimeout(syncNavWithHash, 0))); window.addEventListener("hashchange", syncNavWithHash); syncNavWithHash();
openIdentityScreen();
loadIdentityDirectory();
loadPreferences(); loadSavedSearches();
function updateClock() { $("#utcClock").textContent = `UTC ${new Date().toISOString().slice(11, 19)}`; } updateClock(); window.setInterval(updateClock, 1000);
window.addEventListener("pageshow", (event) => { if (event.persisted) { state.dashboard = null; closeDrawer(); openIdentityScreen(); } });
