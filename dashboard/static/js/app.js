// HoneyGuard SOC Dashboard Application

let socket = null;
let wsReconnectTimer = null;
let wsPingInterval = null;
let soundEnabled = false;
let audioCtx = null;
let charts = {};
let allEventsCache = [];
let statsRefreshTimer = null;
let statsInFlight = false;

const VALID_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
const MAX_CACHED_EVENTS = 200;
const MAX_TABLE_ROWS = 100;

function normalizeSeverity(sev) {
    const upper = String(sev || "LOW").toUpperCase();
    return VALID_SEVERITIES.has(upper) ? upper : "LOW";
}

// Sound notification using Web Audio API
function playAlertBeep(severity = "LOW") {
    if (!soundEnabled) return;
    try {
        if (!audioCtx) {
            audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        }
        if (audioCtx.state === "suspended") {
            audioCtx.resume();
        }
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.connect(gain);
        gain.connect(audioCtx.destination);

        if (severity === "CRITICAL") {
            osc.frequency.setValueAtTime(880, audioCtx.currentTime);
            osc.frequency.exponentialRampToValueAtTime(440, audioCtx.currentTime + 0.15);
        } else if (severity === "HIGH") {
            osc.frequency.setValueAtTime(659, audioCtx.currentTime);
        } else {
            osc.frequency.setValueAtTime(440, audioCtx.currentTime);
        }

        gain.gain.setValueAtTime(0.1, audioCtx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.01, audioCtx.currentTime + 0.15);

        osc.start();
        osc.stop(audioCtx.currentTime + 0.15);
    } catch (e) {
        console.error("Audio error:", e);
    }
}

function updateConnectionIndicator(isConnected) {
    const pill = document.getElementById("connection-status");
    const label = document.getElementById("connection-status-text");
    if (!pill || !label) return;

    if (isConnected) {
        pill.classList.remove("disconnected");
        label.textContent = "LIVE FEED ACTIVE";
    } else {
        pill.classList.add("disconnected");
        label.textContent = "DISCONNECTED";
    }
}

// WebSocket Live Stream Connection
function connectWebSocket() {
    if (wsReconnectTimer) {
        clearTimeout(wsReconnectTimer);
        wsReconnectTimer = null;
    }

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/ws/live`;

    socket = new WebSocket(wsUrl);

    socket.onopen = () => {
        console.log("[WS] Connected to HoneyGuard Live Attack Stream");
        updateConnectionIndicator(true);
        if (wsPingInterval) clearInterval(wsPingInterval);
        wsPingInterval = setInterval(() => {
            if (socket && socket.readyState === WebSocket.OPEN) {
                socket.send(JSON.stringify({ action: "PING" }));
            }
        }, 25000);
    };

    socket.onmessage = (event) => {
        try {
            const msg = JSON.parse(event.data);
            if (msg.type === "NEW_ATTACK" && msg.data) {
                handleNewAttack(msg.data);
            }
        } catch (e) {
            console.error("WS Parse error:", e);
        }
    };

    socket.onerror = () => {
        if (socket) socket.close();
    };

    socket.onclose = () => {
        console.warn("[WS] Disconnected from Live Attack Stream. Reconnecting in 3s...");
        updateConnectionIndicator(false);
        if (wsPingInterval) {
            clearInterval(wsPingInterval);
            wsPingInterval = null;
        }
        if (!wsReconnectTimer) {
            wsReconnectTimer = setTimeout(connectWebSocket, 3000);
        }
    };
}

function scheduleStatsRefresh() {
    if (statsRefreshTimer) return;
    statsRefreshTimer = setTimeout(async () => {
        statsRefreshTimer = null;
        await refreshStats();
        const iocsTab = document.getElementById("tab-content-iocs");
        if (iocsTab && iocsTab.classList.contains("active")) {
            await loadIoCTable();
        }
    }, 350);
}

function handleNewAttack(attack) {
    allEventsCache.unshift(attack);
    if (allEventsCache.length > MAX_CACHED_EVENTS) {
        allEventsCache.length = MAX_CACHED_EVENTS;
    }
    playAlertBeep(normalizeSeverity(attack.severity));
    addAttackMarker(attack, true);
    prependAttackTableRow(attack, true);
    scheduleStatsRefresh();
}

function rowMatchesActiveFilters(row) {
    const search = (document.getElementById("search-input")?.value || "").trim().toLowerCase();
    const serviceFilter = document.getElementById("filter-service")?.value || "ALL";
    const severityFilter = document.getElementById("filter-severity")?.value || "ALL";

    if (serviceFilter !== "ALL" && row.dataset.service !== serviceFilter) {
        return false;
    }
    if (severityFilter !== "ALL" && row.dataset.severity !== severityFilter) {
        return false;
    }
    if (search && !row.textContent.toLowerCase().includes(search)) {
        return false;
    }
    return true;
}

// Safe DOM construction without innerHTML XSS sinks
function prependAttackTableRow(attack, isNew = false) {
    const tbody = document.getElementById("threat-feed-body");
    if (!tbody) return;

    const severity = normalizeSeverity(attack.severity);
    const service = String(attack.service || "UNKNOWN").toUpperCase();

    const row = document.createElement("tr");
    row.className = isNew ? "threat-row new-flash" : "threat-row";
    row.dataset.service = service;
    row.dataset.severity = severity;

    // 1. Timestamp
    const tdTime = document.createElement("td");
    tdTime.style.fontFamily = "monospace";
    tdTime.style.color = "var(--text-muted)";
    tdTime.textContent = attack.timestamp ? new Date(attack.timestamp).toLocaleTimeString() : "-";
    row.appendChild(tdTime);

    // 2. Severity
    const tdSev = document.createElement("td");
    const sevBadge = document.createElement("span");
    sevBadge.className = `badge-sev ${severity}`;
    sevBadge.textContent = severity;
    tdSev.appendChild(sevBadge);
    row.appendChild(tdSev);

    // 3. Service
    const tdSvc = document.createElement("td");
    const svcStrong = document.createElement("strong");
    svcStrong.style.color = service === "SSH" ? "var(--accent-purple)" : "var(--accent-blue)";
    svcStrong.textContent = service;
    tdSvc.appendChild(svcStrong);
    row.appendChild(tdSvc);

    // 4. Attacker Origin
    const tdOrigin = document.createElement("td");
    const ipDiv = document.createElement("div");
    ipDiv.style.fontFamily = "monospace";
    ipDiv.style.fontWeight = "600";
    ipDiv.textContent = String(attack.src_ip || "0.0.0.0");
    const locDiv = document.createElement("div");
    locDiv.style.fontSize = "11px";
    locDiv.style.color = "var(--text-secondary)";
    locDiv.textContent = `${attack.city || "Unknown"}, ${attack.country || "Unknown"}`;
    tdOrigin.appendChild(ipDiv);
    tdOrigin.appendChild(locDiv);
    row.appendChild(tdOrigin);

    // 5. Target / Intercept
    const tdTarget = document.createElement("td");
    if (service === "SSH") {
        if (attack.username || attack.password) {
            const code = document.createElement("code");
            code.textContent = `${attack.username || "?"}:${attack.password || "••••"}`;
            tdTarget.appendChild(code);
        } else if (attack.payload) {
            const code = document.createElement("code");
            code.style.color = "var(--accent-cyan)";
            code.textContent = `$ ${attack.payload}`;
            tdTarget.appendChild(code);
        } else {
            tdTarget.textContent = "-";
        }
    } else if (service === "HTTP") {
        const code = document.createElement("code");
        code.textContent = `${attack.http_method || "GET"} ${attack.http_path || "/"}`;
        tdTarget.appendChild(code);
    } else {
        tdTarget.textContent = "-";
    }
    row.appendChild(tdTarget);

    // 6. IoC Tags
    const tdTags = document.createElement("td");
    const tagsList = Array.isArray(attack.ioc_tags) ? attack.ioc_tags : [];
    if (tagsList.length > 0) {
        tagsList.forEach((tag) => {
            const pill = document.createElement("span");
            pill.className = "tag-pill";
            pill.textContent = String(tag);
            tdTags.appendChild(pill);
            tdTags.appendChild(document.createTextNode(" "));
        });
    } else {
        const noneSpan = document.createElement("span");
        noneSpan.style.color = "var(--text-muted)";
        noneSpan.textContent = "None";
        tdTags.appendChild(noneSpan);
    }
    row.appendChild(tdTags);

    // 7. Action (Inspect Button)
    const tdAction = document.createElement("td");
    tdAction.style.textAlign = "right";
    const inspectBtn = document.createElement("button");
    inspectBtn.type = "button";
    inspectBtn.className = "btn btn-sm";
    inspectBtn.textContent = "🔍 Inspect";
    inspectBtn.addEventListener("click", () => openDetailModal(attack));
    tdAction.appendChild(inspectBtn);
    row.appendChild(tdAction);

    // Respect active search/service/severity filters immediately
    row.style.display = rowMatchesActiveFilters(row) ? "" : "none";

    if (tbody.firstChild) {
        tbody.insertBefore(row, tbody.firstChild);
    } else {
        tbody.appendChild(row);
    }

    while (tbody.children.length > MAX_TABLE_ROWS) {
        tbody.removeChild(tbody.lastChild);
    }
}

async function loadInitialData() {
    try {
        await refreshStats();

        const res = await fetch("/api/events?limit=50");
        const data = await res.json();
        allEventsCache = data.events || [];

        const tbody = document.getElementById("threat-feed-body");
        if (tbody) {
            tbody.replaceChildren();
            // API returns newest-first (id DESC); reverse before prepending so newest ends up on top
            [...allEventsCache].reverse().forEach((e) => prependAttackTableRow(e, false));
        }

        loadHistoricalMarkers(allEventsCache);
        await loadIoCTable();
        await loadWebhookSettings();
    } catch (e) {
        console.error("Failed to load initial honeypot telemetry:", e);
    }
}

async function refreshStats() {
    if (statsInFlight) return;
    statsInFlight = true;
    try {
        const res = await fetch("/api/stats");
        if (!res.ok) return;
        const stats = await res.json();

        document.getElementById("kpi-total-attacks").textContent = stats.total_events || 0;
        document.getElementById("kpi-unique-ips").textContent = stats.unique_attackers || 0;
        document.getElementById("kpi-high-risk").textContent = stats.high_risk_count || 0;

        if (stats.services_status) {
            document.getElementById("badge-ssh-port").textContent = `SSH: ${stats.services_status.ssh_port}`;
            document.getElementById("badge-http-port").textContent = `HTTP: ${stats.services_status.http_port}`;
        }

        updateCharts(stats);
    } catch (e) {
        console.error("Failed to refresh stats:", e);
    } finally {
        statsInFlight = false;
    }
}

async function loadIoCTable() {
    try {
        const res = await fetch("/api/iocs");
        if (!res.ok) return;
        const data = await res.json();
        const tbody = document.getElementById("ioc-table-body");
        if (!tbody) return;

        tbody.replaceChildren();
        (data.iocs || []).forEach((ioc) => {
            const tr = document.createElement("tr");
            const level = normalizeSeverity(ioc.threat_level);

            const tdType = document.createElement("td");
            const typePill = document.createElement("span");
            typePill.className = "tag-pill";
            typePill.style.color = "var(--accent-blue)";
            typePill.textContent = String(ioc.ioc_type || "UNKNOWN");
            tdType.appendChild(typePill);

            const tdVal = document.createElement("td");
            const valCode = document.createElement("code");
            valCode.style.fontWeight = "600";
            valCode.style.color = "#fff";
            valCode.textContent = String(ioc.ioc_value || "");
            tdVal.appendChild(valCode);

            const tdSev = document.createElement("td");
            const sevSpan = document.createElement("span");
            sevSpan.className = `badge-sev ${level}`;
            sevSpan.textContent = level;
            tdSev.appendChild(sevSpan);

            const tdHits = document.createElement("td");
            tdHits.style.fontFamily = "monospace";
            tdHits.textContent = String(ioc.hit_count ?? 1);

            const tdSeen = document.createElement("td");
            tdSeen.style.fontSize = "11px";
            tdSeen.style.color = "var(--text-secondary)";
            tdSeen.textContent = ioc.last_seen ? new Date(ioc.last_seen).toLocaleString() : "-";

            const tdNotes = document.createElement("td");
            tdNotes.style.fontSize = "12px";
            tdNotes.style.color = "var(--text-muted)";
            tdNotes.textContent = String(ioc.notes || "-");

            tr.append(tdType, tdVal, tdSev, tdHits, tdSeen, tdNotes);
            tbody.appendChild(tr);
        });
    } catch (e) {
        console.error("Failed to load IoCs:", e);
    }
}

function updateCharts(stats) {
    // 1. MITRE ATT&CK Vectors Chart (Doughnut)
    const mitreLabels = (stats.top_mitre || []).map((m) =>
        m.mitre_technique ? m.mitre_technique.split(" ")[0] : "Other"
    );
    const mitreCounts = (stats.top_mitre || []).map((m) => m.count);
    const finalMitreLabels = mitreLabels.length ? mitreLabels : ["No data"];
    const finalMitreData = mitreCounts.length ? mitreCounts : [1];

    if (charts.mitre) {
        charts.mitre.data.labels = finalMitreLabels;
        charts.mitre.data.datasets[0].data = finalMitreData;
        charts.mitre.update("none");
    } else {
        const ctxMitre = document.getElementById("chart-mitre")?.getContext("2d");
        if (ctxMitre) {
            charts.mitre = new Chart(ctxMitre, {
                type: "doughnut",
                data: {
                    labels: finalMitreLabels,
                    datasets: [{
                        data: finalMitreData,
                        backgroundColor: ["#f85149", "#db6d28", "#d29922", "#58a6ff", "#bc8cff", "#39c5bb"],
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: "right", labels: { color: "#8b949e", font: { size: 11 } } },
                    },
                },
            });
        }
    }

    // 2. Top Attacking Countries Chart (Bar)
    const countryLabels = (stats.top_countries || []).map((c) => `${c.country} (${c.country_code})`);
    const countryCounts = (stats.top_countries || []).map((c) => c.count);
    const finalCountryLabels = countryLabels.length ? countryLabels : ["No data"];
    const finalCountryData = countryCounts.length ? countryCounts : [0];

    if (charts.countries) {
        charts.countries.data.labels = finalCountryLabels;
        charts.countries.data.datasets[0].data = finalCountryData;
        charts.countries.update("none");
    } else {
        const ctxCountries = document.getElementById("chart-countries")?.getContext("2d");
        if (ctxCountries) {
            charts.countries = new Chart(ctxCountries, {
                type: "bar",
                data: {
                    labels: finalCountryLabels,
                    datasets: [{
                        label: "Attacks",
                        data: finalCountryData,
                        backgroundColor: "#58a6ff",
                        borderRadius: 4,
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: { ticks: { color: "#8b949e", font: { size: 10 } }, grid: { display: false } },
                        y: { ticks: { color: "#8b949e" }, grid: { color: "rgba(48, 54, 61, 0.4)" } },
                    },
                    plugins: { legend: { display: false } },
                },
            });
        }
    }

    // 3. Top Tried Passwords
    const passLabels = (stats.top_passwords || []).map((p) => p.password);
    const passCounts = (stats.top_passwords || []).map((p) => p.count);
    const finalPassLabels = passLabels.length ? passLabels : ["No data"];
    const finalPassData = passCounts.length ? passCounts : [0];

    if (charts.passwords) {
        charts.passwords.data.labels = finalPassLabels;
        charts.passwords.data.datasets[0].data = finalPassData;
        charts.passwords.update("none");
    } else {
        const ctxPass = document.getElementById("chart-passwords")?.getContext("2d");
        if (ctxPass) {
            charts.passwords = new Chart(ctxPass, {
                type: "bar",
                data: {
                    labels: finalPassLabels,
                    datasets: [{
                        label: "Attempts",
                        data: finalPassData,
                        backgroundColor: "#bc8cff",
                        borderRadius: 4,
                    }],
                },
                options: {
                    indexAxis: "y",
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: { ticks: { color: "#8b949e" }, grid: { color: "rgba(48, 54, 61, 0.4)" } },
                        y: { ticks: { color: "#8b949e", font: { family: "monospace" } }, grid: { display: false } },
                    },
                    plugins: { legend: { display: false } },
                },
            });
        }
    }
}

// Native <dialog> Modal Inspector
function openDetailModal(eventObj) {
    const dialog = document.getElementById("event-modal");
    const titleEl = document.getElementById("modal-event-title");
    const sevEl = document.getElementById("modal-event-severity");
    const container = document.getElementById("modal-event-details");
    if (!dialog || !container || !titleEl || !sevEl) return;

    const severity = normalizeSeverity(eventObj.severity);
    titleEl.textContent = eventObj.id ? `Threat Event #${eventObj.id}` : "Live Threat Event";
    sevEl.className = `badge-sev ${severity}`;
    sevEl.textContent = `${severity} RISK (${eventObj.risk_score ?? 0}/100)`;

    container.replaceChildren();

    const metaGrid = document.createElement("div");
    metaGrid.className = "modal-meta-grid";

    const addMetaItem = (label, value, { code = false, color = "" } = {}) => {
        const div = document.createElement("div");
        const strong = document.createElement("strong");
        strong.textContent = `${label}: `;
        div.appendChild(strong);

        const valNode = document.createElement(code ? "code" : "span");
        valNode.textContent = value;
        if (color) {
            valNode.style.color = color;
            if (!code) valNode.style.fontWeight = "600";
        }
        div.appendChild(valNode);
        metaGrid.appendChild(div);
    };

    addMetaItem("Service", String(eventObj.service || "UNKNOWN"), { color: "var(--accent-blue)" });
    addMetaItem("Event Type", String(eventObj.event_type || "N/A"), { code: true });
    addMetaItem("Attacker IP", `${eventObj.src_ip || "0.0.0.0"}:${eventObj.src_port ?? 0}`, { code: true });
    addMetaItem(
        "Origin",
        `${eventObj.city || "Unknown"}, ${eventObj.country || "Unknown"} (${eventObj.country_code || "XX"})`
    );
    addMetaItem("ISP / Org", String(eventObj.org || "Unknown"));
    addMetaItem("MITRE Technique", String(eventObj.mitre_technique || "N/A"), {
        code: true,
        color: "var(--accent-yellow)",
    });

    const rawSection = document.createElement("div");
    const rawHeading = document.createElement("strong");
    rawHeading.textContent = "Raw JSON Telemetry:";
    const pre = document.createElement("pre");
    pre.className = "code-box";
    pre.textContent = JSON.stringify(eventObj, null, 2);
    rawSection.append(rawHeading, pre);

    container.append(metaGrid, rawSection);

    if (!dialog.open) {
        dialog.showModal();
    }
}

function initDialogLightDismissFallback() {
    const dialog = document.getElementById("event-modal");
    if (!dialog) return;

    dialog.addEventListener("close", () => {
        dialog.returnValue = "";
    });

    // Fallback for browsers without native <dialog closedby="any"> support
    if (!("closedBy" in HTMLDialogElement.prototype)) {
        const isOutside = (e) => {
            const r = dialog.getBoundingClientRect();
            return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
        };
        let pressedOutside = false;
        dialog.addEventListener("pointerdown", (e) => {
            pressedOutside = e.target === dialog && isOutside(e);
        });
        dialog.addEventListener("pointerup", (e) => {
            if (pressedOutside && e.target === dialog && isOutside(e)) {
                dialog.close();
            }
            pressedOutside = false;
        });
    }
}

// Simulation Launcher
async function launchSimulation(scenario, btn) {
    if (btn) btn.disabled = true;
    try {
        const res = await fetch("/api/simulate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ scenario }),
        });
        if (!res.ok) {
            const errData = await res.json().catch(() => ({}));
            throw new Error(errData.detail || `HTTP ${res.status}`);
        }
    } catch (e) {
        console.error("Failed to launch simulation:", e);
    } finally {
        if (btn) {
            setTimeout(() => {
                btn.disabled = false;
            }, 600);
        }
    }
}

// Tab Switching
function switchTab(tabId) {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));

    const btn = document.getElementById(`tab-btn-${tabId}`);
    const content = document.getElementById(`tab-content-${tabId}`);

    if (btn) btn.classList.add("active");
    if (content) content.classList.add("active");

    if (tabId === "live" && typeof attackMap !== "undefined" && attackMap) {
        setTimeout(() => attackMap.invalidateSize(), 50);
    } else if (tabId === "iocs") {
        loadIoCTable();
        if (charts.passwords) charts.passwords.resize();
    } else if (tabId === "settings") {
        loadWebhookSettings();
    }
}

// Audio Toggle
function toggleAudio() {
    soundEnabled = !soundEnabled;
    const btn = document.getElementById("btn-sound-toggle");
    if (btn) {
        btn.textContent = soundEnabled ? "🔊 Sound: ON" : "🔇 Sound: OFF";
        btn.style.color = soundEnabled ? "var(--accent-green)" : "var(--text-primary)";
    }
}

// Filter Event Table
function filterTable() {
    const rows = document.querySelectorAll("#threat-feed-body tr");
    rows.forEach((r) => {
        r.style.display = rowMatchesActiveFilters(r) ? "" : "none";
    });
}

// Webhook Settings Load & Save
async function loadWebhookSettings() {
    const discordInput = document.getElementById("setting-discord-webhook");
    const slackInput = document.getElementById("setting-slack-webhook");
    if (!discordInput || !slackInput) return;

    try {
        const res = await fetch("/api/settings/webhooks");
        if (!res.ok) return;
        const data = await res.json();
        discordInput.value = data.discord_webhook_url || "";
        slackInput.value = data.slack_webhook_url || "";
    } catch (e) {
        console.error("Failed to load webhook settings:", e);
    }
}

async function saveWebhookSettings() {
    const discordUrl = document.getElementById("setting-discord-webhook")?.value || "";
    const slackUrl = document.getElementById("setting-slack-webhook")?.value || "";
    const statusDiv = document.getElementById("settings-save-status");
    const saveBtn = document.getElementById("btn-save-webhooks");
    if (!statusDiv) return;

    if (saveBtn) saveBtn.disabled = true;
    statusDiv.style.color = "var(--text-secondary)";
    statusDiv.textContent = "Saving and testing webhooks...";

    try {
        const res = await fetch("/api/settings/webhooks", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                discord_webhook_url: discordUrl,
                slack_webhook_url: slackUrl,
                send_test: true,
            }),
        });
        const data = await res.json();
        if (!res.ok) {
            const errMsg = Array.isArray(data.detail)
                ? data.detail.map((d) => d.msg).join("; ")
                : (data.detail || "Invalid webhook URL");
            statusDiv.style.color = "var(--accent-red)";
            statusDiv.textContent = `✕ ${errMsg}`;
            return;
        }
        statusDiv.style.color = "var(--accent-green)";
        statusDiv.textContent = `✓ ${data.message}`;
    } catch (e) {
        statusDiv.style.color = "var(--accent-red)";
        statusDiv.textContent = `✕ Error: ${e.message}`;
    } finally {
        if (saveBtn) saveBtn.disabled = false;
    }
}

function wireEventListeners() {
    document.getElementById("btn-sound-toggle")?.addEventListener("click", toggleAudio);
    document.getElementById("btn-save-webhooks")?.addEventListener("click", saveWebhookSettings);

    document.querySelectorAll(".tab-btn[data-tab]").forEach((btn) => {
        btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll(".sim-btn[data-scenario]").forEach((btn) => {
        btn.addEventListener("click", () => launchSimulation(btn.dataset.scenario, btn));
    });

    document.getElementById("search-input")?.addEventListener("input", filterTable);
    document.getElementById("filter-service")?.addEventListener("change", filterTable);
    document.getElementById("filter-severity")?.addEventListener("change", filterTable);
}

// Initializer
document.addEventListener("DOMContentLoaded", () => {
    wireEventListeners();
    initDialogLightDismissFallback();
    initAttackMap();
    connectWebSocket();
    loadInitialData();

    setInterval(refreshStats, 10000);
});
