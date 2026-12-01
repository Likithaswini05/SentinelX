(function () {
    "use strict";

    var state = {
        data: null,
        selectedIncidentId: null,
        autoRefresh: true,
        refreshTimer: null,
        eventView: "table"
    };

    function escapeHtml(value) {
        if (value === null || value === undefined) {
            return "";
        }
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function severityBadgeClass(severity) {
        var sev = String(severity || "").toUpperCase();
        if (sev === "CRITICAL") return "badge-critical";
        if (sev === "HIGH") return "badge-high";
        if (sev === "MEDIUM") return "badge-medium";
        if (sev === "LOW") return "badge-low";
        return "badge-normal";
    }

    function riskFillClass(score) {
        if (score >= 80) return "fill-critical";
        if (score >= 60) return "fill-high";
        if (score >= 35) return "fill-medium";
        return "fill-low";
    }

    function originLabel(origin) {
        if (origin === "ingested_external") return "INGESTED EXTERNAL";
        if (origin === "simulated") return "SIMULATED";
        return "SYNTHETIC SAMPLE";
    }

    function renderKpis(data) {
        var origins = data.origin_counts || {};
        var mlBehavioral = (data.ml_alerts || []).filter(function (m) {
            return m.status === "Anomaly";
        }).length;
        var mlLowVol = (data.ml_alerts || []).filter(function (m) {
            return m.status !== "Anomaly";
        }).length;

        document.getElementById("kpi-total").textContent = data.total || 0;
        document.getElementById("kpi-origin-meta").textContent =
            (origins.synthetic_sample || 0) + " Sample · " +
            (origins.simulated || 0) + " Simulated · " +
            (origins.ingested_external || 0) + " Ingested";

        document.getElementById("kpi-crit-high").textContent =
            (data.critical || 0) + (data.high || 0);
        document.getElementById("kpi-crit-meta").textContent =
            (data.critical || 0) + " Critical · " + (data.high || 0) + " High";

        document.getElementById("kpi-incidents").textContent = (data.incidents || []).length;
        document.getElementById("kpi-ml").textContent = mlBehavioral;
        document.getElementById("kpi-ml-meta").textContent =
            mlLowVol + " low-volume outlier(s)";

        var peakEl = document.getElementById("kpi-peak-risk");
        peakEl.textContent = (data.peak_risk || 0) + "/100";
    }

    function renderSeverityBars(data) {
        var counts = data.severity_counts || {};
        var totalAlerts = Math.max(1, (data.alerts || []).length);
        var tiers = [
            { key: "CRITICAL", cls: "fill-critical" },
            { key: "HIGH", cls: "fill-high" },
            { key: "MEDIUM", cls: "fill-medium" },
            { key: "LOW", cls: "fill-low" }
        ];

        var html = tiers.map(function (tier) {
            var count = counts[tier.key] || 0;
            var pct = Math.round((count / totalAlerts) * 100);
            return (
                '<div class="sev-row">' +
                '<span class="badge ' + severityBadgeClass(tier.key) + '">' + tier.key + "</span>" +
                '<progress class="bar-progress ' + tier.cls + '" max="100" value="' + pct + '"></progress>' +
                '<span class="mono">' + count + "</span>" +
                "</div>"
            );
        }).join("");

        document.getElementById("severity-bars").innerHTML = html;
    }

    function renderActivityChart(data) {
        var series = data.activity_series || [];
        var container = document.getElementById("activity-chart");
        if (!series.length) {
            container.innerHTML = '<p class="muted">No timestamped events available for charting.</p>';
            return;
        }

        var width = 520;
        var height = 165;
        var padLeft = 28;
        var padBottom = 28;
        var plotH = height - padBottom - 10;
        var plotW = width - padLeft - 12;
        var maxVal = Math.max(1, Math.max.apply(null, series.map(function (s) {
            return Math.max(s.failed, s.success);
        })));

        var groupW = plotW / series.length;
        var barW = Math.max(6, Math.min(18, (groupW - 8) / 2));

        var bars = series.map(function (pt, idx) {
            var x0 = padLeft + idx * groupW + (groupW - barW * 2 - 3) / 2;
            var failH = Math.round((pt.failed / maxVal) * plotH);
            var succH = Math.round((pt.success / maxVal) * plotH);
            var yFail = 10 + (plotH - failH);
            var ySucc = 10 + (plotH - succH);
            var labelX = padLeft + idx * groupW + groupW / 2;

            return (
                '<rect x="' + x0.toFixed(1) + '" y="' + yFail + '" width="' + barW + '" height="' + failH + '" fill="#f43f5e" rx="2">' +
                "<title>" + escapeHtml(pt.label) + ": " + pt.failed + " failed</title></rect>" +
                '<rect x="' + (x0 + barW + 3).toFixed(1) + '" y="' + ySucc + '" width="' + barW + '" height="' + succH + '" fill="#22c55e" rx="2">' +
                "<title>" + escapeHtml(pt.label) + ": " + pt.success + " successful</title></rect>" +
                '<text x="' + labelX.toFixed(1) + '" y="' + (height - 8) + '" fill="#94a3b8" font-size="10" text-anchor="middle">' +
                escapeHtml(pt.label.slice(-5)) + "</text>"
            );
        }).join("");

        container.innerHTML =
            '<svg viewBox="0 0 ' + width + " " + height + '" width="100%" height="170" role="img" aria-label="Authentication activity chart">' +
            '<line x1="' + padLeft + '" y1="' + (10 + plotH) + '" x2="' + (width - 10) + '" y2="' + (10 + plotH) + '" stroke="#334155" stroke-width="1" />' +
            '<text x="4" y="18" fill="#64748b" font-size="10">' + maxVal + "</text>" +
            '<text x="4" y="' + (10 + plotH) + '" fill="#64748b" font-size="10">0</text>' +
            bars +
            "</svg>";
    }

    function renderIncidents(data) {
        var incidents = data.incidents || [];
        var listEl = document.getElementById("incident-list");
        var detailEl = document.getElementById("incident-detail");

        if (!incidents.length) {
            listEl.innerHTML = '<p class="muted">No correlated security incidents detected.</p>';
            detailEl.innerHTML = '<p class="muted">Select or trigger an alert to view explainable correlation evidence.</p>';
            return;
        }

        if (!state.selectedIncidentId || !incidents.some(function (i) { return i.incident_id === state.selectedIncidentId; })) {
            state.selectedIncidentId = incidents[0].incident_id;
        }

        listEl.innerHTML = incidents.map(function (inc) {
            var active = inc.incident_id === state.selectedIncidentId ? " active" : "";
            return (
                '<button type="button" class="incident-card' + active + '" data-incident-id="' + escapeHtml(inc.incident_id) + '">' +
                '<div class="incident-card-top">' +
                '<span class="mono c-accent">' + escapeHtml(inc.incident_id) + "</span>" +
                '<span class="badge ' + severityBadgeClass(inc.severity) + '">' + escapeHtml(inc.severity) + " · " + inc.risk_score + "</span>" +
                "</div>" +
                "<h3>" + escapeHtml(inc.title) + "</h3>" +
                '<div class="incident-card-meta">' +
                "<span>IPs: <strong class=\"mono\">" + escapeHtml((inc.source_ips || []).join(", ")) + "</strong></span>" +
                "<span>Users: <strong>" + escapeHtml((inc.targeted_users || []).join(", ")) + "</strong></span>" +
                "<span>Confidence: <strong>" + escapeHtml(inc.confidence) + "</strong></span>" +
                "</div>" +
                "</button>"
            );
        }).join("");

        var selected = incidents.find(function (i) {
            return i.incident_id === state.selectedIncidentId;
        }) || incidents[0];

        var evidenceHtml = (selected.evidence || []).map(function (item) {
            return "<li>" + escapeHtml(item) + "</li>";
        }).join("");

        var sequenceHtml = (selected.attack_sequence || []).map(function (st) {
            return (
                "<li>" +
                '<span class="stage-title">' + escapeHtml(st.stage) + "</span>" +
                '<span class="stage-detail">' + escapeHtml(st.detail) + "</span>" +
                "</li>"
            );
        }).join("");

        var playbookHtml = (selected.playbook || []).map(function (step) {
            return (
                "<li>" +
                '<span class="badge badge-low">' + escapeHtml(step.phase) + "</span> " +
                escapeHtml(step.action) +
                "</li>"
            );
        }).join("");

        var timelineRows = (selected.timeline || []).map(function (ev) {
            var rowCls = ev.event_type === "failed_login" ? "badge-critical" : "badge-normal";
            return (
                "<tr>" +
                '<td class="mono">' + escapeHtml(ev.timestamp) + "</td>" +
                '<td class="mono">' + escapeHtml(ev.source_ip) + "</td>" +
                "<td>" + escapeHtml(ev.username) + "</td>" +
                '<td><span class="badge ' + rowCls + '">' + escapeHtml(ev.event_type) + "</span></td>" +
                "<td>" + escapeHtml(ev.role) + "</td>" +
                '<td><span class="badge badge-origin">' + originLabel(ev.data_origin) + "</span></td>" +
                "</tr>"
            );
        }).join("");

        detailEl.innerHTML =
            '<div class="detail-header">' +
            "<div>" +
            '<div class="mono c-accent">' + escapeHtml(selected.incident_id) + " · Confidence: " + escapeHtml(selected.confidence) + "</div>" +
            "<h3>" + escapeHtml(selected.title) + "</h3>" +
            "</div>" +
            '<span class="badge ' + severityBadgeClass(selected.severity) + '">' + escapeHtml(selected.severity) + " (" + selected.risk_score + "/100)</span>" +
            "</div>" +
            '<div class="detail-meta-grid">' +
            '<div class="meta-box"><span>Source IP(s)</span><strong class="mono">' + escapeHtml((selected.source_ips || []).join(", ")) + "</strong></div>" +
            '<div class="meta-box"><span>Targeted Account(s)</span><strong>' + escapeHtml((selected.targeted_users || []).join(", ")) + "</strong></div>" +
            '<div class="meta-box"><span>Observed Span</span><strong>' + escapeHtml(selected.duration) + " (" + selected.event_count + " events)</strong></div>" +
            '<div class="meta-box"><span>Corroboration</span><strong>' + escapeHtml((selected.signals || []).join(" + ")) + "</strong></div>" +
            "</div>" +
            '<div class="detail-section"><h4>Why Flagged (Observed Evidence)</h4><ul class="clean-list">' + evidenceHtml + "</ul></div>" +
            '<div class="detail-section"><h4>Attack Sequence Analysis</h4><ul class="clean-list">' + sequenceHtml + "</ul></div>" +
            '<div class="detail-section"><h4>Incident Event Chain</h4>' +
            '<div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Source IP</th><th>Username</th><th>Event</th><th>Role</th><th>Origin</th></tr></thead><tbody>' +
            timelineRows + "</tbody></table></div></div>" +
            '<div class="detail-section"><h4>Investigation &amp; Containment Playbook</h4><ul class="clean-list">' + playbookHtml + "</ul></div>";
    }

    function renderAlerts(data) {
        var severityFilter = document.getElementById("alert-severity-filter").value;
        var query = document.getElementById("alert-search").value.trim().toLowerCase();

        var filtered = (data.alerts || []).filter(function (alert) {
            if (severityFilter !== "ALL" && alert.severity !== severityFilter) {
                return false;
            }
            if (query) {
                var hay = [
                    alert.source_ip,
                    alert.rule_name,
                    (alert.targeted_users || []).join(" "),
                    alert.mitre ? alert.mitre.technique : ""
                ].join(" ").toLowerCase();
                if (hay.indexOf(query) === -1) return false;
            }
            return true;
        });

        var tbody = document.getElementById("alerts-tbody");
        if (!filtered.length) {
            tbody.innerHTML = '<tr><td colspan="7" class="muted">No alerts match the current filter.</td></tr>';
            return;
        }

        tbody.innerHTML = filtered.map(function (alert) {
            var factorsText = (alert.risk_factors || []).map(function (f) {
                return f.detail;
            }).join(" | ");
            var reasonsText = (alert.detection_reasons || []).join(" · ");
            var mitreId = alert.mitre ? alert.mitre.technique : "Unmapped";
            return (
                "<tr>" +
                "<td><strong>" + escapeHtml(alert.rule_name) + '</strong><div class="muted">' + escapeHtml(alert.summary) + "</div>" +
                (reasonsText ? '<div class="muted mono">Evidence: ' + escapeHtml(reasonsText) + "</div>" : "") + "</td>" +
                '<td class="mono">' + escapeHtml(alert.source_ip) + "</td>" +
                "<td>" + escapeHtml((alert.targeted_users || []).join(", ")) + "</td>" +
                '<td class="mono">' + alert.failed_attempts + " / " + alert.total_events + "</td>" +
                '<td><div class="risk-meter"><progress class="bar-progress ' + riskFillClass(alert.risk_score) + '" max="100" value="' + alert.risk_score + '"></progress><span class="mono">' + alert.risk_score + "</span></div>" +
                '<div class="muted">' + escapeHtml(factorsText) + "</div></td>" +
                '<td><span class="badge ' + severityBadgeClass(alert.severity) + '">' + escapeHtml(alert.severity) + "</span></td>" +
                '<td class="mono">' + escapeHtml(mitreId) + "</td>" +
                "</tr>"
            );
        }).join("");
    }

    function renderMl(data) {
        document.getElementById("ml-message").textContent = data.ml_message || "";
        var items = data.ml_alerts || [];
        var tbody = document.getElementById("ml-tbody");
        if (!items.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="muted">No ML anomalies reported for the current dataset.</td></tr>';
            return;
        }

        tbody.innerHTML = items.map(function (item) {
            var badgeCls = item.status === "Anomaly" ? "badge-high" : "badge-low";
            return (
                "<tr>" +
                '<td class="mono">' + escapeHtml(item.source_ip) + "</td>" +
                '<td><span class="badge ' + badgeCls + '">' + escapeHtml(item.status) + "</span></td>" +
                '<td class="mono">' + escapeHtml(item.score) + "</td>" +
                '<td class="mono">' + item.events + " total / " + item.failed_logins + " failed (" + Math.round((item.failure_ratio || 0) * 100) + "%)</td>" +
                '<td class="mono">' + item.unique_users + "</td>" +
                "<td>" + escapeHtml(item.explanation) + "</td>" +
                "</tr>"
            );
        }).join("");
    }

    function renderMitre(data) {
        var container = document.getElementById("mitre-grid");
        var byTechnique = {};
        (data.alerts || []).forEach(function (alert) {
            if (!alert.mitre) return;
            var id = alert.mitre.technique;
            if (!byTechnique[id]) {
                byTechnique[id] = {
                    meta: alert.mitre,
                    ips: [],
                    evidence: []
                };
            }
            if (byTechnique[id].ips.indexOf(alert.source_ip) === -1) {
                byTechnique[id].ips.push(alert.source_ip);
            }
            (alert.detection_reasons || []).forEach(function (reason) {
                var item = alert.source_ip + ": " + reason;
                if (byTechnique[id].evidence.indexOf(item) === -1) {
                    byTechnique[id].evidence.push(item);
                }
            });
        });

        var keys = Object.keys(byTechnique);
        if (!keys.length) {
            container.innerHTML = '<p class="muted">No MITRE ATT&amp;CK mappings triggered.</p>';
            return;
        }

        container.innerHTML = keys.map(function (id) {
            var entry = byTechnique[id];
            var evidenceHtml = entry.evidence.map(function (ev) {
                return "<li>" + escapeHtml(ev) + "</li>";
            }).join("");
            return (
                '<div class="mitre-card">' +
                '<div class="incident-card-top">' +
                '<span class="mono c-accent">' + escapeHtml(entry.meta.technique) + "</span>" +
                '<span class="badge badge-origin">' + escapeHtml(entry.meta.tactic) + "</span>" +
                "</div>" +
                "<h3>" + escapeHtml(entry.meta.name) + "</h3>" +
                '<p class="muted mitre-desc">' + escapeHtml(entry.meta.rationale) + "</p>" +
                '<div class="muted">Observed source(s): <span class="mono">' + escapeHtml(entry.ips.join(", ")) + "</span></div>" +
                (evidenceHtml ? '<ul class="clean-list mitre-link">' + evidenceHtml + "</ul>" : "") +
                '<div class="mitre-link"><a href="' + escapeHtml(entry.meta.url) + '" target="_blank" rel="noopener noreferrer">View on MITRE ATT&amp;CK &rarr;</a></div>' +
                "</div>"
            );
        }).join("");
    }

    function renderEvents(data) {
        var query = document.getElementById("event-search").value.trim().toLowerCase();
        var typeFilter = document.getElementById("event-type-filter").value;
        var originFilter = document.getElementById("event-origin-filter").value;

        var filtered = (data.events || []).filter(function (ev) {
            if (typeFilter !== "ALL" && ev.event_type !== typeFilter) return false;
            var origin = ev.data_origin || "synthetic_sample";
            if (originFilter !== "ALL" && origin !== originFilter) return false;
            if (query) {
                var hay = [ev.source_ip, ev.username, ev.event_type, origin].join(" ").toLowerCase();
                if (hay.indexOf(query) === -1) return false;
            }
            return true;
        });

        document.getElementById("event-count-label").textContent =
            "Showing " + filtered.length + " of " + (data.events || []).length + " events";

        var tableWrap = document.getElementById("events-table-wrap");
        var timelineWrap = document.getElementById("events-timeline-wrap");

        if (state.eventView === "timeline") {
            tableWrap.classList.add("is-hidden");
            timelineWrap.classList.remove("is-hidden");
            if (!filtered.length) {
                timelineWrap.innerHTML = '<p class="muted">No matching events.</p>';
                return;
            }
            timelineWrap.innerHTML = filtered.slice(0, 100).map(function (ev) {
                var cls = ev.event_type === "failed_login" ? "is-fail" : "is-success";
                var badgeCls = ev.event_type === "failed_login" ? "badge-critical" : "badge-normal";
                return (
                    '<div class="timeline-item ' + cls + '">' +
                    "<div>" +
                    '<span class="badge ' + badgeCls + '">' + escapeHtml(ev.event_type) + "</span> " +
                    '<strong class="mono">' + escapeHtml(ev.source_ip) + "</strong> &rarr; " +
                    "<span>" + escapeHtml(ev.username) + "</span>" +
                    "</div>" +
                    '<div class="mono muted">' + escapeHtml(ev.timestamp) + ' · <span class="badge badge-origin">' + originLabel(ev.data_origin) + "</span></div>" +
                    "</div>"
                );
            }).join("");
        } else {
            timelineWrap.classList.add("is-hidden");
            tableWrap.classList.remove("is-hidden");
            var tbody = document.getElementById("events-tbody");
            if (!filtered.length) {
                tbody.innerHTML = '<tr><td colspan="5" class="muted">No events match your filters.</td></tr>';
                return;
            }
            tbody.innerHTML = filtered.slice(0, 150).map(function (ev) {
                var badgeCls = ev.event_type === "failed_login" ? "badge-critical" : "badge-normal";
                return (
                    "<tr>" +
                    '<td class="mono">' + escapeHtml(ev.timestamp) + "</td>" +
                    '<td class="mono">' + escapeHtml(ev.source_ip) + "</td>" +
                    "<td>" + escapeHtml(ev.username) + "</td>" +
                    '<td><span class="badge ' + badgeCls + '">' + escapeHtml(ev.event_type) + "</span></td>" +
                    '<td><span class="badge badge-origin">' + originLabel(ev.data_origin) + "</span></td>" +
                    "</tr>"
                );
            }).join("");
        }
    }

    function renderAll(data) {
        state.data = data;
        var pollEl = document.getElementById("poll-status");
        if (pollEl) {
            pollEl.textContent = "Updated " + new Date().toLocaleTimeString();
        }
        renderKpis(data);
        renderSeverityBars(data);
        renderActivityChart(data);
        renderIncidents(data);
        renderAlerts(data);
        renderMl(data);
        renderMitre(data);
        renderEvents(data);
    }

    function refreshData() {
        return fetch("/api/dashboard-data", { headers: { Accept: "application/json" } })
            .then(function (res) {
                if (!res.ok) throw new Error("Failed to load dashboard data");
                return res.json();
            })
            .then(function (payload) {
                renderAll(payload);
            })
            .catch(function () {
                // Keep existing view if transient network error occurs
            });
    }

    function setRefreshLoop() {
        if (state.refreshTimer) {
            clearInterval(state.refreshTimer);
            state.refreshTimer = null;
        }
        if (state.autoRefresh) {
            state.refreshTimer = setInterval(refreshData, 10000);
        }
    }

    function initEvents() {
        var bootstrapEl = document.getElementById("dashboard-bootstrap");
        if (bootstrapEl) {
            try {
                renderAll(JSON.parse(bootstrapEl.textContent));
            } catch (_err) {
                refreshData();
            }
        } else {
            refreshData();
        }

        document.getElementById("incident-list").addEventListener("click", function (event) {
            var card = event.target.closest("[data-incident-id]");
            if (!card || !state.data) return;
            state.selectedIncidentId = card.getAttribute("data-incident-id");
            renderIncidents(state.data);
        });

        document.getElementById("alert-severity-filter").addEventListener("change", function () {
            if (state.data) renderAlerts(state.data);
        });
        document.getElementById("alert-search").addEventListener("input", function () {
            if (state.data) renderAlerts(state.data);
        });

        document.getElementById("event-search").addEventListener("input", function () {
            if (state.data) renderEvents(state.data);
        });
        document.getElementById("event-type-filter").addEventListener("change", function () {
            if (state.data) renderEvents(state.data);
        });
        document.getElementById("event-origin-filter").addEventListener("change", function () {
            if (state.data) renderEvents(state.data);
        });

        document.getElementById("view-table-btn").addEventListener("click", function () {
            state.eventView = "table";
            if (state.data) renderEvents(state.data);
        });
        document.getElementById("view-timeline-btn").addEventListener("click", function () {
            state.eventView = "timeline";
            if (state.data) renderEvents(state.data);
        });

        var toggleBtn = document.getElementById("auto-refresh-btn");
        toggleBtn.addEventListener("click", function () {
            state.autoRefresh = !state.autoRefresh;
            toggleBtn.textContent = "Auto-Refresh: " + (state.autoRefresh ? "ON" : "OFF");
            setRefreshLoop();
        });

        // Ingest Modal controls
        var modal = document.getElementById("ingest-modal");
        var statusEl = document.getElementById("ingest-status");
        var jsonInput = document.getElementById("ingest-json-input");

        function showIngestStatus(msg, isOk) {
            statusEl.textContent = msg;
            statusEl.className = "status-banner show " + (isOk ? "ok" : "err");
        }

        document.getElementById("open-ingest-btn").addEventListener("click", function () {
            statusEl.className = "status-banner";
            modal.classList.add("open");
        });
        document.getElementById("close-ingest-btn").addEventListener("click", function () {
            modal.classList.remove("open");
        });
        modal.addEventListener("click", function (event) {
            if (event.target === modal) modal.classList.remove("open");
        });

        document.getElementById("sample-external-btn").addEventListener("click", function () {
            var now = new Date().toISOString();
            jsonInput.value = JSON.stringify([
                {
                    timestamp: now,
                    source_ip: "203.0.113.88",
                    event_type: "failed_login",
                    username: "devops",
                    data_origin: "ingested_external"
                }
            ], null, 2);
        });

        document.getElementById("sample-spray-btn").addEventListener("click", function () {
            var base = Date.now();
            var users = ["alice", "bob", "charlie", "deploy"];
            jsonInput.value = JSON.stringify(users.map(function (u, idx) {
                return {
                    timestamp: new Date(base + idx * 15000).toISOString(),
                    source_ip: "198.51.100.77",
                    event_type: "failed_login",
                    username: u,
                    data_origin: "simulated"
                };
            }), null, 2);
        });

        document.getElementById("submit-ingest-btn").addEventListener("click", function () {
            var parsed;
            try {
                parsed = JSON.parse(jsonInput.value);
            } catch (_err) {
                showIngestStatus("Invalid JSON syntax. Please check formatting.", false);
                return;
            }

            fetch("/api/ingest", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(parsed)
            })
                .then(function (res) {
                    return res.json().then(function (body) {
                        return { ok: res.ok, body: body };
                    });
                })
                .then(function (result) {
                    if (!result.ok) {
                        showIngestStatus(result.body.error || "Ingestion failed.", false);
                        return;
                    }
                    showIngestStatus("Validated and ingested " + result.body.ingested + " event(s).", true);
                    refreshData();
                })
                .catch(function () {
                    showIngestStatus("Network error while submitting events.", false);
                });
        });

        setRefreshLoop();
    }

    document.addEventListener("DOMContentLoaded", initEvents);
})();
