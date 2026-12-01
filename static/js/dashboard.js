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

    function mlBadgeClass(status) {
        if (status === "Confirmed Anomaly") return "badge-high";
        if (status === "ML Anomaly Candidate") return "badge-medium";
        return "badge-low";
    }

    function riskFillClass(score) {
        if (score >= 80) return "fill-critical";
        if (score >= 60) return "fill-high";
        if (score >= 35) return "fill-medium";
        return "fill-low";
    }

    function originLabel(origin) {
        if (origin === "ingested_external") return "Ingested";
        if (origin === "simulated") return "Simulated";
        return "Sample";
    }

    function originBadgeClass(origin) {
        if (origin === "ingested_external") return "badge-ingested";
        if (origin === "simulated") return "badge-simulated";
        return "badge-sample";
    }

    function jumpToIncident(incidentId) {
        if (!state.data || !incidentId) return;
        state.selectedIncidentId = incidentId;
        renderIncidents(state.data);
        var section = document.getElementById("investigations");
        if (section) {
            section.scrollIntoView({ behavior: "smooth", block: "start" });
        }
    }

    function renderKpis(data) {
        var origins = data.origin_counts || {};
        var confirmed = data.ml_confirmed !== undefined ? data.ml_confirmed : 0;
        var candidates = data.ml_candidates !== undefined ? data.ml_candidates : 0;
        var lowVol = data.ml_low_volume !== undefined ? data.ml_low_volume : 0;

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
        document.getElementById("kpi-ml").textContent = confirmed;
        document.getElementById("kpi-ml-meta").textContent =
            candidates + " candidate(s) · " + lowVol + " low-volume";

        document.getElementById("kpi-peak-risk").textContent = (data.peak_risk || 0) + "/100";
    }

    function renderSeverityBars(data) {
        var container = document.getElementById("severity-bars");
        var alerts = data.alerts || [];
        if (!alerts.length) {
            container.innerHTML =
                '<div class="empty-state">' +
                "<h4>No Active Threat Alerts</h4>" +
                "<p>All observed authentication events are currently below behavioral alert thresholds.</p>" +
                "</div>";
            return;
        }

        var counts = data.severity_counts || {};
        var totalAlerts = Math.max(1, alerts.length);
        var tiers = [
            { key: "CRITICAL", cls: "fill-critical" },
            { key: "HIGH", cls: "fill-high" },
            { key: "MEDIUM", cls: "fill-medium" },
            { key: "LOW", cls: "fill-low" }
        ];

        container.innerHTML = tiers.map(function (tier) {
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
    }

    function renderActivityChart(data) {
        var series = data.activity_series || [];
        var container = document.getElementById("activity-chart");
        if (!series.length) {
            container.innerHTML =
                '<div class="empty-state">' +
                "<h4>No Activity Timeline Data</h4>" +
                "<p>Ingest or load timestamped authentication events to visualize login trends.</p>" +
                "</div>";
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
            listEl.innerHTML =
                '<div class="empty-state">' +
                "<h4>No Correlated Incidents</h4>" +
                "<p>No rule alerts or behavioral ML anomalies have triggered an investigation case.</p>" +
                "</div>";
            detailEl.innerHTML =
                '<div class="empty-state">' +
                "<h4>Investigation Workspace Ready</h4>" +
                "<p>Use <strong>+ Ingest JSON Logs</strong> to submit authentication events and inspect correlated incident timelines here.</p>" +
                "</div>";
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

        var riskBreakdownHtml = (selected.risk_breakdown || []).map(function (factor) {
            return (
                "<li>" +
                '<span class="factor-pts">+' + factor.points + " pts</span> " +
                "<strong>" + escapeHtml(factor.label) + ":</strong> " +
                escapeHtml(factor.detail) +
                "</li>"
            );
        }).join("");

        var rawTotal = selected.risk_raw_total !== undefined ? selected.risk_raw_total : selected.risk_score;
        var scoreFormula = rawTotal > 100
            ? "Sum: " + rawTotal + " pts (capped at 100/100)"
            : "Sum: " + rawTotal + "/100";

        var ruleEvidenceItems = (selected.rule_evidence || []).map(function (item) {
            var tsList = (item.triggered_timestamps || []).join(", ");
            return (
                "<li>" +
                '<span class="stage-title">' + escapeHtml(item.rule_name) + ' · <span class="mono">' + escapeHtml(item.source_ip) + "</span></span>" +
                '<div class="stage-detail">Accounts: <strong>' + escapeHtml(item.accounts) + "</strong> · Detection Window: <span class=\"mono\">" + escapeHtml(item.time_range) + "</span></div>" +
                '<div class="stage-detail">' + escapeHtml((item.reasons || []).join("; ")) + "</div>" +
                (tsList ? '<div class="muted mono">Triggered Event Timestamps: ' + escapeHtml(tsList) + "</div>" : "") +
                "</li>"
            );
        }).join("");

        var mlEvidenceItems = (selected.ml_evidence || []).map(function (item) {
            return (
                "<li>" +
                '<span class="stage-title">' + escapeHtml(item.status) + ' · <span class="mono">' + escapeHtml(item.source_ip) + '</span> · ML Score: <span class="mono">' + escapeHtml(item.decision_score) + "</span></span>" +
                '<div class="stage-detail">' + escapeHtml(item.explanation) + "</div>" +
                '<div class="muted">' + escapeHtml(item.score_meaning) + "</div>" +
                "</li>"
            );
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
            var docTag = ev.is_doc_ip ? ' <span class="badge badge-docip" title="RFC 5737 / RFC 3849 Documentation IP">Doc IP</span>' : "";
            return (
                "<tr>" +
                '<td class="mono">' + escapeHtml(ev.timestamp) + "</td>" +
                '<td class="mono">' + escapeHtml(ev.source_ip) + docTag + "</td>" +
                "<td>" + escapeHtml(ev.username) + "</td>" +
                '<td><span class="badge ' + rowCls + '">' + escapeHtml(ev.event_type) + "</span></td>" +
                "<td>" + escapeHtml(ev.role) + "</td>" +
                '<td><span class="badge ' + originBadgeClass(ev.data_origin) + '">' + originLabel(ev.data_origin) + "</span></td>" +
                "</tr>"
            );
        }).join("");

        var docHeaderPill = selected.has_doc_ips
            ? ' <span class="badge badge-docip">RFC 5737 Sample IP</span>'
            : "";

        detailEl.innerHTML =
            '<div class="detail-header">' +
            "<div>" +
            '<div class="mono c-accent">' + escapeHtml(selected.incident_id) + " · Confidence: " + escapeHtml(selected.confidence) + docHeaderPill + "</div>" +
            "<h3>" + escapeHtml(selected.title) + "</h3>" +
            '<div class="muted">' + escapeHtml(selected.confidence_reason || "") + "</div>" +
            "</div>" +
            '<span class="badge ' + severityBadgeClass(selected.severity) + '">' + escapeHtml(selected.severity) + " (" + selected.risk_score + "/100)</span>" +
            "</div>" +
            '<div class="detail-meta-grid">' +
            '<div class="meta-box"><span>Source IP(s)</span><strong class="mono">' + escapeHtml((selected.source_ips || []).join(", ")) + "</strong></div>" +
            '<div class="meta-box"><span>Targeted Account(s)</span><strong>' + escapeHtml((selected.targeted_users || []).join(", ")) + "</strong></div>" +
            '<div class="meta-box"><span>Detection Window Duration</span><strong>' + escapeHtml(selected.detection_duration || selected.duration) + " (" + selected.event_count + " triggered events)</strong><div class=\"muted mono\">" + escapeHtml(selected.detection_window_first_seen || selected.first_seen) + " &rarr; " + escapeHtml(selected.detection_window_last_seen || selected.last_seen) + "</div><div class=\"muted\">" + escapeHtml(selected.detection_window_label || "15m rule window") + "</div></div>" +
            '<div class="meta-box"><span>Overall Observed Activity Span</span><strong>' + escapeHtml(selected.overall_duration || selected.duration) + " (" + (selected.overall_event_count !== undefined ? selected.overall_event_count : selected.event_count) + " IP events)</strong><div class=\"muted mono\">" + escapeHtml(selected.overall_first_seen || selected.first_seen) + " &rarr; " + escapeHtml(selected.overall_last_seen || selected.last_seen) + "</div><div class=\"muted\">" + escapeHtml((selected.signals || []).join(" + ")) + "</div></div>" +
            "</div>" +
            '<div class="detail-section"><h4>Risk Score Breakdown (' + escapeHtml(scoreFormula) + ')</h4><ul class="clean-list">' + riskBreakdownHtml + "</ul></div>" +
            '<div class="detail-section"><h4>Rule-Based Evidence</h4>' +
            (ruleEvidenceItems ? '<ul class="clean-list">' + ruleEvidenceItems + "</ul>" : '<p class="muted">No threshold rule triggered for this incident.</p>') +
            "</div>" +
            '<div class="detail-section"><h4>Machine Learning Evidence (Isolation Forest)</h4>' +
            (mlEvidenceItems ? '<ul class="clean-list">' + mlEvidenceItems + "</ul>" : '<p class="muted">No Isolation Forest outlier linked to this incident.</p>') +
            "</div>" +
            '<div class="detail-section"><h4>Attack Sequence Analysis</h4><ul class="clean-list">' + sequenceHtml + "</ul></div>" +
            '<div class="detail-section"><h4>Incident Event Chain</h4>' +
            '<div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Source IP</th><th>Username</th><th>Event</th><th>Role</th><th>Source</th></tr></thead><tbody>' +
            timelineRows + "</tbody></table></div></div>" +
            '<div class="detail-section"><h4>Investigation &amp; Containment Playbook</h4><ul class="clean-list">' + playbookHtml + "</ul></div>";
    }

    function renderAlerts(data) {
        var severityFilter = document.getElementById("alert-severity-filter").value;
        var query = document.getElementById("alert-search").value.trim().toLowerCase();
        var allAlerts = data.alerts || [];

        var filtered = allAlerts.filter(function (alert) {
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
        if (!allAlerts.length) {
            tbody.innerHTML =
                '<tr><td colspan="8">' +
                '<div class="empty-state"><h4>No Threat Detection Alerts</h4>' +
                "<p>No brute-force, password-spraying, or post-failure compromise patterns were detected in the current dataset.</p></div>" +
                "</td></tr>";
            return;
        }
        if (!filtered.length) {
            tbody.innerHTML =
                '<tr><td colspan="8">' +
                '<div class="empty-state"><h4>No Matching Alerts</h4>' +
                "<p>No alerts match the current search or severity filter.</p>" +
                '<button type="button" class="btn btn-sm" id="reset-alert-filters-btn">Reset Alert Filters</button></div>' +
                "</td></tr>";
            return;
        }

        tbody.innerHTML = filtered.map(function (alert) {
            var factorsHtml = (alert.risk_factors || []).map(function (f) {
                return (
                    '<li><span class="factor-pts">+' + f.points + "</span> " +
                    escapeHtml(f.label) + " (" + escapeHtml(f.detail) + ")</li>"
                );
            }).join("");
            var reasonsText = (alert.detection_reasons || []).join(" · ");
            var mitreId = alert.mitre ? alert.mitre.technique : "Unmapped";
            var actionHtml = alert.incident_id
                ? '<button type="button" class="btn btn-sm" data-jump-incident="' + escapeHtml(alert.incident_id) + '">Investigate &rarr;</button>'
                : '<span class="muted">—</span>';

            return (
                "<tr>" +
                "<td><strong>" + escapeHtml(alert.rule_name) + '</strong><div class="muted">' + escapeHtml(alert.summary) + "</div>" +
                (reasonsText ? '<div class="muted mono">Evidence: ' + escapeHtml(reasonsText) + "</div>" : "") + "</td>" +
                '<td class="mono">' + escapeHtml(alert.source_ip) + "</td>" +
                "<td>" + escapeHtml((alert.targeted_users || []).join(", ")) + "</td>" +
                '<td class="mono">' + alert.failed_attempts + " / " + alert.total_events + "</td>" +
                '<td><div class="risk-meter"><progress class="bar-progress ' + riskFillClass(alert.risk_score) + '" max="100" value="' + alert.risk_score + '"></progress><span class="mono">' + alert.risk_score + "/100</span></div>" +
                '<ul class="factor-list">' + factorsHtml + "</ul></td>" +
                '<td><span class="badge ' + severityBadgeClass(alert.severity) + '">' + escapeHtml(alert.severity) + "</span></td>" +
                '<td class="mono">' + escapeHtml(mitreId) + "</td>" +
                "<td>" + actionHtml + "</td>" +
                "</tr>"
            );
        }).join("");
    }

    function renderMl(data) {
        document.getElementById("ml-message").textContent = data.ml_message || "";
        var limitEl = document.getElementById("ml-dataset-limitation");
        if (limitEl) {
            var ipCount = data.unique_ip_count !== undefined ? data.unique_ip_count : 0;
            var smallNote = ipCount < 20
                ? " Small baseline (<20 IPs) increases outlier sensitivity for rare events;"
                : "";
            limitEl.innerHTML =
                "Current baseline: <strong>" + ipCount + "</strong> unique IPs across <strong>" +
                (data.total || 0) + "</strong> auth-only events (RFC 5737 synthetic sample + ingested logs)." +
                smallNote + " No accuracy percentage is claimed without labeled production ground truth.";
        }

        var items = data.ml_alerts || [];
        var tbody = document.getElementById("ml-tbody");
        if (!items.length) {
            tbody.innerHTML =
                '<tr><td colspan="7">' +
                '<div class="empty-state"><h4>No ML Anomalies Reported</h4>' +
                "<p>" + escapeHtml(data.ml_message || "No statistical anomalies detected.") + "</p></div>" +
                "</td></tr>";
            return;
        }

        tbody.innerHTML = items.map(function (item) {
            var actionHtml = item.incident_id
                ? '<button type="button" class="btn btn-sm" data-jump-incident="' + escapeHtml(item.incident_id) + '">Investigate &rarr;</button>'
                : '<span class="muted">Review only</span>';
            var docTag = item.is_doc_ip ? ' <span class="badge badge-docip">Doc IP</span>' : "";
            var chipsHtml = (item.feature_contributions || []).map(function (fc) {
                var cls = fc.elevated ? "feature-chip elevated" : "feature-chip";
                return (
                    '<span class="' + cls + '" title="Baseline median: ' + escapeHtml(fc.baseline_median) + ' | z=' + fc.z_score + '">' +
                    escapeHtml(fc.label) + ": " + escapeHtml(fc.value) +
                    " (med " + escapeHtml(fc.baseline_median) + ")</span>"
                );
            }).join("");

            return (
                "<tr>" +
                '<td class="mono">' + escapeHtml(item.source_ip) + docTag + "</td>" +
                '<td><span class="badge ' + mlBadgeClass(item.status) + '">' + escapeHtml(item.status) + "</span></td>" +
                '<td class="mono">' + escapeHtml(item.score) + '<div class="muted">Isolation score (&lt;0)</div></td>' +
                '<td class="mono">' + item.events + " total / " + item.failed_logins + " failed (" + Math.round((item.failure_ratio || 0) * 100) + "%)</td>" +
                '<td class="mono">' + item.unique_users + "</td>" +
                "<td><div>" + escapeHtml(item.explanation) + '</div><div class="muted">' + escapeHtml(item.corroboration || "") + '</div><div class="feature-chips">' + chipsHtml + "</div></td>" +
                "<td>" + actionHtml + "</td>" +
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
            container.innerHTML =
                '<div class="empty-state">' +
                "<h4>No MITRE ATT&amp;CK Mappings Triggered</h4>" +
                "<p>Isolated low-volume events below detection thresholds are intentionally left unmapped to avoid unsupported classifications.</p>" +
                "</div>";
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
                '<p class="muted mitre-desc"><strong>Why mapped:</strong> ' + escapeHtml(entry.meta.rationale) + "</p>" +
                '<div class="muted">Observed source(s): <span class="mono">' + escapeHtml(entry.ips.join(", ")) + "</span></div>" +
                (evidenceHtml ? '<ul class="clean-list mitre-link">' + evidenceHtml + "</ul>" : "") +
                '<div class="muted mitre-link">Analytical hypothesis from auth logs only &mdash; requires SOC verification.</div>' +
                '<div class="mitre-link"><a href="' + escapeHtml(entry.meta.url) + '" target="_blank" rel="noopener noreferrer">MITRE ATT&amp;CK Reference &rarr;</a></div>' +
                "</div>"
            );
        }).join("");
    }

    function renderEvents(data) {
        var query = document.getElementById("event-search").value.trim().toLowerCase();
        var typeFilter = document.getElementById("event-type-filter").value;
        var originFilter = document.getElementById("event-origin-filter").value;
        var allEvents = data.events || [];

        var filtered = allEvents.filter(function (ev) {
            if (typeFilter !== "ALL" && ev.event_type !== typeFilter) return false;
            var origin = ev.data_origin || "synthetic_sample";
            if (originFilter !== "ALL" && origin !== originFilter) return false;
            if (query) {
                var hay = [ev.source_ip, ev.username, ev.event_type, originLabel(origin)].join(" ").toLowerCase();
                if (hay.indexOf(query) === -1) return false;
            }
            return true;
        });

        document.getElementById("event-count-label").textContent =
            "Showing " + filtered.length + " of " + allEvents.length + " events";

        var tableWrap = document.getElementById("events-table-wrap");
        var timelineWrap = document.getElementById("events-timeline-wrap");

        if (state.eventView === "timeline") {
            tableWrap.classList.add("is-hidden");
            timelineWrap.classList.remove("is-hidden");
            if (!filtered.length) {
                timelineWrap.innerHTML =
                    '<div class="empty-state"><h4>No Matching Events</h4>' +
                    "<p>No security events match your active filters.</p>" +
                    '<button type="button" class="btn btn-sm" id="reset-event-filters-btn">Reset Event Filters</button></div>';
                return;
            }
            timelineWrap.innerHTML = filtered.slice(0, 100).map(function (ev) {
                var cls = ev.event_type === "failed_login" ? "is-fail" : "is-success";
                var badgeCls = ev.event_type === "failed_login" ? "badge-critical" : "badge-normal";
                var docTag = ev.is_doc_ip ? ' <span class="badge badge-docip">Doc IP</span>' : "";
                return (
                    '<div class="timeline-item ' + cls + '">' +
                    "<div>" +
                    '<span class="badge ' + badgeCls + '">' + escapeHtml(ev.event_type) + "</span> " +
                    '<strong class="mono">' + escapeHtml(ev.source_ip) + "</strong>" + docTag + " &rarr; " +
                    "<span>" + escapeHtml(ev.username) + "</span>" +
                    "</div>" +
                    '<div class="mono muted">' + escapeHtml(ev.timestamp) + ' · <span class="badge ' + originBadgeClass(ev.data_origin) + '">' + originLabel(ev.data_origin) + "</span></div>" +
                    "</div>"
                );
            }).join("");
        } else {
            timelineWrap.classList.add("is-hidden");
            tableWrap.classList.remove("is-hidden");
            var tbody = document.getElementById("events-tbody");
            if (!filtered.length) {
                tbody.innerHTML =
                    '<tr><td colspan="5">' +
                    '<div class="empty-state"><h4>No Matching Events</h4>' +
                    "<p>No security events match your active filters.</p>" +
                    '<button type="button" class="btn btn-sm" id="reset-event-filters-btn">Reset Event Filters</button></div>' +
                    "</td></tr>";
                return;
            }
            tbody.innerHTML = filtered.slice(0, 150).map(function (ev) {
                var badgeCls = ev.event_type === "failed_login" ? "badge-critical" : "badge-normal";
                var docTag = ev.is_doc_ip ? ' <span class="badge badge-docip" title="RFC 5737 / RFC 3849 Documentation IP">Doc IP</span>' : "";
                return (
                    "<tr>" +
                    '<td class="mono">' + escapeHtml(ev.timestamp) + "</td>" +
                    '<td class="mono">' + escapeHtml(ev.source_ip) + docTag + "</td>" +
                    "<td>" + escapeHtml(ev.username) + "</td>" +
                    '<td><span class="badge ' + badgeCls + '">' + escapeHtml(ev.event_type) + "</span></td>" +
                    '<td><span class="badge ' + originBadgeClass(ev.data_origin) + '">' + originLabel(ev.data_origin) + "</span></td>" +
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
                return payload;
            })
            .catch(function () {
                return null;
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

        // Subnav active tab feedback
        var navLinks = document.querySelectorAll(".subnav a");
        navLinks.forEach(function (link) {
            link.addEventListener("click", function () {
                navLinks.forEach(function (item) { item.classList.remove("active"); });
                link.classList.add("active");
            });
        });

        document.getElementById("incident-list").addEventListener("click", function (event) {
            var card = event.target.closest("[data-incident-id]");
            if (!card || !state.data) return;
            state.selectedIncidentId = card.getAttribute("data-incident-id");
            renderIncidents(state.data);
        });

        // Delegate "Investigate ->" and "Reset Filters" clicks
        document.addEventListener("click", function (event) {
            var jumpBtn = event.target.closest("[data-jump-incident]");
            if (jumpBtn) {
                jumpToIncident(jumpBtn.getAttribute("data-jump-incident"));
                return;
            }
            if (event.target.id === "reset-alert-filters-btn") {
                document.getElementById("alert-search").value = "";
                document.getElementById("alert-severity-filter").value = "ALL";
                if (state.data) renderAlerts(state.data);
                return;
            }
            if (event.target.id === "reset-event-filters-btn") {
                document.getElementById("event-search").value = "";
                document.getElementById("event-type-filter").value = "ALL";
                document.getElementById("event-origin-filter").value = "ALL";
                if (state.data) renderEvents(state.data);
            }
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

        var tableBtn = document.getElementById("view-table-btn");
        var timelineBtn = document.getElementById("view-timeline-btn");
        tableBtn.addEventListener("click", function () {
            state.eventView = "table";
            tableBtn.classList.add("btn-active");
            timelineBtn.classList.remove("btn-active");
            if (state.data) renderEvents(state.data);
        });
        timelineBtn.addEventListener("click", function () {
            state.eventView = "timeline";
            timelineBtn.classList.add("btn-active");
            tableBtn.classList.remove("btn-active");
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
        var outcomeEl = document.getElementById("ingest-outcome");
        var jsonInput = document.getElementById("ingest-json-input");

        function showIngestStatus(msg, isOk) {
            statusEl.textContent = msg;
            statusEl.className = "status-banner show " + (isOk ? "ok" : "err");
        }

        document.getElementById("open-ingest-btn").addEventListener("click", function () {
            statusEl.className = "status-banner";
            outcomeEl.classList.add("is-hidden");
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
                outcomeEl.classList.add("is-hidden");
                return;
            }

            var beforeSnapshot = state.data || { total: 0, alerts: [], incidents: [] };
            var beforeAlerts = (beforeSnapshot.alerts || []).length;
            var beforeIncidents = (beforeSnapshot.incidents || []).length;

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
                        outcomeEl.classList.add("is-hidden");
                        return;
                    }
                    var ingestedEvents = result.body.events || [];
                    var firstIp = ingestedEvents[0] ? ingestedEvents[0].source_ip : "";
                    var firstOrigin = ingestedEvents[0] ? originLabel(ingestedEvents[0].data_origin) : "Ingested";
                    showIngestStatus(
                        "Validated and persisted " + result.body.ingested + " event(s) tagged as '" + firstOrigin + "'.",
                        true
                    );

                    refreshData().then(function (updated) {
                        if (!updated) return;
                        var afterAlerts = (updated.alerts || []).length;
                        var afterIncidents = (updated.incidents || []).length;
                        var matchingInc = (updated.incidents || []).find(function (inc) {
                            return (inc.source_ips || []).indexOf(firstIp) !== -1;
                        });

                        outcomeEl.innerHTML =
                            "<strong>Dashboard Updated:</strong> Total events is now <strong>" + updated.total +
                            "</strong> · Alerts: <strong>" + beforeAlerts + " &rarr; " + afterAlerts +
                            "</strong> · Incidents: <strong>" + beforeIncidents + " &rarr; " + afterIncidents + "</strong>." +
                            '<div class="ingest-outcome-actions">' +
                            '<button type="button" class="btn btn-sm btn-primary" id="ingest-view-events-btn">View in Event Explorer</button>' +
                            (matchingInc
                                ? '<button type="button" class="btn btn-sm" id="ingest-view-inc-btn" data-inc="' + escapeHtml(matchingInc.incident_id) + '">Inspect ' + escapeHtml(matchingInc.incident_id) + "</button>"
                                : "") +
                            "</div>";
                        outcomeEl.classList.remove("is-hidden");

                        document.getElementById("ingest-view-events-btn").addEventListener("click", function () {
                            modal.classList.remove("open");
                            document.getElementById("events").scrollIntoView({ behavior: "smooth" });
                        });
                        var incBtn = document.getElementById("ingest-view-inc-btn");
                        if (incBtn) {
                            incBtn.addEventListener("click", function () {
                                modal.classList.remove("open");
                                jumpToIncident(incBtn.getAttribute("data-inc"));
                            });
                        }
                    });
                })
                .catch(function () {
                    showIngestStatus("Network error while submitting events.", false);
                });
        });

        setRefreshLoop();
    }

    document.addEventListener("DOMContentLoaded", initEvents);
})();
