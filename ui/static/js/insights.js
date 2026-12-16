(function () {
    "use strict";

    // ------------------------------------------------------------
    // DOM references
    // ------------------------------------------------------------
    var refreshBtn = document.getElementById("refreshInsightsBtn");
    var lastCheckedEl = document.getElementById("insightsLastChecked");

    var userInput = document.getElementById("insightsUserInput");
    var userList = document.getElementById("insightsUserList");
    var userClear = document.getElementById("insightsUserClear");
    var agentInput = document.getElementById("insightsAgentInput");
    var agentList = document.getElementById("insightsAgentList");
    var agentClear = document.getElementById("insightsAgentClear");

    var rangeSelect = document.getElementById("insightsRangeSelect");
    var rangeCustom = document.getElementById("insightsRangeCustom");
    var rangeStart = document.getElementById("insightsRangeStart");
    var rangeEnd = document.getElementById("insightsRangeEnd");
    var resetFiltersBtn = document.getElementById("resetInsightsFiltersBtn");

    var scopeBadge = document.getElementById("aiScopeBadge");
    var obsSub = document.getElementById("aiObsSub");

    var tokensChartBody = document.getElementById("tokensChartBody");
    var latencyChartBody = document.getElementById("latencyChartBody");
    var tokensLegend = document.getElementById("tokensLegend");
    var costDrivers = document.getElementById("costDrivers");

    var agentHealthSection = document.getElementById("agentHealthSection");
    var agentHealthList = document.getElementById("agentHealthList");
    var agentHealthUpdated = document.getElementById("agentHealthUpdated");
    var agentHealthToggle = document.getElementById("agentHealthToggle");

    var kpi = {
        cost: document.getElementById("costTotal"),
        tokens: document.getElementById("costTokens"),
        input: document.getElementById("costInputTokens"),
        output: document.getElementById("costOutputTokens"),
        cached: document.getElementById("costCachedTokens"),
        reasoning: document.getElementById("costReasoningTokens"),
        conversations: document.getElementById("costConvs"),
        turns: document.getElementById("costTurns"),
        latency: document.getElementById("costLatency"),
        avgTokens: document.getElementById("costAvgTokens")
    };

    // ------------------------------------------------------------
    // State
    // ------------------------------------------------------------
    var ALL_USERS_ID = "__all__";
    var ALL_USERS_LABEL = "All users";

    var selectedUserId = "";
    var selectedUserLabel = ALL_USERS_LABEL;
    var selectedAgent = "";
    var selectedAgentLabel = "";

    var rangeState = { key: "all", start: "", end: "" };

    var usersCatalog = [];
    var healthAgents = [];

    var latestData = null;
    var dataLoaded = false;

    var driverMode = "agent";
    var seriesVisible = { input: true, output: true, total: true };

    var healthCollapsed = false;

    var POLL_MS = 5000;
    var HEALTH_POLL_MS = 30000;

    var reqSeq = 0;
    var healthSeq = 0;

    var RANGE_LABELS = {
        all: "All time",
        day: "Previous day",
        week: "Past 1 week",
        month: "Past month",
        "6mo": "Past 6 months",
        year: "Past 1 year",
        custom: "Custom range"
    };

    // ------------------------------------------------------------
    // Chart constants
    // ------------------------------------------------------------
    // Distinct series colours; coral-red replaces the previous orange accent.
    var COLOR_INPUT = "#5b8cff";
    var COLOR_OUTPUT = "#22c55e";
    var COLOR_TOTAL = "#FF5A52";
    var COLOR_LATENCY = "#FF5A52";

    var CW = 760;
    var CH = 230;
    var PAD_LEFT = 54;
    var PAD_RIGHT = 16;
    var PAD_TOP = 16;
    var PAD_BOTTOM = 26;

    // ------------------------------------------------------------
    // Formatting helpers
    // ------------------------------------------------------------
    function fmtNumber(value) {
        if (value == null) return "-";
        return Number(value).toLocaleString("en-US");
    }

    function fmtTokens(value) {
        if (value == null) return "-";
        var n = Number(value);
        if (n >= 1000000) return (n / 1000000).toFixed(2) + "M";
        if (n >= 1000) return (n / 1000).toFixed(1) + "K";
        return String(n);
    }

    function fmtLatency(value) {
        if (value == null) return "-";
        var n = Number(value);
        if (n >= 1000) return (n / 1000).toFixed(2) + "s";
        return Math.round(n) + "ms";
    }

    function fmtCost(value) {
        if (value == null) return "-";
        var n = Number(value);
        if (n >= 1000) return "$" + (n / 1000).toFixed(2) + "K";
        if (n >= 1) return "$" + n.toFixed(2);
        return "$" + n.toFixed(4);
    }

    function fmtRelative(ts) {
        if (!ts) return "-";
        var diff = Math.floor(Date.now() / 1000 - ts);
        if (diff < 60) return "just now";
        if (diff < 3600) return Math.floor(diff / 60) + "m ago";
        if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
        return Math.floor(diff / 86400) + "d ago";
    }

    function fmtStamp(ts) {
        if (!ts) return "-";
        return new Date(ts * 1000).toLocaleString();
    }

    function fmtAxis(ts) {
        if (!ts) return "";
        var d = new Date(ts * 1000);
        var hh = d.getHours();
        var mm = d.getMinutes();
        var time = (hh < 10 ? "0" + hh : hh) + ":" + (mm < 10 ? "0" + mm : mm);
        if (d.toDateString() === new Date().toDateString()) return time;
        var months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        return months[d.getMonth()] + " " + d.getDate();
    }

    function escapeHtml(value) {
        var div = document.createElement("div");
        div.textContent = value == null ? "" : String(value);
        return div.innerHTML;
    }

    function avatarFor(name) {
        var parts = String(name || "").trim().split(/\s+/);
        var out = parts.map(function (p) { return p.charAt(0); }).join("").toUpperCase();
        return out.slice(0, 2) || "AG";
    }

    function todayIso() {
        var d = new Date();
        var month = d.getMonth() + 1;
        var day = d.getDate();
        return d.getFullYear() + "-" + (month < 10 ? "0" + month : month) + "-" +
            (day < 10 ? "0" + day : day);
    }

    function userLabel(user) {
        if (!user) return "";
        return user.name || user.email || user.id || "";
    }

    function userSub(user) {
        if (!user) return "";
        return [user.email, user.role].filter(Boolean).join(" \u00b7 ");
    }

    function findUserById(id) {
        for (var i = 0; i < usersCatalog.length; i += 1) {
            if (usersCatalog[i].id === id) return usersCatalog[i];
        }
        return null;
    }

    function userNameById(id) {
        if (!id) return "Unattributed";
        var user = findUserById(id);
        return user ? userLabel(user) : id;
    }

    // ------------------------------------------------------------
    // Filter query construction
    // ------------------------------------------------------------
    function currentQuery() {
        var params = [];
        if (selectedUserId) params.push("user_id=" + encodeURIComponent(selectedUserId));
        if (selectedAgent) params.push("agent_name=" + encodeURIComponent(selectedAgent));
        if (rangeState.key && rangeState.key !== "all") {
            params.push("range=" + encodeURIComponent(rangeState.key));
            if (rangeState.key === "custom" && rangeState.start && rangeState.end) {
                params.push("start=" + encodeURIComponent(rangeState.start));
                params.push("end=" + encodeURIComponent(rangeState.end));
            }
        }
        return params.length ? "?" + params.join("&") : "";
    }

    function customRangeReady() {
        return rangeState.key !== "custom" || (!!rangeState.start && !!rangeState.end);
    }

    function updateScopeBadge() {
        var parts = [];
        if (selectedUserId) parts.push(selectedUserLabel);
        if (selectedAgent) parts.push(selectedAgent);
        if (rangeState.key && rangeState.key !== "all") {
            parts.push(RANGE_LABELS[rangeState.key] || rangeState.key);
        }
        if (scopeBadge) {
            if (parts.length) {
                scopeBadge.hidden = false;
                scopeBadge.textContent = parts.join(" \u00b7 ");
            } else {
                scopeBadge.hidden = true;
                scopeBadge.textContent = "";
            }
        }
        if (obsSub) {
            obsSub.textContent = parts.length
                ? "Scope: " + parts.join(" \u00b7 ")
                : "AI spend and token consumption across every user and agent";
        }
    }

    function updateClearButtons() {
        if (userClear) userClear.hidden = !selectedUserId;
        if (agentClear) agentClear.hidden = !selectedAgent;
        if (userInput) userInput.value = selectedUserLabel;
        if (agentInput) {
            agentInput.value = selectedAgentLabel;
            agentInput.placeholder = "All agents";
        }
    }

    // ------------------------------------------------------------
    // KPI cards
    // ------------------------------------------------------------
    function renderKpis(totals) {
        totals = totals || {};
        var turns = Number(totals.turns || 0);
        var tokens = Number(totals.total_tokens || 0);
        var avgPerTurn = totals.avg_tokens_per_turn;
        if (avgPerTurn == null) avgPerTurn = turns ? Math.round(tokens / turns) : 0;

        if (kpi.cost) kpi.cost.textContent = fmtCost(totals.cost || 0);
        if (kpi.tokens) kpi.tokens.textContent = fmtTokens(tokens);
        if (kpi.input) kpi.input.textContent = fmtTokens(totals.input_tokens || 0);
        if (kpi.output) kpi.output.textContent = fmtTokens(totals.output_tokens || 0);
        if (kpi.cached) kpi.cached.textContent = fmtNumber(totals.cached_tokens || 0);
        if (kpi.reasoning) kpi.reasoning.textContent = fmtNumber(totals.reasoning_tokens || 0);
        if (kpi.conversations) kpi.conversations.textContent = fmtNumber(totals.conversations || 0);
        if (kpi.turns) kpi.turns.textContent = fmtNumber(turns);
        if (kpi.latency) kpi.latency.textContent = fmtLatency(totals.avg_latency_ms || 0);
        if (kpi.avgTokens) kpi.avgTokens.textContent = fmtTokens(avgPerTurn);
    }

    // ------------------------------------------------------------
    // Cost drivers
    // ------------------------------------------------------------
    function driverRows(data) {
        var rows = [];
        if (driverMode === "user") {
            (data.by_user || []).forEach(function (u) {
                if (!u.cost || u.cost <= 0) return;
                rows.push({
                    id: u.user_id || "",
                    name: userNameById(u.user_id),
                    cost: u.cost,
                    tokens: u.total_tokens || 0,
                    conversations: u.conversations || 0,
                    active: !!u.user_id && u.user_id === selectedUserId
                });
            });
        } else {
            (data.agents || []).forEach(function (a) {
                if (!a.cost || a.cost <= 0) return;
                rows.push({
                    id: a.agent_name || "",
                    name: a.agent_name || "Agent",
                    cost: a.cost,
                    tokens: a.total_tokens || 0,
                    conversations: a.conversations || 0,
                    active: (a.agent_name || "") === selectedAgent
                });
            });
        }
        rows.sort(function (a, b) { return b.cost - a.cost; });
        return rows.slice(0, 5);
    }

    function emptyDriverMessage() {
        if (driverMode === "user") {
            return selectedAgent
                ? "No per-user token usage recorded for this agent in the selected scope."
                : "No token usage recorded yet. Chat with an agent in the AI Workspace to start tracking.";
        }
        return selectedUserId
            ? "No per-agent token usage recorded for this user in the selected scope."
            : "No token usage recorded yet. Chat with an agent in the AI Workspace to start tracking.";
    }

    function renderDrivers(data) {
        if (!costDrivers) return;
        var rows = driverRows(data || {});
        if (!rows.length) {
            costDrivers.innerHTML = '<p class="ai-driver-empty">' + escapeHtml(emptyDriverMessage()) + "</p>";
            return;
        }
        var max = rows[0].cost || 1;
        var html = "";
        rows.forEach(function (row) {
            var pct = Math.max(4, Math.round((row.cost / max) * 100));
            var meta = fmtCost(row.cost) + " \u00b7 " + fmtTokens(row.tokens) + " tokens \u00b7 " +
                fmtNumber(row.conversations) + (row.conversations === 1 ? " convo" : " convos");
            html +=
                '<button type="button" class="ai-driver' + (row.active ? " is-active" : "") +
                '" data-driver-id="' + escapeHtml(row.id) + '">' +
                '<span class="ai-driver-avatar">' + escapeHtml(avatarFor(row.name)) + "</span>" +
                '<span class="ai-driver-main">' +
                '<span class="ai-driver-head">' +
                '<span class="ai-driver-name" title="' + escapeHtml(row.name) + '">' + escapeHtml(row.name) + "</span>" +
                '<span class="ai-driver-value">' + fmtCost(row.cost) + "</span>" +
                "</span>" +
                '<span class="ai-driver-track"><span class="ai-driver-fill" style="width:' + pct + '%"></span></span>' +
                '<span class="ai-driver-meta">' + escapeHtml(meta) + "</span>" +
                "</span>" +
                "</button>";
        });
        costDrivers.innerHTML = html;
    }

    // ------------------------------------------------------------
    // Charts
    // ------------------------------------------------------------
    function combinedSeries(agents) {
        var points = [];
        (agents || []).forEach(function (agent) {
            (agent.series || []).forEach(function (p) { points.push(p); });
        });
        points.sort(function (a, b) { return (a.ts || 0) - (b.ts || 0); });
        return points.slice(-800);
    }

    function makeScale(points, maxValue) {
        var n = points.length;
        var max = Math.max(1, maxValue || 0);
        return {
            n: n,
            max: max,
            x: function (i) {
                if (n === 1) return PAD_LEFT + (CW - PAD_LEFT - PAD_RIGHT) / 2;
                return PAD_LEFT + (i / (n - 1)) * (CW - PAD_LEFT - PAD_RIGHT);
            },
            y: function (v) {
                return PAD_TOP + (1 - (v / max)) * (CH - PAD_TOP - PAD_BOTTOM);
            }
        };
    }

    function gridSvg(sc, format, ticks) {
        var html = "";
        for (var g = 0; g <= ticks; g += 1) {
            var gv = (g / ticks) * sc.max;
            var gy = sc.y(gv);
            html += '<line class="ai-chart-grid" x1="' + PAD_LEFT + '" y1="' + gy.toFixed(1) +
                '" x2="' + (CW - PAD_RIGHT) + '" y2="' + gy.toFixed(1) + '"/>';
            html += '<text class="ai-chart-tick" x="' + (PAD_LEFT - 8) + '" y="' + (gy + 3).toFixed(1) +
                '" text-anchor="end">' + escapeHtml(format(gv)) + "</text>";
        }
        return html;
    }

    function axisSvg(points, sc) {
        var n = points.length;
        var count = Math.min(5, n);
        var html = "";
        var seen = {};
        for (var i = 0; i < count; i += 1) {
            var idx = Math.round((i / (count - 1 || 1)) * (n - 1));
            if (seen[idx]) continue;
            seen[idx] = true;
            html += '<text class="ai-chart-axis" x="' + sc.x(idx).toFixed(1) + '" y="' + (CH - 7) +
                '" text-anchor="middle">' + escapeHtml(fmtAxis(points[idx].ts)) + "</text>";
        }
        return html;
    }

    function linePath(points, sc, key) {
        return "M" + points.map(function (p, i) {
            return sc.x(i).toFixed(1) + " " + sc.y(Number(p[key]) || 0).toFixed(1);
        }).join(" L");
    }

    function visibleTokenSeries() {
        var list = [];
        if (seriesVisible.input) list.push({ key: "input", color: COLOR_INPUT, label: "Input" });
        if (seriesVisible.output) list.push({ key: "output", color: COLOR_OUTPUT, label: "Output" });
        if (seriesVisible.total) list.push({ key: "total", color: COLOR_TOTAL, label: "Total" });
        return list;
    }

    function tokensChartSvg(points) {
        if (!points.length) {
            return '<p class="ai-chart-empty">No token usage recorded for this scope yet.</p>';
        }
        var series = visibleTokenSeries();
        var sc = makeScale(points, tokenMax(points, series));

        var svg = '<svg class="ai-chart-svg" viewBox="0 0 ' + CW + " " + CH +
            '" role="img" aria-label="Token usage over time">';
        svg += gridSvg(sc, fmtTokens, 4);

        series.forEach(function (s) {
            if (points.length === 1) {
                svg += '<circle cx="' + sc.x(0).toFixed(1) + '" cy="' + sc.y(Number(points[0][s.key]) || 0).toFixed(1) +
                    '" r="3.2" fill="' + s.color + '" stroke="none"/>';
                return;
            }
            svg += '<path class="ai-chart-line" d="' + linePath(points, sc, s.key) +
                '" fill="none" stroke="' + s.color + '" stroke-width="' +
                (s.key === "total" ? "2.4" : "1.7") + '"/>';
        });

        var showDots = points.length <= 120;
        points.forEach(function (p, i) {
            var anchor = 0;
            series.forEach(function (s) { anchor = Math.max(anchor, Number(p[s.key]) || 0); });
            var cy = sc.y(anchor).toFixed(1);
            var cx = sc.x(i).toFixed(1);
            svg += '<circle class="ai-chart-hit" cx="' + cx + '" cy="' + cy +
                '" r="10" data-chart-kind="tokens" data-idx="' + i + '"/>';
            if (showDots) {
                series.forEach(function (s) {
                    svg += '<circle class="ai-chart-dot" cx="' + cx + '" cy="' +
                        sc.y(Number(p[s.key]) || 0).toFixed(1) + '" r="2.2" fill="' + s.color + '"/>';
                });
            }
        });

        svg += axisSvg(points, sc);
        svg += "</svg>";
        return svg;
    }

    function tokenMax(points, series) {
        var max = 0;
        points.forEach(function (p) {
            series.forEach(function (s) {
                max = Math.max(max, Number(p[s.key]) || 0);
            });
        });
        return max;
    }

    function latencyChartSvg(points) {
        if (!points.length) {
            return '<p class="ai-chart-empty">No latency recorded for this scope yet.</p>';
        }
        var max = 0;
        points.forEach(function (p) { max = Math.max(max, Number(p.latency_ms) || 0); });
        var sc = makeScale(points, max);
        var line = linePath(points, sc, "latency_ms");
        var area = points.length > 1
            ? line +
                " L" + sc.x(points.length - 1).toFixed(1) + " " + sc.y(0).toFixed(1) +
                " L" + sc.x(0).toFixed(1) + " " + sc.y(0).toFixed(1) + " Z"
            : "";

        var svg = '<svg class="ai-chart-svg" viewBox="0 0 ' + CW + " " + CH +
            '" role="img" aria-label="Latency over time">';
        svg += gridSvg(sc, fmtLatency, 4);
        if (area) {
            svg += '<path d="' + area + '" fill="' + COLOR_LATENCY + '" fill-opacity="0.10" stroke="none"/>';
        }
        if (points.length === 1) {
            svg += '<circle cx="' + sc.x(0).toFixed(1) + '" cy="' + sc.y(Number(points[0].latency_ms) || 0).toFixed(1) +
                '" r="3.2" fill="' + COLOR_LATENCY + '" stroke="none"/>';
        } else {
            svg += '<path class="ai-chart-line" d="' + line + '" fill="none" stroke="' +
                COLOR_LATENCY + '" stroke-width="2.4"/>';
        }

        var showDots = points.length <= 120;
        points.forEach(function (p, i) {
            var cx = sc.x(i).toFixed(1);
            var cy = sc.y(Number(p.latency_ms) || 0).toFixed(1);
            svg += '<circle class="ai-chart-hit" cx="' + cx + '" cy="' + cy +
                '" r="10" data-chart-kind="latency" data-idx="' + i + '"/>';
            if (showDots) {
                svg += '<circle class="ai-chart-dot" cx="' + cx + '" cy="' + cy +
                    '" r="2.2" fill="' + COLOR_LATENCY + '"/>';
            }
        });

        svg += axisSvg(points, sc);
        svg += "</svg>";
        return svg;
    }

    function tooltipHtml(kind, point) {
        if (kind === "latency") {
            return '<div class="ai-chart-tooltip-title">' + escapeHtml(fmtStamp(point.ts)) + "</div>" +
                '<div class="ai-chart-tooltip-row"><span><i style="background:' + COLOR_LATENCY +
                '"></i>Latency</span><b>' + fmtLatency(point.latency_ms) + "</b></div>" +
                '<div class="ai-chart-tooltip-row"><span>Total tokens</span><b>' + fmtTokens(point.total) + "</b></div>";
        }
        return '<div class="ai-chart-tooltip-title">' + escapeHtml(fmtStamp(point.ts)) + "</div>" +
            '<div class="ai-chart-tooltip-row"><span><i style="background:' + COLOR_INPUT +
            '"></i>Input</span><b>' + fmtTokens(point.input) + "</b></div>" +
            '<div class="ai-chart-tooltip-row"><span><i style="background:' + COLOR_OUTPUT +
            '"></i>Output</span><b>' + fmtTokens(point.output) + "</b></div>" +
            '<div class="ai-chart-tooltip-row"><span><i style="background:' + COLOR_TOTAL +
            '"></i>Total</span><b>' + fmtTokens(point.total) + "</b></div>";
    }

    function wireChartTooltips(body, points) {
        if (!body) return;
        var tip = body.querySelector(".ai-chart-tooltip");
        var hits = body.querySelectorAll(".ai-chart-hit");
        if (!hits.length) return;
        if (!tip) {
            tip = document.createElement("div");
            tip.className = "ai-chart-tooltip";
            body.appendChild(tip);
        }
        function show(circle, event) {
            var idx = Number(circle.getAttribute("data-idx"));
            var kind = circle.getAttribute("data-chart-kind");
            var point = points[idx];
            if (!point) return;
            tip.innerHTML = tooltipHtml(kind, point);
            var rect = body.getBoundingClientRect();
            var x = event.clientX - rect.left;
            x = Math.max(72, Math.min(rect.width - 72, x));
            var y = event.clientY - rect.top;
            tip.style.left = x + "px";
            tip.style.top = Math.max(8, y) + "px";
            tip.classList.add("is-visible");
        }
        hits.forEach(function (circle) {
            circle.addEventListener("mouseenter", function (event) { show(circle, event); });
            circle.addEventListener("mousemove", function (event) { show(circle, event); });
            circle.addEventListener("mouseleave", function () {
                tip.classList.remove("is-visible");
            });
        });
    }

    function renderCharts(data) {
        var points = combinedSeries((data && data.agents) || []);
        if (tokensChartBody) {
            tokensChartBody.innerHTML = tokensChartSvg(points);
            wireChartTooltips(tokensChartBody, points);
        }
        if (latencyChartBody) {
            latencyChartBody.innerHTML = latencyChartSvg(points);
            wireChartTooltips(latencyChartBody, points);
        }
    }

    // ------------------------------------------------------------
    // Agent health
    // ------------------------------------------------------------
    function renderAgentHealth(agents) {
        if (!agentHealthList) return;
        var list = agents || [];
        healthAgents = list;

        if (!list.length) {
            agentHealthList.innerHTML = '<p class="ai-health-empty">No agents registered yet. Add one in the Settings page.</p>';
            if (agentHealthUpdated) agentHealthUpdated.textContent = "No configured agents to probe";
            return;
        }

        var checkedAt = 0;
        var liveCount = 0;
        var html = "";
        list.forEach(function (a) {
            if (a.checked_at > checkedAt) checkedAt = a.checked_at;
            var live = a.status === "live";
            if (live) liveCount += 1;
            var name = a.name || "Unknown";
            var active = name === selectedAgent;
            var detail = a.detail || (live ? "Reachable" : "Unreachable");
            var metaBits = [];
            metaBits.push(fmtNumber(a.conversations || 0) + (a.conversations === 1 ? " convo" : " convos"));
            metaBits.push(a.last_active ? "active " + fmtRelative(a.last_active) : "no activity");
            if (a.latency_ms != null) metaBits.push(fmtLatency(a.latency_ms) + " probe");

            html +=
                '<div class="ai-health-card ' + (live ? "is-live" : "is-down") + (active ? " is-active" : "") +
                '" data-agent-name="' + escapeHtml(name) + '" role="button" tabindex="0" aria-pressed="' +
                (active ? "true" : "false") + '">' +
                '<div class="ai-health-card-top">' +
                '<span class="ai-health-avatar ' + (live ? "live" : "down") + '">' +
                escapeHtml(String(name).trim().charAt(0).toUpperCase()) + "</span>" +
                '<span class="ai-health-pill">' +
                '<span class="ai-status-dot ' + (live ? "live" : "down") + '" aria-hidden="true"></span>' +
                '<span class="ai-health-label ' + (live ? "live" : "down") + '">' + (live ? "Live" : "Down") + "</span>" +
                "</span></div>" +
                '<span class="ai-health-name" title="' + escapeHtml(name) + '">' + escapeHtml(name) + "</span>" +
                '<span class="ai-health-detail" title="' + escapeHtml(detail) + '">' + escapeHtml(detail) + "</span>" +
                '<span class="ai-health-meta">' + escapeHtml(metaBits.join(" \u00b7 ")) + "</span>" +
                "</div>";
        });

        agentHealthList.innerHTML = html;
        if (agentHealthUpdated) {
            var when = checkedAt ? "Checked " + fmtRelative(checkedAt) : "";
            agentHealthUpdated.textContent = liveCount + " of " + list.length + " live" +
                (when ? " \u00b7 " + when : "");
        }
    }

    function loadAgentHealth(force) {
        if (!agentHealthList) return Promise.resolve();
        var seq = ++healthSeq;
        if (force || !healthAgents.length) {
            agentHealthList.innerHTML = window.loadingHtml
                ? window.loadingHtml("Checking configured agents…")
                : '<p class="ai-health-empty">Checking configured agents…</p>';
        }
        var url = force ? "/api/agent-status?refresh=1" : "/api/agent-status";
        return fetch(url, { headers: { "Accept": "application/json" } })
            .then(function (res) { return res.json(); })
            .then(function (data) {
                if (seq !== healthSeq) return;
                renderAgentHealth(data && data.agents);
            })
            .catch(function () {
                if (seq !== healthSeq) return;
                agentHealthList.innerHTML = '<p class="ai-health-empty">Unable to check agent status. Backend unavailable.</p>';
                if (agentHealthUpdated) agentHealthUpdated.textContent = "Status probe failed";
            });
    }

    function markActiveHealth() {
        if (!agentHealthList) return;
        var cards = agentHealthList.querySelectorAll(".ai-health-card");
        for (var i = 0; i < cards.length; i += 1) {
            var on = cards[i].getAttribute("data-agent-name") === selectedAgent;
            cards[i].classList.toggle("is-active", on);
            cards[i].setAttribute("aria-pressed", on ? "true" : "false");
        }
    }

    // ------------------------------------------------------------
    // Main render
    // ------------------------------------------------------------
    function render(data) {
        if (!data) return;
        latestData = data;
        dataLoaded = true;
        renderKpis(data.totals);
        renderCharts(data);
        renderDrivers(data);
        updateScopeBadge();
    }

    function showLoading(force) {
        if (!force) return;
        if (tokensChartBody && window.loadingHtml) {
            tokensChartBody.innerHTML = window.loadingHtml("Loading token history…");
        }
        if (latencyChartBody && window.loadingHtml) {
            latencyChartBody.innerHTML = window.loadingHtml("Loading latency history…");
        }
    }

    function setRefreshing(on) {
        if (!refreshBtn) return;
        refreshBtn.classList.toggle("is-busy", !!on);
        refreshBtn.setAttribute("aria-busy", on ? "true" : "false");
    }

    function updateLastChecked() {
        if (!lastCheckedEl) return;
        var now = new Date();
        lastCheckedEl.textContent = "Last checked " + now.toLocaleTimeString();
    }

    function load(force) {
        var seq = ++reqSeq;
        showLoading(force);
        if (force) setRefreshing(true);

        return fetch("/api/insights" + currentQuery(), { headers: { "Accept": "application/json" } })
            .then(function (res) {
                if (!res.ok) throw new Error("HTTP " + res.status);
                return res.json();
            })
            .then(function (data) {
                if (seq !== reqSeq) return;
                render(data);
                updateLastChecked();
                setRefreshing(false);
            })
            .catch(function () {
                if (seq !== reqSeq) return;
                setRefreshing(false);
                if (!dataLoaded && tokensChartBody) {
                    tokensChartBody.innerHTML = '<p class="ai-chart-empty">Unable to load insights. Backend unavailable.</p>';
                }
                if (!dataLoaded && latencyChartBody) {
                    latencyChartBody.innerHTML = '<p class="ai-chart-empty">Unable to load insights. Backend unavailable.</p>';
                }
                if (!dataLoaded && costDrivers) {
                    costDrivers.innerHTML = '<p class="ai-driver-empty">Unable to load cost data. Backend unavailable.</p>';
                }
            });
    }

    function reload() {
        updateScopeBadge();
        return load(true);
    }

    // ------------------------------------------------------------
    // User combobox
    // ------------------------------------------------------------
    function renderUserOptions(query) {
        if (!userList) return;
        var q = String(query || "").trim().toLowerCase();
        var html = "";
        var allActive = !selectedUserId;
        var allMatches = !q || ALL_USERS_LABEL.toLowerCase().indexOf(q) !== -1;
        if (allMatches) {
            html += '<li class="ai-combo-row' + (allActive ? " is-active" : "") +
                '" role="option" data-user-id="' + ALL_USERS_ID + '">' +
                '<span class="ai-combo-name">' + escapeHtml(ALL_USERS_LABEL) + "</span>" +
                '<span class="ai-combo-meta">Show every user</span></li>';
        }
        var rows = (usersCatalog || []).filter(function (user) {
            var hay = [user.name, user.email, user.role, user.id].join(" ").toLowerCase();
            return !q || hay.indexOf(q) !== -1;
        });
        html += rows.map(function (user) {
            var active = user.id === selectedUserId;
            return '<li class="ai-combo-row' + (active ? " is-active" : "") + '" role="option" data-user-id="' +
                escapeHtml(user.id) + '">' +
                '<span class="ai-combo-name">' + escapeHtml(userLabel(user)) + "</span>" +
                '<span class="ai-combo-meta">' + escapeHtml(userSub(user)) + "</span></li>";
        }).join("");

        if (!html) {
            userList.innerHTML = '<li class="ai-combo-empty">No users match</li>';
        } else {
            userList.innerHTML = html;
        }
        openUserList();
    }

    function openUserList() {
        if (!userList) return;
        userList.hidden = false;
        if (userInput) userInput.setAttribute("aria-expanded", "true");
    }

    function closeUserList() {
        if (!userList) return;
        userList.hidden = true;
        if (userInput) userInput.setAttribute("aria-expanded", "false");
    }

    function selectUserById(id) {
        if (!id || id === ALL_USERS_ID) {
            selectedUserId = "";
            selectedUserLabel = ALL_USERS_LABEL;
        } else {
            selectedUserId = id;
            selectedUserLabel = userNameById(id);
        }
        updateClearButtons();
        closeUserList();
        reload();
    }

    // ------------------------------------------------------------
    // Agent combobox
    // ------------------------------------------------------------
    function agentCatalog() {
        var seen = {};
        var rows = [];
        (healthAgents || []).forEach(function (agent) {
            var name = agent && agent.name ? String(agent.name) : "";
            if (!name || seen[name]) return;
            seen[name] = true;
            rows.push({ name: name, type: agent.type || agent.agent_type || "", status: agent.status || "" });
        });
        ((latestData && latestData.agents) || []).forEach(function (agent) {
            var name = agent && agent.agent_name ? String(agent.agent_name) : "";
            if (!name || seen[name]) return;
            seen[name] = true;
            rows.push({ name: name, type: agent.agent_type || "", status: "" });
        });
        rows.sort(function (a, b) { return a.name.localeCompare(b.name); });
        return rows;
    }

    function renderAgentOptions(query) {
        if (!agentList) return;
        var q = String(query || "").trim().toLowerCase();
        var rows = agentCatalog().filter(function (agent) {
            var hay = [agent.name, agent.type, agent.status].join(" ").toLowerCase();
            return !q || hay.indexOf(q) !== -1;
        });
        if (!rows.length) {
            agentList.innerHTML = '<li class="ai-combo-empty">No agents match</li>';
            openAgentList();
            return;
        }
        agentList.innerHTML = rows.map(function (agent) {
            var active = agent.name === selectedAgent;
            var meta = [agent.type, agent.status].filter(Boolean).join(" \u00b7 ");
            return '<li class="ai-combo-row' + (active ? " is-active" : "") +
                '" role="option" data-agent-name="' + escapeHtml(agent.name) + '">' +
                '<span class="ai-combo-name">' + escapeHtml(agent.name) + "</span>" +
                (meta ? '<span class="ai-combo-meta">' + escapeHtml(meta) + "</span>" : "") +
                "</li>";
        }).join("");
        openAgentList();
    }

    function openAgentList() {
        if (!agentList) return;
        agentList.hidden = false;
        if (agentInput) agentInput.setAttribute("aria-expanded", "true");
    }

    function closeAgentList() {
        if (!agentList) return;
        agentList.hidden = true;
        if (agentInput) agentInput.setAttribute("aria-expanded", "false");
    }

    function selectAgentByName(name) {
        selectedAgent = name || "";
        selectedAgentLabel = selectedAgent;
        updateClearButtons();
        closeAgentList();
        markActiveHealth();
        reload();
    }

    // ------------------------------------------------------------
    // Time range
    // ------------------------------------------------------------
    function syncRangeControls() {
        if (rangeSelect) rangeSelect.value = rangeState.key;
        if (rangeCustom) rangeCustom.hidden = rangeState.key !== "custom";
        if (rangeStart) {
            rangeStart.value = rangeState.start || "";
            rangeStart.max = todayIso();
        }
        if (rangeEnd) {
            rangeEnd.value = rangeState.end || "";
            rangeEnd.max = todayIso();
        }
    }

    function applyRange() {
        if (!customRangeReady()) return;
        reload();
    }

    // ------------------------------------------------------------
    // Reset
    // ------------------------------------------------------------
    function resetFilters() {
        selectedUserId = "";
        selectedUserLabel = ALL_USERS_LABEL;
        selectedAgent = "";
        selectedAgentLabel = "";
        rangeState = { key: "all", start: "", end: "" };
        updateClearButtons();
        syncRangeControls();
        closeUserList();
        closeAgentList();
        markActiveHealth();
        reload();
    }

    // ------------------------------------------------------------
    // Events: header / refresh
    // ------------------------------------------------------------
    if (refreshBtn) {
        refreshBtn.addEventListener("click", function () {
            var p1 = load(true);
            var p2 = loadAgentHealth(true);
            Promise.allSettled([p1, p2]).then(function () {
                updateLastChecked();
                if (window.showToast) window.showToast("Insights refreshed from live telemetry.", "success");
            });
        });
    }

    // ------------------------------------------------------------
    // Events: user combobox
    // ------------------------------------------------------------
    if (userInput) {
        userInput.addEventListener("focus", function () { renderUserOptions(""); });
        userInput.addEventListener("input", function () { renderUserOptions(userInput.value); });
        userInput.addEventListener("keydown", function (event) {
            if (event.key === "Escape") closeUserList();
        });
        userInput.addEventListener("blur", function () {
            setTimeout(function () {
                if (document.activeElement !== userInput) {
                    userInput.value = selectedUserLabel;
                }
            }, 120);
        });
    }
    if (userList) {
        userList.addEventListener("mousedown", function (event) {
            var row = event.target.closest("[data-user-id]");
            if (!row) return;
            event.preventDefault();
            selectUserById(row.getAttribute("data-user-id"));
        });
    }
    if (userClear) {
        userClear.addEventListener("click", function () {
            selectUserById(ALL_USERS_ID);
            if (userInput) userInput.focus();
        });
    }

    // ------------------------------------------------------------
    // Events: agent combobox
    // ------------------------------------------------------------
    if (agentInput) {
        agentInput.addEventListener("focus", function () { renderAgentOptions(""); });
        agentInput.addEventListener("input", function () { renderAgentOptions(agentInput.value); });
        agentInput.addEventListener("keydown", function (event) {
            if (event.key === "Escape") closeAgentList();
        });
        agentInput.addEventListener("blur", function () {
            setTimeout(function () {
                if (document.activeElement !== agentInput) {
                    agentInput.value = selectedAgentLabel;
                }
            }, 120);
        });
    }
    if (agentList) {
        agentList.addEventListener("mousedown", function (event) {
            var row = event.target.closest("[data-agent-name]");
            if (!row) return;
            event.preventDefault();
            selectAgentByName(row.getAttribute("data-agent-name") || "");
        });
    }
    if (agentClear) {
        agentClear.addEventListener("click", function () {
            selectAgentByName("");
            if (agentInput) agentInput.focus();
        });
    }

    // ------------------------------------------------------------
    // Events: time range
    // ------------------------------------------------------------
    if (rangeSelect) {
        rangeSelect.addEventListener("change", function () {
            rangeState.key = rangeSelect.value || "all";
            if (rangeState.key !== "custom") {
                rangeState.start = "";
                rangeState.end = "";
            } else if (!rangeState.start) {
                rangeState.start = todayIso();
            }
            if (rangeState.key === "custom" && rangeState.start && !rangeState.end) {
                rangeState.end = todayIso();
            }
            syncRangeControls();
            applyRange();
        });
    }
    if (rangeStart) {
        rangeStart.addEventListener("change", function () {
            rangeState.key = "custom";
            rangeState.start = rangeStart.value;
            if (rangeEnd) rangeEnd.min = rangeState.start || "";
            applyRange();
        });
    }
    if (rangeEnd) {
        rangeEnd.addEventListener("change", function () {
            rangeState.key = "custom";
            rangeState.end = rangeEnd.value;
            applyRange();
        });
    }
    if (resetFiltersBtn) {
        resetFiltersBtn.addEventListener("click", resetFilters);
    }

    // ------------------------------------------------------------
    // Events: cost drivers toggle + drill-down
    // ------------------------------------------------------------
    var toggleButtons = document.querySelectorAll("[data-driver-mode]");
    toggleButtons.forEach(function (btn) {
        btn.addEventListener("click", function () {
            driverMode = btn.getAttribute("data-driver-mode") || "agent";
            toggleButtons.forEach(function (other) {
                other.classList.toggle("is-active", other === btn);
            });
            if (latestData) renderDrivers(latestData);
        });
    });

    if (costDrivers) {
        costDrivers.addEventListener("click", function (event) {
            var item = event.target.closest(".ai-driver");
            if (!item) return;
            var id = item.getAttribute("data-driver-id") || "";
            if (driverMode === "user") {
                selectUserById(id && id === selectedUserId ? ALL_USERS_ID : id);
            } else {
                selectAgentByName(id === selectedAgent ? "" : id);
            }
        });
    }

    // ------------------------------------------------------------
    // Events: chart legend series toggles
    // ------------------------------------------------------------
    if (tokensLegend) {
        tokensLegend.addEventListener("click", function (event) {
            var btn = event.target.closest("[data-series]");
            if (!btn) return;
            var key = btn.getAttribute("data-series");
            var onCount = visibleTokenSeries().length;
            if (seriesVisible[key] && onCount === 1) return;
            seriesVisible[key] = !seriesVisible[key];
            btn.classList.toggle("is-on", seriesVisible[key]);
            if (latestData) renderCharts(latestData);
        });
    }

    // ------------------------------------------------------------
    // Events: agent health collapse + selection
    // ------------------------------------------------------------
    if (agentHealthToggle && agentHealthSection) {
        agentHealthToggle.addEventListener("click", function () {
            healthCollapsed = !healthCollapsed;
            agentHealthSection.classList.toggle("is-collapsed", healthCollapsed);
            agentHealthToggle.setAttribute("aria-expanded", healthCollapsed ? "false" : "true");
            var text = agentHealthToggle.querySelector(".ai-collapse-text");
            if (text) text.textContent = healthCollapsed ? "Expand" : "Collapse";
        });
    }

    if (agentHealthList) {
        agentHealthList.addEventListener("click", function (event) {
            var card = event.target.closest(".ai-health-card");
            if (!card) return;
            var name = card.getAttribute("data-agent-name") || "";
            selectAgentByName(name === selectedAgent ? "" : name);
        });
        agentHealthList.addEventListener("keydown", function (event) {
            if (event.key !== "Enter" && event.key !== " ") return;
            var card = event.target.closest(".ai-health-card");
            if (!card) return;
            event.preventDefault();
            var name = card.getAttribute("data-agent-name") || "";
            selectAgentByName(name === selectedAgent ? "" : name);
        });
    }

    // ------------------------------------------------------------
    // Outside click closes comboboxes
    // ------------------------------------------------------------
    document.addEventListener("click", function (event) {
        var userWrap = document.getElementById("insightsUserSearch");
        var agentWrap = document.getElementById("insightsAgentSearch");
        if (userWrap && !userWrap.contains(event.target)) closeUserList();
        if (agentWrap && !agentWrap.contains(event.target)) closeAgentList();
    });

    // ------------------------------------------------------------
    // Bootstrap
    // ------------------------------------------------------------
    function loadUsers() {
        if (!userInput) return Promise.resolve();
        return fetch("/api/admin/users", { headers: { "Accept": "application/json" } })
            .then(function (res) { return res.ok ? res.json() : { users: [] }; })
            .then(function (data) { usersCatalog = (data && data.users) || []; })
            .catch(function () { usersCatalog = []; });
    }

    syncRangeControls();
    updateScopeBadge();
    updateClearButtons();

    loadUsers().then(function () { load(true); });
    loadAgentHealth(false);

    setInterval(function () {
        if (!document.hidden) load(false);
    }, POLL_MS);

    setInterval(function () {
        if (!document.hidden) loadAgentHealth(false);
    }, HEALTH_POLL_MS);
})();
