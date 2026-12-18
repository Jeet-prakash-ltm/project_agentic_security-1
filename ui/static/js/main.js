(function () {
    "use strict";

    var sidebar = document.getElementById("sidebar");
    var backdrop = document.getElementById("sidebarBackdrop");
    var menuToggle = document.getElementById("menuToggle");
    var expandToggle = document.getElementById("sidebarExpandToggle");
    var SIDEBAR_STATE_KEY = "ltm_sidebar_expanded";

    function isDesktop() {
        return window.innerWidth > 768;
    }

    function toggleSidebar(open) {
        if (!sidebar || !backdrop) return;
        sidebar.classList.toggle("open", open);
        backdrop.classList.toggle("show", open);
        document.body.style.overflow = open ? "hidden" : "";
    }

    function toggleDesktopSidebar(expanded) {
        if (!sidebar) return;
        sidebar.classList.toggle("expanded", expanded);
        document.body.classList.toggle("sidebar-expanded", expanded);
        if (expandToggle) {
            expandToggle.setAttribute("aria-expanded", expanded ? "true" : "false");
            expandToggle.setAttribute(
                "aria-label",
                expanded ? "Collapse navigation" : "Expand navigation"
            );
        }
    }

    function rememberDesktopSidebar(expanded) {
        try {
            localStorage.setItem(SIDEBAR_STATE_KEY, expanded ? "1" : "0");
        } catch (e) { /* ignore */ }
    }

    function restoreDesktopSidebar() {
        if (!isDesktop()) return;
        var saved = null;
        try { saved = localStorage.getItem(SIDEBAR_STATE_KEY); } catch (e) { saved = null; }
        toggleDesktopSidebar(saved === "1");
    }

    if (menuToggle) {
        menuToggle.addEventListener("click", function () {
            var isOpen = sidebar.classList.contains("open");
            toggleSidebar(!isOpen);
        });
    }

    if (backdrop) {
        backdrop.addEventListener("click", function () {
            toggleSidebar(false);
        });
    }

    // The sidebar stays collapsed to an icon rail. It is expanded only from
    // the dedicated toggle above the rail and keeps that state across pages.
    if (expandToggle) {
        expandToggle.addEventListener("click", function () {
            var next = !sidebar.classList.contains("expanded");
            toggleDesktopSidebar(next);
            rememberDesktopSidebar(next);
            window.dispatchEvent(new CustomEvent("sidebar-toggled", { detail: { expanded: next } }));
        });
    }

    restoreDesktopSidebar();

    window.addEventListener("resize", function () {
        if (window.innerWidth > 768 && sidebar) {
            sidebar.classList.remove("open");
            if (backdrop) backdrop.classList.remove("show");
            document.body.style.overflow = "";
        } else if (sidebar) {
            toggleDesktopSidebar(false);
        }
    });

    // ------------------------------------------------------------
    // SIDEBAR NAV GROUPS — expand/collapse to their sub-pages
    // ------------------------------------------------------------
    var navGroups = [];
    var sidebarGroups = sidebar ? sidebar.querySelectorAll(".nav-group") : [];
    Array.prototype.forEach.call(sidebarGroups, function (group) {
        var toggle = group.querySelector(".nav-group-btn");
        if (toggle) navGroups.push({ group: group, toggle: toggle });
    });

    function closeOtherFlyouts(activeGroup) {
        for (var i = 0; i < navGroups.length; i++) {
            var entry = navGroups[i];
            if (entry.group === activeGroup) continue;
            if (!entry.group.classList.contains("flyout-open")) continue;
            entry.group.classList.remove("flyout-open");
            entry.group.classList.remove("is-open");
            entry.toggle.setAttribute("aria-expanded", "false");
        }
    }

    navGroups.forEach(function (entry) {
        if (!entry.group || !entry.toggle) return;

        (function (group, toggle) {
            var submenu = group.querySelector(".nav-submenu");
            if (!submenu) return;
            var closeTimer = null;
            var FLYOUT_GAP = 12;
            var label = toggle.getAttribute("data-label") || "";

            // The parent label doubles as the flyout header when the rail is
            // collapsed, so the label stays aligned with its icon and the
            // child options always render below it.
            var flyoutHeader = null;
            if (label) {
                flyoutHeader = document.createElement("div");
                flyoutHeader.className = "nav-flyout-header";
                flyoutHeader.textContent = label;
                flyoutHeader.setAttribute("aria-hidden", "true");
                submenu.insertBefore(flyoutHeader, submenu.firstChild);
            }

            function collapsedRail() {
                return isDesktop() && sidebar && !sidebar.classList.contains("expanded");
            }

            function clearFlyoutPosition() {
                if (!submenu) return;
                submenu.style.top = "";
                submenu.style.left = "";
            }

            function positionFlyout() {
                if (!submenu || !sidebar) return;
                var g = group.getBoundingClientRect();

                // The flyout is position:fixed. Depending on the browser the
                // containing block may be the viewport or the sidebar (which
                // has a backdrop-filter). Measure the real origin by zeroing
                // the offsets, so the maths stays correct either way.
                submenu.style.top = "0px";
                submenu.style.left = "0px";
                var box = submenu.getBoundingClientRect();
                var originX = box.left;
                var originY = box.top;

                var height = submenu.offsetHeight;
                var width = submenu.offsetWidth;
                var viewportH = window.innerHeight || document.documentElement.clientHeight;
                var viewportW = window.innerWidth || document.documentElement.clientWidth;

                var header = document.getElementById("topNavbar");
                var topLimit = (header ? header.getBoundingClientRect().bottom : 0) + 8;

                // Align the flyout header with the icon row so the label reads
                // as the parent's own tooltip, then let children flow below.
                var headerHeight = flyoutHeader ? flyoutHeader.offsetHeight : 0;
                var iconTop = headerHeight
                    ? g.top + (g.height - headerHeight) / 2
                    : g.top;
                var desiredTop = Math.max(iconTop, topLimit);
                if (height && desiredTop + height > viewportH - 12) {
                    desiredTop = viewportH - 12 - height;
                }
                desiredTop = Math.max(desiredTop, topLimit);

                var rail = sidebar.getBoundingClientRect();
                var desiredLeft = Math.max(g.right, rail.right) + FLYOUT_GAP;
                if (width) {
                    desiredLeft = Math.min(desiredLeft, viewportW - width - 12);
                }
                desiredLeft = Math.max(desiredLeft, 8);

                submenu.style.left = Math.round(desiredLeft - originX) + "px";
                submenu.style.top = Math.round(desiredTop - originY) + "px";
            }

            function closeGroup() {
                if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
                group.classList.remove("is-open");
                group.classList.remove("flyout-open");
                clearFlyoutPosition();
                toggle.setAttribute("aria-expanded", "false");
            }

            function openGroup() {
                if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
                group.classList.add("is-open");
                toggle.setAttribute("aria-expanded", "true");
                if (collapsedRail()) {
                    closeOtherFlyouts(group);
                    group.classList.add("flyout-open");
                    positionFlyout();
                }
            }

            toggle.addEventListener("click", function () {
                if (group.classList.contains("is-open")) closeGroup();
                else openGroup();
            });

            // Collapsed rail: keep the flyout open while the pointer travels
            // from the icon across the gap and onto one of the sub-options.
            group.addEventListener("mouseenter", function () {
                if (!collapsedRail()) return;
                if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
                closeOtherFlyouts(group);
                group.classList.add("flyout-open");
                positionFlyout();
            });

            group.addEventListener("mouseleave", function () {
                if (!collapsedRail()) return;
                if (closeTimer) clearTimeout(closeTimer);
                closeTimer = setTimeout(function () {
                    closeTimer = null;
                    if (group.matches(":hover") || group.contains(document.activeElement)) return;
                    group.classList.remove("flyout-open");
                    group.classList.remove("is-open");
                    toggle.setAttribute("aria-expanded", "false");
                }, 160);
            });

            document.addEventListener("click", function (event) {
                if (!group.contains(event.target)) closeGroup();
            });

            window.addEventListener("sidebar-toggled", function (event) {
                if (event.detail && event.detail.expanded) closeGroup();
                else clearFlyoutPosition();
            });

            window.addEventListener("resize", function () {
                closeGroup();
            });

            // Keep the flyout aligned if the icon rail is scrolled while open.
            var navMenu = sidebar.querySelector(".nav-menu");
            if (navMenu) {
                navMenu.addEventListener("scroll", function () {
                    if (group.classList.contains("flyout-open")) positionFlyout();
                }, { passive: true });
            }
        })(entry.group, entry.toggle);
    });

    (function nestedConfigGroup() {
        var group = document.getElementById("navConfigGroup");
        var toggle = document.getElementById("navConfigToggle");
        if (!group || !toggle) return;

        function openNested() {
            group.classList.add("is-open");
            toggle.setAttribute("aria-expanded", "true");
        }

        function closeNested() {
            group.classList.remove("is-open");
            toggle.setAttribute("aria-expanded", "false");
        }

        toggle.addEventListener("click", function (event) {
            event.preventDefault();
            event.stopPropagation();
            if (group.classList.contains("is-open")) closeNested();
            else openNested();
        });
    })();

    // ------------------------------------------------------------
    // SIDEBAR ICON TOOLTIPS — show the page name on hover in the
    // collapsed rail. Rendered as a fixed element because the nav
    // list clips anything overflowing horizontally.
    // ------------------------------------------------------------
    (function navIconTooltips() {
        if (!sidebar) return;

        var tip = document.createElement("div");
        tip.className = "nav-tooltip";
        tip.setAttribute("role", "tooltip");
        document.body.appendChild(tip);

        function collapsedRail() {
            return isDesktop() && !sidebar.classList.contains("expanded");
        }

        function hide() {
            tip.classList.remove("is-visible");
        }

        function show(link) {
            if (!collapsedRail()) return;
            var label = link.getAttribute("data-label");
            if (!label) return;
            var rect = link.getBoundingClientRect();
            tip.textContent = label;
            tip.style.left = Math.round(rect.right + 14) + "px";
            tip.style.top = Math.round(rect.top) + "px";
            tip.style.transform = "none";
            tip.classList.add("is-visible");
            // Center the label on the icon row so it reads as belonging to it.
            var tipHeight = tip.offsetHeight;
            tip.style.top = Math.round(rect.top + (rect.height - tipHeight) / 2) + "px";
        }

        function linkFrom(event) {
            if (!event.target || !event.target.closest) return null;
            // Group buttons render their label as the flyout header instead
            // of a separate tooltip, so there is never a duplicate label.
            if (event.target.closest(".nav-group-btn")) return null;
            var link = event.target.closest(".nav-link[data-label]");
            return link && sidebar.contains(link) ? link : null;
        }

        document.addEventListener("mouseover", function (event) {
            var link = linkFrom(event);
            if (link) show(link);
            else hide();
        });
        document.addEventListener("mouseout", function (event) {
            if (linkFrom(event)) hide();
        });
        window.addEventListener("sidebar-toggled", hide);
        window.addEventListener("scroll", hide, true);
        document.addEventListener("click", hide);
    })();

    // Telemetry Map is intentionally inert: the icon stays visible but the
    // page is never opened.
    document.addEventListener("click", function (event) {
        if (!event.target || !event.target.closest) return;
        var disabledLink = event.target.closest('.nav-link[data-disabled="true"]');
        if (disabledLink) {
            event.preventDefault();
            event.stopPropagation();
        }
    });

    // ------------------------------------------------------------
    // SECTION LOADERS — a spinner + "Loading" label rendered inside any
    // section while its data is in flight. Pages call these before a
    // fetch and replace the markup once the data arrives.
    // ------------------------------------------------------------
    window.loadingHtml = function (text) {
        return '<div class="section-loading" role="status" aria-live="polite">' +
            '<span class="spinner" aria-hidden="true"></span>' +
            '<span class="section-loading-text">' + (text || "Loading") + "</span>" +
            "</div>";
    };

    window.setSectionLoading = function (el, text) {
        if (!el) return;
        el.innerHTML = window.loadingHtml(text);
    };

    // Spinner markup for a table body row that is waiting on data.
    window.loadingRow = function (colspan, text) {
        return '<tr><td colspan="' + colspan + '" class="users-empty">' +
            '<span class="table-loading"><span class="spinner"></span>' +
            (text || "Loading") + "</span></td></tr>";
    };

    // Adds a centred spinner overlay on top of a section without wiping its
    // existing content. Call `.remove()` on the returned node to clear it.
    window.overlayLoading = function (el, text) {
        if (!el) return null;
        el.classList.add("is-loading");
        var node = document.createElement("div");
        node.className = "section-loading section-loading-overlay";
        node.setAttribute("role", "status");
        node.setAttribute("aria-live", "polite");
        node.innerHTML = '<span class="spinner" aria-hidden="true"></span>' +
            '<span class="section-loading-text">' + (text || "Loading") + "</span>";
        el.appendChild(node);
        return node;
    };

    window.clearSectionLoading = function (el) {
        if (!el) return;
        el.classList.remove("is-loading");
        var overlays = el.querySelectorAll(":scope > .section-loading-overlay");
        for (var i = 0; i < overlays.length; i++) {
            overlays[i].parentNode.removeChild(overlays[i]);
        }
    };

    window.showToast = function (message, type, duration) {
        var container = document.getElementById("toastContainer");
        if (!container) return;

        var toast = document.createElement("div");
        toast.className = "toast" + (type ? " toast-" + type : "");
        toast.textContent = message;
        container.appendChild(toast);

        var ms = (typeof duration === "number" && duration > 0) ? duration : 3400;
        setTimeout(function () {
            toast.classList.add("hide");
            setTimeout(function () {
                if (toast.parentNode) toast.parentNode.removeChild(toast);
            }, 300);
        }, ms);
    };

    document.addEventListener("click", function (event) {
        var trigger = event.target.closest("[data-toast]");
        if (trigger) {
            window.showToast(trigger.getAttribute("data-toast"));
        }
    });

    // ------------------------------------------------------------
    // GLOBAL AGENT SELECTOR — drives all page context
    // ------------------------------------------------------------

    window.getGlobalAgentId = function () {
        return localStorage.getItem("ltm_global_agent_id") || null;
    };

    window.getGlobalAgent = function () {
        try {
            return JSON.parse(localStorage.getItem("ltm_global_agent") || "null");
        } catch (e) {
            return null;
        }
    };

    window.setGlobalAgent = function (agent) {
        if (agent) {
            localStorage.setItem("ltm_global_agent_id", agent.id);
            localStorage.setItem("ltm_global_agent", JSON.stringify(agent));
        } else {
            localStorage.removeItem("ltm_global_agent_id");
            localStorage.removeItem("ltm_global_agent");
        }
        window.dispatchEvent(new CustomEvent("agent-changed", { detail: agent }));
    };

    window.onGlobalAgentChange = function () {
        var sel = document.getElementById("globalAgentSelect");
        if (!sel) return;
        var agentId = sel.value;
        var agents = window._cachedAgents || [];
        var agent = null;
        for (var i = 0; i < agents.length; i++) {
            if (agents[i].id === agentId) { agent = agents[i]; break; }
        }
        window.setGlobalAgent(agent);
    };

    function loadGlobalAgentSelector() {
        var sel = document.getElementById("globalAgentSelect");
        if (!sel) return;
        fetch("/api/agents")
            .then(function (r) { return r.json(); })
            .then(function (data) {
                var agents = (data && data.agents) || [];
                window._cachedAgents = agents;
                sel.innerHTML = agents.map(function (a) {
                    return '<option value="' + a.id + '">' + a.name + '</option>';
                }).join("");
                if (agents.length === 0) {
                    sel.innerHTML = '<option value="">No agents configured</option>';
                    return;
                }
                var savedId = window.getGlobalAgentId();
                var master = agents.filter(function (a) { return a.id === "master-orchestrator-agent"; })[0];
                var onWorkspace = document.body && document.body.classList.contains("workspace-page");
                if (onWorkspace && master) {
                    sel.value = master.id;
                } else if (savedId && agents.some(function (a) { return a.id === savedId; })) {
                    sel.value = savedId;
                } else {
                    var connected = agents.filter(function (a) { return a.connected; });
                    sel.value = (master || connected[0] || agents[0]).id;
                }
                window.onGlobalAgentChange();
            })
            .catch(function () {
                sel.innerHTML = '<option value="">Failed to load</option>';
            });
    }

    loadGlobalAgentSelector();

    document.addEventListener("agent-changed", function () {
        var sel = document.getElementById("globalAgentSelect");
        var agent = window.getGlobalAgent();
        if (sel && agent && sel.value !== agent.id) {
            sel.value = agent.id;
        }
    });

    // ------------------------------------------------------------
    // INACTIVITY SIGN-OUT — after 15 idle minutes the session ends
    // and the user is returned to sign-in, then back to this page.
    // ------------------------------------------------------------
    (function idleSignOut() {
        var logoutUrl = document.body.getAttribute("data-logout-url");
        if (!logoutUrl) return;

        var LIMIT_MS = 15 * 60 * 1000;
        var timer = null;
        var events = ["mousemove", "mousedown", "click", "keydown", "scroll", "touchstart", "wheel"];

        function resumeTarget() {
            return window.location.pathname + window.location.search;
        }

        function signOut() {
            window.location.href = logoutUrl + "?expired=1&next=" + encodeURIComponent(resumeTarget());
        }

        function reset() {
            if (timer) clearTimeout(timer);
            timer = setTimeout(signOut, LIMIT_MS);
        }

        for (var i = 0; i < events.length; i++) {
            window.addEventListener(events[i], reset, { passive: true });
        }
        reset();
    })();

    function closePageInfoTips(except) {
        var openButtons = document.querySelectorAll(".reports-info-btn.is-open");
        Array.prototype.forEach.call(openButtons, function (item) {
            if (except && item === except) {
                return;
            }
            item.classList.remove("is-open");
            item.setAttribute("aria-expanded", "false");
        });
    }

    function positionPageInfoTip(button) {
        var tip = button.querySelector(".reports-info-tip");
        if (!tip) {
            return;
        }
        var icon = button.getBoundingClientRect();
        var gap = 8;
        var pad = 16;
        var width = Math.min(320, window.innerWidth - pad * 2);
        tip.style.width = width + "px";
        tip.style.maxWidth = width + "px";
        tip.style.left = icon.left + "px";
        tip.style.top = icon.bottom + gap + "px";
        var box = tip.getBoundingClientRect();
        var left = icon.left;
        if (left + box.width > window.innerWidth - pad) {
            left = Math.max(pad, window.innerWidth - pad - box.width);
        }
        if (left < pad) {
            left = pad;
        }
        var top = icon.bottom + gap;
        if (top + box.height > window.innerHeight - pad) {
            top = icon.top - gap - box.height;
        }
        if (top < pad) {
            top = pad;
        }
        tip.style.left = left + "px";
        tip.style.top = top + "px";
    }

    document.addEventListener("click", function (event) {
        var button = event.target.closest(".reports-info-btn");
        if (button) {
            event.preventDefault();
            event.stopPropagation();
            var willOpen = !button.classList.contains("is-open");
            closePageInfoTips(willOpen ? button : null);
            if (willOpen) {
                button.classList.add("is-open");
                button.setAttribute("aria-expanded", "true");
                positionPageInfoTip(button);
            }
            return;
        }
        closePageInfoTips();
    });

    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
            closePageInfoTips();
        }
    });

    window.addEventListener("resize", function () {
        var open = document.querySelector(".reports-info-btn.is-open");
        if (open) {
            positionPageInfoTip(open);
        }
    });

    // Redirect to sign-in when an API call reports an expired session.
    (function handleExpiredSession() {
        var logoutUrl = document.body.getAttribute("data-logout-url");
        if (!logoutUrl || typeof window.fetch !== "function") return;
        var originalFetch = window.fetch;
        window.fetch = function () {
            return originalFetch.apply(this, arguments).then(function (response) {
                if (response && response.status === 401) {
                    window.location.href = logoutUrl + "?expired=1&next=" +
                        encodeURIComponent(window.location.pathname + window.location.search);
                }
                return response;
            });
        };
    })();
})();
