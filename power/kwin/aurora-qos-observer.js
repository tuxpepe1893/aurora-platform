// SPDX-License-Identifier: MIT
// Read-only KWin 6 window visibility observer for aurora-qos.
// Installed root-owned at /usr/share/aurora/qos/kwin-observer.js.
"use strict";

(function () {
    var HEARTBEAT_INTERVAL_MS = 10000;
    var hasHeartbeat = false;

    function emitSnapshot() {
        var active = workspace.activeWindow;
        var currentDesktop = workspace.currentDesktop;
        var list = workspace.windowList();
        var out = [];

        // Preserve active-application identity BEFORE applying special/popup/shell filters.
        var activePid = (active && active.pid && active.pid > 0) ? active.pid : null;
        var activeIsDesktopShell = !!(active && (active.desktopWindow || active.dock || active.splash));
        var focusedPresent = false;

        for (var i = 0; i < list.length; i++) {
            var w = list[i];
            if (!w || !w.pid || w.pid <= 0) {
                continue;
            }
            var focused = (active === w);
            if (w.specialWindow || w.popupWindow || w.desktopWindow || w.dock || w.splash) {
                continue;
            }
            if (focused) {
                focusedPresent = true;
            }
            var pinned = !!w.onAllDesktops;
            var onDesktop = pinned;
            if (!onDesktop) {
                if (!w.desktops || w.desktops.length === 0) {
                    onDesktop = true;
                } else {
                    for (var j = 0; j < w.desktops.length; j++) {
                        if (w.desktops[j] === currentDesktop) {
                            onDesktop = true;
                            break;
                        }
                    }
                }
            }
            var visible = focused || (!w.minimized && onDesktop);
            out.push({
                id: String(w.internalId || w.windowId || i),
                pid: w.pid,
                app_id: String(w.resourceClass || "").toLowerCase(),
                focused: focused,
                visible: visible,
                pinned: pinned,
                workspace: currentDesktop ? String(currentDesktop.name || currentDesktop.id || "") : ""
            });
        }

        // If the active window was filtered out (e.g. a special/popup window or a
        // desktop-shell window sharing a PID with a minimized normal window),
        // propagate focus to a retained window of that PID or emit focused_pid for
        // non-shell active applications while keeping unrelated desktop-shell windows excluded.
        var emittedFocusedPid = null;
        if (activePid !== null && !focusedPresent) {
            for (var m = 0; m < out.length; m++) {
                if (out[m].pid === activePid) {
                    out[m].focused = true;
                    out[m].visible = true;
                    focusedPresent = true;
                    emittedFocusedPid = activePid;
                    break;
                }
            }
            if (!focusedPresent && !activeIsDesktopShell) {
                emittedFocusedPid = activePid;
            }
        } else if (focusedPresent && activePid !== null) {
            emittedFocusedPid = activePid;
        }

        var payload = {
            windows: out,
            heartbeat: hasHeartbeat
        };
        if (emittedFocusedPid !== null) {
            payload.focused_pid = emittedFocusedPid;
        }

        callDBus(
            "org.aurorasilicon.QosObserver",
            "/Observer",
            "org.aurorasilicon.QosObserver",
            "Snapshot",
            JSON.stringify(payload)
        );
    }

    function watchWindow(w) {
        if (!w) {
            return;
        }
        if (w.minimizedChanged && w.minimizedChanged.connect) {
            w.minimizedChanged.connect(emitSnapshot);
        }
        if (w.desktopsChanged && w.desktopsChanged.connect) {
            w.desktopsChanged.connect(emitSnapshot);
        }
        if (w.onAllDesktopsChanged && w.onAllDesktopsChanged.connect) {
            w.onAllDesktopsChanged.connect(emitSnapshot);
        }
    }

    var initial = workspace.windowList();
    for (var k = 0; k < initial.length; k++) {
        watchWindow(initial[k]);
    }

    workspace.windowActivated.connect(emitSnapshot);
    workspace.windowAdded.connect(function (w) {
        watchWindow(w);
        emitSnapshot();
    });
    workspace.windowRemoved.connect(emitSnapshot);
    workspace.currentDesktopChanged.connect(emitSnapshot);

    try {
        if (typeof QTimer !== "undefined") {
            var heartbeatTimer = new QTimer();
            heartbeatTimer.interval = HEARTBEAT_INTERVAL_MS;
            heartbeatTimer.singleShot = false;
            heartbeatTimer.timeout.connect(emitSnapshot);
            heartbeatTimer.start();
            hasHeartbeat = true;
        }
    } catch (e) {
        hasHeartbeat = false;
    }

    emitSnapshot();
})();
