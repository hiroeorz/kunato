"use strict";

// Console bootstrap: live event table, source drawer, SSE state, view routing,
// and page wiring. Loads after the namespace modules and drives the UI through
// the bindings they publish on window.KUNATO_CONSOLE.

(function (K) {
  var state = K.state;
  var view = K.view;
  var topo = K.topo;
  var $ = K.$;
  var number = K.number;
  var decoyUsage = K.decoyUsage;
  var percent = K.percent;
  var utc = K.utc;
  var utcMinute = K.utcMinute;
  var utcClock = K.utcClock;
  var plural = K.plural;
  var emptyNode = K.emptyNode;
  var formatDurationMs = K.formatDurationMs;
  var countryName = K.countryName;
  var focusColor = K.focusColor;
  var eventKey = K.eventKey;
  var updateTopologyMeta = K.updateTopologyMeta;
  var updateTopology = K.updateTopology;
  var buildTopology = K.buildTopology;
  var processFreshEvents = K.processFreshEvents;
  var updateTopologyScrollHint = K.updateTopologyScrollHint;
  var setTopologyMode = K.setTopologyMode;
  var selectEvent = K.selectEvent;
  var syncSelectedRows = K.syncSelectedRows;
  var resetTopology = K.resetTopology;
  var text = K.text;
  var metricValue = K.metricValue;
  var sourceNode = K.sourceNode;
  var renderMetrics = K.renderMetrics;
  var rejectClassLabel = K.rejectClassLabel;
  var renderCorrelations = K.renderCorrelations;
  var loadEdr = K.loadEdr;

  function utcDate(ms) {
    if (ms === null || ms === undefined) {
      return "unavailable";
    }
    return new Date(ms).toISOString().slice(0, 10);
  }

  function syncPeriodButtons() {
    document.querySelectorAll("[data-period-ms]").forEach(function (button) {
      button.setAttribute("aria-pressed", String(Number(button.dataset.periodMs) === state.rangeMs));
    });
  }

  function now() {
    return Date.now() + state.clockOffsetMs;
  }

  function ageClass(occurredAt) {
    var age = Math.max(0, now() - occurredAt);
    if (age <= 60000) {
      return "age-1m";
    }
    if (age <= 180000) {
      return "age-3m";
    }
    if (age <= 300000) {
      return "age-5m";
    }
    return "age-older";
  }

  function updateEventAges() {
    var rows = $("live-events").querySelectorAll("tr[data-occurred-at]");
    for (var index = 0; index < rows.length; index += 1) {
      var row = rows[index];
      var className = ageClass(Number(row.getAttribute("data-occurred-at")));
      if (row.className !== className) {
        row.className = className;
      }
    }
  }

  function banner(message, level) {
    var node = $("banner");
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.hidden = false;
    node.textContent = message;
    node.className = "banner" + (level === "bad" ? " level-bad" : "");
  }

  function setConnection(connected) {
    state.connected = connected;
    var dot = $("collection-dot");
    var label = $("collection-text");
    var snapshot = state.latest;
    var collection = snapshot ? snapshot.collection : null;
    if (!connected) {
      dot.className = "dot dot-bad";
      label.textContent = "Live stream disconnected";
    } else if (!collection) {
      dot.className = "dot dot-unknown";
      label.textContent = "Waiting for collection";
    } else if (!collection.connected) {
      dot.className = "dot dot-bad";
      label.textContent = "WAF snapshot source unavailable";
    } else if (collection.storage_error) {
      dot.className = "dot dot-warn";
      label.textContent = "Collecting; storage error";
    } else {
      dot.className = "dot dot-ok";
      label.textContent = "Collecting";
    }
    if (topo.built) {
      updateTopologyMeta();
    }
  }

  function updateHeader() {
    var latest = state.latest;
    if (!latest) {
      return;
    }
    var snapshot = latest.snapshot;
    var chip = $("source-generation");
    if (snapshot && snapshot.source) {
      chip.textContent = "generation " + snapshot.source.generation.slice(0, 8);
    }
    if (snapshot) {
      text($("last-update"), "updated " + utc(snapshot.observed_at_ms));
    }
    if (state.session.enabled) {
      $("sign-out").hidden = false;
    }
  }

  function counter(snapshot, name) {
    if (!snapshot || !snapshot.counters) {
      return null;
    }
    var value = snapshot.counters[name];
    return value === undefined ? null : value;
  }

  function updateRates(snapshot) {
    if (!snapshot) {
      return { requestsPerSecond: null, rejectedPerSecond: null };
    }
    var at = snapshot.observed_at_ms;
    var requests = counter(snapshot, "requests");
    var rejected = counter(snapshot, "rejected_requests");
    var previous = state.previous;
    var rates = { requestsPerSecond: null, rejectedPerSecond: null };
    if (
      previous &&
      previous.generation === snapshot.source.generation &&
      at > previous.at &&
      at - previous.at <= 10000 &&
      requests !== null &&
      previous.requests !== null
    ) {
      var seconds = (at - previous.at) / 1000;
      rates.requestsPerSecond = Math.max(0, (requests - previous.requests) / seconds);
      if (rejected !== null && previous.rejected !== null) {
        rates.rejectedPerSecond = Math.max(0, (rejected - previous.rejected) / seconds);
      }
    }
    state.previous = {
      at: at,
      generation: snapshot.source.generation,
      requests: requests,
      rejected: rejected,
    };
    return rates;
  }

  function rejectClassEntries(snapshot) {
    var classes = counter(snapshot, "rejection_classes");
    if (classes === null || typeof classes !== "object") {
      return null;
    }
    var entries = [];
    Object.keys(classes).forEach(function (key) {
      var count = Number(classes[key]);
      if (isFinite(count) && count > 0) {
        entries.push({ key: key, count: count });
      }
    });
    return entries;
  }

  function renderRejectDetail(snapshot) {
    var host = $("live-reject-cards");
    var note = $("live-reject-detail-note");
    if (!host) {
      return;
    }
    host.innerHTML = "";
    function message(value) {
      var empty = document.createElement("p");
      empty.className = "reject-detail-empty";
      empty.textContent = value;
      host.appendChild(empty);
    }
    if (!snapshot) {
      text(note, "Waiting for the first snapshot.");
      message("Waiting for the first snapshot.");
      return;
    }
    var rejected = counter(snapshot, "rejected_requests");
    var entries = rejectClassEntries(snapshot);
    if (entries === null) {
      text(note, "Detailed causes are unavailable from this source.");
      message("Detailed causes are unavailable; this source did not report them.");
      return;
    }
    if (!entries.length && (rejected === null || rejected === 0)) {
      text(note, "No rejections recorded since this source started.");
      message("No rejections recorded since this source started.");
      return;
    }
    var measured = 0;
    entries.forEach(function (entry) {
      measured += entry.count;
    });
    if (rejected !== null && rejected > measured) {
      entries.push({ key: "unrecorded", count: rejected - measured, unrecorded: true });
    }
    entries.sort(function (a, b) {
      if (Boolean(a.unrecorded) !== Boolean(b.unrecorded)) {
        return a.unrecorded ? 1 : -1;
      }
      return b.count - a.count || a.key.localeCompare(b.key);
    });
    if (!entries.length) {
      text(note, "No detailed rejection classes recorded in this snapshot.");
      message("No detailed rejection classes recorded in this snapshot.");
      return;
    }
    var denominator = rejected === null ? measured : rejected;
    text(
      note,
      "Counted once per rejected request; shares use all " +
        number(denominator) +
        " rejections."
    );
    entries.forEach(function (entry) {
      var card = document.createElement("div");
      card.className = "reject-detail-card" + (entry.unrecorded ? " is-unrecorded" : "");
      var count = document.createElement("strong");
      count.textContent = number(entry.count);
      var label = document.createElement("span");
      label.textContent = entry.unrecorded ? "Unrecorded cause" : rejectClassLabel(entry.key);
      var share = document.createElement("small");
      share.textContent = denominator
        ? ((100 * entry.count) / denominator).toFixed(1) + "% of rejections"
        : "share unavailable";
      card.appendChild(count);
      card.appendChild(label);
      card.appendChild(share);
      host.appendChild(card);
    });
  }

  function renderLive() {
    var latest = state.latest;
    var snapshot = latest ? latest.snapshot : null;
    var rates = updateRates(snapshot);

    if (!snapshot) {
      ["live-requests", "live-rejected", "live-logged", "live-connections", "live-upstream", "live-decoy"].forEach(function (id) {
        text($(id), "Unavailable");
      });
      text($("live-rate"), "waiting for the first snapshot");
      text($("live-rejected-rate"), "waiting for the first snapshot");
    } else {
      var requests = counter(snapshot, "requests");
      var rejected = counter(snapshot, "rejected_requests");
      var logged = counter(snapshot, "log_requests");
      var failures = counter(snapshot, "upstream_connection_failures");
      var timeouts = counter(snapshot, "upstream_timeouts");
      var decoy = counter(snapshot, "decoy_credential_use_requests");
      var decoyIssued = counter(snapshot, "decoy_issued");
      metricValue("live-requests", number(requests));
      metricValue("live-rejected", number(rejected));
      metricValue("live-logged", number(logged));
      metricValue("live-connections", number(snapshot.active_connections));
      metricValue("live-upstream", number(failures === null && timeouts === null ? null : (failures || 0) + (timeouts || 0)));
      metricValue("live-decoy", decoyUsage(decoy, decoyIssued));
      text(
        $("live-rate"),
        rates.requestsPerSecond === null
          ? "rate needs a previous sample"
          : rates.requestsPerSecond.toFixed(1) + " req/s over the last sample"
      );
      text(
        $("live-rejected-rate"),
        rates.rejectedPerSecond === null
          ? "rate unavailable"
          : rates.rejectedPerSecond.toFixed(1) + " rejections/s over the last sample"
      );
      text(
        $("live-upstream-detail"),
        "failures " + number(failures) + ", timeouts " + number(timeouts)
      );
      if (snapshot.clock_discontinuity) {
        banner("The WAF reported a clock discontinuity; minute attribution in that interval is incomplete.", "warn");
      }
    }

    renderRejectDetail(snapshot);

    var collection = latest ? latest.collection : null;
    var writer = latest ? latest.writer : null;
    var health = $("live-health");
    health.innerHTML = "";
    function row(name, value, level) {
      var item = document.createElement("div");
      item.className = "health-item";
      var dt = document.createElement("dt");
      dt.textContent = name;
      var dd = document.createElement("dd");
      dd.textContent = value;
      if (level) {
        dd.className = level;
      }
      item.appendChild(dt);
      item.appendChild(dd);
      health.appendChild(item);
    }
    if (!collection) {
      row("state", "waiting for the first snapshot");
    } else {
      row("source", collection.connected ? "connected" : "disconnected", collection.connected ? "level-ok" : "level-bad");
      row("last observed", utc(collection.last_observed_at_ms));
      row("last committed", utc(collection.last_committed_at_ms));
      row("persistence lag", collection.persistence_lag_ms === null ? "unknown" : collection.persistence_lag_ms + " ms");
      row("pending minutes", number(collection.pending_minutes));
      row("pending events", number(collection.pending_events));
      row("omitted events", number(collection.omitted_events));
      row("omitted minutes", number(collection.omitted_metric_minutes));
      row("missed minute updates", number(collection.source_missed_updates));
      if (collection.source_gap) {
        row("source gap", utc(collection.source_gap[0]) + " to " + utc(collection.source_gap[1]), "level-warn");
      }
      if (collection.source_error) {
        row("source error", collection.source_error, "level-bad");
      }
      if (collection.batch_error) {
        row("batch error", collection.batch_error, "level-warn");
      }
      if (collection.checkpoint_error) {
        row("checkpoint error", collection.checkpoint_error, "level-warn");
      }
      if (collection.storage_error) {
        row("storage error", collection.storage_error, "level-bad");
      }
      if (writer) {
        row("writer", writer.state + " (" + number(writer.queued_items) + " queued)");
        row("committed batches", number(writer.committed_batches));
        row("failed batches", number(writer.failed_batches), writer.failed_batches ? "level-bad" : null);
      }
    }
    renderEvents();
    renderLiveDeception(snapshot);
    updateTopology();
  }

  function decodePhantomFamilies(session) {
    if (Array.isArray(session.phantom_families)) {
      return session.phantom_families;
    }
    var mask = Number(session.phantom_kinds_mask || 0);
    var families = [];
    if (mask & 0x00f) {
      families.push("jwt");
    }
    if (mask & 0x070) {
      families.push("sqli");
    }
    if (mask & 0x180) {
      families.push("ssti");
    }
    if (mask & 0x600) {
      families.push("idor");
    }
    return families;
  }

  function formatDurationMs(ms) {
    if (!ms || ms <= 0) {
      return "0s";
    }
    if (ms < 1000) {
      return "<1s";
    }
    var sec = Math.round(ms / 1000);
    if (sec < 60) {
      return sec + "s";
    }
    if (sec < 3600) {
      var min = Math.floor(sec / 60);
      var rem = sec % 60;
      return rem ? min + "m " + rem + "s" : min + "m";
    }
    return (sec / 3600).toFixed(1) + "h";
  }

  function formatSessionSpan(firstMs, lastMs) {
    if (!firstMs || !lastMs || lastMs <= firstMs) {
      return "<1s";
    }
    return formatDurationMs(lastMs - firstMs);
  }

  function deceptionProgressionText(session) {
    var stages = [];
    stages.push(session.entry_lure || "decoy");
    if ((session.beacon_hits || 0) > 0) {
      stages.push(plural(session.beacon_hits, "beacon", "beacons"));
    }
    if ((session.credential_uses || 0) > 0) {
      stages.push(plural(session.credential_uses, "key use", "key uses"));
    }
    if ((session.trail_hops || 0) > 0) {
      var trailDetail = [];
      if ((session.semantic_gates_passed || 0) > 0) {
        trailDetail.push(plural(session.semantic_gates_passed, "gate", "gates"));
      }
      if ((session.highest_milestone || 0) > 0) {
        trailDetail.push("M" + session.highest_milestone);
      }
      stages.push(
        plural(session.trail_hops, "trail hop", "trail hops") +
          (trailDetail.length ? " (" + trailDetail.join(", ") + ")" : "")
      );
    }
    if ((session.phantom_probes || 0) > 0) {
      var families = decodePhantomFamilies(session).map(function (f) {
        return String(f).toUpperCase();
      });
      stages.push(
        number(session.phantom_probes) +
          " phantom" +
          (families.length ? " (" + families.join(", ") + ")" : "")
      );
    }
    if ((session.mcp_calls || 0) > 0) {
      stages.push(
        number(session.mcp_calls) +
          " MCP" +
          ((session.mcp_exploits || 0) > 0
            ? " (" + number(session.mcp_exploits) + " exploit)"
            : "")
      );
    }
    if ((session.shadow_turns || 0) > 0) {
      stages.push(plural(session.shadow_turns, "shadow turn", "shadow turns"));
    }
    if ((session.challenge_turns || 0) > 0) {
      stages.push(
        plural(session.challenge_turns, "quorum check", "quorum checks") +
          ((session.cheat_attempts || 0) > 0
            ? " (" + number(session.cheat_attempts) + " cheat→phantom)"
            : "")
      );
    }
    if ((session.rewards_unlocked || 0) > 0) {
      stages.push(plural(session.rewards_unlocked, "canary reward", "canary rewards"));
    }
    var coupling = [];
    if ((session.gravity_throttled || 0) > 0) {
      coupling.push("gravity " + number(session.gravity_throttled));
    }
    if (session.admin_locked) {
      coupling.push("/admin locked");
    }
    if (coupling.length) {
      stages.push(coupling.join(" · "));
    }
    var pivots = session.origin_pivot_hits || 0;
    stages.push(plural(pivots, "origin pivot", "origin pivots"));
    return stages.join(" → ");
  }

  function deceptionCard(session) {
    var tier = String(session.tier || "blind");
    var card = document.createElement("article");
    card.className = "deception-card tier-" + tier;

    var head = document.createElement("div");
    head.className = "deception-card-head";

    var badge = document.createElement("span");
    badge.className = "tier-badge tier-" + tier;
    badge.textContent = tier.toUpperCase();
    head.appendChild(badge);

    if (session.client) {
      var ipBtn = document.createElement("button");
      ipBtn.type = "button";
      ipBtn.className = "source-link";
      ipBtn.textContent = String(session.client);
      ipBtn.title = "Open source details";
      ipBtn.setAttribute("data-source-ip", String(session.client));
      ipBtn.setAttribute("data-source-role", "client");
      ipBtn.setAttribute("aria-haspopup", "dialog");
      ipBtn.setAttribute("aria-controls", "source-drawer");
      ipBtn.setAttribute(
        "aria-expanded",
        state.sourceDetail.open &&
          state.sourceDetail.ip === String(session.client) &&
          state.sourceDetail.role === "client"
          ? "true"
          : "false"
      );
      ipBtn.addEventListener("click", function () {
        openSourceDetail("client", String(session.client), null);
      });
      head.appendChild(ipBtn);
    }

    if (session.country) {
      var country = document.createElement("span");
      country.className = "chip";
      country.textContent = countryName(session.country) || session.country;
      head.appendChild(country);
    }

    var scope = document.createElement("span");
    scope.className = "chip";
    scope.textContent = String(session.site || "site") + " · " + String(session.world || "classic");
    head.appendChild(scope);

    var contained =
      session.contained !== undefined
        ? Boolean(session.contained)
        : (session.origin_pivot_hits || 0) === 0;
    var containment = document.createElement("span");
    containment.className = "containment-badge " + (contained ? "is-contained" : "is-pivoted");
    containment.textContent = contained ? "CONTAINED" : "PIVOTED";
    head.appendChild(containment);

    var dwellMs =
      session.dwell_ms !== undefined
        ? Number(session.dwell_ms || 0)
        : session.first_seen_ms && session.last_seen_ms && session.last_seen_ms > session.first_seen_ms
          ? session.last_seen_ms - session.first_seen_ms
          : 0;
    var absorbed = document.createElement("span");
    absorbed.className = "deception-absorbed";
    absorbed.textContent =
      number(session.absorbed_requests || 0) +
      " absorbed · held " +
      (dwellMs > 0 ? formatDurationMs(dwellMs) : "<1s");
    head.appendChild(absorbed);

    card.appendChild(head);

    var flow = document.createElement("p");
    flow.className = "deception-flow";
    flow.textContent = deceptionProgressionText(session);
    card.appendChild(flow);

    var meta = document.createElement("p");
    meta.className = "deception-meta";
    var metaParts = [
      (session.first_seen_ms ? utcMinute(session.first_seen_ms) : "unknown") +
        "–" +
        (session.last_seen_ms ? utcMinute(session.last_seen_ms) : "unknown") +
        " UTC",
      "session " + String(session.session_id || "").slice(0, 12),
    ];
    if ((session.trail_deviations || 0) > 0) {
      metaParts.push(plural(session.trail_deviations, "deviation", "deviations"));
    }
    if ((session.subsec_intervals || 0) > 0 || (session.paced_intervals || 0) > 0) {
      metaParts.push(
        "intervals " +
          number(session.paced_intervals || 0) +
          " paced / " +
          number(session.subsec_intervals || 0) +
          " sub-1s"
      );
    }
    meta.textContent = metaParts.join(" · ");
    card.appendChild(meta);

    return card;
  }

  function renderLiveDeception(snapshot) {
    var list = $("live-deception-list");
    var summary = $("live-deception-summary");
    if (!list) {
      return;
    }
    emptyNode(list);
    var sessions =
      snapshot && Array.isArray(snapshot.decoy_sessions) ? snapshot.decoy_sessions : [];
    if (!sessions.length) {
      text(summary, "0 active sessions");
      var empty = document.createElement("p");
      empty.className = "deception-empty";
      empty.textContent = snapshot
        ? "No active decoy sessions in the current snapshot."
        : "Waiting for the first snapshot.";
      list.appendChild(empty);
      return;
    }
    var adaptive = sessions.filter(function (s) {
      return s.tier === "adaptive";
    }).length;
    var totalDwellMs = sessions.reduce(function (acc, s) {
      var span =
        s.first_seen_ms && s.last_seen_ms && s.last_seen_ms > s.first_seen_ms
          ? s.last_seen_ms - s.first_seen_ms
          : 0;
      return acc + span;
    }, 0);
    var summaryText = plural(sessions.length, "active session", "active sessions");
    if (adaptive > 0) {
      summaryText += " · " + adaptive + " adaptive";
    }
    if (totalDwellMs > 0) {
      summaryText += " · " + formatDurationMs(totalDwellMs) + " held";
    }
    text(summary, summaryText);
    sessions.slice(0, 32).forEach(function (session) {
      list.appendChild(deceptionCard(session));
    });
    syncSourceLinks();
  }

  function renderMetricsDeception() {
    var list = $("metrics-deception-list");
    var kpis = $("metrics-deception-kpis");
    if (!list || !kpis) {
      return;
    }
    emptyNode(list);
    emptyNode(kpis);
    var data = state.deception;
    if (!data) {
      var empty = document.createElement("p");
      empty.className = "deception-empty";
      empty.textContent = state.metrics
        ? "Deception session history is unavailable."
        : "No history loaded.";
      list.appendChild(empty);
      return;
    }
    var summary = data.summary || {};
    var sessionCount = Number(summary.sessions || 0);
    var containedCount = Number(
      summary.contained_sessions !== undefined
        ? summary.contained_sessions
        : Math.max(0, sessionCount - Number(summary.origin_pivot_sessions || 0))
    );
    var containmentLabel =
      sessionCount > 0
        ? Math.round((containedCount / sessionCount) * 100) +
          "% (" +
          number(containedCount) +
          "/" +
          number(sessionCount) +
          ")"
        : "—";
    var kpiItems = [
      ["Total dwell", formatDurationMs(summary.total_dwell_ms || 0)],
      ["Longest hold", formatDurationMs(summary.max_dwell_ms || 0)],
      ["Containment", containmentLabel],
      ["Paced turns", number(summary.paced_turns || 0)],
      ["Canary rewards", number(summary.rewards_unlocked || 0)],
      ["Absorbed", number(summary.absorbed_requests || 0)],
      ["Adaptive", number(summary.adaptive || 0)],
      ["Scripted", number(summary.scripted || 0)],
      ["Blind", number(summary.blind || 0)],
      ["Phantom probes", number(summary.phantom_probes || 0)],
      ["Semantic gates", number(summary.semantic_gates_passed || 0)],
      ["MCP calls", number(summary.mcp_calls || 0)],
      ["Shadow turns", number(summary.shadow_turns || 0)],
      ["Cheat→Phantom", number(summary.cheat_attempts || 0)],
      ["/admin locks", number(summary.admin_locked_sessions || 0)],
      ["Origin pivots", number(summary.origin_pivot_sessions || 0)],
    ];
    kpiItems.forEach(function (entry) {
      var item = document.createElement("div");
      item.className = "deception-kpi";
      var label = document.createElement("span");
      label.textContent = entry[0];
      var value = document.createElement("strong");
      value.textContent = entry[1];
      item.appendChild(label);
      item.appendChild(value);
      kpis.appendChild(item);
    });
    var sessions = Array.isArray(data.sessions) ? data.sessions : [];
    if (!sessions.length) {
      var none = document.createElement("p");
      none.className = "deception-empty";
      none.textContent =
        state.deceptionTier === "all"
          ? "No decoy sessions retained in the selected period."
          : "No " + state.deceptionTier + " decoy sessions retained in the selected period.";
      list.appendChild(none);
      return;
    }
    sessions.forEach(function (session) {
      list.appendChild(deceptionCard(session));
    });
    syncSourceLinks();
  }

  function renderEvents() {
    var body = $("live-events");
    body.innerHTML = "";
    var events = Array.from(state.events.values()).sort(function (a, b) {
      return b.sequence - a.sequence;
    });
    if (events.length === 0) {
      var empty = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 10;
      cell.className = "muted";
      cell.textContent = "No events received yet.";
      empty.appendChild(cell);
      body.appendChild(empty);
      syncSelectedRows();
      return;
    }
    events.slice(0, 200).forEach(function (event) {
      var row = document.createElement("tr");
      var key = eventKey(event);
      row.className = ageClass(event.occurred_at_ms);
      row.setAttribute("data-occurred-at", String(event.occurred_at_ms));
      row.setAttribute("data-event-key", key);
      row.setAttribute("aria-selected", topo.selectedKey === key ? "true" : "false");
      row.tabIndex = 0;
      row.title = "Trace this event in the edge topology";
      if (topo.selectedKey === key) {
        row.classList.add("is-selected");
        row.style.setProperty("--row-accent", focusColor(event));
      }
      function add(value, className) {
        var cell = document.createElement("td");
        cell.textContent = value === null || value === undefined || value === "" ? "unrecorded" : String(value);
        if (className) {
          cell.className = className;
        }
        row.appendChild(cell);
      }
      function addSource(address, role) {
        if (!address) {
          add(null);
          return;
        }
        var cell = document.createElement("td");
        var button = document.createElement("button");
        button.type = "button";
        button.className = "source-link";
        button.textContent = String(address);
        button.title = "Open source details";
        button.setAttribute("data-source-ip", String(address));
        button.setAttribute("data-source-role", role);
        button.setAttribute("aria-haspopup", "dialog");
        button.setAttribute("aria-controls", "source-drawer");
        button.setAttribute(
          "aria-expanded",
          state.sourceDetail.open &&
            state.sourceDetail.ip === String(address) &&
            state.sourceDetail.role === role
            ? "true"
            : "false"
        );
        button.addEventListener("click", function (clickEvent) {
          clickEvent.stopPropagation();
          openSourceDetail(role, String(address), key);
        });
        button.addEventListener("keydown", function (keyboardEvent) {
          if (
            keyboardEvent.key === "Enter" ||
            keyboardEvent.key === " " ||
            keyboardEvent.key === "Spacebar"
          ) {
            keyboardEvent.stopPropagation();
          }
        });
        cell.appendChild(button);
        row.appendChild(cell);
      }
      add(utc(event.occurred_at_ms));
      add(String(event.kind).replace(/_/g, " "));
      add(String(event.disposition).toUpperCase());
      add(event.attack_class ? rejectClassLabel(event.attack_class) : null);
      var matched = event.category ? event.category + (event.rule ? "/" + event.rule : "") : event.rule || null;
      add(event.reason && matched ? event.reason + " · " + matched : event.reason || matched);
      add(event.method);
      add(event.path);
      add(event.site);
      addSource(event.client || event.peer, event.client ? "client" : "peer");
      add(event.country);
      row.addEventListener("click", function () {
        selectEvent(event);
      });
      row.addEventListener("keydown", function (keyboardEvent) {
        if (keyboardEvent.key === "Enter" || keyboardEvent.key === " " || keyboardEvent.key === "Spacebar") {
          keyboardEvent.preventDefault();
          selectEvent(event);
        }
      });
      body.appendChild(row);
    });
    syncSelectedRows();
    syncSourceLinks();
  }

  function sourceEvents(role, ip) {
    var events = [];
    state.events.forEach(function (event) {
      if (role === "client" ? event.client === ip : !event.client && event.peer === ip) {
        events.push(event);
      }
    });
    events.sort(function (a, b) {
      return b.occurred_at_ms - a.occurred_at_ms;
    });
    return events;
  }

  function sourceSection(title) {
    var section = sourceNode("section", "source-section");
    section.appendChild(sourceNode("h3", null, title));
    return section;
  }

  function sourceRow(list, term, value, mono) {
    list.appendChild(sourceNode("dt", null, term));
    var display = value === null || value === undefined || value === "" ? "unrecorded" : value;
    list.appendChild(sourceNode("dd", mono ? "source-mono" : null, display));
  }

  function sourceDatabaseLine(info) {
    var parts = [];
    if (info.database) {
      parts.push(info.database);
    }
    if (info.built_at_ms) {
      parts.push(utcDate(info.built_at_ms));
    }
    if (info.source) {
      parts.push(info.source);
    }
    return parts.join(" · ");
  }

  function renderSourceAsn(container, info) {
    if (info.state === "not_global") {
      container.appendChild(
        sourceNode(
          "p",
          "source-state",
          "Private, loopback, or reserved address. ASN lookup is not applicable."
        )
      );
      return;
    }
    if (info.state === "unavailable") {
      container.appendChild(
        sourceNode("p", "source-state", "The ASN database is unavailable.")
      );
      return;
    }
    var databaseLine = sourceDatabaseLine(info);
    if (info.state === "no_data") {
      container.appendChild(
        sourceNode(
          "p",
          "source-state",
          "No ASN record in " + (info.database || "the ASN database") + " for this address."
        )
      );
      if (databaseLine) {
        container.appendChild(sourceNode("p", "source-source", databaseLine));
      }
      return;
    }
    if (info.state !== "ok" || info.asn === null || info.asn === undefined) {
      container.appendChild(sourceNode("p", "source-state", "ASN lookup unavailable."));
      return;
    }
    var row = sourceNode("div", "source-asn");
    row.appendChild(sourceNode("span", "source-asn-number", "AS" + info.asn));
    if (info.organization) {
      row.appendChild(sourceNode("span", "source-asn-org", info.organization));
    }
    container.appendChild(row);
    if (databaseLine) {
      container.appendChild(sourceNode("p", "source-source", "Source: " + databaseLine));
    }
    if (info.stale) {
      container.appendChild(
        sourceNode(
          "p",
          "source-alert",
          "This ASN database is more than 45 days old; the recorded operator may have changed."
        )
      );
    }
  }

  function sourceDate(value) {
    if (!value) {
      return null;
    }
    var parsed = Date.parse(value);
    return isNaN(parsed) ? String(value) : new Date(parsed).toISOString().slice(0, 10);
  }

  function sourceContactLabel(contact) {
    if (!contact) {
      return null;
    }
    return contact.organization || contact.name || contact.email || null;
  }

  function sourceRegistrySection() {
    var detail = state.sourceDetail;
    var section = sourceSection("Registry record (RDAP)");
    if (detail.rdapLoading) {
      section.appendChild(sourceNode("p", "source-state", "Looking up the registry…"));
      return section;
    }
    if (detail.rdapError) {
      section.appendChild(
        sourceNode("p", "source-alert", "Registry lookup unavailable: " + detail.rdapError)
      );
      return section;
    }
    var data = detail.rdap;
    if (!data) {
      section.appendChild(sourceNode("p", "source-state", "Registry lookup has not completed."));
      return section;
    }
    if (data.state === "disabled") {
      section.appendChild(
        sourceNode(
          "p",
          "source-state",
          "RDAP lookup is disabled. Enable console.ip_info.rdap.enabled to show the registry owner and abuse contact."
        )
      );
      return section;
    }
    if (data.state === "not_global") {
      section.appendChild(
        sourceNode("p", "source-state", "Not applicable to private or reserved addresses.")
      );
      return section;
    }
    if (data.state === "no_bootstrap") {
      section.appendChild(
        sourceNode("p", "source-state", "No RDAP service is mapped for this address.")
      );
      return section;
    }
    if (data.state === "not_found") {
      section.appendChild(
        sourceNode("p", "source-state", "No registry record was found for this address.")
      );
      return section;
    }
    if (data.state === "rate_limited") {
      var retry = data.retry_after_ms ? Math.ceil(data.retry_after_ms / 1000) + "s" : "later";
      section.appendChild(
        sourceNode("p", "source-alert", "Registry lookup is rate limited; retry after " + retry + ".")
      );
      return section;
    }
    if (data.state === "timeout") {
      section.appendChild(sourceNode("p", "source-alert", "Registry lookup timed out."));
      return section;
    }
    if (data.state === "invalid") {
      section.appendChild(
        sourceNode("p", "source-alert", "The registry returned an unreadable record.")
      );
      return section;
    }
    if (data.state === "unavailable") {
      section.appendChild(
        sourceNode("p", "source-alert", "Registry lookup is unavailable.")
      );
      return section;
    }
    var record = data.record;
    if (data.state !== "ok" || !record) {
      section.appendChild(sourceNode("p", "source-state", "Registry lookup is unavailable."));
      return section;
    }
    var registrants = (record.registrant || []).map(sourceContactLabel).filter(Boolean);
    var abuseEmails = (record.abuse || []).map(function (contact) {
      return contact.email;
    }).filter(Boolean);
    if (!abuseEmails.length) {
      abuseEmails = (record.abuse || []).map(sourceContactLabel).filter(Boolean);
    }
    var network = [record.name, record.handle].filter(Boolean).join(" · ");
    var range = record.cidrs && record.cidrs.length
      ? record.cidrs.join(", ")
      : [record.start_address, record.end_address].filter(Boolean).join(" – ");
    var list = sourceNode("dl", "source-kv");
    sourceRow(
      list,
      "Registrant",
      registrants.length ? registrants.slice(0, 2).join(" · ") : "Not published or redacted"
    );
    sourceRow(
      list,
      "Abuse contact",
      abuseEmails.length ? abuseEmails.slice(0, 2).join(" · ") : "Not published"
    );
    sourceRow(list, "Registry", data.registry);
    sourceRow(list, "Network", network);
    sourceRow(list, "Range", range);
    sourceRow(list, "Network type", record.network_type);
    sourceRow(list, "Registration country", record.country);
    sourceRow(list, "Registered", sourceDate(record.registered_at));
    sourceRow(list, "Last changed", sourceDate(record.last_changed_at));
    if (record.status && record.status.length) {
      sourceRow(list, "Status", record.status.join(", "));
    }
    section.appendChild(list);
    var sourceLine = "RDAP " + (data.registry || "registry");
    if (data.cached && data.fetched_at_ms) {
      var cacheAge = now() - data.fetched_at_ms;
      sourceLine += " · cached " + (cacheAge >= 60000 ? formatDurationMs(cacheAge) : "just now");
    } else {
      sourceLine += " · fetched now";
    }
    section.appendChild(sourceNode("p", "source-source", sourceLine));
    if (record.remarks && record.remarks.length) {
      record.remarks.forEach(function (remark) {
        section.appendChild(sourceNode("p", "source-note", remark));
      });
    }
    if (record.record_url && /^https:\/\//i.test(record.record_url)) {
      var link = sourceNode("a", "source-record-link", "Open registry record");
      link.href = record.record_url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      section.appendChild(link);
    }
    if (record.redacted) {
      section.appendChild(
        sourceNode("p", "source-note", "Some registrant fields are redacted by the registry.")
      );
    }
    section.appendChild(
      sourceNode(
        "p",
        "source-note",
        "The registrant is often an ISP, hosting provider, VPN, or reseller and may be a victim or stepping stone; it is not proof of the attacker."
      )
    );
    return section;
  }

  function renderSourceDetail() {
    var detail = state.sourceDetail;
    if (!detail.open || !detail.ip) {
      return;
    }
    var body = $("source-drawer-body");
    emptyNode(body);
    var events = detail.events || [];
    var latest = events.length ? events[0] : null;
    var earliest = events.length ? events[events.length - 1] : null;
    var countryCode = null;
    for (var countryIndex = 0; countryIndex < events.length; countryIndex += 1) {
      if (events[countryIndex].country) {
        countryCode = String(events[countryIndex].country);
        break;
      }
    }
    var country = countryName(countryCode);

    text($("source-drawer-title"), detail.ip);
    var meta = [detail.role === "peer" ? "Transport peer" : "Resolved client"];
    if (country) {
      meta.push(country + " (" + countryCode + ")");
    }
    if (detail.openedAt) {
      meta.push("as of " + utc(detail.openedAt));
    }
    text($("source-drawer-meta"), meta.join(" · "));

    var network = sourceSection("Network operator (BGP)");
    if (detail.loading) {
      network.appendChild(sourceNode("p", "source-state", "Looking up the ASN database…"));
    } else if (detail.error) {
      network.appendChild(
        sourceNode("p", "source-alert", "ASN lookup unavailable: " + detail.error)
      );
    } else if (detail.info) {
      renderSourceAsn(network, detail.info);
    } else {
      network.appendChild(sourceNode("p", "source-state", "ASN lookup has not completed."));
    }
    network.appendChild(
      sourceNode(
        "p",
        "source-note",
        "BGP operator recorded by DB-IP; not the IP holder, end user, or attacker. It may be an upstream, anycast network, or reseller, and organization names can lag."
      )
    );
    if (detail.role === "peer") {
      network.appendChild(
        sourceNode(
          "p",
          "source-note",
          "This is the transport peer. The WAF did not record a resolved client address for these events."
        )
      );
    }
    body.appendChild(network);
    body.appendChild(sourceRegistrySection());

    var activity = sourceSection("Recorded activity");
    var list = sourceNode("dl", "source-kv");
    sourceRow(list, "Address", detail.ip, true);
    sourceRow(
      list,
      "Role",
      detail.role === "peer" ? "Transport peer" : "Resolved client"
    );
    if (detail.role === "client" && detail.peer && detail.peer !== detail.ip) {
      sourceRow(list, "Transport peer", detail.peer, true);
    }
    sourceRow(list, "Country", country ? country + " (" + countryCode + ")" : null);
    sourceRow(list, "First recorded", earliest ? utc(earliest.occurred_at_ms) : null);
    sourceRow(list, "Last recorded", latest ? utc(latest.occurred_at_ms) : null);
    sourceRow(list, "Recorded events", events.length ? number(events.length) : null);
    activity.appendChild(list);
    if (events.length) {
      var counts = {};
      events.forEach(function (event) {
        var key = String(event.disposition || "unknown").toUpperCase();
        counts[key] = (counts[key] || 0) + 1;
      });
      var dispositions = sourceNode("div", "source-dispositions");
      Object.keys(counts)
        .sort()
        .forEach(function (key) {
          dispositions.appendChild(
            sourceNode("span", "source-chip", key + " " + number(counts[key]))
          );
        });
      activity.appendChild(dispositions);
    } else {
      activity.appendChild(
        sourceNode("p", "source-note", "No retained events for this address.")
      );
    }
    body.appendChild(activity);

    var recent = sourceSection("Recent recorded events");
    if (!events.length) {
      recent.appendChild(
        sourceNode("p", "source-state", "No retained events for this address.")
      );
    } else {
      var eventList = sourceNode("ul", "source-events");
      events.slice(0, 8).forEach(function (event) {
        var item = sourceNode("li", "source-event");
        var head = sourceNode("div", "source-event-head");
        head.appendChild(sourceNode("span", "source-event-time", utcClock(event.occurred_at_ms)));
        head.appendChild(
          sourceNode(
            "span",
            "source-event-kind",
            String(event.kind || "service").replace(/_/g, " ")
          )
        );
        head.appendChild(
          sourceNode(
            "span",
            "source-chip",
            String(event.disposition || "unknown").toUpperCase()
          )
        );
        item.appendChild(head);
        var details = [];
        if (event.attack_class) {
          details.push(rejectClassLabel(event.attack_class));
        }
        if (event.category) {
          details.push(event.category + (event.rule ? "/" + event.rule : ""));
        } else if (event.rule) {
          details.push(event.rule);
        }
        if (event.reason) {
          details.push(event.reason);
        }
        if (event.method || event.path) {
          details.push([event.method, event.path].filter(Boolean).join(" "));
        }
        if (event.site) {
          details.push(event.site);
        }
        if (event.status !== null && event.status !== undefined) {
          details.push("status " + event.status);
        }
        if (details.length) {
          item.appendChild(sourceNode("div", "source-event-detail", details.join(" · ")));
        }
        eventList.appendChild(item);
      });
      recent.appendChild(eventList);
      if (events.length > 8) {
        recent.appendChild(
          sourceNode(
            "p",
            "source-note",
            "Showing the 8 most recent of " + number(events.length) + " retained events."
          )
        );
      }
    }
    body.appendChild(recent);

    body.appendChild(
      sourceNode(
        "p",
        "source-drawer-footer",
        "Recorded events are selected samples from the live snapshot, not a complete request log. Counts describe retained records only."
      )
    );
  }

  function syncSourceLinks() {
    var detail = state.sourceDetail;
    var buttons = document.querySelectorAll(".source-link");
    for (var index = 0; index < buttons.length; index += 1) {
      var button = buttons[index];
      var expanded =
        detail.open &&
        button.getAttribute("data-source-ip") === detail.ip &&
        button.getAttribute("data-source-role") === detail.role;
      button.setAttribute("aria-expanded", expanded ? "true" : "false");
    }
  }

  // IPv6 literals must keep their colons: the console's strict query parser
  // rejects percent-encoded values, and ":" is legal in a query component.
  // Event addresses are canonical IP literals, so anything else is a bug and
  // falls back to standard encoding.

  function ipQueryValue(ip) {
    if (/^[0-9A-Fa-f:.]+$/.test(ip)) {
      return ip;
    }
    return encodeURIComponent(ip);
  }

  function loadSourceInfo(ip, request) {
    fetch("/api/v1/ip-info?ip=" + ipQueryValue(ip), {
      credentials: "same-origin",
    })
      .then(function (response) {
        if (response.status === 401) {
          throw new Error("unauthorized");
        }
        if (!response.ok) {
          throw new Error("HTTP " + response.status);
        }
        return response.json();
      })
      .then(function (data) {
        var detail = state.sourceDetail;
        if (!detail.open || request !== detail.request) {
          return;
        }
        detail.info = data;
        detail.loading = false;
        detail.error = null;
        renderSourceDetail();
      })
      .catch(function (error) {
        var detail = state.sourceDetail;
        if (!detail.open || request !== detail.request) {
          return;
        }
        if (error.message === "unauthorized") {
          window.location.replace("/login");
          return;
        }
        detail.loading = false;
        detail.error = error.message;
        renderSourceDetail();
      });
  }

  function loadSourceRdap(ip, request) {
    fetch("/api/v1/rdap?ip=" + ipQueryValue(ip), {
      credentials: "same-origin",
    })
      .then(function (response) {
        if (response.status === 401) {
          throw new Error("unauthorized");
        }
        if (!response.ok) {
          throw new Error("HTTP " + response.status);
        }
        return response.json();
      })
      .then(function (data) {
        var detail = state.sourceDetail;
        if (!detail.open || request !== detail.request) {
          return;
        }
        detail.rdap = data;
        detail.rdapLoading = false;
        detail.rdapError = null;
        renderSourceDetail();
      })
      .catch(function (error) {
        var detail = state.sourceDetail;
        if (!detail.open || request !== detail.request) {
          return;
        }
        if (error.message === "unauthorized") {
          window.location.replace("/login");
          return;
        }
        detail.rdapLoading = false;
        detail.rdapError = error.message;
        renderSourceDetail();
      });
  }

  function openSourceDetail(role, ip, eventKey) {
    var detail = state.sourceDetail;
    detail.returnFocus = document.activeElement;
    var wasOpen = detail.open;
    detail.open = true;
    detail.ip = ip;
    detail.role = role;
    detail.eventKey = eventKey || null;
    var anchorEvent = eventKey ? state.events.get(eventKey) : null;
    detail.peer = anchorEvent && anchorEvent.peer ? String(anchorEvent.peer) : null;
    detail.openedAt = now();
    detail.events = sourceEvents(role, ip);
    detail.info = null;
    detail.error = null;
    detail.loading = true;
    detail.rdap = null;
    detail.rdapError = null;
    detail.rdapLoading = true;
    detail.request += 1;
    var request = detail.request;
    $("source-drawer").hidden = false;
    renderSourceDetail();
    syncSourceLinks();
    if (!wasOpen) {
      $("source-drawer-close").focus();
    }
    loadSourceInfo(ip, request);
    loadSourceRdap(ip, request);
  }

  function refreshSourceDetail() {
    var detail = state.sourceDetail;
    if (!detail.open || !detail.ip) {
      return;
    }
    detail.openedAt = now();
    detail.events = sourceEvents(detail.role, detail.ip);
    detail.info = null;
    detail.error = null;
    detail.loading = true;
    detail.rdap = null;
    detail.rdapError = null;
    detail.rdapLoading = true;
    detail.request += 1;
    var request = detail.request;
    renderSourceDetail();
    loadSourceInfo(detail.ip, request);
    loadSourceRdap(detail.ip, request);
  }

  function closeSourceDetail(suppressFocus) {
    var detail = state.sourceDetail;
    if (!detail.open) {
      return;
    }
    var returnFocus = detail.returnFocus;
    var previousIp = detail.ip;
    var previousRole = detail.role;
    detail.open = false;
    detail.request += 1;
    detail.ip = null;
    detail.role = "client";
    detail.eventKey = null;
    detail.peer = null;
    detail.openedAt = null;
    detail.events = [];
    detail.info = null;
    detail.loading = false;
    detail.error = null;
    detail.rdap = null;
    detail.rdapLoading = false;
    detail.rdapError = null;
    detail.returnFocus = null;
    $("source-drawer").hidden = true;
    syncSourceLinks();
    if (suppressFocus) {
      return;
    }
    if (returnFocus && returnFocus.isConnected) {
      returnFocus.focus();
      return;
    }
    var buttons = document.querySelectorAll(".source-link");
    for (var index = 0; index < buttons.length; index += 1) {
      var button = buttons[index];
      if (
        button.getAttribute("data-source-ip") === previousIp &&
        button.getAttribute("data-source-role") === previousRole
      ) {
        button.focus();
        return;
      }
    }
    var main = $("main");
    if (main) {
      main.focus({ preventScroll: true });
    }
  }

  function applyState(data) {
    var snapshot = data.snapshot;
    state.latest = data;
    if (snapshot && typeof snapshot.observed_at_ms === "number") {
      state.clockOffsetMs = snapshot.observed_at_ms - Date.now();
    }
    var fresh = [];
    if (snapshot && snapshot.source) {
      var generation = snapshot.source.generation;
      var generationChanged = state.generation !== generation;
      if (generationChanged) {
        state.generation = generation;
        state.events.clear();
        state.previous = null;
        resetTopology();
        closeSourceDetail();
      }
      var incoming = snapshot.events || [];
      var maximumSequence = topo.lastSequence || 0;
      incoming.forEach(function (event) {
        var key = generation + ":" + event.sequence;
        if (!state.events.has(key)) {
          state.events.set(key, event);
          if (
            !generationChanged &&
            topo.lastSequence !== null &&
            event.sequence > topo.lastSequence &&
            (typeof snapshot.observed_at_ms !== "number" ||
              snapshot.observed_at_ms - event.occurred_at_ms <= 15000)
          ) {
            fresh.push(event);
          }
        }
        if (event.sequence > maximumSequence) {
          maximumSequence = event.sequence;
        }
      });
      if (topo.lastSequence === null) {
        fresh = [];
      }
      topo.lastSequence = maximumSequence;
      while (state.events.size > 200) {
        var oldest = state.events.keys().next();
        state.events.delete(oldest.value);
      }
    }
    updateHeader();
    setConnection(state.connected);
    if (state.view === "live") {
      renderLive();
      if (fresh.length) {
        processFreshEvents(fresh);
      }
    }
  }

  var liveStateFailure = null;

  function reportLiveStateFailure(message, error) {
    banner(message, "bad");
    var detail = error && error.message ? error.message : String(error);
    if (detail === liveStateFailure) {
      return;
    }
    liveStateFailure = detail;
    console.error("live state update failed:", error);
  }

  function connectLive() {
    if (!window.EventSource) {
      banner("This browser does not support EventSource; reload the page for a new snapshot.", "warn");
      return;
    }
    var source = new EventSource("/api/v1/live");
    state.source = source;
    source.addEventListener("state", function (message) {
      var data;
      try {
        data = JSON.parse(message.data);
      } catch (error) {
        reportLiveStateFailure("Received an unreadable live state.", error);
        return;
      }
      try {
        applyState(data);
        liveStateFailure = null;
      } catch (error) {
        reportLiveStateFailure("The live state could not be rendered; reload the page to recover.", error);
      }
    });
    source.addEventListener("pending", function (message) {
      try {
        var data = JSON.parse(message.data);
        state.latest = { snapshot: null, collection: data.collection, writer: data.writer };
        setConnection(true);
        renderLive();
      } catch (error) {
        banner("Received an unreadable collection state.", "bad");
      }
    });
    source.onopen = function () {
      state.connected = true;
      setConnection(true);
    };
    source.onerror = function () {
      state.connected = false;
      setConnection(false);
    };
  }

  var MAX_HISTORY_PAGES = 64;

  var HISTORY_PAGE_LIMIT = 128;

  var metricsRequest = 0;

  async function fetchHistory(rangeMs, attempt) {
    attempt = attempt || 0;
    var buckets = [];
    var seen = {};
    var firstPage = null;
    var pageCount = 0;
    var from = 0;
    var until = 0;
    var pageFrom = 0;
    var revision = null;
    var nextStart = null;
    var truncated = false;
    for (var page = 0; page < MAX_HISTORY_PAGES; page += 1) {
      // The first page names the reporting period instead of absolute bounds:
      // stored history owns its clock labels, so the server anchors the range
      // to the newest retained interval. Client and live-snapshot clocks can
      // differ from those labels after a WAF wall-clock change.
      var query =
        page === 0
          ? "?range_ms=" + rangeMs + "&limit=" + HISTORY_PAGE_LIMIT
          : "?from_ms=" + pageFrom + "&until_ms=" + until + "&limit=" + HISTORY_PAGE_LIMIT;
      if (revision !== null) {
        query += "&revision=" + revision;
      }
      var response = await fetch("/api/v1/history" + query, { credentials: "same-origin" });
      if (response.status === 401) {
        window.location.replace("/login");
        throw new Error("unauthorized");
      }
      if (response.status === 409) {
        if (attempt >= 2) {
          throw new Error("history changed; retry");
        }
        return fetchHistory(rangeMs, attempt + 1);
      }
      if (response.status === 503) {
        if (attempt >= 2) {
          throw new Error("history is busy; retry");
        }
        await new Promise(function (resolve) {
          setTimeout(resolve, 1000);
        });
        return fetchHistory(rangeMs, attempt + 1);
      }
      if (!response.ok) {
        throw new Error("history request failed with " + response.status);
      }
      var data = await response.json();
      if (!firstPage) {
        firstPage = data;
        revision = data.revision;
        from = data.from_ms;
        until = data.until_ms;
        pageFrom = from;
      }
      pageCount += 1;
      var pageBuckets = data.buckets || [];
      pageBuckets.forEach(function (bucket) {
        if (seen[bucket.start_ms]) {
          return;
        }
        seen[bucket.start_ms] = true;
        buckets.push(bucket);
      });
      nextStart = data.next_start_ms;
      if (nextStart === null || nextStart === undefined || !pageBuckets.length) {
        nextStart = nextStart === undefined ? null : nextStart;
        break;
      }
      if (nextStart <= pageFrom || page === MAX_HISTORY_PAGES - 1) {
        truncated = true;
        break;
      }
      pageFrom = nextStart;
    }
    if (nextStart !== null && nextStart !== undefined) {
      truncated = true;
    }
    buckets.sort(function (a, b) {
      return a.start_ms - b.start_ms;
    });
    return {
      version: 1,
      instance: firstPage ? firstPage.instance : null,
      from_ms: from,
      until_ms: until,
      range_ms: until - from,
      expiry_ms: firstPage ? firstPage.expiry_ms : null,
      oldest_available_ms: firstPage ? firstPage.oldest_available_ms : null,
      pending_minutes: firstPage ? firstPage.pending_minutes : 0,
      revision: firstPage ? firstPage.revision : null,
      returned: buckets.length,
      pages: pageCount,
      truncated: truncated,
      next_start_ms: truncated ? nextStart : null,
      buckets: buckets,
    };
  }

  async function fetchCorrelations(from, until, request) {
    try {
      var query = "?from_ms=" + from + "&until_ms=" + until + "&limit=128";
      var response = await fetch("/api/v1/correlations" + query, { credentials: "same-origin" });
      if (!response.ok) {
        throw new Error("correlation request failed with " + response.status);
      }
      var page = await response.json();
      if (request === metricsRequest) {
        state.correlations = page;
        renderCorrelations();
      }
    } catch (error) {
      if (request === metricsRequest) {
        state.correlations = null;
        renderCorrelations();
      }
    }
  }

  async function fetchDeception(from, request) {
    try {
      var tier = state.deceptionTier || "all";
      // Omit `until_ms` so the server defaults to current time and includes
      // sessions updated inside the uncompleted UTC minute.
      var query = "?from_ms=" + from + "&limit=64";
      if (tier !== "all") {
        query += "&tier=" + encodeURIComponent(tier);
      }
      var response = await fetch("/api/v1/deception" + query, { credentials: "same-origin" });
      if (!response.ok) {
        throw new Error("deception request failed with " + response.status);
      }
      var page = await response.json();
      if (request === metricsRequest) {
        state.deception = page;
        renderMetricsDeception();
      }
    } catch (error) {
      if (request === metricsRequest) {
        state.deception = null;
        renderMetricsDeception();
      }
    }
  }

  function syncTierButtons() {
    document.querySelectorAll("[data-deception-tier]").forEach(function (button) {
      var active = button.getAttribute("data-deception-tier") === state.deceptionTier;
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function loadMetrics() {
    var request = ++metricsRequest;
    state.correlations = null;
    state.deception = null;
    fetchHistory(state.rangeMs)
      .then(function (data) {
        if (request !== metricsRequest) {
          return;
        }
        state.metrics = data;
        renderMetrics();
        fetchCorrelations(data.from_ms, data.until_ms, request);
        fetchDeception(data.from_ms, request);
      })
      .catch(function (error) {
        if (request !== metricsRequest) {
          return;
        }
        if (error.message !== "unauthorized") {
          text($("metrics-meta"), "History unavailable: " + error.message);
        }
      });
  }

  function showView(name) {
    if (name !== state.view && state.sourceDetail.open) {
      closeSourceDetail(true);
    }
    state.view = name;
    Object.keys(view).forEach(function (key) {
      view[key].hidden = key !== name;
    });
    document.querySelectorAll(".nav-item").forEach(function (item) {
      item.classList.toggle("is-active", item.dataset.view === name);
    });
    var titles = {
      live: "Real-time monitor",
      metrics: "Metrics",
      edr: "EDR",
    };
    var subtitles = {
      live: "Latest state from the WAF; UTC timestamps. Read-only.",
      metrics:
        "Retained UTC history; chart display grain, storage grain, and coverage are shown with the data.",
      edr: "Hourly authentication-abuse and adaptive deception analysis over the latest evaluated window. Read-only.",
    };
    text($("page-title"), titles[name] || "EDR");
    text($("page-subtitle"), subtitles[name] || "");
    if (name === "metrics") {
      loadMetrics();
    } else if (name === "edr") {
      loadEdr();
    } else {
      updateEventAges();
      updateTopology();
      updateTopologyScrollHint();
    }
  }

  document.querySelectorAll(".nav-item").forEach(function (item) {
    item.addEventListener("click", function () {
      showView(item.dataset.view);
    });
  });

  document.querySelectorAll("[data-period-ms]").forEach(function (button) {
    button.addEventListener("click", function () {
      var rangeMs = Number(button.dataset.periodMs);
      if (!rangeMs || state.rangeMs === rangeMs) {
        return;
      }
      state.rangeMs = rangeMs;
      syncPeriodButtons();
      loadMetrics();
    });
  });

  document.querySelectorAll("[data-deception-tier]").forEach(function (button) {
    button.addEventListener("click", function () {
      var tier = button.getAttribute("data-deception-tier") || "all";
      if (state.deceptionTier === tier) {
        return;
      }
      state.deceptionTier = tier;
      syncTierButtons();
      if (state.metrics) {
        fetchDeception(state.metrics.from_ms, metricsRequest);
      }
    });
  });

  $("refresh").addEventListener("click", loadMetrics);

  $("sign-out").addEventListener("click", function () {
    fetch("/api/v1/session", { method: "DELETE", credentials: "same-origin" }).finally(function () {
      window.location.replace("/login");
    });
  });

  document.querySelectorAll("[data-topo-mode]").forEach(function (button) {
    button.addEventListener("click", function () {
      setTopologyMode(button.getAttribute("data-topo-mode"));
    });
  });

  $("topo-return").addEventListener("click", function () {
    setTopologyMode("realtime");
  });

  $("topo-new").addEventListener("click", function () {
    setTopologyMode("realtime");
  });

  $("source-drawer-close").addEventListener("click", function () {
    closeSourceDetail();
  });
  $("source-drawer-refresh").addEventListener("click", refreshSourceDetail);
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && state.sourceDetail.open) {
      event.preventDefault();
      closeSourceDetail();
    }
  });

  syncPeriodButtons();
  syncTierButtons();

  buildTopology();
  updateTopologyScrollHint();
  window.requestAnimationFrame(updateTopologyScrollHint);

  var topoResizeTimer = null;

  window.addEventListener("resize", function () {
    clearTimeout(topoResizeTimer);
    topoResizeTimer = setTimeout(updateTopologyScrollHint, 120);
  });

  setInterval(updateEventAges, 10000);
  setInterval(function () {
    if (state.view === "edr" && !document.hidden) {
      loadEdr();
    }
  }, 60000);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) {
      updateEventAges();
      if (state.view === "edr") {
        loadEdr();
      }
    }
  });

  fetch("/api/v1/session", { credentials: "same-origin" })
    .then(function (response) {
      return response.json();
    })
    .then(function (session) {
      state.session = session;
      if (session.enabled && !session.authenticated) {
        window.location.replace("/login");
        return;
      }
      updateHeader();
      connectLive();
    })
    .catch(function () {
      banner("The console service is not reachable.", "bad");
    });
})(window.KUNATO_CONSOLE);
