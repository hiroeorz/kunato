"use strict";

// Metrics view rendering: request charts, country breakdowns, the world map,
// rejection shares, and correlation evidence. Reads shared bindings from the
// core namespace.

(function (K) {
  var state = K.state;
  var SVG_NS = K.SVG_NS;
  var $ = K.$;
  var number = K.number;
  var utc = K.utc;
  var utcMinute = K.utcMinute;
  var humanToken = K.humanToken;
  var countryLabel = K.countryLabel;
  var text = K.text;
  var plural = K.plural;
  var metricValue = K.metricValue;

  var COUNTRY_COLORS = [
    "#3f6f9e", "#c56b47", "#5f8f63", "#9a6aac", "#b79a3f",
    "#4f9aa4", "#ad5e70", "#7581bb", "#8c6e50", "#4c8d7b",
    "#b36d9b", "#82904b",
  ];

  var COUNTRY_OTHER_COLOR = "#9aa6b2";

  var COUNTRY_RANKING_LIMIT = 10;

  var REJECTION_SHARE_COLORS = [
    "#46618f", "#b7623f", "#5d8259", "#8e639f", "#a98c39",
    "#4c8b95", "#a85c70", "#6f7ab0",
  ];

  var REJECTION_OTHER_COLOR = "#9aa6b2";

  var REJECTION_UNRECORDED_COLOR = "#c9d1da";

  var REJECTION_SHARE_LIMIT = 8;

  var WORLD_MAP_NO_DATA = "#e7ecf1";

  var WORLD_MAP_ZERO = "#f7f9fb";

  var WORLD_MAP_COLORS = [
    "#fde8d8", "#f9c9a8", "#f2a47c", "#dd7048", "#b94b35", "#7f2a2a",
  ];

  function percent(numerator, denominator) {
    if (numerator === null || numerator === undefined) {
      return "Unavailable";
    }
    if (!denominator) {
      return "Unavailable";
    }
    return ((100 * numerator) / denominator).toFixed(1) + "%";
  }

  var GRAIN_MS = {
    minute: 60000,
    five_minutes: 300000,
    ten_minutes: 600000,
    twenty_minutes: 1200000,
    hour: 3600000,
  };

  var DAY_MS = 86400000;

  var THREE_HOURS_MS = 3 * GRAIN_MS.hour;

  var SIX_HOURS_MS = 6 * GRAIN_MS.hour;

  var TWELVE_HOURS_MS = 12 * GRAIN_MS.hour;

  var MAX_BAR_WIDTH = 12;

  var REQUESTS_BAR_COLOR = "#3c8b70";

  var REJECTED_BAR_COLOR = "#c66361";

  function displayGrainMs(rangeMs, buckets) {
    var maxGrain = 0;
    buckets.forEach(function (bucket) {
      maxGrain = Math.max(maxGrain, GRAIN_MS[bucket.grain] || 0);
    });
    var width = THREE_HOURS_MS;
    if (rangeMs > 8 * DAY_MS) {
      width = rangeMs <= 16 * DAY_MS ? SIX_HOURS_MS : TWELVE_HOURS_MS;
    }
    return Math.max(width, maxGrain);
  }

  function displayGrainLabel(widthMs) {
    if (widthMs >= DAY_MS) {
      return "1 UTC day";
    }
    if (widthMs >= GRAIN_MS.hour) {
      var hours = Math.round(widthMs / GRAIN_MS.hour);
      return hours === 1 ? "1 hour" : hours + " hours";
    }
    var minutes = Math.round(widthMs / GRAIN_MS.minute);
    return minutes === 1 ? "1 minute" : minutes + " minutes";
  }

  function grainLabel(grain) {
    return String(grain || "unknown").replace(/_/g, " ");
  }

  function grainShortLabel(grain) {
    var milliseconds = GRAIN_MS[grain] || 0;
    if (milliseconds >= DAY_MS) {
      return "1d";
    }
    if (milliseconds >= GRAIN_MS.hour) {
      return Math.round(milliseconds / GRAIN_MS.hour) + "h";
    }
    if (milliseconds >= GRAIN_MS.minute) {
      return Math.round(milliseconds / GRAIN_MS.minute) + "m";
    }
    return "?";
  }

  function formatRate(value) {
    if (value === null || value === undefined) {
      return "Unavailable";
    }
    var digits = Math.abs(value) >= 10 ? 0 : Math.abs(value) >= 1 ? 1 : 2;
    return new Intl.NumberFormat(undefined, {
      minimumFractionDigits: 0,
      maximumFractionDigits: digits,
    }).format(value);
  }

  function counterTotal(group, name) {
    var stats = group.counters[name];
    return stats && stats.known_minutes ? stats.sum : null;
  }

  function counterRate(group, name) {
    var stats = group.counters[name];
    return stats && stats.complete_minutes ? stats.complete_sum / stats.complete_minutes : null;
  }

  function addCounter(target, stats) {
    if (!stats || typeof stats.sum !== "number") {
      return;
    }
    target.sum += stats.sum || 0;
    target.known_minutes += stats.known_minutes || 0;
    target.complete_minutes += stats.complete_minutes || 0;
    target.complete_sum += stats.complete_sum || 0;
  }

  function addCountryCount(target, code, counts) {
    if (!counts) {
      return;
    }
    if (!target[code]) {
      target[code] = { requests: 0, rejected: 0 };
    }
    target[code].requests += Number(counts.requests) || 0;
    target[code].rejected += Number(counts.rejected) || 0;
  }

  // Storage grain changes with age; group stored buckets into a range-specific
  // display grain so every bar covers a comparable interval. Never split a
  // stored bucket: the display grain is always at least as wide as storage.

  function groupBuckets(buckets, widthMs) {
    var groups = [];
    var byStart = new Map();
    buckets.forEach(function (bucket) {
      var key = Math.floor(bucket.start_ms / widthMs) * widthMs;
      var end = bucket.start_ms + (GRAIN_MS[bucket.grain] || 0);
      var group = byStart.get(key);
      if (!group) {
        group = {
          start_ms: bucket.start_ms,
          end_ms: end,
          counters: {},
          grains: {},
          incomplete: false,
          observed_minutes: 0,
          countries: {},
          countries_complete: {},
          country_known: false,
          country_incomplete: false,
        };
        byStart.set(key, group);
        groups.push(group);
      }
      group.start_ms = Math.min(group.start_ms, bucket.start_ms);
      group.end_ms = Math.max(group.end_ms, end);
      group.incomplete = group.incomplete || Boolean(bucket.coverage && bucket.coverage.incomplete);
      group.observed_minutes += Number(bucket.coverage && bucket.coverage.represented_minutes) || 0;
      group.grains[bucket.grain] = true;
      var counters = bucket.counters || {};
      Object.keys(counters).forEach(function (name) {
        if (!group.counters[name]) {
          group.counters[name] = {
            sum: 0,
            known_minutes: 0,
            complete_minutes: 0,
            complete_sum: 0,
          };
        }
        addCounter(group.counters[name], counters[name]);
      });
      var countryCounts = bucket.additional && bucket.additional.countries;
      if (countryCounts) {
        var completeCountryData =
          !(bucket.coverage && bucket.coverage.incomplete) &&
          !(bucket.additional && bucket.additional.country_overflow);
        Object.keys(countryCounts).forEach(function (code) {
          var counts = countryCounts[code];
          if (!counts) {
            return;
          }
          group.country_known = true;
          addCountryCount(group.countries, code, counts);
          if (completeCountryData) {
            addCountryCount(group.countries_complete, code, counts);
          }
        });
      }
      if (!bucket.additional || (bucket.additional.country_overflow || 0) > 0) {
        group.country_incomplete = true;
      }
    });
    groups.sort(function (a, b) {
      return a.start_ms - b.start_ms;
    });
    return groups;
  }

  function displayLabel(group) {
    var start = utcMinute(group.start_ms);
    var end = utcMinute(group.end_ms);
    if (start.slice(0, 10) === end.slice(0, 10)) {
      return start + "–" + end.slice(11) + " UTC";
    }
    return start + " – " + end + " UTC";
  }

  function displayTimeLabel(ms, widthMs) {
    return widthMs >= DAY_MS ? new Date(ms).toISOString().slice(0, 10) : utcMinute(ms);
  }

  function sumMetric(buckets, metric) {
    var total = 0;
    var known = false;
    var incomplete = false;
    buckets.forEach(function (bucket) {
      var stats = bucket.counters ? bucket.counters[metric] : null;
      if (!stats || !stats.known_minutes) {
        return;
      }
      total += stats.sum;
      known = true;
      if (bucket.coverage && bucket.coverage.incomplete) {
        incomplete = true;
      }
    });
    return { total: known ? total : null, incomplete: incomplete };
  }

  function renderMetrics() {
    var data = state.metrics;
    if (!data) {
      return;
    }
    var buckets = data.buckets || [];
    var displayWidth = displayGrainMs(data.range_ms || state.rangeMs, buckets);
    var requests = sumMetric(buckets, "requests");
    var rejected = sumMetric(buckets, "rejected_requests");
    var logged = sumMetric(buckets, "log_requests");
    var failures = sumMetric(buckets, "upstream_connection_failures");
    var timeouts = sumMetric(buckets, "upstream_timeouts");
    var decoy = sumMetric(buckets, "decoy_credential_use_requests");

    metricValue("metrics-requests", number(requests.total));
    metricValue("metrics-rejected", number(rejected.total));
    metricValue("metrics-logged", number(logged.total));
    metricValue("metrics-upstream", number(failures.total === null && timeouts.total === null ? null : (failures.total || 0) + (timeouts.total || 0)));
    metricValue("metrics-decoy", number(decoy.total));
    metricValue("metrics-rejection-rate", percent(rejected.total, requests.total));

    var partial = requests.incomplete || rejected.incomplete;
    text(
      $("metrics-requests-detail"),
      buckets.length
        ? plural(buckets.length, "stored interval", "stored intervals") + (partial ? "; partial coverage" : "; complete coverage")
        : "no retained intervals in this range"
    );
    text(
      $("metrics-rejected-detail"),
      rejected.total === null ? "no measured rejections" : "counted once per request"
    );

    var first = buckets.length ? buckets[0].start_ms : null;
    var last = buckets.length
      ? buckets[buckets.length - 1].start_ms + (GRAIN_MS[buckets[buckets.length - 1].grain] || 0)
      : null;
    var grains = [];
    buckets.forEach(function (bucket) {
      var label = grainLabel(bucket.grain);
      if (grains.indexOf(label) === -1) {
        grains.push(label);
      }
    });
    var meta = [];
    meta.push("chart: " + displayGrainLabel(displayWidth) + " buckets, per-minute rate");
    meta.push("storage grain: " + (grains.length ? grains.join(" → ") : "unavailable"));
    if (first !== null) {
      meta.push("available: " + utc(first) + " to " + utc(last));
    }
    if (data.pages > 1) {
      meta.push(plural(data.pages, "page", "pages") + " fetched");
    }
    if (data.truncated) {
      var cut = data.next_start_ms !== null && data.next_start_ms !== undefined ? " at " + utc(data.next_start_ms) : "";
      meta.push("history incomplete" + cut + "; narrow the range");
    }
    if (data.pending_minutes) {
      meta.push(plural(data.pending_minutes, "minute", "minutes") + " awaiting materialization");
    }
    if (data.oldest_available_ms !== null && data.oldest_available_ms !== undefined) {
      meta.push("oldest retained: " + utc(data.oldest_available_ms));
    }
    meta.push("expiry: " + utc(data.expiry_ms));
    text($("metrics-meta"), meta.join(" | "));

    var grouped = groupBuckets(buckets, displayWidth);
    renderChart(grouped, displayWidth, data.from_ms, data.until_ms);
    renderCountryChart(grouped, displayWidth, data.from_ms, data.until_ms);
    renderCountryMap(buckets);
    var classTotals = rejectionClassTotals(buckets);
    var reasonTotals = rejectionReasonTotals(buckets);
    var rejectedTotal = rejected.total || 0;
    renderReasonClasses(classTotals, rejectedTotal);
    renderRejectionClassShare(classTotals, rejectedTotal);
    renderReasons(reasonTotals, rejectedTotal);
    renderRejectionReasonShare(reasonTotals, rejectedTotal);
    renderCorrelations();
    var ranking = countryRanking(buckets);
    renderCountryRanking(ranking);
    renderCountryShare(ranking);
  }

  function renderChart(buckets, displayWidth, rangeStart, rangeEnd) {
    var host = $("chart");
    host.innerHTML = "";
    if (!buckets.length) {
      host.textContent = "No retained intervals in this range.";
      host.className = "chart muted";
      return;
    }
    host.className = "chart";
    var width = 960;
    var height = 244;
    var left = 48;
    var right = 12;
    var bottom = 46;
    var top = 12;
    var innerWidth = width - left - right;
    var innerHeight = height - top - bottom;
    var max = 0;
    var hasRate = false;
    var series = buckets.map(function (group) {
      var requests = counterRate(group, "requests");
      var rejected = counterRate(group, "rejected_requests");
      if (requests !== null || rejected !== null) {
        hasRate = true;
      }
      max = Math.max(max, requests || 0, rejected || 0);
      var grains = Object.keys(group.grains).sort(function (a, b) {
        return (GRAIN_MS[a] || 0) - (GRAIN_MS[b] || 0);
      });
      return {
        group: group,
        requests: requests,
        rejected: rejected,
        requestsTotal: counterTotal(group, "requests"),
        rejectedTotal: counterTotal(group, "rejected_requests"),
        logged: counterTotal(group, "log_requests"),
        failures: counterTotal(group, "upstream_connection_failures"),
        timeouts: counterTotal(group, "upstream_timeouts"),
        decoy: counterTotal(group, "decoy_credential_use_requests"),
        completeMinutes: group.counters.requests ? group.counters.requests.complete_minutes : 0,
        observedMinutes: group.observed_minutes,
        incomplete: group.incomplete,
        grains: grains.map(grainShortLabel),
      };
    });
    if (!hasRate) {
      host.textContent = "No complete-minute data in this range.";
      host.className = "chart muted";
      return;
    }
    max = Math.max(1, max);

    var spanStart = rangeStart;
    var spanEnd = rangeEnd;
    if (
      typeof spanStart !== "number" ||
      typeof spanEnd !== "number" ||
      !isFinite(spanStart) ||
      !isFinite(spanEnd) ||
      spanEnd <= spanStart
    ) {
      spanStart = series[0].group.start_ms;
      spanEnd = series[series.length - 1].group.end_ms;
    }
    var span = Math.max(1, spanEnd - spanStart);
    function x(ms) {
      return left + ((ms - spanStart) / span) * innerWidth;
    }

    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("role", "img");
    svg.setAttribute("tabindex", "0");
    svg.setAttribute("focusable", "true");
    svg.setAttribute(
      "aria-label",
      "Requests and rejections per minute by UTC interval across the selected range. Use the left and right arrow keys to inspect intervals."
    );

    function line(y, label) {
      var axis = document.createElementNS(ns, "line");
      axis.setAttribute("x1", left);
      axis.setAttribute("x2", width - right);
      axis.setAttribute("y1", y);
      axis.setAttribute("y2", y);
      axis.setAttribute("stroke", "#edf0f4");
      svg.appendChild(axis);
      var tick = document.createElementNS(ns, "text");
      tick.setAttribute("x", 4);
      tick.setAttribute("y", y + 4);
      tick.textContent = formatRate(label);
      svg.appendChild(tick);
    }

    line(top, max);
    line(top + innerHeight / 2, max / 2);
    line(top + innerHeight, 0);

    var hoverBand = document.createElementNS(ns, "rect");
    hoverBand.setAttribute("y", top);
    hoverBand.setAttribute("height", innerHeight);
    hoverBand.setAttribute("fill", "#f2f5f9");
    hoverBand.setAttribute("pointer-events", "none");
    hoverBand.setAttribute("visibility", "hidden");
    svg.appendChild(hoverBand);

    series.forEach(function (point) {
      var x0 = Math.max(left, x(point.group.start_ms));
      var x1 = Math.min(left + innerWidth, x(point.group.end_ms));
      if (x1 <= x0) {
        return;
      }
      var slotWidth = x1 - x0;
      var barWidth = Math.max(1, Math.min(slotWidth, MAX_BAR_WIDTH));
      var barX = x0 + (slotWidth - barWidth) / 2;
      var requestHeight = point.requests === null ? 0 : (point.requests / max) * innerHeight;
      var rejectHeight = point.rejected === null ? 0 : (point.rejected / max) * innerHeight;
      var requestsBar = document.createElementNS(ns, "rect");
      requestsBar.setAttribute("x", barX);
      requestsBar.setAttribute("y", top + innerHeight - requestHeight);
      requestsBar.setAttribute("width", barWidth);
      requestsBar.setAttribute("height", Math.max(0, requestHeight));
      requestsBar.setAttribute("fill", REQUESTS_BAR_COLOR);
      svg.appendChild(requestsBar);
      var rejectedBar = document.createElementNS(ns, "rect");
      rejectedBar.setAttribute("x", barX);
      rejectedBar.setAttribute("y", top + innerHeight - rejectHeight);
      rejectedBar.setAttribute("width", barWidth);
      rejectedBar.setAttribute("height", Math.max(0, rejectHeight));
      rejectedBar.setAttribute("fill", REJECTED_BAR_COLOR);
      svg.appendChild(rejectedBar);
    });

    var tooltip = document.createElement("div");
    tooltip.className = "chart-tooltip";
    tooltip.hidden = true;
    var tooltipIndex = -1;

    function addTooltipRow(list, label, value) {
      var term = document.createElement("dt");
      term.textContent = label;
      var detail = document.createElement("dd");
      detail.textContent = value;
      list.appendChild(term);
      list.appendChild(detail);
    }

    function showTooltip(index, event) {
      var point = series[index];
      var x0 = Math.max(left, x(point.group.start_ms));
      var x1 = Math.min(left + innerWidth, x(point.group.end_ms));
      hoverBand.setAttribute("x", x0);
      hoverBand.setAttribute("width", Math.max(1, x1 - x0));
      hoverBand.setAttribute("visibility", "visible");
      if (index !== tooltipIndex) {
        tooltipIndex = index;
        tooltip.textContent = "";
        var heading = document.createElement("p");
        heading.className = "chart-tooltip-time";
        heading.textContent = displayLabel(point.group);
        tooltip.appendChild(heading);
        var list = document.createElement("dl");
        list.className = "chart-tooltip-list";
        addTooltipRow(list, "Requests", number(point.requestsTotal));
        addTooltipRow(list, "Requests / min", formatRate(point.requests));
        addTooltipRow(list, "Rejected", number(point.rejectedTotal));
        addTooltipRow(list, "Rejection rate", percent(point.rejectedTotal, point.requestsTotal));
        addTooltipRow(list, "Rejected / min", formatRate(point.rejected));
        addTooltipRow(list, "LOG detections", number(point.logged));
        addTooltipRow(list, "Upstream failures", number(point.failures));
        addTooltipRow(list, "Upstream timeouts", number(point.timeouts));
        addTooltipRow(list, "Decoy use", number(point.decoy));
        if (point.observedMinutes) {
          addTooltipRow(list, "Complete minutes", number(point.completeMinutes) + " of " + number(point.observedMinutes));
        }
        if (point.grains.length) {
          addTooltipRow(list, "Storage grain", point.grains.join(", "));
        }
        tooltip.appendChild(list);
        var noteText = point.requests === null && point.rejected === null
          ? "No complete minutes in this interval."
          : point.incomplete
            ? "Partial interval coverage; rate uses complete minutes."
            : "";
        if (noteText) {
          var note = document.createElement("p");
          note.className = "chart-tooltip-note";
          note.textContent = noteText;
          tooltip.appendChild(note);
        }
      }
      tooltip.hidden = false;
      positionTooltip(index, event);
    }

    function positionTooltip(index, event) {
      var frame = host.getBoundingClientRect();
      var anchorX;
      var anchorY;
      if (event) {
        anchorX = event.clientX - frame.left;
        anchorY = event.clientY - frame.top;
      } else {
        var svgFrame = svg.getBoundingClientRect();
        var group = series[index].group;
        var center = (x(group.start_ms) + x(group.end_ms)) / 2;
        center = Math.max(left, Math.min(left + innerWidth, center));
        anchorX = svgFrame.left - frame.left + (center / width) * svgFrame.width;
        anchorY = svgFrame.top - frame.top + ((top + innerHeight / 2) / height) * svgFrame.height;
      }
      var tooltipX = anchorX + 14;
      var y = anchorY - tooltip.offsetHeight - 12;
      if (tooltipX + tooltip.offsetWidth > host.clientWidth - 8) {
        tooltipX = anchorX - tooltip.offsetWidth - 14;
      }
      if (tooltipX < 8) {
        tooltipX = 8;
      }
      if (y < 8) {
        y = anchorY + 18;
      }
      if (y + tooltip.offsetHeight > host.clientHeight - 8) {
        y = Math.max(8, host.clientHeight - tooltip.offsetHeight - 8);
      }
      tooltip.style.left = tooltipX + "px";
      tooltip.style.top = y + "px";
    }

    function hideTooltip() {
      tooltipIndex = -1;
      tooltip.hidden = true;
      hoverBand.setAttribute("visibility", "hidden");
    }

    function groupAt(ms) {
      var low = 0;
      var high = series.length - 1;
      while (low <= high) {
        var middle = Math.floor((low + high) / 2);
        var group = series[middle].group;
        if (ms < group.start_ms) {
          high = middle - 1;
        } else if (ms >= group.end_ms) {
          low = middle + 1;
        } else {
          return middle;
        }
      }
      return -1;
    }

    function inspectHover(event) {
      var frame = svg.getBoundingClientRect();
      if (!frame.width) {
        return;
      }
      var position = ((event.clientX - frame.left) / frame.width) * width;
      if (position < left || position > left + innerWidth) {
        hideTooltip();
        return;
      }
      var ms = spanStart + ((position - left) / innerWidth) * span;
      var index = groupAt(ms);
      if (index < 0) {
        hideTooltip();
        return;
      }
      keyboardIndex = index;
      showTooltip(index, event);
    }

    var keyboardIndex = series.length - 1;

    svg.addEventListener("pointermove", inspectHover);
    svg.addEventListener("pointerdown", inspectHover);
    svg.addEventListener("pointerleave", hideTooltip);
    svg.addEventListener("pointercancel", hideTooltip);
    svg.addEventListener("blur", hideTooltip);
    svg.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        hideTooltip();
        return;
      }
      var next = keyboardIndex;
      if (event.key === "ArrowLeft") {
        next -= 1;
      } else if (event.key === "ArrowRight") {
        next += 1;
      } else if (event.key === "Home") {
        next = 0;
      } else if (event.key === "End") {
        next = series.length - 1;
      } else {
        return;
      }
      event.preventDefault();
      keyboardIndex = Math.max(0, Math.min(series.length - 1, next));
      showTooltip(keyboardIndex);
    });

    var labelGap = displayWidth >= DAY_MS ? 120 : 150;
    var labelCount = Math.max(2, Math.min(7, Math.floor(innerWidth / labelGap)));
    for (var slot = 0; slot < labelCount; slot += 1) {
      var fraction = slot / Math.max(1, labelCount - 1);
      var labelTime = spanStart + fraction * span;
      var labelX = x(labelTime);
      var anchor = "middle";
      if (slot === 0) {
        labelX = left;
        anchor = "start";
      } else if (slot === labelCount - 1) {
        labelX = left + innerWidth;
        anchor = "end";
        labelTime = spanEnd;
      } else {
        labelTime = Math.round(labelTime / displayWidth) * displayWidth;
        if (labelTime <= spanStart || labelTime >= spanEnd) {
          continue;
        }
        labelX = x(labelTime);
      }
      var tick = document.createElementNS(ns, "line");
      tick.setAttribute("x1", labelX);
      tick.setAttribute("x2", labelX);
      tick.setAttribute("y1", top + innerHeight);
      tick.setAttribute("y2", top + innerHeight + 5);
      tick.setAttribute("stroke", "#d9dfe7");
      svg.appendChild(tick);
      var label = document.createElementNS(ns, "text");
      label.setAttribute("x", labelX);
      label.setAttribute("y", top + innerHeight + 20);
      label.setAttribute("text-anchor", anchor);
      label.textContent = displayTimeLabel(labelTime, displayWidth);
      svg.appendChild(label);
    }
    var axisTitle = document.createElementNS(ns, "text");
    axisTitle.setAttribute("x", width - right);
    axisTitle.setAttribute("y", height - 6);
    axisTitle.setAttribute("text-anchor", "end");
    axisTitle.setAttribute("class", "chart-axis-title");
    axisTitle.textContent = "UTC";
    svg.appendChild(axisTitle);

    host.appendChild(svg);
    var legend = document.createElement("div");
    legend.className = "legend";
    legend.innerHTML = '<span class="legend-requests">requests / min</span><span class="legend-rejected">rejected / min</span>';
    host.appendChild(legend);
    host.appendChild(tooltip);
  }

  function countryTotalsFromGroups(groups) {
    var totals = {};
    groups.forEach(function (group) {
      var countries = group.countries || {};
      Object.keys(countries).forEach(function (code) {
        addCountryCount(totals, code, countries[code]);
      });
    });
    return totals;
  }

  function countryOrder(totals) {
    return Object.keys(totals).sort(function (a, b) {
      return (totals[b].requests - totals[a].requests) || a.localeCompare(b);
    });
  }

  function countryColor(index) {
    return COUNTRY_COLORS[index % COUNTRY_COLORS.length];
  }

  function countryTotalsFromBuckets(buckets) {
    var totals = {};
    var known = false;
    var incomplete = false;
    buckets.forEach(function (bucket) {
      var countries = bucket.additional && bucket.additional.countries;
      if (!countries) {
        if (bucket.counters && bucket.counters.requests && bucket.counters.requests.sum) {
          incomplete = true;
        }
        return;
      }
      Object.keys(countries).forEach(function (code) {
        addCountryCount(totals, code, countries[code]);
        known = true;
      });
      if ((bucket.additional.country_overflow || 0) > 0) {
        incomplete = true;
      }
    });
    return { totals: totals, known: known, incomplete: incomplete };
  }

  function renderCountryChart(groups, displayWidth, rangeStart, rangeEnd) {
    var host = $("country-chart");
    host.innerHTML = "";
    var totals = countryTotalsFromGroups(groups);
    var codes = countryOrder(totals);
    if (!groups.length) {
      host.textContent = "No retained intervals in this range.";
      host.className = "chart muted";
      return;
    }
    if (!codes.length) {
      host.textContent = "No country detail in these retained intervals.";
      host.className = "chart muted";
      return;
    }
    var topCodes = codes.slice(0, 8);
    var colorByCode = {};
    topCodes.forEach(function (code, index) {
      colorByCode[code] = countryColor(index);
    });

    var max = 0;
    var hasRate = false;
    var hasOther = false;
    var series = groups.map(function (group) {
      var stats = group.counters && group.counters.requests;
      var complete = stats ? stats.complete_minutes : 0;
      var countries = group.countries_complete || {};
      var requestSegments = [];
      var rejectedSegments = [];
      var requestTotal = 0;
      var rejectedTotal = 0;
      topCodes.forEach(function (code) {
        var counts = countries[code];
        if (!counts) {
          return;
        }
        if (counts.requests) {
          requestSegments.push({ code: code, value: counts.requests });
          requestTotal += counts.requests;
        }
        if (counts.rejected) {
          rejectedSegments.push({ code: code, value: counts.rejected });
          rejectedTotal += counts.rejected;
        }
      });
      var otherRequests = 0;
      var otherRejected = 0;
      Object.keys(countries).forEach(function (code) {
        if (topCodes.indexOf(code) !== -1 || !countries[code]) {
          return;
        }
        otherRequests += countries[code].requests;
        otherRejected += countries[code].rejected;
      });
      if (otherRequests) {
        requestSegments.push({ code: "OTHER", value: otherRequests });
        hasOther = true;
      }
      if (otherRejected) {
        rejectedSegments.push({ code: "OTHER", value: otherRejected });
        hasOther = true;
      }
      var requestRate = complete && requestTotal ? requestTotal / complete : null;
      var rejectedRate = complete && rejectedTotal ? rejectedTotal / complete : null;
      if (requestRate !== null || rejectedRate !== null) {
        hasRate = true;
      }
      max = Math.max(max, requestRate || 0, rejectedRate || 0);
      return {
        group: group,
        complete: complete,
        requestRate: requestRate,
        rejectedRate: rejectedRate,
        requestTotal: requestTotal,
        rejectedTotal: rejectedTotal,
        requestSegments: requestSegments,
        rejectedSegments: rejectedSegments,
        countryIncomplete: group.country_incomplete || !group.country_known,
      };
    });

    if (!hasRate) {
      host.textContent = "No complete-minute country detail in this range.";
      host.className = "chart muted";
      return;
    }
    host.className = "chart";
    max = Math.max(1, max);

    var width = 960;
    var height = 244;
    var left = 48;
    var right = 12;
    var bottom = 46;
    var top = 12;
    var innerWidth = width - left - right;
    var innerHeight = height - top - bottom;

    var spanStart = rangeStart;
    var spanEnd = rangeEnd;
    if (
      typeof spanStart !== "number" ||
      typeof spanEnd !== "number" ||
      !isFinite(spanStart) ||
      !isFinite(spanEnd) ||
      spanEnd <= spanStart
    ) {
      spanStart = series[0].group.start_ms;
      spanEnd = series[series.length - 1].group.end_ms;
    }
    var span = Math.max(1, spanEnd - spanStart);
    function x(ms) {
      return left + ((ms - spanStart) / span) * innerWidth;
    }

    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("role", "img");
    svg.setAttribute("tabindex", "0");
    svg.setAttribute("focusable", "true");
    svg.setAttribute(
      "aria-label",
      "Requests and rejections per minute split by country. Use the left and right arrow keys to inspect intervals."
    );

    function line(y, label) {
      var axis = document.createElementNS(ns, "line");
      axis.setAttribute("x1", left);
      axis.setAttribute("x2", width - right);
      axis.setAttribute("y1", y);
      axis.setAttribute("y2", y);
      axis.setAttribute("stroke", "#edf0f4");
      svg.appendChild(axis);
      var tick = document.createElementNS(ns, "text");
      tick.setAttribute("x", 4);
      tick.setAttribute("y", y + 4);
      tick.textContent = formatRate(label);
      svg.appendChild(tick);
    }

    line(top, max);
    line(top + innerHeight / 2, max / 2);
    line(top + innerHeight, 0);

    var hoverBand = document.createElementNS(ns, "rect");
    hoverBand.setAttribute("y", top);
    hoverBand.setAttribute("height", innerHeight);
    hoverBand.setAttribute("fill", "#f2f5f9");
    hoverBand.setAttribute("pointer-events", "none");
    hoverBand.setAttribute("visibility", "hidden");
    svg.appendChild(hoverBand);

    function segmentColor(code) {
      return code === "OTHER" ? COUNTRY_OTHER_COLOR : colorByCode[code] || COUNTRY_OTHER_COLOR;
    }

    function drawStack(centerX, barWidth, segments, complete, rejected) {
      if (!complete) {
        return;
      }
      var y = top + innerHeight;
      segments.forEach(function (segment) {
        var segmentHeight = ((segment.value / complete) / max) * innerHeight;
        if (segmentHeight <= 0) {
          return;
        }
        y -= segmentHeight;
        var rect = document.createElementNS(ns, "rect");
        rect.setAttribute("x", centerX - barWidth / 2);
        rect.setAttribute("y", y);
        rect.setAttribute("width", barWidth);
        rect.setAttribute("height", Math.max(0, segmentHeight));
        rect.setAttribute("fill", segmentColor(segment.code));
        if (rejected) {
          rect.setAttribute("opacity", "0.68");
        }
        svg.appendChild(rect);
      });
    }

    series.forEach(function (point) {
      var x0 = Math.max(left, x(point.group.start_ms));
      var x1 = Math.min(left + innerWidth, x(point.group.end_ms));
      if (x1 <= x0 || !point.complete) {
        return;
      }
      var slotWidth = x1 - x0;
      var barWidth = Math.max(1, Math.min(MAX_BAR_WIDTH, slotWidth * 0.26));
      drawStack(x0 + slotWidth * 0.30, barWidth, point.requestSegments, point.complete, false);
      drawStack(x0 + slotWidth * 0.70, barWidth, point.rejectedSegments, point.complete, true);
    });

    var tooltip = document.createElement("div");
    tooltip.className = "chart-tooltip";
    tooltip.hidden = true;
    var tooltipIndex = -1;

    function addTooltipRow(list, label, value) {
      var term = document.createElement("dt");
      term.textContent = label;
      var detail = document.createElement("dd");
      detail.textContent = value;
      list.appendChild(term);
      list.appendChild(detail);
    }

    function showTooltip(index, event) {
      var point = series[index];
      var x0 = Math.max(left, x(point.group.start_ms));
      var x1 = Math.min(left + innerWidth, x(point.group.end_ms));
      hoverBand.setAttribute("x", x0);
      hoverBand.setAttribute("width", Math.max(1, x1 - x0));
      hoverBand.setAttribute("visibility", "visible");
      if (index !== tooltipIndex) {
        tooltipIndex = index;
        tooltip.textContent = "";
        var heading = document.createElement("p");
        heading.className = "chart-tooltip-time";
        heading.textContent = displayLabel(point.group);
        tooltip.appendChild(heading);
        var list = document.createElement("dl");
        list.className = "chart-tooltip-list";
        addTooltipRow(list, "Requests", number(point.requestTotal));
        addTooltipRow(list, "Requests / min", formatRate(point.requestRate));
        addTooltipRow(list, "Rejected", number(point.rejectedTotal));
        addTooltipRow(list, "Rejection rate", percent(point.rejectedTotal, point.requestTotal));
        addTooltipRow(list, "Rejected / min", formatRate(point.rejectedRate));
        var byCode = {};
        point.requestSegments.forEach(function (segment) {
          byCode[segment.code] = byCode[segment.code] || { requests: 0, rejected: 0 };
          byCode[segment.code].requests += segment.value;
        });
        point.rejectedSegments.forEach(function (segment) {
          byCode[segment.code] = byCode[segment.code] || { requests: 0, rejected: 0 };
          byCode[segment.code].rejected += segment.value;
        });
        Object.keys(byCode).slice(0, 6).forEach(function (code) {
          addTooltipRow(
            list,
            code === "OTHER" ? "OTHER" : countryLabel(code),
            number(byCode[code].requests) + " req / " + number(byCode[code].rejected) + " rej"
          );
        });
        tooltip.appendChild(list);
        if (point.countryIncomplete) {
          var note = document.createElement("p");
          note.className = "chart-tooltip-note";
          note.textContent = "Country detail is incomplete for this interval.";
          tooltip.appendChild(note);
        }
      }
      tooltip.hidden = false;
      positionTooltip(index, event);
    }

    function positionTooltip(index, event) {
      var frame = host.getBoundingClientRect();
      var anchorX;
      var anchorY;
      if (event) {
        anchorX = event.clientX - frame.left;
        anchorY = event.clientY - frame.top;
      } else {
        var svgFrame = svg.getBoundingClientRect();
        var group = series[index].group;
        var center = (x(group.start_ms) + x(group.end_ms)) / 2;
        center = Math.max(left, Math.min(left + innerWidth, center));
        anchorX = svgFrame.left - frame.left + (center / width) * svgFrame.width;
        anchorY = svgFrame.top - frame.top + ((top + innerHeight / 2) / height) * svgFrame.height;
      }
      var tooltipX = anchorX + 14;
      var y = anchorY - tooltip.offsetHeight - 12;
      if (tooltipX + tooltip.offsetWidth > host.clientWidth - 8) {
        tooltipX = anchorX - tooltip.offsetWidth - 14;
      }
      if (tooltipX < 8) {
        tooltipX = 8;
      }
      if (y < 8) {
        y = anchorY + 18;
      }
      if (y + tooltip.offsetHeight > host.clientHeight - 8) {
        y = Math.max(8, host.clientHeight - tooltip.offsetHeight - 8);
      }
      tooltip.style.left = tooltipX + "px";
      tooltip.style.top = y + "px";
    }

    function hideTooltip() {
      tooltipIndex = -1;
      tooltip.hidden = true;
      hoverBand.setAttribute("visibility", "hidden");
    }

    function groupAt(ms) {
      var low = 0;
      var high = series.length - 1;
      while (low <= high) {
        var middle = Math.floor((low + high) / 2);
        var group = series[middle].group;
        if (ms < group.start_ms) {
          high = middle - 1;
        } else if (ms >= group.end_ms) {
          low = middle + 1;
        } else {
          return middle;
        }
      }
      return -1;
    }

    function inspectHover(event) {
      var frame = svg.getBoundingClientRect();
      if (!frame.width) {
        return;
      }
      var position = ((event.clientX - frame.left) / frame.width) * width;
      if (position < left || position > left + innerWidth) {
        hideTooltip();
        return;
      }
      var ms = spanStart + ((position - left) / innerWidth) * span;
      var index = groupAt(ms);
      if (index < 0) {
        hideTooltip();
        return;
      }
      keyboardIndex = index;
      showTooltip(index, event);
    }

    var keyboardIndex = series.length - 1;

    svg.addEventListener("pointermove", inspectHover);
    svg.addEventListener("pointerdown", inspectHover);
    svg.addEventListener("pointerleave", hideTooltip);
    svg.addEventListener("pointercancel", hideTooltip);
    svg.addEventListener("blur", hideTooltip);
    svg.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        hideTooltip();
        return;
      }
      var next = keyboardIndex;
      if (event.key === "ArrowLeft") {
        next -= 1;
      } else if (event.key === "ArrowRight") {
        next += 1;
      } else if (event.key === "Home") {
        next = 0;
      } else if (event.key === "End") {
        next = series.length - 1;
      } else {
        return;
      }
      event.preventDefault();
      keyboardIndex = Math.max(0, Math.min(series.length - 1, next));
      showTooltip(keyboardIndex);
    });

    var labelGap = displayWidth >= DAY_MS ? 120 : 150;
    var labelCount = Math.max(2, Math.min(7, Math.floor(innerWidth / labelGap)));
    for (var slot = 0; slot < labelCount; slot += 1) {
      var fraction = slot / Math.max(1, labelCount - 1);
      var labelTime = spanStart + fraction * span;
      var labelX = x(labelTime);
      var anchor = "middle";
      if (slot === 0) {
        labelX = left;
        anchor = "start";
      } else if (slot === labelCount - 1) {
        labelX = left + innerWidth;
        anchor = "end";
        labelTime = spanEnd;
      } else {
        labelTime = Math.round(labelTime / displayWidth) * displayWidth;
        if (labelTime <= spanStart || labelTime >= spanEnd) {
          continue;
        }
        labelX = x(labelTime);
      }
      var tick = document.createElementNS(ns, "line");
      tick.setAttribute("x1", labelX);
      tick.setAttribute("x2", labelX);
      tick.setAttribute("y1", top + innerHeight);
      tick.setAttribute("y2", top + innerHeight + 5);
      tick.setAttribute("stroke", "#d9dfe7");
      svg.appendChild(tick);
      var label = document.createElementNS(ns, "text");
      label.setAttribute("x", labelX);
      label.setAttribute("y", top + innerHeight + 20);
      label.setAttribute("text-anchor", anchor);
      label.textContent = displayTimeLabel(labelTime, displayWidth);
      svg.appendChild(label);
    }
    var axisTitle = document.createElementNS(ns, "text");
    axisTitle.setAttribute("x", width - right);
    axisTitle.setAttribute("y", height - 6);
    axisTitle.setAttribute("text-anchor", "end");
    axisTitle.setAttribute("class", "chart-axis-title");
    axisTitle.textContent = "UTC";
    svg.appendChild(axisTitle);

    host.appendChild(svg);
    var legend = document.createElement("div");
    legend.className = "legend legend-countries";
    topCodes.forEach(function (code, index) {
      var entry = document.createElement("span");
      entry.className = "legend-country";
      entry.style.setProperty("--bar", colorByCode[code] || COUNTRY_OTHER_COLOR);
      entry.textContent = countryLabel(code) || code;
      legend.appendChild(entry);
    });
    if (hasOther) {
      var other = document.createElement("span");
      other.className = "legend-country";
      other.style.setProperty("--bar", COUNTRY_OTHER_COLOR);
      other.textContent = "OTHER";
      legend.appendChild(other);
    }
    var note = document.createElement("span");
    note.className = "legend-note";
    note.textContent = "left requests / right rejected";
    legend.appendChild(note);
    host.appendChild(legend);
    host.appendChild(tooltip);
  }

  function worldMapBounds(max) {
    var bounds = [];
    for (var index = 1; index < 6; index += 1) {
      var raw = Math.ceil(Math.expm1((index / 6) * Math.log1p(max)));
      var value = Math.min(max, Math.max(index, raw));
      if (bounds.length && value <= bounds[bounds.length - 1]) {
        value = Math.min(max, bounds[bounds.length - 1] + 1);
      }
      bounds.push(value);
    }
    return bounds;
  }

  function worldMapColor(info, max) {
    if (!info) {
      return WORLD_MAP_NO_DATA;
    }
    if (info.rejected <= 0) {
      return WORLD_MAP_ZERO;
    }
    if (max <= WORLD_MAP_COLORS.length) {
      return WORLD_MAP_COLORS[Math.min(WORLD_MAP_COLORS.length - 1, info.rejected - 1)];
    }
    var bounds = worldMapBounds(max);
    for (var index = 0; index < bounds.length; index += 1) {
      if (info.rejected <= bounds[index]) {
        return WORLD_MAP_COLORS[index];
      }
    }
    return WORLD_MAP_COLORS[WORLD_MAP_COLORS.length - 1];
  }

  function worldMapTitle(code, info) {
    var label = countryLabel(code) || code;
    if (!info) {
      return label + " - no country data";
    }
    return (
      label +
      " - " +
      number(info.rejected) +
      " blocked, " +
      number(info.requests) +
      " requests"
    );
  }

  function addWorldMapLegendItem(legend, colour, label) {
    var item = document.createElement("span");
    item.className = "country-map-legend-item";
    var swatch = document.createElement("span");
    swatch.className = "country-map-swatch";
    swatch.style.setProperty("--country-map-swatch", colour);
    item.appendChild(swatch);
    item.appendChild(document.createTextNode(label));
    legend.appendChild(item);
  }

  function renderCountryMap(buckets) {
    var host = $("country-map");
    host.innerHTML = "";
    var world = window.KUNATO_WORLD_MAP;
    if (!world || !world.countries || !world.width || !world.height) {
      host.textContent = "World map geometry is unavailable.";
      host.className = "country-map country-map-muted";
      return;
    }
    var data = countryTotalsFromBuckets(buckets);
    var totals = data.totals;
    var max = 0;
    Object.keys(totals).forEach(function (code) {
      if (code !== "ZZ") {
        max = Math.max(max, totals[code].rejected);
      }
    });
    var markerByCode = {};
    (world.markers || []).forEach(function (marker) {
      if (marker && marker.code) {
        markerByCode[marker.code] = marker;
      }
    });
    var unmapped = [];
    Object.keys(totals).forEach(function (code) {
      if (code !== "ZZ" && !world.countries[code] && !markerByCode[code]) {
        unmapped.push(code);
      }
    });

    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 " + world.width + " " + world.height);
    svg.setAttribute("width", String(world.width));
    svg.setAttribute("height", String(world.height));
    svg.setAttribute("role", "img");
    svg.setAttribute(
      "aria-label",
      "World map coloured by the number of WAF-blocked requests per country in the selected history range."
    );
    svg.setAttribute("class", "country-map-svg");

    Object.keys(world.countries)
      .sort()
      .forEach(function (code) {
        var info = totals[code];
        var path = document.createElementNS(SVG_NS, "path");
        path.setAttribute("d", world.countries[code]);
        path.setAttribute("fill", worldMapColor(info, max));
        path.setAttribute("class", "country-path");
        path.setAttribute("data-country", code);
        var title = document.createElementNS(SVG_NS, "title");
        title.textContent = worldMapTitle(code, info);
        path.appendChild(title);
        svg.appendChild(path);
      });

    Object.keys(markerByCode)
      .sort()
      .forEach(function (code) {
        if (!totals[code]) {
          return;
        }
        var marker = markerByCode[code];
        var circle = document.createElementNS(SVG_NS, "circle");
        circle.setAttribute("cx", String(marker.x));
        circle.setAttribute("cy", String(marker.y));
        circle.setAttribute("r", "3.3");
        circle.setAttribute("fill", worldMapColor(totals[code], max));
        circle.setAttribute("class", "country-marker");
        circle.setAttribute("data-country", code);
        var title = document.createElementNS(SVG_NS, "title");
        title.textContent = worldMapTitle(code, totals[code]);
        circle.appendChild(title);
        svg.appendChild(circle);
      });

    host.className = "country-map";
    host.appendChild(svg);

    var legend = document.createElement("div");
    legend.className = "country-map-legend";
    addWorldMapLegendItem(legend, WORLD_MAP_NO_DATA, "No country data");
    addWorldMapLegendItem(legend, WORLD_MAP_ZERO, "0 blocked");
    if (max > 0) {
      if (max <= WORLD_MAP_COLORS.length) {
        for (var count = 1; count <= max; count += 1) {
          addWorldMapLegendItem(
            legend,
            WORLD_MAP_COLORS[Math.min(WORLD_MAP_COLORS.length - 1, count - 1)],
            number(count)
          );
        }
      } else {
        var bounds = worldMapBounds(max);
        var lower = 1;
        bounds.forEach(function (upper, index) {
          if (upper < lower) {
            return;
          }
          addWorldMapLegendItem(
            legend,
            WORLD_MAP_COLORS[index],
            lower === upper ? number(lower) : number(lower) + "–" + number(upper)
          );
          lower = upper + 1;
        });
        if (lower <= max) {
          addWorldMapLegendItem(
            legend,
            WORLD_MAP_COLORS[WORLD_MAP_COLORS.length - 1],
            number(lower) + "–" + number(max)
          );
        }
      }
    }
    host.appendChild(legend);

    var notes = [];
    if (!data.known) {
      notes.push(
        "No country detail in these retained intervals; countries are shown without data."
      );
    }
    if (!buckets.length) {
      notes.push("No retained intervals in this range.");
    }
    if (totals.ZZ) {
      notes.push(
        "UNKNOWN (ZZ): " +
          number(totals.ZZ.rejected) +
          " blocked, " +
          number(totals.ZZ.requests) +
          " requests; not mapped."
      );
    }
    if (unmapped.length) {
      notes.push(
        plural(unmapped.length, "country", "countries") +
          " with data have no map geometry and remain in the top table."
      );
    }
    if (data.incomplete) {
      notes.push("Country detail is incomplete for some intervals in this range.");
    }
    if (data.known && max === 0) {
      notes.push("No blocked requests in this range.");
    }
    if (notes.length) {
      var note = document.createElement("p");
      note.className = "country-map-note";
      note.textContent = notes.join(" ");
      host.appendChild(note);
    }

    var tooltip = document.createElement("div");
    tooltip.className = "chart-tooltip country-map-tooltip";
    tooltip.hidden = true;
    host.appendChild(tooltip);

    function mapCode(target) {
      while (target && target !== svg) {
        if (target.getAttribute) {
          var code = target.getAttribute("data-country");
          if (code) {
            return code;
          }
        }
        target = target.parentNode;
      }
      return null;
    }

    function positionMapTooltip(event) {
      var frame = host.getBoundingClientRect();
      var x = event.clientX - frame.left + 14;
      var y = event.clientY - frame.top - tooltip.offsetHeight - 12;
      if (x + tooltip.offsetWidth > host.clientWidth - 8) {
        x = event.clientX - frame.left - tooltip.offsetWidth - 14;
      }
      if (x < 8) {
        x = 8;
      }
      if (y < 8) {
        y = event.clientY - frame.top + 18;
      }
      if (y + tooltip.offsetHeight > host.clientHeight - 8) {
        y = Math.max(8, host.clientHeight - tooltip.offsetHeight - 8);
      }
      tooltip.style.left = x + "px";
      tooltip.style.top = y + "px";
    }

    function showMapTooltip(code, event) {
      var info = totals[code];
      tooltip.textContent = "";
      var heading = document.createElement("p");
      heading.className = "chart-tooltip-time";
      heading.textContent = countryLabel(code) || code;
      tooltip.appendChild(heading);
      var list = document.createElement("dl");
      list.className = "chart-tooltip-list";
      function row(label, value) {
        var term = document.createElement("dt");
        term.textContent = label;
        var detail = document.createElement("dd");
        detail.textContent = value;
        list.appendChild(term);
        list.appendChild(detail);
      }
      if (info) {
        row("Blocked", number(info.rejected));
        row("Requests", number(info.requests));
        row("Block rate", percent(info.rejected, info.requests));
      } else {
        row("Country detail", "Unavailable");
      }
      tooltip.appendChild(list);
      tooltip.hidden = false;
      positionMapTooltip(event);
    }

    function hideMapTooltip() {
      tooltip.hidden = true;
    }

    svg.addEventListener("pointermove", function (event) {
      var code = mapCode(event.target);
      if (!code) {
        hideMapTooltip();
        return;
      }
      showMapTooltip(code, event);
    });
    svg.addEventListener("pointerleave", hideMapTooltip);
    svg.addEventListener("pointercancel", hideMapTooltip);
  }

  var REASONS = [
    "rule", "response_rule", "rate_limit", "ban", "overload", "client_identity",
    "host", "admin_access", "body", "decode", "form", "upload", "graphql", "saml",
    "php_request", "php_response", "hardening", "jwt", "decoy", "behavior",
    "protocol", "response_inspection", "country_policy",
  ];

  var REJECT_CLASS_LABELS = {
    "sql-injection": "SQL injection",
    "nosql-injection": "NoSQL injection",
    "ldap-injection": "LDAP injection",
    "xpath-injection": "XPath injection",
    "jdbc-injection": "JDBC injection",
    "xss": "XSS",
    "css-injection": "CSS injection",
    "ssti": "SSTI",
    "command-injection": "Command injection",
    "path-traversal": "Path traversal",
    "remote-file-inclusion": "Remote file inclusion",
    "ssrf": "SSRF",
    "xxe": "XXE",
    "deserialization": "Deserialization",
    "prototype-pollution": "Prototype pollution",
    "open-redirect": "Open redirect",
    "parameter-pollution": "Parameter pollution",
    "mass-assignment": "Mass assignment",
    "prompt-injection": "Prompt injection",
    "cache-deception": "Cache deception",
    "config-injection": "Config injection",
    "jwt": "JWT",
    "malicious-upload": "Malicious upload",
    "protocol": "Protocol anomaly",
    "scanner": "Scanner",
    "brute-force": "Brute force",
    "discovery": "Discovery",
    "exposure": "Exposure",
    "info-disclosure": "Info disclosure",
    "bypass": "Bypass",
    "exploit": "Known exploit",
    "cve": "CVE signature",
    "other": "Other rule",
    "rate-limit": "Rate limit",
    "ban": "Active ban",
    "overload": "Overload",
    "client-identity": "Client identity",
    "host": "Host policy",
    "admin-access": "Admin gate",
    "body-limit": "Body limit",
    "decode": "Decode failure",
    "form": "Form guard",
    "graphql": "GraphQL guard",
    "saml": "SAML guard",
    "php-request": "PHP request",
    "php-response": "PHP response",
    "hardening": "Hardening",
    "decoy": "Decoy",
    "behavior": "Behavior",
    "response-inspection": "Response inspection",
    "country-policy": "Country gate",
  };

  function rejectClassLabel(value) {
    var key = String(value === null || value === undefined ? "" : value);
    return REJECT_CLASS_LABELS[key] || humanToken(key.replace(/-/g, " "));
  }

  function rejectionClassTotals(buckets) {
    var totals = {};
    var known = false;
    buckets.forEach(function (bucket) {
      var classes = bucket.rejection_classes || {};
      Object.keys(classes).forEach(function (key) {
        var stats = classes[key];
        if (!stats || !stats.known_minutes) {
          return;
        }
        totals[key] = (totals[key] || 0) + stats.sum;
        known = true;
      });
    });
    var entries = Object.keys(totals).map(function (key) {
      return { key: key, label: rejectClassLabel(key), value: totals[key] };
    });
    entries.sort(function (a, b) {
      return b.value - a.value || a.key.localeCompare(b.key);
    });
    var measured = entries.reduce(function (sum, entry) {
      return sum + entry.value;
    }, 0);
    return { entries: entries, measured: measured, known: known };
  }

  function rejectionClassEntries(summary, rejected) {
    var entries = summary.entries.slice();
    if (rejected > summary.measured) {
      entries.push({
        key: "unrecorded",
        label: "Unrecorded cause",
        value: rejected - summary.measured,
        unrecorded: true,
      });
    }
    return entries;
  }

  function renderReasonClasses(summary, rejected) {
    var body = $("rejection-classes");
    if (!body) {
      return;
    }
    body.innerHTML = "";
    function message(value) {
      var row = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 3;
      cell.className = "muted";
      cell.textContent = value;
      row.appendChild(cell);
      body.appendChild(row);
    }
    if (!summary.known) {
      message(
        rejected
          ? "Attack-type detail is unavailable for these stored intervals."
          : "No measured rejections in this range."
      );
      return;
    }
    var entries = rejectionClassEntries(summary, rejected);
    if (!entries.length) {
      message("No measured rejections in this range.");
      return;
    }
    entries.forEach(function (entry) {
      var row = document.createElement("tr");
      var name = document.createElement("td");
      name.textContent = entry.label;
      var count = document.createElement("td");
      count.className = "num";
      count.textContent = number(entry.value);
      var share = document.createElement("td");
      share.className = "num";
      share.textContent = percent(entry.value, rejected);
      row.appendChild(name);
      row.appendChild(count);
      row.appendChild(share);
      body.appendChild(row);
    });
  }

  function renderRejectionClassShare(summary, rejected) {
    var host = $("rejection-class-share");
    if (!host) {
      return;
    }
    if (!summary.known) {
      renderSharePie(host, [], {
        empty: rejected
          ? "Attack-type detail is unavailable for these stored intervals."
          : "No measured rejections in this range.",
      });
      return;
    }
    renderSharePie(
      host,
      shareSlices(rejectionClassEntries(summary, rejected), {
        colors: REJECTION_SHARE_COLORS,
        limit: REJECTION_SHARE_LIMIT,
        otherLabel: "OTHER",
        otherColor: REJECTION_OTHER_COLOR,
        unrecordedColor: REJECTION_UNRECORDED_COLOR,
      }),
      {
        label: "Attack type and cause share of rejections",
        empty: "No measured rejections in this range.",
        unit: "rejections",
      }
    );
  }

  function rejectionReasonTotals(buckets) {
    var totals = {};
    REASONS.forEach(function (reason) {
      totals[reason] = 0;
    });
    buckets.forEach(function (bucket) {
      var reasons = bucket.reasons || {};
      REASONS.forEach(function (reason) {
        if (reasons[reason]) {
          totals[reason] += reasons[reason].sum;
        }
      });
    });
    return totals;
  }

  function rejectionReasonEntries(totals, rejected) {
    var entries = [];
    var measured = 0;
    REASONS.forEach(function (reason) {
      if (!totals[reason]) {
        return;
      }
      entries.push({ key: reason, label: reason.replace(/_/g, " "), value: totals[reason] });
      measured += totals[reason];
    });
    if (rejected > measured) {
      entries.push({
        key: "unrecorded",
        label: "Unrecorded mechanism",
        value: rejected - measured,
        unrecorded: true,
      });
    }
    return entries;
  }

  function renderReasons(totals, rejected) {
    var body = $("reasons");
    body.innerHTML = "";
    var any = false;
    REASONS.forEach(function (reason) {
      if (!totals[reason]) {
        return;
      }
      any = true;
      var row = document.createElement("tr");
      var name = document.createElement("td");
      name.textContent = reason.replace(/_/g, " ");
      var count = document.createElement("td");
      count.className = "num";
      count.textContent = number(totals[reason]);
      var share = document.createElement("td");
      share.className = "num";
      share.textContent = percent(totals[reason], rejected);
      row.appendChild(name);
      row.appendChild(count);
      row.appendChild(share);
      body.appendChild(row);
    });
    if (!any) {
      var row = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 3;
      cell.className = "muted";
      cell.textContent = "No measured rejections in this range.";
      row.appendChild(cell);
      body.appendChild(row);
    }
  }

  function renderRejectionReasonShare(totals, rejected) {
    var host = $("rejection-reason-share");
    if (!host) {
      return;
    }
    renderSharePie(
      host,
      shareSlices(rejectionReasonEntries(totals, rejected), {
        colors: REJECTION_SHARE_COLORS,
        limit: REJECTION_SHARE_LIMIT,
        otherLabel: "OTHER",
        otherColor: REJECTION_OTHER_COLOR,
        unrecordedColor: REJECTION_UNRECORDED_COLOR,
      }),
      {
        label: "Terminal mechanism share of rejections",
        empty: "No measured rejections in this range.",
        unit: "rejections",
      }
    );
  }

  function renderCorrelations() {
    var page = state.correlations;
    var body = $("correlations");
    body.innerHTML = "";
    var records = page ? page.records || [] : [];
    if (!records.length) {
      var row = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 6;
      cell.className = "muted";
      cell.textContent = page ? "No retained decoy evidence in this range." : "Correlation evidence unavailable.";
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    records.forEach(function (record) {
      var row = document.createElement("tr");
      function add(value, className) {
        var cell = document.createElement("td");
        cell.textContent = value === null || value === undefined || value === "" ? "unrecorded" : String(value);
        if (className) {
          cell.className = className;
        }
        row.appendChild(cell);
      }
      add(record.credential_id);
      add(record.site);
      add(utc(record.first_seen_ms));
      add(utc(record.last_credential_ms));
      add(number(record.credential_evidence_count), "num");
      add(number(record.occurrence_evidence_count), "num");
      body.appendChild(row);
    });
  }

  function countryRanking(buckets) {
    var totals = {};
    var known = false;
    var incomplete = false;
    buckets.forEach(function (bucket) {
      var countries = bucket.additional && bucket.additional.countries;
      if (!countries) {
        if (bucket.counters && bucket.counters.requests && bucket.counters.requests.sum) {
          incomplete = true;
        }
        return;
      }
      Object.keys(countries).forEach(function (code) {
        addCountryCount(totals, code, countries[code]);
        known = true;
      });
      if ((bucket.additional.country_overflow || 0) > 0) {
        incomplete = true;
      }
    });
    return {
      entries: countryOrder(totals).map(function (code) {
        return { code: code, counts: totals[code] };
      }),
      known: known,
      incomplete: incomplete,
    };
  }

  function renderCountryRanking(ranking) {
    var body = $("country-ranking");
    body.innerHTML = "";
    function message(value) {
      var row = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 5;
      cell.className = "muted";
      cell.textContent = value;
      row.appendChild(cell);
      body.appendChild(row);
    }
    if (!ranking.known) {
      message("Country detail is unavailable for these stored intervals.");
      return;
    }
    if (!ranking.entries.length) {
      message("No country statistics in this range.");
      return;
    }
    ranking.entries.slice(0, COUNTRY_RANKING_LIMIT).forEach(function (entry, index) {
      var row = document.createElement("tr");
      var rank = document.createElement("td");
      rank.className = "country-rank";
      rank.textContent = String(index + 1);
      row.appendChild(rank);
      var country = document.createElement("td");
      var swatch = document.createElement("span");
      swatch.className = "country-swatch";
      swatch.style.setProperty("--country-swatch", countryColor(index));
      country.appendChild(swatch);
      country.appendChild(document.createTextNode(countryLabel(entry.code) || entry.code));
      row.appendChild(country);
      var requests = document.createElement("td");
      requests.className = "num";
      requests.textContent = number(entry.counts.requests);
      row.appendChild(requests);
      var rejected = document.createElement("td");
      rejected.className = "num";
      rejected.textContent = number(entry.counts.rejected);
      row.appendChild(rejected);
      var rate = document.createElement("td");
      rate.className = "num";
      rate.textContent = percent(entry.counts.rejected, entry.counts.requests);
      row.appendChild(rate);
      body.appendChild(row);
    });
    if (ranking.incomplete) {
      message("Country detail is incomplete for some intervals in this range.");
    }
  }

  function shareArc(startFraction, endFraction) {
    var radius = 98;
    var start = startFraction * Math.PI * 2 - Math.PI / 2;
    var end = endFraction * Math.PI * 2 - Math.PI / 2;
    var x1 = (100 + radius * Math.cos(start)).toFixed(2);
    var y1 = (100 + radius * Math.sin(start)).toFixed(2);
    var x2 = (100 + radius * Math.cos(end)).toFixed(2);
    var y2 = (100 + radius * Math.sin(end)).toFixed(2);
    var largeArc = endFraction - startFraction > 0.5 ? 1 : 0;
    return (
      "M 100 100 L " + x1 + " " + y1 +
      " A " + radius + " " + radius + " 0 " + largeArc + " 1 " + x2 + " " + y2 +
      " Z"
    );
  }

  function shareSlices(entries, options) {
    var regular = entries
      .filter(function (entry) {
        return entry.value > 0 && !entry.unrecorded;
      })
      .sort(function (a, b) {
        return b.value - a.value || a.label.localeCompare(b.label);
      });
    var pinned = entries.filter(function (entry) {
      return entry.value > 0 && entry.unrecorded;
    });
    var slices = regular.slice(0, options.limit).map(function (entry, index) {
      return {
        label: entry.label,
        value: entry.value,
        color: options.colors[index % options.colors.length],
      };
    });
    var other = regular.slice(options.limit).reduce(function (sum, entry) {
      return sum + entry.value;
    }, 0);
    if (other > 0) {
      slices.push({ label: options.otherLabel, value: other, color: options.otherColor });
    }
    pinned.forEach(function (entry) {
      slices.push({
        label: entry.label,
        value: entry.value,
        color: options.unrecordedColor,
      });
    });
    return slices;
  }

  function shareSliceTitle(slice, total, unit) {
    var title = document.createElementNS(SVG_NS, "title");
    title.textContent =
      slice.label + ": " + percent(slice.value, total) + " (" + number(slice.value) + " " + unit + ")";
    return title;
  }

  function shareTotal(slices) {
    return slices.reduce(function (sum, slice) {
      return sum + slice.value;
    }, 0);
  }

  function renderSharePie(host, slices, options) {
    host.innerHTML = "";
    host.className = "share-pie";
    var total = shareTotal(slices);
    if (!slices.length || !total) {
      host.className = "share-pie share-pie-muted";
      host.textContent = options.empty;
      return;
    }
    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "share-pie-svg");
    svg.setAttribute("viewBox", "0 0 200 200");
    svg.setAttribute("role", "img");
    svg.setAttribute(
      "aria-label",
      options.label + ": " +
        slices
          .map(function (slice) {
            return slice.label + " " + percent(slice.value, total);
          })
          .join(", ")
    );
    var offset = 0;
    slices.forEach(function (slice, index) {
      var fraction = slice.value / total;
      var end = index === slices.length - 1 ? 1 : offset + fraction;
      var shape;
      if (slices.length === 1) {
        shape = document.createElementNS(SVG_NS, "circle");
        shape.setAttribute("cx", "100");
        shape.setAttribute("cy", "100");
        shape.setAttribute("r", "98");
      } else {
        shape = document.createElementNS(SVG_NS, "path");
        shape.setAttribute("d", shareArc(offset, end));
      }
      shape.setAttribute("fill", slice.color);
      shape.setAttribute("class", "share-pie-slice");
      shape.appendChild(shareSliceTitle(slice, total, options.unit));
      svg.appendChild(shape);
      offset = end;
    });
    host.appendChild(svg);
    var legend = document.createElement("div");
    legend.className = "share-pie-legend";
    slices.forEach(function (slice) {
      var entry = document.createElement("span");
      entry.className = "share-pie-entry";
      var swatch = document.createElement("span");
      swatch.className = "share-pie-swatch";
      swatch.style.setProperty("--share-swatch", slice.color);
      entry.appendChild(swatch);
      var label = document.createElement("span");
      label.className = "share-pie-label";
      label.textContent = slice.label;
      label.title = slice.label;
      entry.appendChild(label);
      var value = document.createElement("span");
      value.className = "share-pie-value";
      value.textContent = percent(slice.value, total);
      entry.appendChild(value);
      legend.appendChild(entry);
    });
    host.appendChild(legend);
    if (options.note) {
      var note = document.createElement("p");
      note.className = "share-pie-note";
      note.textContent = options.note;
      host.appendChild(note);
    }
  }

  function countryShareSlices(entries) {
    return shareSlices(
      entries.map(function (entry) {
        return {
          label: countryLabel(entry.code) || entry.code,
          value: entry.counts.requests,
        };
      }),
      {
        colors: COUNTRY_COLORS,
        limit: COUNTRY_RANKING_LIMIT,
        otherLabel: "OTHER",
        otherColor: COUNTRY_OTHER_COLOR,
      }
    );
  }

  function renderCountryShare(ranking) {
    var host = $("country-share");
    if (!ranking.known) {
      renderSharePie(host, [], {
        empty: "Country detail is unavailable for these stored intervals.",
      });
      return;
    }
    renderSharePie(host, countryShareSlices(ranking.entries), {
      label: "Request share by source country",
      empty: "No requests with country detail in this range.",
      unit: "requests",
      note: ranking.incomplete
        ? "Country detail is incomplete for some intervals in this range."
        : null,
    });
  }
  K.rejectClassLabel = rejectClassLabel;
  K.percent = percent;
  K.renderMetrics = renderMetrics;
  K.renderCorrelations = renderCorrelations;
})(window.KUNATO_CONSOLE);
