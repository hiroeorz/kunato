"use strict";

// Shared console state, helpers, and the module namespace. Loaded first; the
// topology, charts, EDR, and app modules read their shared bindings from
// window.KUNATO_CONSOLE.

(function () {
  var state = {
    view: "live",
    session: { enabled: false, authenticated: true },
    latest: null,
    previous: null,
    events: new Map(),
    generation: null,
    rangeMs: 604800000,
    metrics: null,
    correlations: null,
    deception: null,
    deceptionTier: "all",
    connected: false,
    source: null,
    clockOffsetMs: 0,
    edr: null,
    edrRequest: 0,
    sourceDetail: {
      open: false,
      ip: null,
      role: "client",
      eventKey: null,
      peer: null,
      openedAt: null,
      events: [],
      info: null,
      loading: false,
      error: null,
      rdap: null,
      rdapLoading: false,
      rdapError: null,
      request: 0,
      returnFocus: null,
    },
  };

  var view = {
    live: document.getElementById("live-view"),
    metrics: document.getElementById("metrics-view"),
    edr: document.getElementById("edr-view"),
  };

  var SVG_NS = "http://www.w3.org/2000/svg";

  var COUNTRY_DISPLAY_NAMES = null;

  try {
    COUNTRY_DISPLAY_NAMES = new Intl.DisplayNames(["en"], { type: "region" });
  } catch (error) {
    COUNTRY_DISPLAY_NAMES = null;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function number(value) {
    if (value === null || value === undefined) {
      return "Unavailable";
    }
    return new Intl.NumberFormat().format(value);
  }

  function decoyUsage(used, issued) {
    if (used === null || used === undefined) {
      return "Unavailable";
    }
    if (issued === null || issued === undefined) {
      return number(used);
    }
    return number(used) + "/" + number(issued);
  }

  function utc(ms) {
    if (ms === null || ms === undefined) {
      return "unavailable";
    }
    return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function utcMinute(ms) {
    return new Date(ms).toISOString().slice(0, 16).replace("T", " ");
  }

  function humanToken(value) {
    var textValue = String(value === null || value === undefined ? "" : value)
      .replace(/_/g, " ")
      .replace(/([a-z])([A-Z])/g, "$1 $2");
    if (!textValue) {
      return "event";
    }
    return textValue.charAt(0).toUpperCase() + textValue.slice(1);
  }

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

  function eventKey(event) {
    return (state.generation || "generation") + ":" + event.sequence;
  }

  function countryLabel(code) {
    var normalized = String(code || "").toUpperCase();
    if (!/^[A-Z]{2}$/.test(normalized)) {
      return "";
    }
    if (normalized === "ZZ") {
      return "UNKNOWN";
    }
    if (COUNTRY_DISPLAY_NAMES) {
      try {
        var name = COUNTRY_DISPLAY_NAMES.of(normalized);
        if (name && name.toUpperCase() !== normalized) {
          return name.toUpperCase();
        }
      } catch (error) {
        // Fall through to the ISO code for browsers or locales that do not
        // recognize a region code.
      }
    }
    return normalized;
  }

  function text(node, value) {
    if (node) {
      node.textContent = value;
    }
  }

  function plural(count, singular, many) {
    return count + " " + (count === 1 ? singular : many);
  }

  function metricValue(id, value) {
    text($(id), value);
    $(id).classList.toggle("is-unavailable", value === "Unavailable");
  }

  function sourceNode(tag, className, value) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (value !== undefined && value !== null && value !== "") {
      node.textContent = String(value);
    }
    return node;
  }

  window.KUNATO_CONSOLE = {
  state: state,
  view: view,
  SVG_NS: SVG_NS,
  COUNTRY_DISPLAY_NAMES: COUNTRY_DISPLAY_NAMES,
  $: $,
  number: number,
  decoyUsage: decoyUsage,
  utc: utc,
  utcMinute: utcMinute,
  humanToken: humanToken,
  eventKey: eventKey,
  rejectClassLabel: rejectClassLabel,
  countryLabel: countryLabel,
  text: text,
  plural: plural,
  metricValue: metricValue,
  sourceNode: sourceNode,
  };
})();
