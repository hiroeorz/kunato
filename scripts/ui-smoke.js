// Load-order and alias smoke test for the split console UI.
// Runs each generated file in a sandbox with permissive DOM stubs and checks
// that loading succeeds, the namespace is complete, and no file references a
// global that does not exist.
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const UI = path.join(__dirname, "..", "ui", "console-web");
const ORDER = ["core.js", "topology.js", "charts.js", "edr.js", "app.js"];

const missing = [];

function anyStub(name) {
  const target = function stub() {
    return anyStub(name + "()");
  };
  return new Proxy(target, {
    get(_t, prop) {
      if (prop === Symbol.toPrimitive) {
        return () => "";
      }
      if (prop === "length") return 0;
      if (prop === "forEach") return () => {};
      if (prop === "then") return undefined;
      if (typeof prop === "symbol") return undefined;
      return anyStub(name + "." + String(prop));
    },
    set() {
      return true;
    },
    apply() {
      return anyStub(name + "()");
    },
    construct() {
      return anyStub(name + "new");
    },
    has() {
      return true;
    },
  });
}

const base = {
  console: { log() {}, warn() {}, error() {} },
  Math,
  Date,
  Number,
  String,
  Object,
  JSON,
  Array,
  Map,
  Set,
  Intl,
  Boolean,
  RegExp,
  Promise,
  Symbol,
  NaN,
  Infinity,
  undefined,
  isFinite,
  isNaN,
  parseInt,
  parseFloat,
  encodeURIComponent,
  Error,
  URL,
  navigator: anyStub("navigator"),
  EventSource: function EventSource() {
    return { addEventListener() {}, close() {} };
  },
  fetch: function fetch() {
    return { then() { return this; }, catch() { return this; }, finally() { return this; } };
  },
  setTimeout: function setTimeout() { return 0; },
  clearTimeout: function clearTimeout() {},
  setInterval: function setInterval() { return 0; },
  clearInterval: function clearInterval() {},
  requestAnimationFrame: function requestAnimationFrame() { return 0; },
  addEventListener: function addEventListener() {},
  removeEventListener: function removeEventListener() {},
  matchMedia: function matchMedia() {
    return { matches: false, addEventListener() {}, removeEventListener() {} };
  },
  location: { replace() {}, href: "" },
  hidden: false,
  innerWidth: 1280,
  innerHeight: 800,
  scrollX: 0,
  scrollY: 0,
};
base.window = base;
base.globalThis = base;
base.document = anyStub("document");

const sandbox = new Proxy(base, {
  get(target, prop) {
    if (typeof prop === "symbol") {
      return target[prop];
    }
    if (!(prop in target)) {
      missing.push(String(prop));
      return anyStub("missing:" + String(prop));
    }
    return target[prop];
  },
});
vm.createContext(sandbox);

let loadingFile = null;
const undefinedReads = [];

let failures = 0;
for (const file of ORDER) {
  const source = fs.readFileSync(path.join(UI, file), "utf8");
  loadingFile = file;
  try {
    vm.runInContext(source, sandbox, { filename: file });
    console.log("loaded", file);
  } catch (error) {
    failures += 1;
    console.error("LOAD FAILURE", file, error && error.message ? error.message : String(error));
  } finally {
    loadingFile = null;
  }
  if (file === "core.js" && failures === 0) {
    const namespace = vm.runInContext("window.KUNATO_CONSOLE", sandbox);
    base.KUNATO_CONSOLE = new Proxy(namespace, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver);
        if (value === undefined && typeof prop === "string") {
          undefinedReads.push(loadingFile + " reads undefined namespace entry " + prop);
        }
        return value;
      },
    });
  }
}

if (undefinedReads.length) {
  failures += 1;
  console.error("UNDEFINED NAMESPACE READS:", Array.from(new Set(undefinedReads)).slice(0, 20));
}

const K = vm.runInContext("window.KUNATO_CONSOLE", sandbox);
if (!K || typeof K !== "object") {
  failures += 1;
  console.error("namespace missing");
} else {
  const expected = [
    "state",
    "view",
    "topo",
    "text",
    "number",
    "rejectClassLabel",
    "utc",
    "buildTopology",
    "renderMetrics",
    "renderCorrelations",
    "loadEdr",
    "resetTopology",
    "selectEvent",
    "processFreshEvents",
    "setTopologyMode",
    "updateTopology",
    "updateTopologyMeta",
    "updateTopologyScrollHint",
    "syncSelectedRows",
  ];
  for (const name of expected) {
    const value = K[name];
    if (value === undefined) {
      failures += 1;
      console.error("namespace entry undefined:", name);
    } else if (
      ["buildTopology", "renderMetrics", "renderCorrelations", "renderEdr", "loadEdr", "resetTopology", "selectEvent", "processFreshEvents", "setTopologyMode", "updateTopology", "updateTopologyMeta", "updateTopologyScrollHint", "syncSelectedRows", "rejectClassLabel"].includes(name) &&
      typeof value !== "function"
    ) {
      failures += 1;
      console.error("namespace entry not a function:", name, typeof value);
    }
  }
  console.log("namespace entries verified:", expected.length);
}

if (missing.length) {
  failures += 1;
  console.error("MISSING GLOBALS:", Array.from(new Set(missing)).slice(0, 20));
}

if (failures) {
  console.error("smoke test failed:", failures, "failures");
  process.exit(1);
}
console.log("smoke test passed");
