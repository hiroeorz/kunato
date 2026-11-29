//! Embedded console web assets.
//!
//! The console ships the UI in the binary: no Node.js, build step, external
//! font, or network request is required at runtime.

pub const INDEX: &str = include_str!("../../../ui/console-web/index.html");
pub const LOGIN: &str = include_str!("../../../ui/console-web/login.html");
pub const CORE_JS: &str = include_str!("../../../ui/console-web/core.js");
pub const TOPOLOGY_JS: &str = include_str!("../../../ui/console-web/topology.js");
pub const CHARTS_JS: &str = include_str!("../../../ui/console-web/charts.js");
pub const EDR_JS: &str = include_str!("../../../ui/console-web/edr.js");
pub const APP_JS: &str = include_str!("../../../ui/console-web/app.js");
pub const WORLD_MAP_JS: &str = include_str!("../../../ui/console-web/world-map.js");
pub const LOGIN_JS: &str = include_str!("../../../ui/console-web/login.js");
pub const STYLES: &str = include_str!("../../../ui/console-web/styles.css");
pub const FAVICON: &str = include_str!("../../../ui/console-web/favicon.svg");
