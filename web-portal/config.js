// Shred Print web portal: ALL settings live in this one file.
// Every value here is public (URLs and a public app client ID): safe to commit.
// Never put passwords, tokens or keys in this file.

window.SHRED_PRINT_CONFIG = Object.freeze({
  // Shared live backend (docs/TECHNICAL_REFERENCE.md, "Live deployment")
  API_URL: "https://qgr8maghtj.execute-api.ap-south-1.amazonaws.com",
  USER_POOL_ID: "ap-south-1_VYLpCYh4F",
  CLIENT_ID: "6n7nmdq66a8s62qfol0pmaf7q5",
  REGION: "ap-south-1",

  // true  = the audit page uses built-in fake receipts and never calls the API.
  // false = real sign-in and real receipts from API_URL.
  USE_FAKE_DATA: true,

  // Kiosk app download link. Adhithya provides it later; empty = "coming soon" button.
  KIOSK_DOWNLOAD_URL: "https://github.com/Placeholder-Devs/shred_print/releases/download/kiosk-v1.0.0-p0/shredprint-kiosk.exe",

  // Shop map (Amazon Location). The hosted site gets the key at deploy time; locally it
  // stays empty and the register page shows the coordinate boxes without a map.
  MAP_STYLE_URL: "https://maps.geo.ap-south-1.amazonaws.com/v2/styles/Standard/descriptor",
  MAP_API_KEY: "",
});
