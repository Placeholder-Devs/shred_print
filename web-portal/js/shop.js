// "My shop" section: save the shop's name, address and location (POST /v1/kiosks/me).
// The kiosk app signs in with the same account, so its kiosk ID is this account and
// pickups there are checked against this location.
//
// Sign-in is shared by the whole portal (js/session.js, top bar); this file only reacts to it.
// Every value from the server is shown with textContent (never innerHTML).
// The map is optional: if it cannot load, the coordinate boxes still work.
const cfg = window.SHRED_PRINT_CONFIG;
const session = window.ShredSession;
const form = window.ShredShopForm;
const FAKE = session.FAKE;
const INDIA = { lat: 20.5937, lng: 78.9629 };

const $ = (id) => document.getElementById(id);

let fakeShop = null;
let savedShop = null;
let loadedFor = null; // which user's shop is on screen
let mapState = null; // { map, marker } once the map has loaded
let mapLoading = null;

// ------------------------------------------------------------------ small helpers

function show(id, on) {
  $(id).hidden = !on;
}

function setNotice(id, kind, text) {
  const box = $(id);
  box.hidden = !text;
  box.className = "notice" + (kind ? " notice--" + kind : "");
  box.textContent = text || "";
}

function busy(button, on, label) {
  button.disabled = on;
  if (label) button.textContent = label;
}

function fmt(n) {
  return Number(n).toFixed(6);
}

function when(seconds) {
  if (typeof seconds !== "number") return "";
  return new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// ------------------------------------------------------------------ API

async function api(method, path, body) {
  if (FAKE) {
    await new Promise((r) => setTimeout(r, 200));
    if (method === "GET") {
      return { status: 200, body: fakeShop || { registered: false, kiosk_id: "fake-kiosk-sub", radius_m: form.RADIUS_M } };
    }
    const now = Math.floor(Date.now() / 1000);
    fakeShop = {
      registered: true,
      kiosk_id: "fake-kiosk-sub",
      ...body,
      radius_m: form.RADIUS_M,
      location_source: "SELF_REPORTED",
      registered_at: fakeShop ? fakeShop.registered_at : now,
      updated_at: now,
    };
    return { status: 200, body: fakeShop };
  }

  const header = session.authHeader();
  if (!header) {
    session.signOut(); // the portal shows the sign-in prompt
    throw new Error("signed out");
  }
  let resp;
  try {
    resp = await fetch(cfg.API_URL + path, {
      method: method,
      headers: body ? { Authorization: header, "Content-Type": "application/json" } : { Authorization: header },
      body: body ? JSON.stringify(body) : undefined,
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
  } catch (_e) {
    return { status: 0, body: null };
  }
  let data = null;
  try {
    data = await resp.json();
  } catch (_e) {
    /* non-JSON */
  }
  if (resp.status === 401) {
    session.signOut(); // token expired or revoked: the portal shows the sign-in prompt
  }
  return { status: resp.status, body: data };
}

// ------------------------------------------------------------------ screens

function hideShop() {
  show("saved-section", false);
  show("form-section", false);
  setNotice("shop-status", null, "");
}

async function loadShop() {
  hideShop();
  loadedFor = session.currentUser();
  setNotice("shop-status", "info", "Loading your shop…");
  let res;
  try {
    res = await api("GET", "/v1/kiosks/me");
  } catch (_e) {
    return; // signed out meanwhile
  }
  setNotice("shop-status", null, "");
  if (res.status === 200 && res.body && res.body.registered === true) {
    savedShop = res.body;
    showSaved();
  } else if (res.status === 200 && res.body) {
    savedShop = null;
    showForm(null);
  } else if (res.status !== 401) {
    loadedFor = null; // try again next time the section is opened
    setNotice("shop-status", "error", "Could not load your shop (" + (res.status || "no connection") + "). Open My shop again to retry.");
  }
}

function factRow(list, label, value) {
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = value;
  list.appendChild(dt);
  list.appendChild(dd);
}

function showSaved() {
  show("form-section", false);
  show("saved-section", true);
  const list = $("saved-facts");
  list.textContent = "";
  factRow(list, "Shop name", savedShop.shop_name);
  factRow(list, "Address", savedShop.address);
  factRow(list, "Location", fmt(savedShop.lat) + ", " + fmt(savedShop.lng) + " (" + savedShop.radius_m + " m around it)");
  factRow(list, "Kiosk ID", savedShop.kiosk_id);
  factRow(list, "Registered", when(savedShop.registered_at));
  factRow(list, "Last updated", when(savedShop.updated_at));
}

function showForm(shop) {
  setNotice("shop-status", null, "");
  show("saved-section", false);
  show("form-section", true);
  show("cancel-btn", Boolean(shop));
  $("form-title").textContent = shop ? "Edit your shop" : "Your shop";
  $("shop-name").value = shop ? shop.shop_name : "";
  $("address").value = shop ? shop.address : "";
  $("lat").value = shop ? fmt(shop.lat) : "";
  $("lng").value = shop ? fmt(shop.lng) : "";
  clearFieldErrors();
  setNotice("save-error", "error", "");
  $("shop-name").focus();
  loadMap().then(() => {
    if (!mapState) return;
    mapState.map.resize();
    if (shop) placePin(shop.lat, shop.lng, true);
  });
}

// ------------------------------------------------------------------ form errors

function clearFieldErrors() {
  ["shop_name", "address", "lat", "lng"].forEach((f) => {
    const p = $("err-" + f);
    p.hidden = true;
    p.textContent = "";
  });
}

function showFieldErrors(errors) {
  clearFieldErrors();
  Object.keys(errors).forEach((f) => {
    const p = $("err-" + f);
    if (!p) return;
    p.textContent = errors[f];
    p.hidden = false;
  });
}

const SERVER_ERRORS = {
  invalid_shop_name: ["shop_name", "Shop name must be 1-80 characters."],
  invalid_address: ["address", "Address must be 1-200 characters."],
  invalid_location: ["lat", "Check the latitude and longitude."],
};

// ------------------------------------------------------------------ map

function circleData(lat, lng) {
  return {
    type: "Feature",
    properties: {},
    geometry: { type: "Polygon", coordinates: [form.circleRing(lat, lng, form.RADIUS_M)] },
  };
}

function boxesToPoint() {
  const lat = form.parseCoord($("lat").value, 90);
  const lng = form.parseCoord($("lng").value, 180);
  return lat === null || lng === null ? null : { lat: lat, lng: lng };
}

function placePin(lat, lng, fly) {
  if (!mapState) return;
  mapState.marker.setLngLat([lng, lat]);
  const src = mapState.map.getSource("radius");
  if (src) src.setData(circleData(lat, lng));
  if (fly) mapState.map.jumpTo({ center: [lng, lat], zoom: 16 });
}

function setBoxes(lat, lng) {
  $("lat").value = fmt(lat);
  $("lng").value = fmt(lng);
}

function mapUnavailable(text) {
  $("map").hidden = true;
  setNotice("map-note", "warn", text + " You can still type the coordinates below.");
}

function loadMap() {
  if (mapLoading) return mapLoading;
  mapLoading = (async () => {
    if (!cfg.MAP_API_KEY || !cfg.MAP_STYLE_URL) {
      mapUnavailable("The map is not set up on this copy of the site.");
      return;
    }
    let ml;
    try {
      ml = await import("../vendor/maplibre-gl/maplibre-gl.js");
      ml.setWorkerUrl(new URL("../vendor/maplibre-gl/maplibre-gl-worker.js", import.meta.url).href);
    } catch (_e) {
      mapUnavailable("The map could not be loaded.");
      return;
    }
    try {
      const start = boxesToPoint() || INDIA;
      const map = new ml.Map({
        container: "map",
        style: cfg.MAP_STYLE_URL + "?key=" + encodeURIComponent(cfg.MAP_API_KEY),
        center: [start.lng, start.lat],
        zoom: boxesToPoint() ? 16 : 4,
        attributionControl: { compact: true },
      });
      map.addControl(new ml.NavigationControl({ showCompass: false }), "top-right");
      const marker = new ml.Marker({ draggable: true, color: "#0e5a4b" }).setLngLat([start.lng, start.lat]).addTo(map);
      mapState = { map: map, marker: marker };

      map.on("load", () => {
        map.addSource("radius", { type: "geojson", data: circleData(start.lat, start.lng) });
        map.addLayer({ id: "radius-fill", type: "fill", source: "radius", paint: { "fill-color": "#0e5a4b", "fill-opacity": 0.12 } });
        map.addLayer({ id: "radius-line", type: "line", source: "radius", paint: { "line-color": "#0e5a4b", "line-width": 2 } });
      });
      map.on("error", (ev) => {
        // A tile that fails is not fatal, but a 403 on every tile means the key is refused.
        const status = ev && ev.error && ev.error.status;
        if (status === 401 || status === 403) mapUnavailable("The map was refused by Amazon Location.");
      });
      marker.on("dragend", () => {
        const p = marker.getLngLat();
        setBoxes(p.lat, p.lng);
        placePin(p.lat, p.lng, false);
      });
      map.on("click", (ev) => {
        setBoxes(ev.lngLat.lat, ev.lngLat.lng);
        placePin(ev.lngLat.lat, ev.lngLat.lng, false);
      });
    } catch (_e) {
      mapState = null;
      mapUnavailable("The map could not be shown in this browser.");
    }
  })();
  return mapLoading;
}

// ------------------------------------------------------------------ events

function onCoordInput(ev) {
  // Pasting "12.9756, 77.6050" into either box fills both.
  const pair = form.parsePair(ev.target.value);
  if (pair) setBoxes(pair.lat, pair.lng);
  const p = boxesToPoint();
  if (p) placePin(p.lat, p.lng, Boolean(pair));
}

function locate() {
  const status = $("locate-status");
  if (!("geolocation" in navigator)) {
    status.textContent = "This browser cannot share its location. Type the coordinates instead.";
    return;
  }
  status.textContent = "Finding your location…";
  navigator.geolocation.getCurrentPosition(
    (pos) => {
      const { latitude, longitude, accuracy } = pos.coords;
      setBoxes(latitude, longitude);
      placePin(latitude, longitude, true);
      const acc = Math.round(accuracy);
      status.textContent =
        "Found, accurate to about " + acc + " m." + (acc > form.RADIUS_M ? " That is rough: drag the pin onto your shop." : "");
    },
    (err) => {
      status.textContent =
        err && err.code === 1
          ? "Location permission was denied. Drag the pin or type the coordinates."
          : "Could not get your location. Drag the pin or type the coordinates.";
    },
    { enableHighAccuracy: true, timeout: 15000, maximumAge: 0 }
  );
}

async function onSave(ev) {
  ev.preventDefault();
  const check = form.validateShop({
    shop_name: $("shop-name").value,
    address: $("address").value,
    lat: $("lat").value,
    lng: $("lng").value,
  });
  showFieldErrors(check.errors);
  setNotice("save-error", "error", "");
  if (!check.ok) return;
  const btn = $("save-btn");
  busy(btn, true, "Saving…");
  try {
    const res = await api("POST", "/v1/kiosks/me", check.body);
    if (res.status === 200 && res.body && res.body.registered === true) {
      savedShop = res.body;
      showSaved();
      setNotice("shop-status", "info", "Saved. Your kiosk can now be matched to this shop.");
      return;
    }
    const code = res.body && res.body.error;
    if (res.status === 400 && SERVER_ERRORS[code]) {
      const [field, text] = SERVER_ERRORS[code];
      showFieldErrors({ [field]: text });
    } else if (res.status === 503) {
      setNotice("save-error", "error", "The location service is busy. Wait a moment and save again.");
    } else if (res.status !== 401) {
      setNotice("save-error", "error", "Could not save (" + (res.status || "no connection") + "). Try again.");
    }
  } catch (_e) {
    /* signed out: the sign-in screen is already shown */
  } finally {
    busy(btn, false, "Save shop");
  }
}

function onSessionChange(signedIn) {
  if (!signedIn) {
    savedShop = null;
    loadedFor = null;
    if (FAKE) fakeShop = null;
    hideShop();
  }
}

// Called by the portal each time "My shop" is opened while signed in.
function onShow() {
  if (!session.isSignedIn()) return;
  if (loadedFor !== session.currentUser()) {
    loadShop();
  } else if (mapState && !$("form-section").hidden) {
    mapState.map.resize(); // it was hidden while another section was open
  }
}

function init() {
  $("shop-form").addEventListener("submit", onSave);
  $("edit-btn").addEventListener("click", () => showForm(savedShop));
  $("cancel-btn").addEventListener("click", () => (savedShop ? showSaved() : null));
  $("locate-btn").addEventListener("click", locate);
  $("lat").addEventListener("input", onCoordInput);
  $("lng").addEventListener("input", onCoordInput);
  session.onChange(onSessionChange);
}

init();
window.ShredShop = Object.freeze({ onShow: onShow });
