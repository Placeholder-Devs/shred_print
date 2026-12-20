// Animations for the explainer parts of the portal (How it works, Under the hood).
//
// Everything here is decoration on top of content that is already readable without JS:
// sections fade in as they scroll into view, numbers count up, the architecture diagram
// can be stepped through, and a row of bytes is wiped to 00.
//
// "Reduce motion" (OS setting) is respected: nothing moves, all content just shows.
// No network calls, no storage, no inline style attributes (the page CSP forbids them;
// setting CSS custom properties through the CSSOM is allowed).
(function () {
  "use strict";

  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const canObserve = "IntersectionObserver" in window;
  const motion = !reduce && canObserve;
  if (motion) document.documentElement.classList.add("motion");

  // Run fn(el) once when el first scrolls into view (or straight away without motion).
  function onceVisible(els, fn, threshold) {
    if (!motion) {
      els.forEach(fn);
      return;
    }
    const io = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (e) {
          if (!e.isIntersecting) return;
          io.unobserve(e.target);
          fn(e.target);
        });
      },
      { threshold: threshold || 0.15, rootMargin: "0px 0px -8% 0px" }
    );
    els.forEach(function (el) {
      io.observe(el);
    });
  }

  // ------------------------------------------------------------------ fade-in on scroll

  function initReveal() {
    const els = Array.prototype.slice.call(document.querySelectorAll(".reveal"));
    // Stagger siblings a little so a grid of cards arrives one after another.
    els.forEach(function (el) {
      const sibs = el.parentElement ? el.parentElement.querySelectorAll(":scope > .reveal") : [el];
      const i = Array.prototype.indexOf.call(sibs, el);
      el.style.setProperty("--i", String(Math.min(Math.max(i, 0), 6)));
    });
    onceVisible(els, function (el) {
      el.classList.add("is-in");
    });
  }

  // ------------------------------------------------------------------ count-up numbers

  function initCounters() {
    const els = Array.prototype.slice.call(document.querySelectorAll("[data-count]"));
    onceVisible(
      els,
      function (el) {
        const target = parseInt(el.getAttribute("data-count"), 10) || 0;
        if (!motion || target <= 1) {
          el.textContent = String(target);
          return;
        }
        const start = performance.now();
        const ms = 1100;
        function tick(now) {
          const t = Math.min(1, (now - start) / ms);
          const eased = 1 - Math.pow(1 - t, 3);
          el.textContent = String(Math.round(target * eased));
          if (t < 1) requestAnimationFrame(tick);
        }
        el.textContent = "0";
        requestAnimationFrame(tick);
      },
      0.6
    );
  }

  // ------------------------------------------------------------------ architecture stepper

  function initArch() {
    const root = document.getElementById("arch");
    if (!root) return;
    const steps = Array.prototype.slice.call(root.querySelectorAll(".arch__steps > li"));
    const list = root.querySelector(".arch__steps");
    const controls = root.querySelector(".arch__controls");
    const playBtn = root.querySelector('[data-arch="play"]');
    const dotsBox = root.querySelector(".arch__dots");
    if (!steps.length || !controls || !playBtn) return;

    const nodes = root.querySelectorAll("[data-node]");
    const arrows = root.querySelectorAll("[data-arrow]");
    let current = 0;
    let timer = null;
    const STEP_MS = 5200;

    root.classList.add("arch--js");
    controls.hidden = false;

    const dots = steps.map(function (li, i) {
      // Hidden steps don't advance a CSS counter, so the visible one gets its number here.
      li.setAttribute("data-step", "Step " + (i + 1) + " of " + steps.length);
      const b = document.createElement("button");
      b.type = "button";
      b.className = "arch__dot";
      b.setAttribute("aria-label", "Step " + (i + 1) + ": " + li.querySelector("h3").textContent);
      b.addEventListener("click", function () {
        stop();
        show(i);
      });
      dotsBox.appendChild(b);
      return b;
    });

    function show(i) {
      current = (i + steps.length) % steps.length;
      const li = steps[current];
      const onNodes = (li.getAttribute("data-nodes") || "").split(/\s+/);
      const onArrows = (li.getAttribute("data-arrows") || "").split(/\s+/);
      steps.forEach(function (s, k) {
        s.classList.toggle("is-active", k === current);
      });
      dots.forEach(function (d, k) {
        if (k === current) d.setAttribute("aria-current", "step");
        else d.removeAttribute("aria-current");
      });
      nodes.forEach(function (n) {
        n.classList.toggle("is-on", onNodes.indexOf(n.getAttribute("data-node")) >= 0);
      });
      arrows.forEach(function (a) {
        const on = onArrows.indexOf(a.getAttribute("data-arrow")) >= 0;
        a.classList.toggle("is-on", on);
        a.setAttribute("marker-end", on ? "url(#arch-head-on)" : "url(#arch-head)");
      });
    }

    function play() {
      if (timer) return;
      // Autoplay would make a screen reader read every step aloud; only announce manual steps.
      list.setAttribute("aria-live", "off");
      playBtn.textContent = "Pause";
      timer = setInterval(function () {
        show(current + 1);
      }, STEP_MS);
    }

    function stop() {
      if (timer) clearInterval(timer);
      timer = null;
      list.setAttribute("aria-live", "polite");
      playBtn.textContent = "Play";
    }

    root.querySelector('[data-arch="prev"]').addEventListener("click", function () {
      stop();
      show(current - 1);
    });
    root.querySelector('[data-arch="next"]').addEventListener("click", function () {
      stop();
      show(current + 1);
    });
    playBtn.addEventListener("click", function () {
      if (timer) stop();
      else play();
    });

    show(0);

    // Start playing the first time the diagram is on screen; pause whenever it leaves
    // (another section opened, or scrolled away).
    if (motion) {
      let autoplayed = false;
      new IntersectionObserver(
        function (entries) {
          entries.forEach(function (e) {
            if (e.isIntersecting && !autoplayed) {
              autoplayed = true;
              play();
            } else if (!e.isIntersecting) {
              stop();
            }
          });
        },
        { threshold: 0.35 }
      ).observe(root.querySelector(".arch__stage"));
    }
  }

  // ------------------------------------------------------------------ byte wipe demo

  // Random-looking bytes that get overwritten with 00, left to right, like the kiosk's
  // wipe panel. Display only: these bytes are made up here and mean nothing.
  function initHexWipe() {
    document.querySelectorAll(".hexwipe").forEach(function (box) {
      const N = 32;
      const cells = [];
      for (let i = 0; i < N; i++) {
        const s = document.createElement("span");
        s.className = "hexwipe__b";
        box.appendChild(s);
        cells.push(s);
      }
      function fill() {
        const bytes = new Uint8Array(N);
        crypto.getRandomValues(bytes);
        cells.forEach(function (c, i) {
          c.classList.remove("is-zero");
          c.textContent = bytes[i].toString(16).padStart(2, "0").toUpperCase();
        });
      }
      function wipe() {
        cells.forEach(function (c, i) {
          setTimeout(function () {
            c.textContent = "00";
            c.classList.add("is-zero");
          }, i * 45);
        });
      }
      fill();
      if (!motion) {
        wipe();
        return;
      }
      let loop = null;
      function cycle() {
        fill();
        setTimeout(wipe, 1200);
      }
      new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting && !loop) {
            cycle();
            loop = setInterval(cycle, 4200);
          } else if (!e.isIntersecting && loop) {
            clearInterval(loop);
            loop = null;
          }
        });
      }).observe(box);
    });
  }

  function init() {
    initReveal();
    initCounters();
    initArch();
    initHexWipe();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
