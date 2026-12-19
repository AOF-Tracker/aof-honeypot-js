// The only application changes are an inert template on static pages and
// same-origin requests. No page URL, element, key or pointer data is sent.
(() => {
  "use strict";
  const script = document.currentScript;
  if (!script || new URL(script.src).origin !== location.origin) return;
  const root = location.origin + "/_signals/";
  const valid = value => typeof value === "string" && /^[a-f0-9]{32}(?:[a-f0-9]{32})?$/.test(value);
  const view = script.dataset.view;
  if (view !== undefined && !valid(view)) return;

  // Avoid duplicate installs from a repeated tag, without a global variable.
  if (Array.from(document.scripts).some(s => s !== script &&
      s.src === script.src && (s.compareDocumentPosition(script) & Node.DOCUMENT_POSITION_FOLLOWING))) return;

  const post = path => fetch(root + path, {
    method: "POST",
    headers: {"X-Page-Event": "1"},
    mode: "same-origin", credentials: "omit", redirect: "error",
    referrerPolicy: "no-referrer", cache: "no-store", keepalive: true
  });

  // Optional, passive observation of a burst of first-party API misses.
  // Never wrap the host's fetch/XHR. Only a threshold crossing leaves the page.
  function watchMisses(key) {
    if (!script.hasAttribute("data-errors") || !valid(key) ||
        !window.PerformanceObserver || !window.PerformanceResourceTiming ||
        !("responseStatus" in PerformanceResourceTiming.prototype)) return;
    const paths = new Set();
    const start = performance.now();
    const stop = () => {
      observer.disconnect();
      paths.clear();
      clearTimeout(timer);
    };
    const observer = new PerformanceObserver(list => {
      for (const entry of list.getEntries()) {
        if (entry.responseStatus !== 404 ||
            (entry.initiatorType !== "fetch" && entry.initiatorType !== "xmlhttprequest") ||
            entry.responseEnd < start || entry.responseEnd >= start + 60000) continue;
        const resource = new URL(entry.name);
        if (resource.origin !== location.origin || resource.pathname.startsWith("/_signals/")) continue;
        paths.add(resource.pathname);
        if (paths.size >= 6) {
          stop();
          post("misses/" + key).catch(() => {});
          return;
        }
      }
    });
    const timer = setTimeout(stop, 60000);
    observer.observe({type:"resource"});
  }

  async function begin() {
    if (document.visibilityState !== "visible") return;
    document.removeEventListener("visibilitychange", begin);
    try {
      const response = await post(view ? "view/" + view : "open");
      if (!response.ok) return;
      const {link, activity, misses} = await response.json();
      if (!valid(activity)) return;
      if (!view && valid(link)) {
        const fragment = document.createElement("template");
        const anchor = document.createElement("a");
        anchor.href = root + "links/" + link;
        anchor.referrerPolicy = "no-referrer";
        anchor.textContent = "Index";
        fragment.content.append(anchor);
        document.body.append(fragment);
      }
      // A single bit of context. No target, value, timing trace or coordinates.
      const first = event => {
        if (!event.isTrusted) return;
        removeEventListener("pointerdown", first, true);
        removeEventListener("keydown", first, true);
        post("activity/" + activity).catch(() => {});
      };
      addEventListener("pointerdown", first, {capture:true, passive:true});
      addEventListener("keydown", first, {capture:true, passive:true});
      watchMisses(misses);
    } catch {
      // Collection is optional. Never retry or change page behavior on failure.
    }
  }
  document.addEventListener("visibilitychange", begin);
  begin();
})();
