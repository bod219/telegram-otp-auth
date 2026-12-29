"use strict";
// A restored history entry must not display a previously consumed response.
window.addEventListener("pagehide", () => { document.documentElement.hidden = true; });
window.addEventListener("pageshow", event => {
  if (event.persisted) location.replace("/");
});
