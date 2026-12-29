"use strict";
const $ = id => document.getElementById(id);
let linked = false, busy = false, locked = false, cooldownUntil = 0, pollTimer;
function message(text) { $("error").textContent = text || ""; }
function updateButtons() {
  $("send").disabled = !linked || busy || locked || Date.now() < cooldownUntil;
  $("submit").disabled = busy || locked;
}
async function api(path, body) {
  const post = body !== undefined;
  const response = await fetch(path, {
    method: post ? "POST" : "GET", credentials: "same-origin", cache: "no-store",
    headers: post ? {"X-DYDDY-Request": "1", "Content-Type": "application/json"} : {},
    ...(post ? {body: JSON.stringify(body)} : {})
  });
  const result = await response.json();
  if (!response.ok) {
    const err = new Error(result.error || "Request failed.");
    err.status = response.status;
    throw err;
  }
  return result;
}
function showState(state) {
  if (state.verified) {
    // The submit handler owns navigation while verification is in flight.
    if (!busy) location.replace("/private");
    return;
  }
  linked = state.linked;
  locked = state.locked;
  if (linked) {
    $("bot").textContent = "Telegram connected";
    $("bot").removeAttribute("href");
    $("bot").setAttribute("aria-disabled", "true");
  }
  $("status").textContent = locked ? "Attempt limit reached. Start again."
    : linked ? "Telegram connected. Request your access code."
    : "Waiting for you to start the bot.";
  $("verify").hidden = !state.code_sent;
  updateButtons();
}
async function refresh() {
  try { showState(await api("/api/status")); }
  catch (err) {
    if (err.status === 401) {
      clearInterval(pollTimer);
      linked = false; locked = true;
      $("status").textContent = "Session expired.";
      $("verify").hidden = true; updateButtons();
      message("Click Start again to open a new session.");
    }
  }
}
async function init() {
  try {
    const state = await api("/api/session", {});
    if (state.bot_url) {
      $("bot").href = state.bot_url;
      $("bot").setAttribute("aria-disabled", "false");
    }
    showState(state);
    pollTimer = setInterval(refresh, 1500);
  } catch (err) { message(err.message); $("status").textContent = "Unable to initialize."; }
}
$("send").addEventListener("click", async () => {
  busy = true; updateButtons(); message("");
  try {
    await api("/api/code", {});
    cooldownUntil = Date.now() + 30000;
    $("verify").hidden = false; $("code").value = ""; $("code").focus();
    await refresh();
  } catch (err) { message(err.message); }
  finally { busy = false; updateButtons(); }
});
$("verify").addEventListener("submit", async event => {
  event.preventDefault(); busy = true; updateButtons(); message("");
  try { await api("/api/verify", {code: $("code").value}); location.replace("/private"); }
  catch (err) { message(err.message); await refresh(); }
  finally { busy = false; updateButtons(); }
});
$("code").addEventListener("input", () => { $("code").value = $("code").value.replace(/[^0-9]/g, "").slice(0,6); });
$("reset").addEventListener("click", async () => {
  try { await api("/api/reset", {}); location.reload(); }
  catch (err) { message(err.message); }
});
init();
