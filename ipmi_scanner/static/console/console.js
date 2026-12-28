/* eslint-disable no-undef */
"use strict";

(function () {
  var cfg = window.CONSOLE_CONFIG || {};
  var statusEl = document.getElementById("status");
  var desktopEl = document.getElementById("desktop");
  var cadBtn = document.getElementById("cad");
  var fsBtn = document.getElementById("fs");
  var canvas = document.getElementById("noVNC_canvas");
  var rfb = null;
  var scaleTimer = null;

  function fitConsole() {
    if (!rfb) return;
    var screen = document.querySelector(".console-screen");
    if (!screen) return;
    var w = screen.clientWidth - 16;
    var h = screen.clientHeight - 16;
    if (w < 16 || h < 16) return;
    try {
      var display = rfb.get_display();
      if (!display) return;
      var ratio = display.autoscale(w, h, true);
      if (!rfb.get_view_only() && rfb.get_mouse()) rfb.get_mouse().set_scale(ratio);
    } catch (e) { /* размеры ещё не получены */ }
  }

  function scheduleFit() {
    clearTimeout(scaleTimer);
    scaleTimer = setTimeout(fitConsole, 60);
  }

  function status(text, level) {
    statusEl.textContent = text || "";
    statusEl.className = "status" + (level ? " " + level : "");
  }

  function updateState(_rfb, state) {
    switch (state) {
      case "connecting":
        status("Подключение к консоли…", "warn");
        cadBtn.disabled = true;
        break;
      case "connected":
        status("Консоль подключена", "ok");
        cadBtn.disabled = false;
        canvas.focus();
        scheduleFit();
        break;
      case "disconnecting":
        status("Отключение…", "warn");
        cadBtn.disabled = true;
        break;
      case "disconnected":
        status("Консоль отключена", "warn");
        cadBtn.disabled = true;
        break;
      default:
        status(state || "", "warn");
    }
  }

  function disconnected(_rfb, reason) {
    if (reason) status(reason, "err");
    cadBtn.disabled = true;
  }

  if (window.location.protocol !== "http:" && window.location.protocol !== "https:") {
    status("Консоль доступна только по HTTP/HTTPS", "err");
    return;
  }
  if (!cfg.ws) {
    status("Не задан адрес консольного WebSocket", "err");
    return;
  }

  var host = window.location.hostname;
  var port = window.location.port || (window.location.protocol === "https:" ? "443" : "80");
  var path = String(cfg.ws).replace(/^\/+/, "");
  var encrypt = window.location.protocol === "https:";

  try {
    rfb = new RFB({
      target: canvas,
      encrypt: encrypt,
      local_cursor: true,
      shared: true,
      view_only: false,
      wsProtocols: ["binary"],
      onNotification: function (_rfb, msg, level) { status(msg, level === "error" ? "err" : "warn"); },
      onUpdateState: updateState,
      onDisconnected: disconnected,
      onPasswordRequired: function (client) {
        // Учётные данные подставляет серверный прокси, клиенту достаточно
        // формального значения с разделителем ATEN user:password.
        client.sendPassword("x:x");
      },
      onFBUComplete: function () { scheduleFit(); },
      onFBResize: function () { scheduleFit(); },
      onDesktopName: function (_rfb, name) {
        desktopEl.textContent = name || "";
        document.title = name ? "Консоль — " + name : "Консоль Supermicro";
      }
    });
    rfb.connect(host, port, "x:x", path);
  } catch (e) {
    status("Не удалось открыть консоль: " + (e && e.message ? e.message : e), "err");
  }

  window.addEventListener("resize", scheduleFit);
  cadBtn.addEventListener("click", function () {
    if (rfb) rfb.sendCtrlAltDel();
  });
  fsBtn.addEventListener("click", function () {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(function () {});
    } else {
      document.exitFullscreen().catch(function () {});
    }
  });
})();
