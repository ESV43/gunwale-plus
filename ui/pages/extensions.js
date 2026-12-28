"use strict";

(function () {
  var t = MB.t;
  var listEl = document.getElementById("ext-list");
  var emptyEl = document.getElementById("ext-empty");
  var privateEl = document.getElementById("ext-private-note");
  var statusEl = document.getElementById("ext-status");
  var pathInput = document.getElementById("ext-path-input");
  var loadUnpackedBtn = document.getElementById("ext-load-unpacked");
  var installPathBtn = document.getElementById("ext-install-path");

  var isPrivate = false;
  var review = document.getElementById("store-review");
  var install = document.getElementById("store-install");
  var cancel = document.getElementById("store-cancel");
  var requested = null;

  function showReview(item) {
    requested = item;
    review.hidden = !item || isPrivate;
    if (review.hidden) return;
    var entry = item.entry;
    install.hidden = !entry;
    install.disabled = !entry;
    document.getElementById("store-name").textContent = entry ? entry.name + " · " + entry.version :
      (item.loading ? t("extensions.checking") : item.error);
    document.getElementById("store-id").textContent = item.id;
    document.getElementById("store-note").hidden = !entry;
    document.getElementById("store-permissions").textContent = entry && entry.permissions.length ?
      t("extensions.requested") + " · " + entry.permissions.join(", ") : "";
    review.scrollIntoView({ block: "nearest" });
  }

  function decide(accept) {
    if (!requested || isPrivate) return;
    install.disabled = true;
    MB.send({ cmd: "storeDecision", id: requested.id, accept: accept });
  }
  install.addEventListener("click", function () { decide(true); });
  cancel.addEventListener("click", function () { decide(false); });

  function showStatus(text, kind) {
    if (!statusEl) return;
    statusEl.textContent = text || "";
    statusEl.className = "ext-status" + (kind ? " " + kind : "");
    statusEl.hidden = !text;
  }

  function render(items) {
    listEl.innerHTML = "";
    privateEl.hidden = !isPrivate;
    loadUnpackedBtn.disabled = isPrivate;
    installPathBtn.disabled = isPrivate;
    pathInput.disabled = isPrivate;

    if (!items || !items.length) {
      emptyEl.hidden = isPrivate;
      return;
    }
    emptyEl.hidden = true;

    items.forEach(function (ext) {
      var card = document.createElement("article");
      card.className = "ext-card" + (ext.enabled ? "" : " disabled");

      var head = document.createElement("div");
      head.className = "ext-card-head";
      var titleBox = document.createElement("div");
      var h = document.createElement("h2");
      h.className = "ext-card-title";
      h.textContent = ext.name;
      var meta = document.createElement("div");
      meta.className = "ext-card-meta";
      meta.textContent = "v" + ext.version + " · MV" + ext.manifestVersion;
      titleBox.appendChild(h);
      titleBox.appendChild(meta);
      head.appendChild(titleBox);
      card.appendChild(head);

      if (ext.description) {
        var desc = document.createElement("p");
        desc.className = "ext-card-desc";
        desc.textContent = ext.description;
        card.appendChild(desc);
      }

      if (ext.permissions && ext.permissions.length) {
        var perms = document.createElement("div");
        perms.className = "ext-perms";
        ext.permissions.slice(0, 6).forEach(function (p) {
          var badge = document.createElement("span");
          badge.className = "ext-perm";
          badge.textContent = p;
          perms.appendChild(badge);
        });
        card.appendChild(perms);
      }

      var foot = document.createElement("div");
      foot.className = "ext-card-foot";

      var label = document.createElement("label");
      label.className = "ext-toggle";
      var checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = !!ext.enabled;
      checkbox.disabled = isPrivate;
      checkbox.addEventListener("change", function () {
        MB.send({ cmd: "extensionToggle", id: ext.id, enabled: checkbox.checked });
      });
      var labelText = document.createElement("span");
      labelText.textContent = ext.enabled ? t("extensions.enabled") : t("extensions.disabled");
      label.appendChild(checkbox);
      label.appendChild(labelText);

      var removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "btn danger";
      removeBtn.textContent = t("extensions.remove");
      removeBtn.disabled = isPrivate;
      removeBtn.addEventListener("click", function () {
        MB.send({ cmd: "extensionRemove", id: ext.id });
      });

      foot.appendChild(label);
      foot.appendChild(removeBtn);
      card.appendChild(foot);
      listEl.appendChild(card);
    });
  }

  loadUnpackedBtn.addEventListener("click", function () {
    showStatus("", "");
    MB.send({ cmd: "extensionInstall", unpacked: true });
  });

  installPathBtn.addEventListener("click", function () {
    var p = (pathInput.value || "").trim();
    if (!p) return;
    showStatus("", "");
    MB.send({ cmd: "extensionInstall", path: p, unpacked: false });
  });

  window.mbOnLocaleChange = function () {
    MB.applyI18n();
    render(lastItems);
  };

  var lastItems = [];

  window.mbReceive = function (msg) {
    if (!msg) return;
    if (msg.type === "locale" && msg.strings) {
      MB.setLocale(msg.strings, msg.meta || {});
      return;
    }
    if (msg.appearance) MB.applyAppearance(msg.appearance);
    if (typeof msg.isPrivate === "boolean") isPrivate = msg.isPrivate;
    if (msg.type === "state") showReview(msg.review);
    if (msg.type === "state" || msg.type === "extensionsList") {
      lastItems = msg.extensions || [];
      render(lastItems);
    } else if (msg.type === "extensionResult") {
      lastItems = msg.extensions || [];
      render(lastItems);
      if (msg.ok) {
        pathInput.value = "";
        showStatus(t("extensions.installedOk"), "ok");
      } else {
        showStatus(msg.error || t("extensions.installFailed"), "error");
      }
    }
  };

  MB.applyI18n();
  MB.send({ cmd: "getState" });
})();
