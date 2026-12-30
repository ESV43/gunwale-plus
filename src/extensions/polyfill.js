// Pure-Rust WebExtension compatibility shim (`chrome.*` / `browser.*`).
// Runs strictly inside an isolated closure per extension — never touches the
// host browser's privileged IPC bridge or secret tab token.
(function (extId, manifest, initialStorage, messages, bridge) {
  "use strict";

  function makeEmitter() {
    const listeners = [];
    return {
      addListener(fn) { if (typeof fn === "function" && !listeners.includes(fn)) listeners.push(fn); },
      removeListener(fn) { const i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i, 1); },
      hasListener(fn) { return listeners.includes(fn); },
      _emit(...args) {
        for (const fn of listeners.slice()) {
          try { fn(...args); } catch (_) {}
        }
      },
    };
  }

  function clone(v) {
    if (v === undefined) return undefined;
    try { return JSON.parse(JSON.stringify(v)); } catch (_) { return v; }
  }

  function withCallback(promise, cb) {
    if (typeof cb === "function") {
      promise.then(
        (res) => { runtime.lastError = null; cb(res); },
        (err) => { runtime.lastError = { message: String(err && err.message || err) }; cb(undefined); }
      );
      return undefined;
    }
    return promise;
  }

  const runtime = {
    id: extId,
    lastError: null,
    getManifest() { return clone(manifest); },
    getURL(path) {
      const clean = String(path || "").replace(/^\/+/, "");
      return (bridge.resourceRoot || bridge.baseUrl + extId + "/") + clean;
    },
    sendMessage(message, cb) {
      const p = bridge.send("runtime.sendMessage", { extId, message });
      return withCallback(p, cb);
    },
    onMessage: makeEmitter(),
    onInstalled: makeEmitter(),
    onStartup: makeEmitter(),
  };

  function makeStorageArea(areaName, backing) {
    const data = Object.assign({}, backing && backing[areaName] || {});
    return {
      get(keys, cb) {
        let out = {};
        if (keys == null) {
          out = clone(data);
        } else if (typeof keys === "string") {
          if (Object.prototype.hasOwnProperty.call(data, keys)) out[keys] = clone(data[keys]);
        } else if (Array.isArray(keys)) {
          for (const k of keys) {
            if (Object.prototype.hasOwnProperty.call(data, k)) out[k] = clone(data[k]);
          }
        } else if (typeof keys === "object") {
          for (const [k, defVal] of Object.entries(keys)) {
            out[k] = Object.prototype.hasOwnProperty.call(data, k) ? clone(data[k]) : clone(defVal);
          }
        }
        return withCallback(Promise.resolve(out), cb);
      },
      set(items, cb) {
        const changes = {};
        if (items && typeof items === "object") {
          for (const [k, v] of Object.entries(items)) {
            const oldValue = Object.prototype.hasOwnProperty.call(data, k) ? clone(data[k]) : undefined;
            data[k] = clone(v);
            changes[k] = { oldValue, newValue: clone(v) };
          }
          bridge.persistStorage(extId, areaName, data);
          storage.onChanged._emit(changes, areaName);
        }
        return withCallback(Promise.resolve(), cb);
      },
      remove(keys, cb) {
        const list = Array.isArray(keys) ? keys : [keys];
        const changes = {};
        for (const k of list) {
          if (Object.prototype.hasOwnProperty.call(data, k)) {
            changes[k] = { oldValue: clone(data[k]) };
            delete data[k];
          }
        }
        bridge.persistStorage(extId, areaName, data);
        if (Object.keys(changes).length) storage.onChanged._emit(changes, areaName);
        return withCallback(Promise.resolve(), cb);
      },
      clear(cb) {
        const changes = {};
        for (const [k, v] of Object.entries(data)) {
          changes[k] = { oldValue: clone(v) };
          delete data[k];
        }
        bridge.persistStorage(extId, areaName, data);
        if (Object.keys(changes).length) storage.onChanged._emit(changes, areaName);
        return withCallback(Promise.resolve(), cb);
      },
    };
  }

  const storage = {
    local: makeStorageArea("local", initialStorage),
    sync: makeStorageArea("sync", initialStorage),
    session: makeStorageArea("session", {}),
    onChanged: makeEmitter(),
  };

  const tabs = {
    query(queryInfo, cb) {
      return withCallback(bridge.send("tabs.query", { extId, queryInfo: queryInfo || {} }), cb);
    },
    get(tabId, cb) {
      return withCallback(bridge.send("tabs.get", { extId, tabId }), cb);
    },
    create(props, cb) {
      return withCallback(bridge.send("tabs.create", { extId, props: props || {} }), cb);
    },
    update(tabId, props, cb) {
      return withCallback(bridge.send("tabs.update", { extId, tabId, props: props || {} }), cb);
    },
    remove(tabIds, cb) {
      return withCallback(bridge.send("tabs.remove", { extId, tabIds }), cb);
    },
    sendMessage(tabId, message, cb) {
      return withCallback(bridge.send("tabs.sendMessage", { extId, tabId, message }), cb);
    },
    onUpdated: makeEmitter(),
    onActivated: makeEmitter(),
    onRemoved: makeEmitter(),
  };

  const action = {
    setBadgeText(details, cb) {
      return withCallback(bridge.send("action.setBadgeText", { extId, details: details || {} }), cb);
    },
    setBadgeBackgroundColor(details, cb) {
      return withCallback(bridge.send("action.setBadgeBackgroundColor", { extId, details: details || {} }), cb);
    },
    setTitle(details, cb) {
      return withCallback(bridge.send("action.setTitle", { extId, details: details || {} }), cb);
    },
    setPopup(details, cb) {
      return withCallback(bridge.send("action.setPopup", { extId, details: details || {} }), cb);
    },
    onClicked: makeEmitter(),
  };

  const i18n = {
    getMessage(key, substitutions) {
      const entry = messages && messages[key];
      let text = entry && typeof entry.message === "string" ? entry.message : "";
      if (substitutions != null) {
        const list = Array.isArray(substitutions) ? substitutions : [substitutions];
        list.forEach((s, i) => { text = text.replace(new RegExp("\\$" + (i + 1), "g"), String(s)); });
      }
      return text;
    },
    getUILanguage() {
      return navigator.language || "en";
    },
  };

  const scripting = {
    insertCSS(injection, cb) {
      if (injection && injection.css) {
        const el = document.createElement("style");
        el.dataset.gwExt = extId;
        el.textContent = String(injection.css);
        (document.head || document.documentElement).appendChild(el);
      }
      return withCallback(Promise.resolve(), cb);
    },
    executeScript(injection, cb) {
      return withCallback(bridge.send("scripting.executeScript", { extId, injection: injection || {} }), cb);
    },
  };

  const api = { runtime, storage, tabs, action, browserAction: action, i18n, scripting };
  return api;
});
