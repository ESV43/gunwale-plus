(function (makeApi, id, manifest, storage, tab, root) {
  "use strict";
  const post = window.ipc.postMessage.bind(window.ipc);
  const close = () => post("close");
  window.close = close;
  window.addEventListener("blur", close);
  window.addEventListener("keydown", event => {
    if (event.key === "Escape") close();
  }, true);
  const api = makeApi(id, manifest, storage, {}, {
    resourceRoot: root,
    async send(method, args) {
      if (method === "tabs.query") return tab && args.queryInfo.active !== false ? [tab] : [];
      if (method === "tabs.get" && tab && tab.id === args.tabId) return tab;
    },
    persistStorage(_, area, data) {
      if (area === "local" || area === "sync") post(JSON.stringify({area, data}));
    },
  });
  window.browser = api;
  window.chrome = Object.assign(window.chrome || {}, api);
})
