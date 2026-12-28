// Runs at document start inside the main-frame shortcut closure.
if (window === window.top && location.origin === "https://chromewebstore.google.com") {
  (function () {
    var fallback, queued = false;
    var listing = /^\/detail\/(?:[^/]+\/)?[a-p]{32}\/?$/;
    function isAdd(button) {
      return button && (button.matches("button.Bd8P3") ||
        /^(Add to Chrome|Ajouter à Chrome|Usar no Chrome|Adicionar ao Chrome|Установить)$/i.test(button.textContent.trim()));
    }
    function refresh() {
      queued = false;
      if (!listing.test(location.pathname)) {
        if (fallback) fallback.remove();
        return;
      }
      var button = Array.from(document.querySelectorAll("button")).find(isAdd);
      if (button && button.getClientRects().length) {
        if (fallback) fallback.remove();
        if (button.disabled) button.disabled = false;
        button.removeAttribute("aria-disabled");
        return;
      }
      if (!document.body || (fallback && fallback.isConnected)) return;
      fallback = document.createElement("button");
      fallback.type = "button";
      fallback.textContent = "Add to Gunwale";
      fallback.style.cssText = "position:fixed;bottom:24px;right:24px;z-index:2147483647;background:#1255bb;color:white;border:0;border-radius:24px;padding:12px 20px;font:600 14px system-ui;cursor:pointer";
      document.body.appendChild(fallback);
    }
    function schedule() {
      if (!queued) { queued = true; requestAnimationFrame(refresh); }
    }
    window.addEventListener("click", function (e) {
      if (!e.isTrusted || e.button !== 0 || !listing.test(location.pathname)) return;
      var button = e.target.closest && e.target.closest("button");
      if (!button || (button !== fallback && !isAdd(button))) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      send('{"cmd":"storeReview","token":"' + TOKEN + '"}');
    }, true);
    new MutationObserver(schedule).observe(document, {childList:true, subtree:true, attributes:true, attributeFilter:["disabled"]});
    window.addEventListener("popstate", schedule);
    schedule();
  })();
}
