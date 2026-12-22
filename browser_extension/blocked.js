(async () => {
  const params = new URLSearchParams(window.location.search);
  let domain = (params.get("domain") || params.get("site") || params.get("host") || "").trim();
  let reason = (params.get("reason") || params.get("domainReason") || "").trim();

  if ((!domain || !reason) && chrome?.storage?.local) {
    try {
      const { lastBlocked } = await chrome.storage.local.get("lastBlocked");
      if (lastBlocked) {
        domain = domain || String(lastBlocked.domain || "").trim();
        reason = reason || String(lastBlocked.reason || "").trim();
      }
    } catch {}
  }

  const dEl = document.getElementById("d") || document.getElementById("domain-out");
  const rEl = document.getElementById("r") || document.getElementById("reason-out");
  if (dEl) dEl.textContent = domain || "(không rõ tên miền)";
  if (rEl) rEl.textContent = reason || "Đang tạm khóa theo quy định của ba mẹ.";
})();