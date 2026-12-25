const DEFAULTS = {
  deviceId: "",
  enabled: true
};

document.addEventListener("DOMContentLoaded", async () => {
  const cfg = { ...DEFAULTS, ...(await chrome.storage.local.get(DEFAULTS)) };
  deviceId.value = cfg.deviceId;
  enabled.checked = cfg.enabled;

  saveBtn.addEventListener("click", async () => {
    await chrome.storage.local.set({
      deviceId: deviceId.value.trim(),
      enabled: enabled.checked
    });
    document.getElementById("status").textContent = "Đã lưu cấu hình.";
  });
});