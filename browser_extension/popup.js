const DEFAULTS = {
  serverUrl: "http://127.0.0.1:8000",
  deviceId: "",
  deviceToken: "",
  enabled: true
};

document.addEventListener("DOMContentLoaded", async () => {
  const cfg = { ...DEFAULTS, ...(await chrome.storage.local.get(DEFAULTS)) };
  serverUrl.value = cfg.serverUrl;
  deviceId.value = cfg.deviceId;
  deviceToken.value = cfg.deviceToken;
  enabled.checked = cfg.enabled;

  saveBtn.addEventListener("click", async () => {
    await chrome.storage.local.set({
      serverUrl: serverUrl.value.trim(),
      deviceId: deviceId.value.trim(),
      deviceToken: deviceToken.value.trim(),
      enabled: enabled.checked
    });
<<<<<<< HEAD
    status.textContent = "Đã lưu cấu hình.";
=======
    document.getElementById("status").textContent = "Đã lưu cấu hình.";
>>>>>>> them-enroll-code-and-fix-agent
  });
});