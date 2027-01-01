const statusCard = document.getElementById("status");
const feedback = document.getElementById("feedback");
let latestScan = null;
let currentUrl = "";

function showError(message) {
  statusCard.className = "status-card error";
  document.getElementById("verdict").textContent = "Could not check this page";
  document.getElementById("summary").textContent = message;
  document.getElementById("result").classList.add("hidden");
}

function render(scan) {
  latestScan = scan;
  const safe = scan.verdict === "legitimate";
  statusCard.className = `status-card ${safe ? "safe" : "danger"}`;
  document.getElementById("verdict").textContent = safe
    ? "No risk indicators found"
    : scan.verdict === "phishing"
      ? "This website may be trying to steal your login information."
      : "This website has some suspicious signals.";
  document.getElementById("summary").textContent = `${scan.verdict} · ${scan.model_version}`;
  document.getElementById("score").textContent = `${scan.risk_score}/100`;
  document.getElementById("domain").textContent = scan.hostname;
  document.getElementById("meter-fill").style.width = `${scan.risk_score}%`;
  const list = document.getElementById("reasons");
  list.replaceChildren();
  for (const reason of scan.reasons || []) {
    const item = document.createElement("li");
    item.textContent = reason.explanation;
    list.append(item);
  }
  document.getElementById("result").classList.remove("hidden");
}

function checkCurrentPage() {
  feedback.textContent = "Checking with the backend…";
  document.getElementById("check").disabled = true;
  chrome.runtime.sendMessage({ type: "SCAN_ACTIVE_TAB", url: currentUrl }, (response) => {
    document.getElementById("check").disabled = false;
    if (chrome.runtime.lastError || !response?.ok) {
      showError(response?.error || "The backend did not respond. No safety verdict was produced.");
      feedback.textContent = "";
      return;
    }
    render(response.verdict);
    feedback.textContent = "Check complete.";
  });
}

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  currentUrl = tabs[0]?.url || "";
  if (!/^https?:\/\//i.test(currentUrl)) {
    showError("This browser page cannot be scanned by the extension.");
    document.getElementById("check").disabled = true;
    return;
  }
  document.getElementById("summary").textContent = new URL(currentUrl).hostname;
  chrome.storage.local.get(["lastScan", "apiBase"], ({ lastScan, apiBase }) => {
    if (lastScan?.normalized_url && lastScan.normalized_url === currentUrl) {
      render(lastScan);
    }
    if (apiBase) document.getElementById("api-base").value = apiBase;
  });
});

document.getElementById("check").addEventListener("click", checkCurrentPage);
document.getElementById("report-toggle").addEventListener("click", () => {
  document.getElementById("report-form").classList.toggle("hidden");
});
document.getElementById("report-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!latestScan) return;
  chrome.runtime.sendMessage({
    type: "REPORT_FALSE_POSITIVE",
    report: {
      url: currentUrl,
      reported_verdict: latestScan.verdict,
      user_reason: document.getElementById("reason").value
    }
  }, (response) => {
    feedback.textContent = chrome.runtime.lastError
      ? chrome.runtime.lastError.message
      : response?.ok ? "Report submitted. Thank you." : response?.error || "Report could not be submitted.";
  });
});
document.getElementById("settings-form").addEventListener("submit", (event) => {
  event.preventDefault();
  let origin;
  try {
    const parsed = new URL(document.getElementById("api-base").value);
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
      throw new Error("Enter a valid HTTP(S) backend URL without credentials.");
    }
    origin = parsed.origin;
  } catch (error) {
    feedback.textContent = error.message;
    return;
  }
  chrome.permissions.request({ origins: [`${origin}/*`] }, (granted) => {
    if (chrome.runtime.lastError || !granted) {
      feedback.textContent = chrome.runtime.lastError?.message || "Backend host permission was not granted.";
      return;
    }
    chrome.runtime.sendMessage({ type: "SET_API_BASE", apiBase: origin }, (response) => {
      feedback.textContent = chrome.runtime.lastError
        ? chrome.runtime.lastError.message
        : response?.ok ? "Backend connection saved." : response?.error || "Could not save backend connection.";
    });
  });
});
