const params = new URLSearchParams(location.search);
const key = `warning:${params.get("id")}`;
let warning = null;

function showFailure(message) {
  document.getElementById("heading").textContent = "We couldn't check this link";
  document.getElementById("description").textContent =
    "The backend did not return a verdict. The destination remains blocked until you choose what to do.";
  document.getElementById("feedback").textContent = message;
  document.getElementById("continue").classList.remove("hidden");
}

chrome.storage.session.get(key, (stored) => {
  warning = stored[key];
  if (!warning) {
    showFailure("This warning session expired. Close this tab to stay safe.");
    document.getElementById("continue").classList.add("hidden");
    return;
  }
  document.getElementById("destination").textContent = warning.url;
  if (warning.error) {
    showFailure(warning.error);
    return;
  }
  const scan = warning.verdict;
  document.getElementById("heading").textContent = scan.verdict === "phishing"
    ? "This website may be trying to steal your login information."
    : "This website has suspicious signals.";
  document.getElementById("description").textContent =
    `The model classified this link as ${scan.verdict}. This is a risk signal, not proof of intent.`;
  const risk = document.getElementById("risk");
  risk.classList.remove("hidden");
  risk.querySelector("strong").textContent = `${scan.risk_score}/100`;
  for (const reason of scan.reasons || []) {
    const item = document.createElement("li");
    item.textContent = reason.explanation;
    document.getElementById("reasons").append(item);
  }
  document.getElementById("report").classList.remove("hidden");
});

document.getElementById("leave").addEventListener("click", () => {
  if (!warning?.newTab) {
    history.back();
    return;
  }
  chrome.runtime.sendMessage({ type: "CLOSE_WARNING" });
});
document.getElementById("continue").addEventListener("click", () => {
  if (!warning?.url) return;
  chrome.runtime.sendMessage({ type: "ALLOW_URL", url: warning.url }, (response) => {
    if (chrome.runtime.lastError || !response?.ok) {
      document.getElementById("feedback").textContent = response?.error || "Could not continue to the destination.";
    }
  });
});
document.getElementById("report").addEventListener("click", () => {
  document.getElementById("report-form").classList.toggle("hidden");
});
document.getElementById("report-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!warning?.verdict) return;
  chrome.runtime.sendMessage({
    type: "REPORT_FALSE_POSITIVE",
    report: {
      url: warning.url,
      reported_verdict: warning.verdict.verdict,
      user_reason: document.getElementById("reason").value
    }
  }, (response) => {
    document.getElementById("feedback").textContent = chrome.runtime.lastError
      ? chrome.runtime.lastError.message
      : response?.ok ? "Report submitted. Thank you." : response?.error || "Report could not be submitted.";
  });
});
