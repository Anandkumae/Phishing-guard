document.addEventListener("click", (event) => {
  if (event.defaultPrevented || event.button !== 0 || event.altKey) {
    return;
  }
  const anchor = event.target instanceof Element ? event.target.closest("a[href]") : null;
  if (!anchor || anchor.hasAttribute("download")) {
    return;
  }

  let destination;
  try {
    destination = new URL(anchor.href);
  } catch {
    return;
  }
  if (!["http:", "https:"].includes(destination.protocol) || destination.href === location.href) {
    return;
  }

  const newTab = event.ctrlKey || event.metaKey || event.shiftKey || anchor.target.toLowerCase() === "_blank";
  event.preventDefault();
  event.stopImmediatePropagation();
  chrome.runtime.sendMessage({ type: "CHECK_NAVIGATION", url: destination.href, newTab }, (response) => {
    if (chrome.runtime.lastError || !response?.ok || response.action !== "allow") {
      return;
    }
    if (!newTab) {
      location.assign(destination.href);
    }
  });
}, true);
