// Colours the toolbar icon per tab from the content script's verdict.
const BADGE = {
  HIGH: { text: "!", color: "#e8452c" },
  MEDIUM: { text: "?", color: "#f29a3a" },
  OFFICIAL: { text: "✓", color: "#2a9da3" }
};

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg.type !== "result" || !sender.tab) return;
  const b = BADGE[msg.level];
  const tabId = sender.tab.id;
  chrome.action.setBadgeText({ tabId, text: b ? b.text : "" });
  if (b) chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
});
