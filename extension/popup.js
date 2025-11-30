document.addEventListener("DOMContentLoaded", () => {
  // Load last prediction on popup open
  chrome.storage.local.get("last_prediction", (data) => {
    updateUI(data.last_prediction);
  });

  // Manual scan button
  const scanBtn = document.getElementById("scan-btn");
  if (scanBtn) {
    scanBtn.addEventListener("click", () => {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs[0] && tabs[0].url) {
          chrome.runtime.sendMessage(
            { action: "force_scan", url: tabs[0].url },
            () => {
              chrome.storage.local.get("last_prediction", (data) => {
                updateUI(data.last_prediction);
              });
            }
          );
        }
      });
    });
  }
});

function updateUI(obj) {
  const info = document.getElementById("info");
  const result = document.getElementById("result");
  const details = document.getElementById("details");

  if (!obj) {
    info.textContent = "No scan yet.";
    result.innerHTML = "";
    details.innerHTML = "";
    return;
  }

  console.log("📌 Popup received object:", obj);

  // --- SAFE READING OF VALUES ---
  const url = obj.url || "(no url)";
  const score = typeof obj.score === "number" ? obj.score : 0;
  const prob_legit = typeof obj.prob_legit === "number" ? obj.prob_legit : 0;
  const prob_phish = typeof obj.prob_phish === "number" ? obj.prob_phish : 0;
  const pred = typeof obj.pred === "number" ? obj.pred : 0;
  const features = Array.isArray(obj.features) ? obj.features : [];

  info.textContent = url;

  const legitPct = (prob_legit * 100).toFixed(1);
  const phishPct = (prob_phish * 100).toFixed(1);

  if (pred === 0) {
    result.innerHTML = `
      <div class="phish">Phishing suspected (${phishPct}%)</div>
      <div class="small">Legit probability: ${legitPct}%</div>
    `;
  } else {
    result.innerHTML = `
      <div class="safe">Looks safe (${legitPct}%)</div>
      <div class="small">Phish probability: ${phishPct}%</div>
    `;
  }

  details.innerHTML = `
<pre>
score: ${score.toFixed(4)}
P(legit): ${prob_legit.toFixed(4)}
P(phish): ${prob_phish.toFixed(4)}

features: ${JSON.stringify(features, null, 2)}
</pre>
  `;
}
