async function updateUI(obj) {
  const info = document.getElementById('info');
  const result = document.getElementById('result');
  const details = document.getElementById('details');
  if (!obj) {
    info.textContent = 'No scan yet.';
    result.innerHTML = '';
    details.innerHTML = '';
    return;
  }
  info.textContent = obj.url;

  // obj.prob is P(legit), obj.phish_prob is P(phish) = 1 - obj.prob
  const phishPct = (obj.phish_prob * 100).toFixed(1);
  const legitPct = (obj.prob * 100).toFixed(1);

  if (obj.predClass === 0) {
    // flagged as phishing
    result.innerHTML = `<div class="phish">Phishing suspected (${phishPct}%)</div>
                        <div class="small">Legit probability: ${legitPct}% — consider closing the tab and not entering credentials.</div>`;
  } else {
    // flagged as legit
    result.innerHTML = `<div class="safe">Looks safe (${legitPct}%)</div>
                        <div class="small">Phish probability: ${phishPct}%</div>`;
  }

  details.innerHTML = `<pre>score: ${obj.score.toFixed(4)}\nP(legit): ${obj.prob.toFixed(4)}\nP(phish): ${obj.phish_prob.toFixed(4)}\nfeatures: ${JSON.stringify(obj.features)}</pre>`;
}



document.getElementById('scanBtn').addEventListener('click', async () => {
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
if (!tab || !tab.url) return;
chrome.runtime.sendMessage({ action: 'force_scan', url: tab.url }, async (resp) => {
// small delay to let background write storage
setTimeout(async () => {
const data = await chrome.storage.local.get('last_prediction');
updateUI(data.last_prediction);
}, 200);
});
});


(async () => {
const data = await chrome.storage.local.get('last_prediction');
updateUI(data.last_prediction);
})();