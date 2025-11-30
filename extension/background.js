let MODEL = null;

async function loadModel() {
  if (MODEL) return MODEL;
  const resp = await fetch(chrome.runtime.getURL("model.json"));
  MODEL = await resp.json();
  console.log("✅ Model loaded with", MODEL.feature_names.length, "features");
  return MODEL;
}

/* ---------------------------------------------------
   FEATURE EXTRACTION (same as before)
---------------------------------------------------- */
function extractFeaturesBasic(urlStr) {
  try {
    const url = new URL(urlStr);
    const host = url.hostname;

    const usingIP = /^\d+\.\d+\.\d+\.\d+$/.test(host) ? 1 : -1;
    const longURL = urlStr.length > 75 ? 1 : -1;
    const shorteners = ["bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly"];
    const shortURL = shorteners.some(s => host.includes(s)) ? 1 : -1;
    const symbolAt = urlStr.includes("@") ? 1 : -1;
    const redirecting = urlStr.slice(urlStr.indexOf("://") + 3).includes("//")
      ? 1
      : -1;
    const prefixSuffix = host.includes("-") ? 1 : -1;

    const subdomainCount = (host.match(/\./g) || []).length;
    const subDomains = subdomainCount > 2 ? 1 : -1;

    const https = url.protocol === "https:" ? -1 : 1;
    const domainRegLen = host.length < 7 ? 1 : -1;

    const favicon = -1;
    const nonStdPort =
      url.port && url.port !== "80" && url.port !== "443" ? 1 : -1;

    const httpsDomainURL = host.includes("https") ? 1 : -1;

    const rest = Array(17).fill(0);

    const feat = [
      usingIP,
      longURL,
      shortURL,
      symbolAt,
      redirecting,
      prefixSuffix,
      subDomains,
      https,
      domainRegLen,
      favicon,
      nonStdPort,
      httpsDomainURL,
      ...rest,
    ];

    return feat;
  } catch (e) {
    console.error("extractFeaturesBasic error", e);
    return Array(29).fill(0);
  }
}

/* ---------------------------------------------------
   STANDARDIZATION
---------------------------------------------------- */
function standardize(vec, mean, scale) {
  return vec.map((v, i) =>
    scale[i] === 0 ? 0 : (v - mean[i]) / scale[i]
  );
}

/* ---------------------------------------------------
   LOGISTIC REGRESSION PREDICTION
---------------------------------------------------- */
function logisticPredict(stdFeatures, logistic) {
  const score =
    stdFeatures.reduce((s, v, i) => s + v * logistic.coef[i], 0) +
    logistic.intercept;

  const prob_legit = 1 / (1 + Math.exp(-score));
  const prob_phish = 1 - prob_legit;
  const pred = prob_legit >= 0.5 ? 1 : 0;

  return { score, prob_legit, prob_phish, pred };
}

/* ---------------------------------------------------
   XGBOOST TREE PREDICTION
---------------------------------------------------- */
function predictTree(tree, f) {
  let node = tree;

  while (true) {
    if (node.leaf !== undefined) return node.leaf;

    const fid = node.split;
    const thr = node.split_condition;

    if (f[fid] < thr) {
      node = node.children[0];
    } else {
      node = node.children[1];
    }
  }
}

function xgbPredict(stdFeatures, model) {
  const trees = model.trees;
  let score = 0;

  for (const t of trees) {
    const treeObj = JSON.parse(t);
    score += predictTree(treeObj, stdFeatures);
  }

  // logistic transform
  const prob = 1 / (1 + Math.exp(-score));
  const pred = prob >= 0.5 ? 1 : 0;

  return { score, prob_legit: prob, prob_phish: 1 - prob, pred };
}

/* ---------------------------------------------------
   FINAL PREDICT FUNCTION (COMBINED)
---------------------------------------------------- */
async function predictUrl(urlStr) {
  const model = await loadModel();
  let feat = extractFeaturesBasic(urlStr);

  // Match expected length
  const expected = model.feature_names.length;
  while (feat.length < expected) feat.push(0);
  feat = feat.slice(0, expected);

  const std = standardize(feat, model.scaler_mean, model.scaler_scale);

  // Logistic Regression prediction
  const lr = logisticPredict(std, model.logistic);

  // XGBoost prediction
  const xgb = xgbPredict(std, model.xgboost);

  // Final decision — trust XGBoost more
  const finalPred = xgb.pred;

  console.log(
    `🔍 URL: ${urlStr}
LR → legit=${(lr.prob_legit * 100).toFixed(2)}%
XGB → legit=${(xgb.prob_legit * 100).toFixed(2)}%
FINAL → ${finalPred === 1 ? "Legit" : "Phish"}`    
  );

  return {
    lr,
    xgb,
    finalPred,
    features: feat,
  };
}

/* ---------------------------------------------------
   CHROME EVENTS
---------------------------------------------------- */
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    try {
      const res = await predictUrl(tab.url);

      if (res.finalPred === 0) {
        chrome.action.setBadgeText({ text: "PH", tabId });
        chrome.action.setBadgeBackgroundColor({ color: "#d32f2f", tabId });
      } else {
        chrome.action.setBadgeText({ text: "OK", tabId });
        chrome.action.setBadgeBackgroundColor({ color: "#2e7d32", tabId });
      }

      chrome.storage.local.set({ last_prediction: { url: tab.url, ...res } });
    } catch (e) {
      console.error("prediction error:", e);
    }
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.action === "force_scan" && msg.url) {
    predictUrl(msg.url)
      .then((res) => {
        chrome.storage.local.set({
          last_prediction: { url: msg.url, ...res },
        });
        sendResponse({ ok: true });
      })
      .catch((e) => sendResponse({ ok: false, error: e.toString() }));
    return true;
  }
});
