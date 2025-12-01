let MODEL = null;

async function loadModel() {
  if (MODEL) return MODEL;
  const resp = await fetch(chrome.runtime.getURL("model.json"));
  MODEL = await resp.json();
  console.log("✅ Model loaded with", MODEL.feature_names.length, "features");
  return MODEL;
}

/* ---------------------------------------------------
   SHANNON ENTROPY
---------------------------------------------------- */
function shannonEntropy(s) {
  if (!s || s.length === 0) return 0;
  const counts = {};
  for (const char of s) {
    counts[char] = (counts[char] || 0) + 1;
  }
  const total = s.length;
  let entropy = 0;
  for (const count of Object.values(counts)) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/* ---------------------------------------------------
   FEATURE EXTRACTION (30 features - matching Python)
---------------------------------------------------- */
function extractFeatures(urlStr) {
  try {
    // Ensure URL has scheme
    if (!urlStr.startsWith("http://") && !urlStr.startsWith("https://")) {
      urlStr = "http://" + urlStr;
    }

    const url = new URL(urlStr);
    const host = url.hostname || "";
    const path = url.pathname || "";
    const fullUrl = url.href;
    const search = url.search || "";

    // Parse port
    let port = url.port ? parseInt(url.port) : null;
    if (!port) {
      port = url.protocol === "https:" ? 443 : url.protocol === "http:" ? 80 : null;
    }

    // ---- Original 12 basic phishing features ----
    const usingIP = /^\d+\.\d+\.\d+\.\d+$/.test(host) ? 1 : -1;
    const longURL = fullUrl.length > 75 ? 1 : -1;
    const shorteners = ["bit.ly", "goo.gl", "tinyurl.com", "t.co"];
    const shortURL = shorteners.some(s => host.includes(s)) ? 1 : -1;
    const symbolAt = fullUrl.includes("@") ? 1 : -1;
    const redirecting = (fullUrl.match(/\/\//g) || []).length > 1 ? 1 : -1;
    const prefixSuffix = host.includes("-") ? 1 : -1;
    const subdomains = (host.match(/\./g) || []).length > 2 ? 1 : -1;
    const https = fullUrl.startsWith("https") ? -1 : 1;
    const domainRegLen = host.length < 7 ? 1 : -1;
    const favicon = -1;
    const nonStdPort = (port !== 80 && port !== 443 && port !== null) ? 1 : -1;
    const httpsDomainURL = host.includes("https") ? 1 : -1;

    // ---- 18 NEW REAL FEATURES ----
    const urlLength = fullUrl.length;
    const hostnameLength = host.length;
    const pathLength = path.length;

    let digitCount = 0;
    let specialCount = 0;
    for (const c of fullUrl) {
      if (/\d/.test(c)) digitCount++;
      if (/[@\-_=+?%&\/]/.test(c)) specialCount++;
    }

    // Parse query params
    const queryParams = search.length > 0 ? new URLSearchParams(search).size : 0;
    const entropy = shannonEntropy(fullUrl);

    const numDots = (fullUrl.match(/\./g) || []).length;
    const numHyphens = (fullUrl.match(/-/g) || []).length;

    // TLD suspicious?
    const suspiciousTlds = ["tk", "ml", "ga", "cf", "gq"];
    const tld = host.includes(".") ? host.split(".").pop() : "";
    const tldSuspicious = suspiciousTlds.includes(tld) ? 1 : -1;

    const domainTokens = host.split(".").length;
    const pathTokens = path.split("/").filter(p => p.trim()).length;

    const hexEncoded = fullUrl.includes("%") ? 1 : -1;
    // Include "verification" which is common in phishing URLs
    const sensitiveWords = ["login", "bank", "verify", "verification", "secure", "signin", "authenticate"];
    const sensitiveFlag = sensitiveWords.some(w => fullUrl.toLowerCase().includes(w)) ? 1 : -1;

    const longDomainFlag = host.length > 30 ? 1 : -1;
    const unusualPortFlag = (port !== 80 && port !== 443 && port !== null) ? 1 : -1;
    const multiSlash = (fullUrl.match(/\/\//g) || []).length > 1 ? 1 : -1;
    const suspectSubdir = path.includes("/~") ? 1 : -1;

    const digitRatio = urlLength > 0 ? digitCount / urlLength : 0;
    const specialRatio = urlLength > 0 ? specialCount / urlLength : 0;

    const fileExts = [".php", ".html", ".htm", ".asp", ".aspx", ".cfm"];
    const endsWithFile = fileExts.some(ext => path.endsWith(ext)) ? 1 : -1;

    const ipInPath = /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(path) ? 1 : -1;

    const sensitiveWordsExtended = ["login", "secure", "verify", "account", "bank", "auth", "password", "update"];
    let sensitiveCount = 0;
    const lowerUrl = fullUrl.toLowerCase();
    for (const w of sensitiveWordsExtended) {
      if (lowerUrl.includes(w)) sensitiveCount++;
    }

    return [
      usingIP, longURL, shortURL, symbolAt, redirecting,
      prefixSuffix, subdomains, https, domainRegLen,
      favicon, nonStdPort, httpsDomainURL,
      // 18 new features
      urlLength, hostnameLength, pathLength,
      digitCount, specialCount,
      queryParams, entropy,
      numDots, numHyphens,
      tldSuspicious, domainTokens, pathTokens,
      hexEncoded, sensitiveFlag, longDomainFlag,
      unusualPortFlag, multiSlash, suspectSubdir,
      digitRatio, specialRatio,
      endsWithFile, ipInPath,
      sensitiveCount
    ];
  } catch (e) {
    console.error("extractFeatures error", e);
    return Array(30).fill(0);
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

    // Parse feature index from "f0", "f1", etc. to integer
    const splitStr = node.split;
    const fid = splitStr.startsWith("f") ? parseInt(splitStr.substring(1)) : parseInt(splitStr);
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

  // Use tuned threshold from model if available, otherwise 0.5
  const thr = model.threshold !== undefined ? model.threshold : 0.5;
  const pred = prob >= thr ? 1 : 0;

  return { score, prob_legit: prob, prob_phish: 1 - prob, pred };
}

/* ---------------------------------------------------
   HEURISTIC SUSPICIOUS PATTERN DETECTION
---------------------------------------------------- */
function detectSuspiciousPatterns(urlStr, host, path) {
  const lowerUrl = urlStr.toLowerCase();
  const lowerPath = path.toLowerCase();
  
  // Domain-like patterns in path (e.g., login.SkyPe.com in path)
  const domainInPath = /\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(\/|$)/.test(path);
  
  // Long hex-like strings in path
  const longHexInPath = /\/[a-f0-9]{20,}/i.test(path);
  
  // Suspicious keywords in path
  const suspiciousPathPatterns = [
    /\/login\./i, /\/verify/i, /\/verification/i, /\/authenticate/i,
    /\/account/i, /\/secure/i, /\/confirm/i, /\/update/i,
    /\/bank/i, /\/payment/i, /\/paypal/i, /\/amazon/i, /\/ebay/i,
    /\.com\//i, /\.net\//i, /\.org\//i  // Domain TLDs in path
  ];
  const hasSuspiciousPath = suspiciousPathPatterns.some(pattern => pattern.test(path));
  
  // Multiple suspicious indicators
  let suspiciousScore = 0;
  if (domainInPath) suspiciousScore += 2;
  if (longHexInPath) suspiciousScore += 1;
  if (hasSuspiciousPath) suspiciousScore += 1;
  
  // Very long paths with many segments
  if (path.split('/').filter(s => s).length > 5) suspiciousScore += 1;
  
  // Suspicious brand names in path but not in domain
  const brandNames = ['skype', 'paypal', 'amazon', 'ebay', 'facebook', 'google', 'apple', 'microsoft'];
  const hasBrandInPath = brandNames.some(brand => lowerPath.includes(brand));
  const hasBrandInDomain = brandNames.some(brand => host.toLowerCase().includes(brand));
  if (hasBrandInPath && !hasBrandInDomain) suspiciousScore += 2;
  
  return suspiciousScore >= 2; // Threshold for flagging as suspicious
}

/* ---------------------------------------------------
   FINAL PREDICT FUNCTION (COMBINED)
---------------------------------------------------- */
async function predictUrl(urlStr) {
  const model = await loadModel();
  let feat = extractFeatures(urlStr);

  // Match expected length
  const expected = model.feature_names.length;
  while (feat.length < expected) feat.push(0);
  feat = feat.slice(0, expected);

  const std = standardize(feat, model.scaler_mean, model.scaler_scale);

  // Logistic Regression prediction
  const lr = logisticPredict(std, model.logistic);

  // XGBoost prediction
  const xgb = xgbPredict(std, model.xgboost);

  // Ensemble: average probabilities (as in Python training)
  let ensProbLegit = (lr.prob_legit + xgb.prob_legit) / 2.0;
  let ensProbPhish = 1 - ensProbLegit;
  
  // Apply heuristic adjustment for obviously suspicious patterns
  try {
    const url = new URL(urlStr.startsWith("http") ? urlStr : "http://" + urlStr);
    const host = url.hostname || "";
    const path = url.pathname || "";
    
    if (detectSuspiciousPatterns(urlStr, host, path)) {
      // If heuristic detects suspicious patterns, reduce legit probability
      // Reduce by 40% but don't go below 5% (to maintain some uncertainty)
      ensProbLegit = Math.max(0.05, ensProbLegit * 0.6);
      ensProbPhish = 1 - ensProbLegit;
      console.log("⚠️ Heuristic detected suspicious patterns - adjusting probability");
    }
  } catch (e) {
    // If URL parsing fails, keep original probabilities
  }
  
  // Use ensemble threshold from model if available, otherwise use 0.6
  // Lower threshold (0.6 instead of 0.5) to be more conservative - flag more suspicious URLs
  const threshold = model.xgboost?.threshold !== undefined 
    ? Math.min(0.6, model.xgboost.threshold) 
    : 0.6;
  const pred = ensProbLegit >= threshold ? 1 : 0;
  
  // Use ensemble probability for final score (logit transform)
  // Clamp probabilities to avoid log(0) or log(infinity)
  const clampedProb = Math.max(0.0001, Math.min(0.9999, ensProbLegit));
  const score = Math.log(clampedProb / (1 - clampedProb));

  console.log(
    `🔍 URL: ${urlStr}
LR → legit=${(lr.prob_legit * 100).toFixed(2)}%
XGB → legit=${(xgb.prob_legit * 100).toFixed(2)}%
ENSEMBLE → legit=${(ensProbLegit * 100).toFixed(2)}%
FINAL → ${pred === 1 ? "Legit" : "Phish"}`    
  );

  return {
    score: score,
    prob_legit: ensProbLegit,
    prob_phish: ensProbPhish,
    pred: pred,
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

      if (res.pred === 0) {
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
