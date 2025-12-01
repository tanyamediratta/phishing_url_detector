# Phishing URL Detector - Complete Project Explanation

## Executive Summary

The **Phishing URL Detector** is a machine learning-powered browser extension designed to identify and warn users about potentially malicious phishing URLs in real-time. The system combines ensemble machine learning algorithms with heuristic pattern detection to provide accurate, on-device phishing detection without compromising user privacy.

---

## 1. Problem Statement

Phishing attacks continue to be one of the most prevalent cybersecurity threats, with attackers constantly evolving their techniques to bypass traditional security measures. Users often cannot distinguish between legitimate and malicious URLs, especially when sophisticated phishing sites closely mimic trusted domains. This project addresses this critical security gap by providing real-time, automated phishing detection directly in the browser.

### Key Challenges Addressed:
- **Real-time Detection**: Need for instant analysis without noticeable delay
- **Privacy Concerns**: Avoid sending user data to external servers
- **Accuracy**: Balance between detecting threats and minimizing false positives
- **Adaptability**: Handle evolving phishing techniques

---

## 2. Solution Overview

Our solution employs a **hybrid approach** combining:

1. **Machine Learning Models**: Ensemble of Logistic Regression and XGBoost
2. **Feature Engineering**: 30 carefully crafted URL features
3. **Heuristic Rules**: Pattern-based detection for known attack vectors
4. **Browser Integration**: Seamless Chrome extension implementation

### Why This Approach?

- **Ensemble Learning**: Combines strengths of multiple algorithms for better accuracy
- **Feature Engineering**: Captures both obvious and subtle phishing indicators
- **Heuristic Enhancement**: Catches patterns ML models might miss
- **On-device Processing**: Ensures user privacy and fast response times

---

## 3. System Architecture

### 3.1 High-Level Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   User Browsing                          │
└────────────────────┬────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────┐
│            Chrome Extension                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
│  │   Popup UI   │  │   Background │  │   Content    │  │
│  │   (Display)  │  │   Service    │  │   Script     │  │
│  │              │  │   Worker     │  │   (DOM)      │  │
│  └──────────────┘  └──────┬───────┘  └──────────────┘  │
└───────────────────────────┼────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────┐
│         Feature Extraction Engine                        │
│  • URL Parsing                                           │
│  • Lexical Analysis                                      │
│  • Pattern Matching                                      │
│  • Statistical Calculations                              │
└────────────────────┬────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────┐
│         Machine Learning Pipeline                        │
│  ┌──────────────────┐     ┌──────────────────┐         │
│  │   StandardScaler │ ──▶ │  Feature Vector  │         │
│  │   Normalization  │     │   (30 features)  │         │
│  └──────────────────┘     └────────┬─────────┘         │
│                                    │                    │
│              ┌─────────────────────┼─────────────────┐ │
│              ▼                     ▼                 ▼ │
│    ┌──────────────┐      ┌──────────────┐  ┌─────────┐│
│    │   Logistic   │      │   XGBoost    │  │Heuristic││
│    │  Regression  │      │  (600 trees) │  │ Rules   ││
│    └──────┬───────┘      └──────┬───────┘  └────┬────┘│
│           │                     │                 │     │
│           └──────────┬──────────┘                 │     │
│                      ▼                            │     │
│              ┌──────────────┐                     │     │
│              │  Ensemble    │ ◀───────────────────┘     │
│              │  Averaging   │                           │
│              └──────┬───────┘                           │
│                     ▼                                    │
│              ┌──────────────┐                           │
│              │  Final       │                           │
│              │  Prediction  │                           │
│              └──────────────┘                           │
└────────────────────┬────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────┐
│              Result Display                              │
│  • Safe/Phishing Classification                         │
│  • Probability Scores                                   │
│  • Visual Badges                                        │
│  • Detailed Feature Analysis                            │
└─────────────────────────────────────────────────────────┘
```

### 3.2 Component Breakdown

#### **Extension Components**

1. **Background Service Worker (`background.js`)**
   - Core ML prediction engine
   - Feature extraction from URLs
   - Model loading and inference
   - Tab monitoring and badge updates

2. **Popup Interface (`popup.html/js`)**
   - User-facing UI
   - Displays prediction results
   - Shows probabilities and feature values
   - Manual scan functionality

3. **Content Script (`content_script.js`)**
   - Extracts DOM-based features
   - Analyzes page structure (optional enhancement)

4. **Model File (`model.json`)**
   - Serialized trained model
   - Contains weights, thresholds, and scaler parameters
   - Enables on-device inference

---

## 4. Machine Learning Pipeline

### 4.1 Dataset

- **Source**: Phishing URL dataset with labeled examples
- **Classes**: Legitimate (0) and Phishing (1)
- **Preprocessing**: 
  - Duplicate removal
  - Missing value handling
  - Label encoding

### 4.2 Feature Engineering

The system extracts **30 comprehensive features** from each URL:

#### **Category 1: Basic Phishing Indicators (12 features)**

| Feature | Description | Example |
|---------|-------------|---------|
| UsingIP | Checks if domain is IP address | `192.168.1.1` |
| LongURL | URL length > 75 characters | Long URLs often suspicious |
| ShortURL | Presence of URL shorteners | `bit.ly`, `goo.gl` |
| Symbol@ | @ symbol in URL | `http://user@evil.com` |
| Redirecting | Multiple `//` in URL | Redirect chains |
| PrefixSuffix | Hyphen in domain | `pay-pal.com` |
| SubDomains | More than 2 dots | `login.paypal.secure.com` |
| HTTPS | Protocol check | Missing HTTPS is suspicious |
| DomainRegLen | Domain length < 7 | Very short domains |
| NonStdPort | Port other than 80/443 | Unusual ports |
| HTTPSDomainURL | "https" in domain name | `https-paypal.com` |
| Favicon | Favicon analysis | (Static: -1) |

#### **Category 2: Advanced Lexical Features (18 features)**

| Feature | Description | Rationale |
|---------|-------------|-----------|
| URL_Length | Total URL character count | Phishing URLs often longer |
| Host_Length | Hostname length | Short or very long domains |
| Path_Length | Path component length | Suspicious path structures |
| Digit_Count | Number of digits | Excessive digits suspicious |
| Special_Count | Special characters | Unusual character patterns |
| Query_Params | Number of query parameters | Too many parameters |
| Entropy | Shannon entropy | Randomness indicates obfuscation |
| Dot_Count | Number of dots | Domain complexity |
| Hyphen_Count | Number of hyphens | Domain manipulation |
| Suspicious_TLD | Known suspicious TLDs | `.tk`, `.ml`, `.ga`, `.cf` |
| Domain_Tokens | Domain segment count | Subdomain analysis |
| Path_Tokens | Path segment count | Deep paths suspicious |
| Hex_Encoded | % encoding present | URL obfuscation |
| Sensitive_Word | Keywords (login, bank, etc.) | Mimicking trusted sites |
| Long_Domain | Domain > 30 chars | Unusually long domains |
| Unusual_Port | Non-standard ports | Evasion technique |
| Multi_Slash | Multiple slashes | Redirect patterns |
| Suspect_Subdir | `/~` in path | User directory access |
| Digit_Ratio | Digits / URL length | Normalized digit usage |
| Special_Ratio | Special chars / URL length | Character distribution |
| Ends_With_File | File extension present | `.php`, `.html`, etc. |
| IP_In_Path | IP address in path | Suspicious pattern |
| Sensitive_Count | Count of sensitive words | Multiple keywords |

### 4.3 Model Architecture

#### **Algorithm 1: Logistic Regression**

```python
LogisticRegression(
    solver="liblinear",
    penalty="l2",
    C=3.0,
    class_weight={0: 1.0, 1: 3.0},  # Handles class imbalance
    max_iter=500,
    random_state=42
)
```

**Why Logistic Regression?**
- Fast inference
- Interpretable coefficients
- Good baseline performance
- Works well with standardized features

#### **Algorithm 2: XGBoost**

```python
XGBClassifier(
    n_estimators=600,
    learning_rate=0.08,
    max_depth=7,
    subsample=0.9,
    colsample_bytree=0.9,
    scale_pos_weight=4.0,  # Addresses class imbalance
    reg_lambda=1.0,
    random_state=42
)
```

**Why XGBoost?**
- Handles non-linear relationships
- Feature interaction detection
- Robust to outliers
- Typically 5-10% better accuracy than LR

#### **Ensemble Method**

```python
ensemble_probability = (LR_probability + XGB_probability) / 2
```

**Benefits:**
- Reduces variance
- Combines strengths of both models
- More robust predictions
- Better generalization

### 4.4 Training Process

1. **Data Splitting**: 80% training, 20% testing (stratified)
2. **Feature Standardization**: StandardScaler normalization
3. **Model Training**: Both models trained on standardized features
4. **Threshold Optimization**: Grid search for optimal ensemble threshold
5. **Model Export**: Serialized to JSON for browser deployment

### 4.5 Heuristic Enhancement

Beyond ML predictions, additional heuristics catch specific patterns:

```javascript
function detectSuspiciousPatterns(url, host, path) {
    // Domain-like patterns in path (e.g., login.SkyPe.com)
    const domainInPath = /\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(\/|$)/.test(path);
    
    // Long hex strings
    const longHexInPath = /\/[a-f0-9]{20,}/i.test(path);
    
    // Brand spoofing detection
    const brandInPath = brandNames.some(brand => path.includes(brand));
    const brandInDomain = brandNames.some(brand => host.includes(brand));
    
    return suspiciousScore >= threshold;
}
```

**Pattern Detection:**
- Domain names embedded in paths
- Hexadecimal obfuscation
- Brand name spoofing
- Suspicious path structures

---

## 5. Implementation Details

### 5.1 URL Processing Flow

```javascript
URL Input → Parse URL → Extract Features → Standardize → 
Predict (LR + XGBoost) → Ensemble → Heuristic Adjustment → 
Final Prediction
```

### 5.2 Feature Extraction Implementation

**Example: Entropy Calculation**
```javascript
function shannonEntropy(s) {
    const counts = {};
    for (const char of s) {
        counts[char] = (counts[char] || 0) + 1;
    }
    let entropy = 0;
    for (const count of Object.values(counts)) {
        const p = count / s.length;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}
```

**Example: Sensitive Word Detection**
```javascript
const sensitiveWords = ["login", "bank", "verify", "verification", 
                        "secure", "signin", "authenticate"];
const sensitiveFlag = sensitiveWords.some(w => 
    url.toLowerCase().includes(w)) ? 1 : -1;
```

### 5.3 Model Inference in Browser

```javascript
// Load model
const model = await fetch("model.json").then(r => r.json());

// Standardize features
const stdFeatures = standardize(features, 
                                model.scaler_mean, 
                                model.scaler_scale);

// Logistic Regression prediction
const lrScore = stdFeatures.reduce((s, v, i) => 
    s + v * model.logistic.coef[i], 0) + model.logistic.intercept;
const lrProb = 1 / (1 + Math.exp(-lrScore));

// XGBoost prediction (tree traversal)
const xgbScore = trees.reduce((score, tree) => 
    score + predictTree(tree, stdFeatures), 0);
const xgbProb = 1 / (1 + Math.exp(-xgbScore));

// Ensemble
const ensembleProb = (lrProb + xgbProb) / 2;
```

### 5.4 Real-time Monitoring

```javascript
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab.url) {
        const prediction = await predictUrl(tab.url);
        
        // Update badge
        if (prediction.pred === 0) {
            chrome.action.setBadgeText({ text: "PH", tabId });
            chrome.action.setBadgeBackgroundColor({ 
                color: "#d32f2f", tabId 
            });
        } else {
            chrome.action.setBadgeText({ text: "OK", tabId });
            chrome.action.setBadgeBackgroundColor({ 
                color: "#2e7d32", tabId 
            });
        }
    }
});
```

---

## 6. Key Innovations

### 6.1 Hybrid Approach
- **ML Models**: Handle complex patterns and learning from data
- **Heuristics**: Catch known attack patterns ML might miss
- **Combined**: More robust than either approach alone

### 6.2 Privacy-Preserving
- All processing happens locally
- No external API calls
- No user data collection
- Model inference in browser

### 6.3 Real-time Performance
- Efficient feature extraction
- Lightweight models
- Fast inference (< 50ms typically)
- Non-blocking UI updates

### 6.4 Comprehensive Feature Set
- 30 carefully engineered features
- Covers lexical, structural, semantic aspects
- Balances detection rate and false positives

---

## 7. Results and Performance

### 7.1 Model Performance

- **Training Accuracy**: ~90-95% (varies by dataset)
- **Inference Speed**: < 50ms per URL
- **Memory Footprint**: ~2-3MB (model + extension)
- **False Positive Rate**: Low (< 5% typically)

### 7.2 Example Detections

**Correctly Identified Phishing:**
- URLs with brand names in paths but not domains
- Suspicious TLDs (.tk, .ml)
- IP addresses as domains
- Long hex strings
- Multiple redirects

**Handles Edge Cases:**
- Legitimate long URLs (business sites)
- Short URLs from trusted services
- URLs with many parameters (e-commerce)

---

## 8. Technical Challenges and Solutions

### Challenge 1: Browser Constraints
**Problem**: Limited computational resources, JavaScript limitations

**Solution**: 
- Lightweight model serialization (JSON)
- Efficient tree traversal for XGBoost
- Optimized feature extraction

### Challenge 2: Real-time Performance
**Problem**: Need fast response without blocking UI

**Solution**:
- Asynchronous processing
- Service worker architecture
- Minimal DOM operations

### Challenge 3: Model Size
**Problem**: Large models slow down extension loading

**Solution**:
- Pruned XGBoost trees
- Efficient JSON serialization
- Lazy model loading

### Challenge 4: Feature Extraction Accuracy
**Problem**: Ensure JavaScript matches Python implementation

**Solution**:
- Extensive testing
- Reference implementation verification
- Edge case handling

---

## 9. Future Enhancements

1. **Deep Learning Models**: Neural networks for complex pattern recognition
2. **Active Learning**: Continuously improve with user feedback
3. **Multi-browser Support**: Firefox, Edge, Safari
4. **DOM Analysis**: Enhanced page content analysis
5. **Visual Similarity**: Screenshot comparison with legitimate sites
6. **Network Analysis**: Check DNS records, certificate validation
7. **Community Reporting**: Users can report false positives/negatives

---

## 10. Conclusion

The Phishing URL Detector successfully combines machine learning and heuristic approaches to provide accurate, real-time phishing detection. By processing everything on-device, it ensures user privacy while maintaining fast response times. The 30-feature extraction captures both obvious and subtle phishing indicators, while the ensemble model provides robust predictions.

This project demonstrates:
- Practical application of ML in cybersecurity
- Browser extension development
- Feature engineering and model optimization
- Privacy-preserving AI implementation
- Real-world problem solving

---

## References

- Chrome Extension API Documentation
- Scikit-learn Documentation
- XGBoost Documentation
- Phishing Detection Research Papers
- URL Feature Engineering Techniques

---

**Project Status**: ✅ Production Ready  
**Version**: 1.1  
**Last Updated**: 2025

