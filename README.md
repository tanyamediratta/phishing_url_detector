# Phishing URL Detector 🔒

An intelligent browser extension that uses Machine Learning to detect phishing URLs in real-time. Built with ensemble learning (Logistic Regression + XGBoost) and deployed as a Chrome extension.

## 🌟 Features

- **Real-time URL Analysis**: Automatically scans URLs as you browse
- **Machine Learning Powered**: Uses ensemble model combining Logistic Regression and XGBoost
- **30 Comprehensive Features**: Analyzes lexical, structural, and semantic URL characteristics
- **Heuristic Pattern Detection**: Additional rule-based detection for known phishing patterns
- **On-device Processing**: All analysis happens locally - your data stays private
- **Visual Indicators**: Clear badges and popup showing threat levels

## 🏗️ Project Architecture

```
Phishing_URL_Det/
│
├── extension/              # Chrome Extension
│   ├── background.js      # Service worker with ML prediction logic
│   ├── popup.html/js      # User interface
│   ├── content_script.js  # DOM feature extraction
│   ├── manifest.json      # Extension configuration
│   └── model.json         # Trained ML model
│
├── ml/                    # Machine Learning Training
│   ├── ml_newds.py       # Model training script
│   └── model.json        # Exported trained model
│
└── phishing_site_urls 2.csv  # Training dataset
```

## 🔬 How It Works

### 1. Feature Extraction (30 Features)

The system extracts 30 comprehensive features from URLs:

#### **Basic Phishing Indicators (12 features)**
- IP address usage
- URL length analysis
- Short URL services detection
- Symbol presence (@, -, etc.)
- Redirecting patterns
- Subdomain count
- HTTPS usage
- Port analysis
- Domain registration length

#### **Advanced Lexical Features (18 features)**
- URL/Hostname/Path lengths
- Digit and special character counts
- Query parameter analysis
- Shannon entropy calculation
- TLD suspiciousness (tk, ml, ga, cf, gq)
- Hex encoding detection
- Sensitive keyword matching (login, bank, verify, etc.)
- File extension analysis
- Domain tokenization

### 2. Machine Learning Pipeline

```
URL Input
    ↓
Feature Extraction (30 features)
    ↓
Standardization (StandardScaler)
    ↓
    ├─→ Logistic Regression → Probabilities
    │
    └─→ XGBoost (600 trees) → Probabilities
         ↓
    Ensemble (Average Probabilities)
         ↓
    Threshold-based Classification
         ↓
    Result: Safe / Phishing
```

### 3. Heuristic Enhancement

Beyond ML predictions, additional heuristics detect:
- Domain-like patterns in URLs (e.g., `login.SkyPe.com` in path)
- Long hexadecimal strings
- Brand name spoofing (brand in path but not domain)
- Suspicious path structures

### 4. Browser Integration

- **Background Service Worker**: Runs ML predictions on URL changes
- **Content Script**: Extracts DOM-based features (optional)
- **Popup Interface**: Displays results with probabilities and feature values
- **Badge Indicators**: Visual warnings (PH/OK badges)

## 🚀 Installation

### For Users

1. Clone or download this repository
2. Open Chrome and navigate to `chrome://extensions/`
3. Enable "Developer mode"
4. Click "Load unpacked"
5. Select the `extension/` folder
6. The extension is now active!

### For Developers

1. **Training the Model**:
   ```bash
   cd ml
   pip install pandas numpy scikit-learn xgboost
   python ml_newds.py
   ```
   This generates `model.json` in the `ml/` directory.

2. **Updating Extension Model**:
   Copy `ml/model.json` to `extension/model.json`

3. **Testing**:
   - Load extension in Chrome
   - Visit various URLs (legitimate and suspicious)
   - Check popup for predictions

## 📊 Model Performance

- **Algorithm**: Ensemble (Logistic Regression + XGBoost)
- **Features**: 30 lexical and structural features
- **Training**: Stratified train-test split (80-20)
- **Threshold**: Optimized ensemble threshold for balanced precision/recall
- **Class Weighting**: Handles imbalanced dataset

## 🔍 Example Usage

1. Navigate to any website
2. Click the extension icon
3. View prediction:
   - **Green "Looks safe"**: Low phishing probability
   - **Red "Phishing suspected"**: High phishing probability
4. Check detailed probabilities and feature values

## 🛠️ Technical Stack

- **Frontend**: Chrome Extension API (Manifest V3)
- **Machine Learning**: 
  - Scikit-learn (Logistic Regression)
  - XGBoost (Gradient Boosting)
- **Language**: JavaScript (Extension), Python (Training)
- **Features**: StandardScaler normalization, ensemble methods

## 📁 Key Files

- `extension/background.js`: Core ML prediction logic
- `ml/ml_newds.py`: Model training and export
- `extension/popup.html/js`: User interface
- `extension/model.json`: Pre-trained model (30 features)

## 🔐 Privacy & Security

- **100% On-device Processing**: No data sent to external servers
- **Local Storage**: Only prediction results stored locally
- **No Tracking**: Zero analytics or user tracking
- **Open Source**: Fully transparent implementation

## 🎯 Use Cases

- Personal browsing protection
- Educational research on phishing detection
- Integration into security workflows
- Browser security enhancement

## 📝 License

This project is open source and available for educational and research purposes.

## 🤝 Contributing

Contributions are welcome! Areas for improvement:
- Additional feature extraction
- Model architecture improvements
- Performance optimization
- Multi-browser support

## 📧 Contact

For questions or issues, please open an issue on GitHub.

---

**Disclaimer**: This tool is for educational and research purposes. Always use multiple security layers and exercise caution when browsing.

