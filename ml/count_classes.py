# count_classes.py
import pandas as pd

# ✅ Update the correct CSV path
CSV_PATH = r"C:\Users\vanim\Downloads\archive (2)\phishing.csv"

# Load the dataset
df = pd.read_csv(CSV_PATH)

# Drop 'Index' column if present
if 'Index' in df.columns:
    df = df.drop(columns=['Index'])

# Show raw class distribution
print("Raw value counts for 'class':")
print(df['class'].value_counts(dropna=False))

# Correct interpretation based on dataset:
# -1 → Legitimate (Not Phished)
#  1 → Phished URL
legit = (df['class'] == -1).sum()
phish = (df['class'] == 1).sum()
total = len(df)

print(f"Legitimate (class == -1): {legit}")
print(f"Phished URLs (class == 1): {phish}")
print(f"Total URLs: {total}")
print(f"\nPhishing percentage: {phish / total * 100:.2f}%")
print(f"Legitimate percentage: {legit / total * 100:.2f}%")
