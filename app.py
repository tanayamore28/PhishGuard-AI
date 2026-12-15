import streamlit as st
import pandas as pd
import joblib
import re
import ipaddress
from urllib.parse import urlparse

# Page configuration
st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide"
)
# Load custom CSS
with open("static/style.css", "r") as f:
    st.markdown(
        f"<style>{f.read()}</style>",
        unsafe_allow_html=True
    )
# Load trained model
@st.cache_resource
def load_model():
    model = joblib.load("models/phishguard_model.pkl")
    feature_names = joblib.load("models/feature_names.pkl")
    return model, feature_names

model, feature_names = load_model()

# Application title
st.title("🛡️ PhishGuard AI")
st.subheader("AI-Powered Phishing URL Detection")
st.write("Check whether a URL appears legitimate or potentially phishing using Machine Learning.")

# URL Feature Extraction

def extract_features(url):

    original_url = str(url).strip()

    if not original_url.startswith(("http://", "https://")):
        original_url = "http://" + original_url

    parsed = urlparse(original_url)
    domain = parsed.hostname or ""

    try:
        ipaddress.ip_address(domain)
        is_ip = 1
    except ValueError:
        is_ip = 0

    features = {
        "URLLength": len(original_url),
        "DomainLength": len(domain),
        "IsDomainIP": is_ip,
        "TLDLength": len(domain.split(".")[-1]) if domain else 0,
        "NoOfSubDomain": max(len(domain.split(".")) - 2, 0),
        "NoOfLettersInURL": sum(c.isalpha() for c in original_url),
        "NoOfDigitsInURL": sum(c.isdigit() for c in original_url),
        "NoOfEqualsInURL": original_url.count("="),
        "NoOfQMarkInURL": original_url.count("?"),
        "NoOfAmpersandInURL": original_url.count("&"),
        "NoOfDots": original_url.count("."),
        "HasHTTPS": int(parsed.scheme == "https"),
        "HasAtSymbol": int("@" in original_url),
        "HasHyphen": int("-" in domain),
        "NoOfObfuscatedChar": len(
            re.findall(r"%[0-9a-fA-F]{2}", original_url)
        )
    }

    return features

    # URL Scanner

st.markdown("---")
st.header("🔍 Scan a Website URL")

url_input = st.text_input(
    "Enter Website URL",
    placeholder="https://example.com"
)

if st.button("Scan URL", type="primary"):

    if not url_input.strip():
        st.warning("Please enter a URL.")

    else:
        try:
            features = extract_features(url_input)
            

            # Arrange features in the model's expected order
            input_data = pd.DataFrame(
                [features],
                columns=feature_names
            )

            # Predict website category
            prediction = model.predict(input_data)[0]

            # Calculate phishing probability
            probabilities = model.predict_proba(input_data)[0]
            phishing_index = list(model.classes_).index(0)
            phishing_probability = probabilities[phishing_index] * 100

            st.markdown("### Scan Result")

            if prediction == 0:
                st.error("⚠️ Potential Phishing URL Detected")
            else:
                st.success("✅ Likely Legitimate URL")

            st.metric(
                "Phishing Probability",
                f"{phishing_probability:.2f}%"
            )

            st.caption(
                "This is a machine-learning estimate based on URL features, "
                "not a guarantee of website safety."
            )

        except Exception as e:
            st.error(f"Unable to scan URL: {e}")