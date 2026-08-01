# ============================================================
# AI Vulnerability Scanner
# Vulnerability Prediction Engine
# ============================================================


import joblib
import pandas as pd

import url_analyzer



# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------


MODEL_PATH = (
    "vulnerability_model.pkl"
)



# ------------------------------------------------------------
# Load ML Model
# ------------------------------------------------------------


model_data = joblib.load(

    MODEL_PATH

)


model = model_data["model"]

encoder = model_data["encoder"]

feature_names = model_data["features"]



# ------------------------------------------------------------
# Risk Level
# ------------------------------------------------------------


def risk_level(score):


    if score >= 80:

        return "Critical"


    elif score >= 60:

        return "High"


    elif score >= 40:

        return "Medium"


    else:

        return "Low"




# ------------------------------------------------------------
# Recommendations
# ------------------------------------------------------------


def security_recommendations(features):


    advice = []


    if features["has_https"] == 0:

        advice.append(
            "Enable HTTPS certificate"
        )


    if features["security_headers"] < 3:

        advice.append(
            "Add security headers"
        )


    if features["sql_pattern"] == 1:

        advice.append(
            "Protect against SQL Injection"
        )


    if features["xss_pattern"] == 1:

        advice.append(
            "Enable XSS protection"
        )


    if features["domain_age"] < 1:

        advice.append(
            "Verify domain reputation"
        )


    if len(advice) == 0:

        advice.append(
            "Website security looks good"
        )


    return advice




# ------------------------------------------------------------
# Add Missing ML Features
# ------------------------------------------------------------


def prepare_features(features):


    # Features expected by trained model

    default_features = {


        "redirects": 0,


        "open_ports": 0,


        "risk_score": 0

    }



    for key,value in default_features.items():


        if key not in features:

            features[key] = value



    return features




# ------------------------------------------------------------
# Main Scanner Function
# ------------------------------------------------------------


def scan_website(url):


    # Extract URL features

    features = url_analyzer.extract_features(

        url

    )


    # Add missing features

    features = prepare_features(

        features

    )



    # Convert dictionary to DataFrame

    input_data = pd.DataFrame(

        [

            features

        ]

    )



    # Arrange columns according to model

    input_data = input_data.reindex(

        columns=feature_names,

        fill_value=0

    )



    # Prediction

    prediction = model.predict(

        input_data

    )[0]



    probability = model.predict_proba(

        input_data

    )[0]



    confidence = round(

        max(probability) * 100,

        2

    )



    result = encoder.inverse_transform(

        [

            prediction

        ]

    )[0]



    # --------------------------------------------------------
    # Calculate Risk Score
    # --------------------------------------------------------


    risk_score = 0



    risk_score += (

        features["sql_pattern"]

        *

        30

    )


    risk_score += (

        features["xss_pattern"]

        *

        20

    )


    risk_score += (

        features["has_https"] == 0

    ) * 20



    risk_score += (

        features["security_headers"] < 3

    ) * 20



    risk_score += (

        features["ssl_valid"] == 0

    ) * 10



    if risk_score > 100:

        risk_score = 100




    # --------------------------------------------------------
    # Report
    # --------------------------------------------------------


    report = {


        "URL":

        url,


        "Prediction":

        result,


        "Confidence":

        f"{confidence}%",


        "Risk Score":

        f"{risk_score}/100",


        "Threat Level":

        risk_level(

            risk_score

        ),


        "Detected Features":

        features,


        "Recommendations":

        security_recommendations(

            features

        )

    }



    return report





# ------------------------------------------------------------
# Testing
# ------------------------------------------------------------


if __name__ == "__main__":


    website = (

        "http://secure-login-check.xyz"

    )


    report = scan_website(

        website

    )


    print("\n")

    print(

        "="*50

    )


    print(

        "AI Vulnerability Scanner Report"

    )


    print(

        "="*50

    )



    for key,value in report.items():


        print(

            "\n",

            key,

            ":",

            value

        )