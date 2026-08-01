# ============================================================
# AI Vulnerability Scanner
# URL Feature Extraction Engine
# ============================================================


import re
import requests
import whois
from urllib.parse import urlparse
from datetime import datetime



# ------------------------------------------------------------
# Suspicious Keywords
# ------------------------------------------------------------


SUSPICIOUS_WORDS = [

    "login",
    "verify",
    "update",
    "secure",
    "account",
    "password",
    "bank",
    "payment",
    "free",
    "gift"

]



# ------------------------------------------------------------
# URL Length
# ------------------------------------------------------------


def get_url_length(url):

    return len(url)



# ------------------------------------------------------------
# Count dots
# ------------------------------------------------------------


def get_dot_count(url):

    return url.count(".")



# ------------------------------------------------------------
# Special Characters
# ------------------------------------------------------------


def get_special_char_count(url):

    special = re.findall(
        r"[@_!#$%^&*()<>?/\\|}{~:-]",
        url
    )

    return len(special)



# ------------------------------------------------------------
# HTTPS Checker
# ------------------------------------------------------------


def check_https(url):

    if url.startswith(
        "https://"
    ):

        return 1

    return 0



# ------------------------------------------------------------
# Suspicious Word Detection
# ------------------------------------------------------------


def detect_suspicious_words(url):

    count = 0


    for word in SUSPICIOUS_WORDS:

        if word in url.lower():

            count += 1


    return count



# ------------------------------------------------------------
# Domain Age Checker
# ------------------------------------------------------------


def get_domain_age(url):

    try:

        domain = urlparse(
            url
        ).netloc


        info = whois.whois(
            domain
        )


        creation = info.creation_date


        if isinstance(
            creation,
            list
        ):

            creation = creation[0]


        if creation:


            age = (
                datetime.now()
                -
                creation
            ).days // 365


            return age


    except:


        pass


    return 0



# ------------------------------------------------------------
# Security Header Scanner
# ------------------------------------------------------------


def check_security_headers(url):

    required_headers = [

        "Content-Security-Policy",

        "Strict-Transport-Security",

        "X-Frame-Options",

        "X-XSS-Protection"

    ]


    count = 0


    try:

        response = requests.get(

            url,

            timeout=5

        )


        headers = response.headers


        for header in required_headers:

            if header in headers:

                count += 1


    except:


        pass



    return count



# ------------------------------------------------------------
# SSL Certificate Check
# ------------------------------------------------------------


def check_ssl(url):


    try:

        if url.startswith(
            "https://"
        ):

            return 1


    except:

        pass


    return 0



# ------------------------------------------------------------
# SQL Injection Pattern Check
# ------------------------------------------------------------


def detect_sql_pattern(url):


    patterns = [

        "' OR 1=1",

        "UNION SELECT",

        "DROP TABLE",

        "--",

        "'='"

    ]


    for pattern in patterns:


        if pattern.lower() in url.lower():

            return 1


    return 0



# ------------------------------------------------------------
# XSS Pattern Check
# ------------------------------------------------------------


def detect_xss(url):


    patterns = [

        "<script>",

        "javascript:",

        "alert(",

        "onerror="

    ]


    for pattern in patterns:


        if pattern.lower() in url.lower():

            return 1


    return 0



# ------------------------------------------------------------
# Main Feature Extractor
# ------------------------------------------------------------


def extract_features(url):


    features = {}


    features["url_length"] = (
        get_url_length(url)
    )


    features["dots_count"] = (
        get_dot_count(url)
    )


    features["special_chars"] = (
        get_special_char_count(url)
    )


    features["has_https"] = (
        check_https(url)
    )


    features["domain_age"] = (
        get_domain_age(url)
    )


    features["security_headers"] = (
        check_security_headers(url)
    )


    features["suspicious_words"] = (
        detect_suspicious_words(url)
    )


    features["ssl_valid"] = (
        check_ssl(url)
    )


    features["sql_pattern"] = (
        detect_sql_pattern(url)
    )


    features["xss_pattern"] = (
        detect_xss(url)
    )


    return features



# ------------------------------------------------------------
# Testing
# ------------------------------------------------------------


if __name__ == "__main__":


    test_url = (

        "https://example.com/login"

    )


    result = extract_features(

        test_url

    )


    print(
        "\nSecurity Features\n"
    )


    for key,value in result.items():

        print(
            key,
            ":",
            value
        )