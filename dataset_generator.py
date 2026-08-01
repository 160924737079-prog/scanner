# ============================================================
# AI Vulnerability Scanner
# Dataset Generator
# Creates realistic cybersecurity website vulnerability data
# ============================================================


import pandas as pd
import random
import string


# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------

TOTAL_RECORDS = 100000

OUTPUT_FILE = "vulnerability_dataset.csv"


# ------------------------------------------------------------
# Data Lists
# ------------------------------------------------------------


SAFE_DOMAINS = [
    "google.com",
    "microsoft.com",
    "amazon.com",
    "github.com",
    "linkedin.com",
    "stackoverflow.com"
]


RISKY_DOMAINS = [
    "secure-login-check.xyz",
    "free-gift-download.site",
    "bank-update-alert.online",
    "verify-account-login.top",
    "payment-confirmation.click"
]


SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "free",
    "gift",
    "bank",
    "password"
]


# ------------------------------------------------------------
# Helper Functions
# ------------------------------------------------------------


def random_special_chars():

    chars = "!@#$%^&*-=+"

    return random.randint(
        0,
        5
    )


def generate_url(vulnerable):

    if vulnerable:

        domain = random.choice(
            RISKY_DOMAINS
        )

        extra = random.choice(
            SUSPICIOUS_WORDS
        )

        return (
            "http://"
            + domain
            + "/"
            + extra
            + "?id=' OR 1=1"
        )


    else:

        domain = random.choice(
            SAFE_DOMAINS
        )

        return (
            "https://"
            + domain
            + "/home"
        )



def count_suspicious_words(url):

    count = 0

    for word in SUSPICIOUS_WORDS:

        if word in url.lower():

            count += 1


    return count



def calculate_risk(
        https,
        headers,
        sql,
        xss,
        ssl
):

    score = 0


    if https == 0:
        score += 20


    if headers < 3:
        score += 20


    if sql == 1:
        score += 30


    if xss == 1:
        score += 20


    if ssl == 0:
        score += 10


    return score



# ------------------------------------------------------------
# Dataset Generation
# ------------------------------------------------------------


data = []


for i in range(TOTAL_RECORDS):


    vulnerable = random.choice(
        [
            0,
            0,
            0,
            1
        ]
    )


    url = generate_url(
        vulnerable
    )


    url_length = len(url)


    dots_count = url.count(".")


    special_chars = (
        random_special_chars()
    )


    if vulnerable:

        https = random.choice(
            [0,1]
        )

        domain_age = random.randint(
            0,
            2
        )

        headers = random.randint(
            0,
            2
        )

        redirects = random.randint(
            2,
            8
        )

        ssl_valid = random.choice(
            [0,1]
        )

        sql_pattern = random.choice(
            [1,1,0]
        )

        xss_pattern = random.choice(
            [1,0]
        )

        open_ports = random.randint(
            3,
            15
        )


    else:

        https = 1

        domain_age = random.randint(
            5,
            25
        )

        headers = random.randint(
            4,
            8
        )

        redirects = random.randint(
            0,
            2
        )

        ssl_valid = 1

        sql_pattern = 0

        xss_pattern = 0

        open_ports = random.randint(
            0,
            3
        )


    suspicious_count = (
        count_suspicious_words(url)
    )


    risk_score = calculate_risk(

        https,

        headers,

        sql_pattern,

        xss_pattern,

        ssl_valid

    )


    label = (
        "Vulnerable"
        if risk_score >= 40
        else
        "Safe"
    )


    data.append(

        [

        url,

        url_length,

        dots_count,

        special_chars,

        https,

        domain_age,

        headers,

        redirects,

        suspicious_count,

        ssl_valid,

        sql_pattern,

        xss_pattern,

        open_ports,

        risk_score,

        label

        ]

    )



# ------------------------------------------------------------
# Save Dataset
# ------------------------------------------------------------


columns = [

"url",

"url_length",

"dots_count",

"special_chars",

"has_https",

"domain_age",

"security_headers",

"redirects",

"suspicious_words",

"ssl_valid",

"sql_pattern",

"xss_pattern",

"open_ports",

"risk_score",

"label"

]


df = pd.DataFrame(

    data,

    columns=columns

)



df.to_csv(

    OUTPUT_FILE,

    index=False

)



print(
    "Dataset Generated Successfully"
)

print(
    "Records:",
    len(df)
)

print(
    "Saved:",
    OUTPUT_FILE
)