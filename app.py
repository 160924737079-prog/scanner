# ============================================================
# AI Vulnerability Scanner
# Streamlit Cyber Security Dashboard
# ============================================================


import streamlit as st
import pandas as pd
import plotly.graph_objects as go


from scanner import scan_website



# ------------------------------------------------------------
# Page Configuration
# ------------------------------------------------------------


st.set_page_config(

    page_title="AI Vulnerability Scanner",

    page_icon="🛡️",

    layout="wide"

)



# ------------------------------------------------------------
# Custom CSS
# ------------------------------------------------------------


st.markdown(

"""

<style>


body {

    background-color:#020617;

}


.main {

    background-color:#020617;

}



.title {

    font-size:45px;

    font-weight:800;

    color:#00ff99;

    text-align:center;

}



.subtitle {

    text-align:center;

    color:white;

    font-size:20px;

}



.card {

    background:#111827;

    padding:20px;

    border-radius:15px;

    border:1px solid #1f2937;

}



</style>


""",

unsafe_allow_html=True

)



# ------------------------------------------------------------
# Header
# ------------------------------------------------------------


st.markdown(

"""

<div class="title">

🛡️ AI Vulnerability Scanner

</div>


<div class="subtitle">

Machine Learning Based Website Security Analyzer

</div>


<br>

""",

unsafe_allow_html=True

)



# ------------------------------------------------------------
# URL Input
# ------------------------------------------------------------


st.markdown(

"### 🌐 Enter Website URL"

)



url = st.text_input(

    "Website URL",

    placeholder="https://example.com"

)



# ------------------------------------------------------------
# Scan Button
# ------------------------------------------------------------


if st.button(

    "🔍 Scan Website",

    use_container_width=True

):


    if url:


        with st.spinner(

            "Analyzing Website Security..."

        ):


            try:


                report = scan_website(

                    url

                )


                st.success(

                    "Security Scan Completed"

                )



                # ------------------------------------------------
                # Main Results
                # ------------------------------------------------


                col1,col2,col3 = st.columns(3)



                with col1:


                    st.metric(

                        "Prediction",

                        report["Prediction"]

                    )



                with col2:


                    st.metric(

                        "Confidence",

                        report["Confidence"]

                    )



                with col3:


                    st.metric(

                        "Threat Level",

                        report["Threat Level"]

                    )



                st.divider()



                # ------------------------------------------------
                # Risk Gauge
                # ------------------------------------------------


                risk = int(

                    report["Risk Score"]

                    .split("/")[0]

                )


                fig = go.Figure(

                    go.Indicator(

                        mode="gauge+number",

                        value=risk,

                        title={

                            "text":

                            "Security Risk Score"

                        },

                        gauge={

                            "axis":

                            {

                            "range":

                            [

                            0,

                            100

                            ]

                            }

                        }

                    )

                )


                st.plotly_chart(

                    fig,

                    use_container_width=True

                )



                # ------------------------------------------------
                # Security Features
                # ------------------------------------------------


                st.subheader(

                    "🔎 Detected Security Features"

                )


                features = pd.DataFrame(

                    report["Detected Features"].items(),

                    columns=[

                        "Feature",

                        "Value"

                    ]

                )


                st.dataframe(

                    features,

                    use_container_width=True

                )



                # ------------------------------------------------
                # Recommendations
                # ------------------------------------------------


                st.subheader(

                    "💡 Security Recommendations"

                )


                for item in report["Recommendations"]:


                    st.warning(

                        item

                    )



                # ------------------------------------------------
                # Report Download
                # ------------------------------------------------


                final_report = pd.DataFrame(

                    [

                    {

                    "URL":

                    report["URL"],


                    "Prediction":

                    report["Prediction"],


                    "Confidence":

                    report["Confidence"],


                    "Risk":

                    report["Risk Score"],


                    "Threat":

                    report["Threat Level"]

                    }

                    ]

                )



                csv = final_report.to_csv(

                    index=False

                )



                st.download_button(

                    "📄 Download Security Report",

                    csv,

                    "security_report.csv",

                    "text/csv"

                )



            except Exception as e:


                st.error(

                    f"Scanning Error: {e}"

                )


    else:


        st.warning(

            "Please enter a website URL"

        )



# ------------------------------------------------------------
# Footer
# ------------------------------------------------------------


st.markdown(

"""

<br><br>

<center>

<b>

AI Vulnerability Scanner

<br>

Cyber Security + Machine Learning Project

</b>

</center>

""",

unsafe_allow_html=True

)