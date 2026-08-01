# ============================================================
# AI Vulnerability Scanner
# Machine Learning Model Training
# Random Forest Classifier
# ============================================================


import pandas as pd
import joblib


from sklearn.model_selection import train_test_split

from sklearn.ensemble import RandomForestClassifier

from sklearn.preprocessing import LabelEncoder

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)



# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------


DATASET_PATH = (
    "vulnerability_dataset.csv"
)


MODEL_PATH = (
    "vulnerability_model.pkl"
)



# ------------------------------------------------------------
# Load Dataset
# ------------------------------------------------------------


print("\nLoading Dataset...\n")


df = pd.read_csv(
    DATASET_PATH
)


print(
    "Dataset Shape:",
    df.shape
)



# ------------------------------------------------------------
# Separate Features and Target
# ------------------------------------------------------------


X = df.drop(

    [
        "url",
        "label"

    ],

    axis=1

)


y = df["label"]



# ------------------------------------------------------------
# Encode Target Labels
# ------------------------------------------------------------


encoder = LabelEncoder()


y = encoder.fit_transform(
    y
)


# Safe       = 0
# Vulnerable = 1


print(
    "\nClasses:",
    encoder.classes_
)



# ------------------------------------------------------------
# Train Test Split
# ------------------------------------------------------------


X_train, X_test, y_train, y_test = train_test_split(

    X,

    y,

    test_size=0.20,

    random_state=42,

    stratify=y

)



# ------------------------------------------------------------
# Create Model
# ------------------------------------------------------------


print(
    "\nTraining Random Forest Model...\n"
)


model = RandomForestClassifier(

    n_estimators=150,

    max_depth=15,

    random_state=42,

    n_jobs=-1

)



# ------------------------------------------------------------
# Train
# ------------------------------------------------------------


model.fit(

    X_train,

    y_train

)



# ------------------------------------------------------------
# Prediction
# ------------------------------------------------------------


prediction = model.predict(

    X_test

)



# ------------------------------------------------------------
# Evaluation
# ------------------------------------------------------------


accuracy = accuracy_score(

    y_test,

    prediction

)


print(
    "Model Accuracy:",
    round(
        accuracy * 100,
        2
    ),
    "%"
)



print(
    "\nClassification Report\n"
)


print(

    classification_report(

        y_test,

        prediction,

        target_names=encoder.classes_

    )

)



print(
    "\nConfusion Matrix\n"
)


print(

    confusion_matrix(

        y_test,

        prediction

    )

)



# ------------------------------------------------------------
# Save Model
# ------------------------------------------------------------


model_package = {


    "model":

    model,


    "encoder":

    encoder,


    "features":

    list(X.columns)


}



joblib.dump(

    model_package,

    MODEL_PATH

)



print(
    "\nModel Saved Successfully"
)


print(
    "File:",
    MODEL_PATH
)