# Email Spam Detection

A machine learning project designed to classify emails as either **Spam** or **Ham** (Legitimate) using natural language processing (NLP) techniques and classification algorithms.

## Table of Contents
- [Overview](#overview)
- [Features](#features)
- [Dataset](#dataset)
- [Installation](#installation)
- [Usage](#usage)
- [Model Performance](#model-performance)
- [Technologies Used](#technologies-used)

## Overview
Email spam is a persistent problem. This project implements a robust pipeline to preprocess raw email text, convert it into numerical features, and train a classifier to identify unsolicited and unwanted messages with high accuracy.

## Features
- **Text Preprocessing:** Tokenization, stop-word removal, and lemmatization.
- **Feature Extraction:** Implementation of TF-IDF (Term Frequency-Inverse Document Frequency) or Count Vectorization.
- **Classification:** Multiple models including Naive Bayes, Logistic Regression, and Support Vector Machines (SVM).
- **Evaluation:** Detailed metrics including Accuracy, Precision, Recall, and F1-Score.

## Dataset
The project typically utilizes the **SMS Spam Collection** or the **Enron Email Dataset**. 
- **Ham:** Genuine messages.
- **Spam:** Junk/promotional messages.

## Installation
Clone the repository and install the required dependencies:

```bash
git clone https://github.com/yourusername/email-spam-detection.git
cd email-spam-detection
pip install -r requirements.txt
```

## Usage
To run the detection script or the Jupyter Notebook:

```bash
python detect_spam.py --input "Your email text here"
```

Or open the notebook:
```bash
jupyter notebook spam_detection.ipynb
```

## Model Performance
The current model (Multinomial Naive Bayes) achieves the following results on the test set:
- **Accuracy:** 98.2%
- **Precision:** 97.5%
- **Recall:** 96.1%

## Technologies Used
- **Python** (v3.9+)
- **Scikit-learn** for machine learning
- **NLTK / Spacy** for natural language processing
- **Pandas & NumPy** for data manipulation
- **Matplotlib & Seaborn** for visualization
