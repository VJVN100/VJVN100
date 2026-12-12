1)# Handwritten Digit Recognition Using CNN

## Overview

This project implements a Convolutional Neural Network (CNN) using TensorFlow and Keras to recognize handwritten digits from 0 to 9.

The model uses the Scikit-learn Digits dataset, containing 1,797 images of handwritten digits, each with an image size of 8 × 8 pixels.

## Dataset

- Dataset: Scikit-learn Digits Dataset
- Total images: 1,797
- Image dimensions: 8 × 8 pixels
- Number of classes: 10 (digits 0–9)
- Training samples: 1,437
- Testing samples: 360

## Model Architecture

| Layer | Configuration |
|---|---|
| Input | 8 × 8 × 1 |
| Convolutional | 32 filters, 3 × 3, ReLU |
| Max Pooling | 2 × 2 |
| Flatten | Converts features into a vector |
| Dense | 64 neurons, ReLU |
| Output | 10 neurons, Softmax |

## Data Preparation

- Pixel values are normalized by dividing by 16.
- Images are reshaped into 8 × 8 × 1 format.
- Labels are converted into one-hot encoding.
- Dataset is split into 80% training and 20% testing.
- 20% of the training data is used for validation.

## Training Configuration

- Framework: TensorFlow / Keras
- Optimizer: Adam
- Loss function: Categorical Cross-Entropy
- Batch size: 32
- Epochs: 10
- Validation split: 20%

## Results and Output

The CNN model is trained to recognize handwritten digits from 0 to 9.

| Metric | Result |
|---|---:|
| Test Loss | [Enter actual output] |
| Test Accuracy | [Enter actual output] |

The model produces a probability distribution across the ten digit classes using Softmax. The digit with the highest probability is selected as the predicted output.

## Conclusion

The project demonstrates handwritten digit recognition using a CNN. It applies convolution, max pooling, flattening and dense layers to extract image features and classify handwritten digits into ten categories.

## Requirements

```bash
pip install numpy scikit-learn tensorflow
```

## How to Run

1. Open `handwritten-digit-recognition.ipynb` in Google Colab or Jupyter Notebook.
2. Install the required libraries.
3. Run all cells from top to bottom.
4. Review the training accuracy, validation accuracy, test loss and test accuracy.


2)# Breast Cancer Classification Using Artificial Neural Network

## Overview

This project implements an Artificial Neural Network (ANN) using TensorFlow and Keras to classify breast cancer cases as malignant or benign.

The model uses the Breast Cancer Wisconsin dataset available through Scikit-learn.

## Dataset

- Dataset: Breast Cancer Wisconsin Dataset
- Total samples: 569
- Input features: 30
- Output classes: 2
- Training samples: 455
- Testing samples: 114

## Model Architecture

| Layer | Configuration |
|---|---|
| Input | 30 features |
| Hidden Layer 1 | 16 neurons, ReLU |
| Hidden Layer 2 | 8 neurons, ReLU |
| Output Layer | 1 neuron, Sigmoid |

## Data Preparation

- Dataset is loaded using `load_breast_cancer()`.
- Features and target labels are separated.
- Data is divided into 80% training and 20% testing.
- StandardScaler is used for feature standardization.
- The scaler is fitted on training data and applied to testing data.

## Training Configuration

- Framework: TensorFlow / Keras
- Model: Sequential ANN
- Optimizer: Adam
- Loss function: Binary Cross-Entropy
- Batch size: 16
- Epochs: 5
- Hidden layer activation: ReLU
- Output activation: Sigmoid

## Results and Output

The ANN model predicts whether a breast cancer case is malignant or benign.

| Metric | Result |
|---|---:|
| Test Loss | [Enter actual output] |
| Test Accuracy | [Enter actual output] |

The sigmoid output produces a probability between 0 and 1.

The dataset labels are:
- 0 – Malignant
- 1 – Benign

The model uses the predicted probability to classify the input into one of the two categories.

## Conclusion

The project demonstrates binary classification using an Artificial Neural Network. It uses feature scaling, ReLU activation, sigmoid output and binary cross-entropy loss to classify breast cancer cases.

## Requirements

```bash
pip install numpy scikit-learn tensorflow
```

## How to Run

1. Open `ANN_Breast_Cancer.ipynb` in Google Colab or Jupyter Notebook.
2. Install the required libraries.
3. Run all cells from top to bottom.
4. Review the training progress, test loss and test accuracy.
