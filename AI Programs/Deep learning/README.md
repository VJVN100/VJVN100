# Iris MLP From Scratch

## Description
Implementation of a Multi-Layer Perceptron (MLP) neural network from scratch using Python to classify Iris flower species.

## Concepts Covered
- Artificial Neural Networks (ANN)
- Multi-Layer Perceptron (MLP)
- Forward Propagation
- Backpropagation
- Gradient Descent
- Activation Functions
- Model Training and Evaluation

## Dataset
Iris Dataset – contains three flower classes:
- Setosa
- Versicolor
- Virginica

## Technologies Used
- Python
- NumPy
- Pandas
- Matplotlib
- Scikit-learn

## File
`Iris_MLP_From_Scratch.ipynb`

## Results and Output

### Final Model Performance

The NumPy-based Multi-Layer Perceptron (MLP) was evaluated using the test dataset and compared with Scikit-learn's MLP implementation.

| Model | Test Accuracy |
|---|---:|
| NumPy MLP (from scratch) | 91.30% |
| Scikit-learn MLP | 100.00% |

- NumPy MLP correctly classified **21 out of 23 test samples**.
- Best recorded validation accuracy: **90.91%**.
- Setosa samples were classified correctly.
- Two Versicolor samples were incorrectly predicted as Virginica.

### Hyperparameter Experiment Results

| Experiment | Configuration | Validation Accuracy |
|---|---|---:|
| Learning Rate | 0.001 | 77.27% |
| Learning Rate | 0.01 | 90.91% |
| Learning Rate | 0.1 | 90.91% |
| Activation | Sigmoid | 90.91% |
| Activation | ReLU | 86.36% |
| Activation | Tanh | 90.91% |
| Architecture | (8,) | 90.91% |
| Architecture | (8, 6) | 90.91% |
| Architecture | (16, 8, 6) | 86.36% |
| Batch Size | 8 | 90.91% |
| Batch Size | 16 | 90.91% |
| Batch Size | 32 | 86.36% |

### Generated Visualizations

The notebook generates and saves the following visualizations in the `visualizations/` folder:

1. Feature Histograms
2. Pair Plot of Iris Features
3. Feature Correlation Heatmap
4. Confusion Matrix
5. Training Loss Curve
6. Training and Validation Accuracy Curves
7. PCA Decision Boundary

It also saves CSV files containing the hyperparameter experiment results and final model comparison.

### Conclusion

The project successfully implements an Artificial Neural Network using NumPy without relying on deep-learning frameworks. The model achieved **91.30% test accuracy**, demonstrating the practical implementation of forward propagation, backpropagation, activation functions, and mini-batch gradient descent for Iris flower classification.

## Objective
To understand how neural networks work internally by implementing the MLP training process without relying on deep learning frameworks.
