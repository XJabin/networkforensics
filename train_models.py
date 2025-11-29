import pandas as pd
from utils.model_trainer import ModelTrainer
import joblib

def train_and_save_models():
    # Load sample training data
    try:
        df = pd.read_csv('data/training_data.csv')
        
        # Train Random Forest
        trainer = ModelTrainer()
        print("Training Random Forest model...")
        rf_model, rf_accuracy, rf_report = trainer.train_random_forest(df)
        print(f"Random Forest accuracy: {rf_accuracy:.2f}")
        print(rf_report)
        
        # Save Random Forest
        joblib.dump(rf_model, 'models/random_forest.pkl')
        print("Saved Random Forest model")
        
        # Train LSTM
        print("\nTraining LSTM model...")
        lstm_model, lstm_accuracy, lstm_history = trainer.train_lstm(df)
        print(f"LSTM accuracy: {lstm_accuracy:.2f}")
        
        # Save LSTM
        lstm_model.save('models/lstm.h5')
        print("Saved LSTM model")
        
    except Exception as e:
        print(f"Error during training: {str(e)}")

if __name__ == "__main__":
    train_and_save_models()