import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import LSTM, Dense, Dropout
from tensorflow.keras.utils import to_categorical
from sklearn.preprocessing import MinMaxScaler
from .pcap_processor import PCAPProcessor # Import processor for consistent feature engineering

class ModelTrainer:
    def __init__(self):
        self.processor = PCAPProcessor()

    def train_random_forest(self, training_df, test_size=0.2):
        # Assumes training_df has raw features and a 'label' column
        y = training_df['label']
        X_raw = training_df.drop('label', axis=1)
        
        # Use the SAME feature preparation as in prediction
        X_processed = self.processor.prepare_features(X_raw)

        # Align columns to handle cases where some features might be missing in a subset
        X_train, X_test, y_train, y_test = train_test_split(X_processed, y, test_size=test_size, random_state=42, stratify=y)
        
        model = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
        model.fit(X_train, y_train)
        
        y_pred = model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        return model, accuracy

    def train_lstm(self, training_df, seq_length=10, test_size=0.2):
        y = training_df['label']
        X_raw = training_df.drop('label', axis=1)
        
        # Use the SAME feature preparation
        X_processed = self.processor.prepare_features(X_raw)
        
        # Normalize features for LSTM
        scaler = MinMaxScaler()
        X_scaled = scaler.fit_transform(X_processed)
        
        # Create sequences
        X_seq, y_seq = [], []
        for i in range(len(X_scaled) - seq_length):
            X_seq.append(X_scaled[i:i + seq_length])
            y_seq.append(y.iloc[i + seq_length])
            
        X_seq = np.array(X_seq)
        y_seq_cat = to_categorical(np.array(y_seq), num_classes=4) # Assuming 4 classes

        X_train, X_test, y_train, y_test = train_test_split(X_seq, y_seq_cat, test_size=test_size, random_state=42)
        
        # Build LSTM model
        model = Sequential([
            LSTM(64, input_shape=(X_train.shape[1], X_train.shape[2]), return_sequences=True),
            Dropout(0.2),
            LSTM(32),
            Dropout(0.2),
            Dense(32, activation='relu'),
            Dense(4, activation='softmax') # 4 output classes
        ])
        
        model.compile(optimizer='adam', loss='categorical_crossentropy', metrics=['accuracy'])
        
        model.fit(X_train, y_train, epochs=10, batch_size=32, validation_data=(X_test, y_test), verbose=0)
        
        loss, accuracy = model.evaluate(X_test, y_test, verbose=0)
        
        return model, accuracy