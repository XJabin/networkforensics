import pandas as pd
import os

# --- Configuration ---
# The name of the file you want to process
INPUT_FILENAME = "merged_output.csv" 
# The name of the new file that will be created with labels
OUTPUT_FILENAME = "training_data_with_labels.csv"
# The keyword to identify malicious samples in the Filename column
MALICIOUS_KEYWORD = "Spyware"

def create_labels(input_file, output_file):
    """
    Reads a CSV file, adds a 'label' column based on a keyword in the 'Filename'
    column, and saves the result to a new CSV file.
    """
    # Check if the input file exists
    if not os.path.exists(input_file):
        print(f"Error: Input file not found at '{input_file}'")
        print("Please make sure 'merged_output.csv' is in the same directory as this script.")
        return

    print(f"Reading data from '{input_file}'...")
    df = pd.read_csv(input_file)

    # Check if 'Filename' column exists
    if 'Filename' not in df.columns:
        print("Error: 'Filename' column not found in the CSV file.")
        return

    print(f"Creating 'label' column based on the keyword: '{MALICIOUS_KEYWORD}'")
    
    # Create the 'label' column.
    # df['Filename'].str.contains(MALICIOUS_KEYWORD, case=False, na=False) returns True/False.
    # .astype(int) converts True to 1 and False to 0.
    df['label'] = df['Filename'].str.contains(MALICIOUS_KEYWORD, case=False, na=False).astype(int)

    # We don't need the Filename column for training, so we can drop it.
    # The model trainer expects only numerical data and the label.
    df_for_training = df.drop(columns=['Filename'])

    # Save the new dataframe to a CSV file
    df_for_training.to_csv(output_file, index=False)
    
    # Print a summary
    label_counts = df['label'].value_counts()
    print("\n--- Processing Complete ---")
    print(f"New file saved as: '{output_file}'")
    print("Label distribution:")
    print(f"  - Normal (0): {label_counts.get(0, 0)} rows")
    print(f"  - Malicious (1): {label_counts.get(1, 0)} rows")
    print("\nYou can now use this new file to train your model in the analyzer application.")


if __name__ == "__main__":
    create_labels(INPUT_FILENAME, OUTPUT_FILENAME)

