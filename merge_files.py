import pandas as pd
import os
import glob

def merge_csv_files():
    """
    Finds all CSV files starting with 'Output' (case-insensitive),
    merges them, and saves the result to 'merged_output.csv'.
    """
    # Use glob to find all files matching the pattern 'Output*.csv'
    # This is case-insensitive on Windows but can be case-sensitive on other OS
    # A more robust way is to check manually
    current_directory = os.getcwd()
    all_files_in_dir = os.listdir(current_directory)
    
    files_to_merge = [f for f in all_files_in_dir if f.lower().startswith('output') and f.lower().endswith('.csv')]

    if not files_to_merge:
        print("Error: No 'Output*.csv' files were found in this directory.")
        print(f"Please make sure your data files are in: {current_directory}")
        return

    print("Found the following files to merge:")
    for file in files_to_merge:
        print(f" - {file}")

    # Read each CSV file into a list of DataFrames
    try:
        df_list = [pd.read_csv(file) for file in files_to_merge]
    except Exception as e:
        print(f"\nAn error occurred while reading the CSV files: {e}")
        return
        
    # Concatenate all DataFrames into a single one
    merged_df = pd.concat(df_list, ignore_index=True)

    # Save the final merged DataFrame
    output_filename = "merged_output.csv"
    merged_df.to_csv(output_filename, index=False)

    print(f"\n--- Merging Complete ---")
    print(f"Successfully merged {len(files_to_merge)} files into '{output_filename}'.")
    print("\nYou can now run 'python preprocess_data.py' to add labels.")


if __name__ == "__main__":
    merge_csv_files()
