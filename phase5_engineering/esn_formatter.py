import pandas as pd
import numpy as np

import os

# 1. Load the raw data you extracted from InfluxDB
try:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    input_path = os.path.join(os.path.dirname(script_dir), "phase4_extraction", "raw_features.csv")
    df = pd.read_csv(input_path)
except FileNotFoundError:
    print(f"Error: Run build_dataset.py first. Could not find {input_path}")
    exit()

print("Raw Data Loaded. Starting Feature Engineering...")

# 2. Integer Encoding: Create a dictionary to map text rules to integers
# We dynamically assign a unique integer to every unique Falco rule
unique_rules = df['rule'].unique()
rule_to_id = {rule: idx + 1 for idx, rule in enumerate(unique_rules)}

# Apply the mapping
df['syscall_id'] = df['rule'].map(rule_to_id)

# 3. Labeling: Convert Priority to a Target Class
# If priority is High/Critical/Error, label it 'Malware/Anomaly'. Otherwise 'Normal'.
def assign_label(priority):
    priority = str(priority).lower()
    if priority in ['emergency', 'alert', 'critical', 'error', 'warning']:
        return 'Anomaly'
    return 'Normal'

df['target_label'] = df['priority'].apply(assign_label)

# 4. Sequence Windowing (The magic step)
SEQUENCE_LENGTH = 10 # Matching your 010_5.csv format
esn_dataset = []

# Group the events by the specific container they happened in
grouped_containers = df.groupby('container.id')

for container_id, group in grouped_containers:
    # Sort chronologically
    group = group.sort_values(by='_time')
    
    # Extract the numerical IDs and labels
    event_sequence = group['syscall_id'].tolist()
    label_sequence = group['target_label'].tolist()
    
    # Slice into chunks of 10
    for i in range(0, len(event_sequence) - SEQUENCE_LENGTH + 1, SEQUENCE_LENGTH):
        window_events = event_sequence[i:i + SEQUENCE_LENGTH]
        # Assign the label of the most severe event in this window
        window_label = 'Anomaly' if 'Anomaly' in label_sequence[i:i + SEQUENCE_LENGTH] else 'Normal'
        
        # Append to our final dataset
        esn_dataset.append(window_events + [window_label])

# 5. Export to CSV (Formatted exactly like your Kaggle ESN script expects)
if esn_dataset:
    # Create columns: 0 to 9 for events, plus 'Label'
    columns = [str(i) for i in range(SEQUENCE_LENGTH)] + ['Label']
    esn_df = pd.DataFrame(esn_dataset, columns=columns)
    output_path = os.path.join(script_dir, "kubernetes_esn_training_data.csv")
    esn_df.to_csv(output_path, index=False, header=False)
    
    print("\nSUCCESS! Data transformed for ESN.")
    print(f"Generated {len(esn_df)} sequences of length {SEQUENCE_LENGTH}.")
    print("Preview of ESN-Ready Data:")
    print(esn_df.head(5).to_string())
else:
    print("\nNot enough data to create a sequence of 10. Generate more alerts in Kubernetes!")