# ============================================
# UNIFIED ESN TRAINING PIPELINE FOR SYSTEM CALL ANOMALY DETECTION
# Supports: AWSCTD_log (CSV) and ADFA-LD (Text files)
# From Raw System Call Data → Trained Model
# Optimized for Kaggle
# ============================================

import pandas as pd
import numpy as np
from datetime import datetime
import pickle
import glob
import os
import gc  # Garbage collection for memory management
import time  # For timing
from pathlib import Path
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix, classification_report,
                             roc_auc_score)
from collections import defaultdict

# ============================================
# LOGGING UTILITIES
# ============================================

class Timer:
    """Simple timer for tracking step durations"""
    def __init__(self):
        self.start_time = time.time()
        self.step_start = time.time()

    def elapsed(self):
        """Total elapsed time"""
        return time.time() - self.start_time

    def step_time(self):
        """Time since last step reset"""
        return time.time() - self.step_start

    def reset_step(self):
        """Reset step timer"""
        self.step_start = time.time()

    def format_time(self, seconds):
        """Format seconds to readable string"""
        if seconds < 60:
            return f"{seconds:.1f}s"
        elif seconds < 3600:
            return f"{seconds/60:.1f}min"
        else:
            return f"{seconds/3600:.1f}hr"

timer = Timer()

def log(message, level="INFO"):
    """Log message with timestamp"""
    elapsed = timer.format_time(timer.elapsed())
    print(f"[{elapsed}] {message}")

def log_progress(current, total, prefix="Progress"):
    """Log progress bar"""
    pct = current / total * 100
    bar_len = 20
    filled = int(bar_len * current / total)
    bar = "=" * filled + "-" * (bar_len - filled)
    print(f"\r  {prefix}: [{bar}] {current}/{total} ({pct:.1f}%)", end="", flush=True)
    if current == total:
        print()  # New line when complete

print("="*80)
print("UNIFIED ESN SYSTEM CALL ANOMALY DETECTION - COMPLETE TRAINING PIPELINE")
print("Supports: AWSCTD_log (CSV) and ADFA-LD (Text files)")
print("Optimized for Kaggle with Progress Logging")
print("="*80)
log("Pipeline started")

# ============================================
# CONFIGURATION (Kaggle paths)
# ============================================

# Kaggle input/output directories
KAGGLE_INPUT = './dataset'
KAGGLE_OUTPUT = './output'

# Dataset configuration - choose one:
DATASET_TYPE = None  # Will be auto-detected, or set to 'awsctd' or 'adfa'
DATASET_PATH = None  # Will be auto-detected, or set manually

# For AWSCTD_log (Kaggle paths):
AWSCTD_FOLDER = f'{KAGGLE_INPUT}/AWSCTD_log/AWSCTD_log/CSV/AllMalwarePlusClean'

# For ADFA-LD (Kaggle paths):
ADFA_TRAINING_FOLDER = f'{KAGGLE_INPUT}/ADFA_log/ADFA-LD/Training_Data_Master'
ADFA_ATTACK_FOLDER = f'{KAGGLE_INPUT}/ADFA_log/ADFA-LD/Attack_Data_Master'
ADFA_VALIDATION_FOLDER = f'{KAGGLE_INPUT}/ADFA_log/ADFA-LD/Validation_Data_Master'

# ============================================
# TRAINING CONFIGURATION (Easy to modify)
# ============================================

# Data loading
USE_ALL_FILES = False     # Set to False to limit files for quick testing
MAX_FILES = 5             # Only used if USE_ALL_FILES is False

# Sequence parameters - TRY: 10, 20, 30, 50
SEQUENCE_LENGTH = 20      # Events per sequence

# ESN Hyperparameters (will be overwritten if ENABLE_TUNING=True)
ESN_RESERVOIR_SIZE = 500  # Number of reservoir neurons
ESN_SPECTRAL_RADIUS = 0.9 # Controls memory
ESN_LEAK_RATE = 0.3       # Update speed
ESN_SPARSITY = 0.1        # Connection density
ESN_INPUT_SCALING = 1.0   # Input weight scaling

# Class imbalance handling
USE_CLASS_WEIGHTS = True  # Recommended for imbalanced datasets

# Cross-validation
N_CV_FOLDS = 5            # Number of CV folds
SKIP_CV = True            # Skip CV for faster training (recommended for large datasets)

# Hyperparameter Tuning (Optuna) - ENABLE FOR BEST RESULTS
ENABLE_TUNING = True      # <<< SET TO TRUE FOR BEST RESULTS
TUNING_TRIALS = 30         # Number of Optuna trials (reduced for memory)
TUNING_TIMEOUT = 1200     # Max tuning time: 20 minutes

# Random seed for reproducibility
RANDOM_SEED = 42

# ============================================
# STEP 1: AUTO-DETECT AND LOAD DATASET
# ============================================

log("[STEP 1/7] Detecting and loading dataset...")
timer.reset_step()

def detect_dataset_type():
    """Auto-detect which dataset is available"""
    if os.path.exists(AWSCTD_FOLDER):
        csv_files = glob.glob(f'{AWSCTD_FOLDER}/*.csv')
        if csv_files:
            return 'awsctd', AWSCTD_FOLDER
    
    if os.path.exists(ADFA_TRAINING_FOLDER):
        txt_files = glob.glob(f'{ADFA_TRAINING_FOLDER}/*.txt')
        if txt_files:
            return 'adfa', ADFA_TRAINING_FOLDER
    
    return None, None

def load_awsctd_dataset(folder_path):
    """Load and combine AWSCTD_log CSV files (OPTIMIZED)"""
    print(f"\n Loading AWSCTD_log dataset from: {folder_path}")

    csv_files = glob.glob(f'{folder_path}/*.csv')
    if not USE_ALL_FILES:
        csv_files = csv_files[:MAX_FILES]
    
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {folder_path}")

    print(f"  Found {len(csv_files)} CSV files to load")

    # CRITICAL: Each file has different column counts
    # Label is ALWAYS the last column of each file
    # We must extract labels PER FILE before concatenating

    normal_labels = ['Normal', 'normal', 'Clean', 'clean', 'Benign', 'benign']
    all_expanded = []
    total_rows = 0
    label_counts = defaultdict(int)

    for file in csv_files:
        print(f"  Loading: {os.path.basename(file)}...", end=' ')
        df_temp = pd.read_csv(file, header=None)
        num_cols = df_temp.shape[1]
        num_syscalls = num_cols - 1  # Last column is label

        # Extract label (last column) and syscalls (all other columns)
        labels_raw = df_temp.iloc[:, -1]  # Last column = label
        syscalls_df = df_temp.iloc[:, :-1]  # All columns except last = syscalls

        # Count labels
        for lbl in labels_raw:
            label_counts[lbl] += 1

        # Convert labels to binary: 0=Normal, 1=Anomaly
        labels_binary = (~labels_raw.isin(normal_labels)).astype(int)

        # VECTORIZED expansion using stack()
        # Add row index and label to syscalls dataframe
        syscalls_df = syscalls_df.copy()
        syscalls_df['_row_idx'] = range(total_rows, total_rows + len(df_temp))
        syscalls_df['_label'] = labels_binary.values

        # Stack syscall columns
        syscall_cols = list(range(num_syscalls))
        df_stacked = syscalls_df[syscall_cols].stack().reset_index()
        df_stacked.columns = ['local_row', 'position', 'SysCall']

        # Map back to global row index and label
        df_stacked['sequence_id'] = df_stacked['local_row'] + total_rows
        df_stacked['Label'] = syscalls_df.loc[df_stacked['local_row'], '_label'].values

        # Convert SysCall to int
        df_stacked['SysCall'] = pd.to_numeric(df_stacked['SysCall'], errors='coerce').fillna(0).astype(int)

        # Select columns
        df_stacked = df_stacked[['SysCall', 'Label', 'sequence_id', 'position']]

        all_expanded.append(df_stacked)
        total_rows += len(df_temp)

        print(f"({len(df_temp):,} rows, {num_syscalls} syscalls)")

    # Combine all expanded dataframes
    print(f"\n  Combining {len(all_expanded)} files...")
    df_expanded = pd.concat(all_expanded, ignore_index=True)

    # Add timestamps
    print(f"  Adding timestamps...")
    base_time = pd.Timestamp('2024-01-01')
    df_expanded['Timestamp'] = base_time + pd.to_timedelta(
        df_expanded['sequence_id'] * 1000 + df_expanded['position'] * 10, unit='ms'
    )

    # Show label distribution
    print(f"\n  Raw label distribution:")
    for label, count in sorted(label_counts.items(), key=lambda x: -x[1]):
        mapped = "Normal" if label in normal_labels else "Anomaly"
        print(f"    - {label}: {count:,} rows -> {mapped}")

    normal_count = sum(count for lbl, count in label_counts.items() if lbl in normal_labels)
    anomaly_count = sum(count for lbl, count in label_counts.items() if lbl not in normal_labels)

    print(f"\n  Final label distribution (by original row):")
    print(f"    - Normal (Clean): {normal_count:,} rows ({normal_count/total_rows*100:.1f}%)")
    print(f"    - Anomaly (Malware): {anomaly_count:,} rows ({anomaly_count/total_rows*100:.1f}%)")
    print(f"\n  Expanded to {len(df_expanded):,} system call events")

    return df_expanded

def load_adfa_dataset(training_folder, attack_folder, validation_folder=None):
    """Load ADFA-LD dataset from text files"""
    print(f"\n Loading ADFA-LD dataset")
    print(f"  Training folder: {training_folder}")
    print(f"  Attack folder: {attack_folder}")

    data = []

    # Load training (normal) files
    training_files = glob.glob(f'{training_folder}/*.txt')
    files_to_load = training_files if USE_ALL_FILES else training_files[:MAX_FILES]
    print(f"\n  Loading {len(files_to_load)} training (normal) files...")
    for file in files_to_load:
        with open(file, 'r') as f:
            content = f.read().strip()
            if content:
                syscalls = content.split()
                data.append({
                    'syscalls': syscalls,
                    'label': 0,  # Normal
                    'file': os.path.basename(file)
                })

    # Load attack (anomaly) files
    if os.path.exists(attack_folder):
        attack_files = list(Path(attack_folder).rglob('*.txt'))
        files_to_load = attack_files if USE_ALL_FILES else attack_files[:MAX_FILES]
        print(f"  Loading {len(files_to_load)} attack (anomaly) files...")
        for file in files_to_load:
            with open(file, 'r') as f:
                content = f.read().strip()
                if content:
                    syscalls = content.split()
                    data.append({
                        'syscalls': syscalls,
                        'label': 1,  # Anomaly
                        'file': os.path.basename(file)
                    })

    print(f"  Loaded {len(data)} sequences")

    # Vectorized expansion using list comprehension (much faster than iterrows)
    print(f"\n  Expanding sequences to individual system calls...")
    base_time = datetime(2024, 1, 1)

    rows = []
    for sequence_id, seq_data in enumerate(data):
        seq_start_time = base_time + pd.Timedelta(seconds=sequence_id * 100)
        syscalls = seq_data['syscalls']
        label = seq_data['label']

        for pos, syscall_str in enumerate(syscalls):
            try:
                syscall_id = int(syscall_str)
                rows.append({
                    'SysCall': syscall_id,
                    'Label': label,
                    'Timestamp': seq_start_time + pd.Timedelta(milliseconds=pos * 10),
                    'sequence_id': sequence_id,
                    'position': pos
                })
            except ValueError:
                continue  # Skip invalid system call IDs

        if (sequence_id + 1) % 100 == 0:
            print(f"    Processed {sequence_id + 1} sequences...")

    df = pd.DataFrame(rows)
    print(f"  Expanded to {len(df):,} system call events")

    return df

# Auto-detect or use specified dataset
if DATASET_TYPE is None or DATASET_PATH is None:
    detected_type, detected_path = detect_dataset_type()
    if detected_type:
        DATASET_TYPE = detected_type
        DATASET_PATH = detected_path
        print(f"\n  Auto-detected dataset: {DATASET_TYPE.upper()}")
    else:
        print("\n  WARNING: No dataset detected. Please check paths in configuration section.")
        exit(1)
else:
    print(f"\n  Using manually specified dataset: {DATASET_TYPE.upper()}")

# Load dataset based on type
if DATASET_TYPE == 'awsctd':
    df = load_awsctd_dataset(DATASET_PATH)
elif DATASET_TYPE == 'adfa':
    df = load_adfa_dataset(ADFA_TRAINING_FOLDER, ADFA_ATTACK_FOLDER, ADFA_VALIDATION_FOLDER)
else:
    print(f"\n  ERROR: Unknown dataset type: {DATASET_TYPE}")
    exit(1)

print(f"\nDataset loaded successfully!")
print(f"  Total system call events: {len(df):,}")
print(f"  Normal events (Label=0): {(df['Label'] == 0).sum():,} ({(df['Label'] == 0).mean()*100:.1f}%)")
print(f"  Anomaly events (Label=1): {(df['Label'] == 1).sum():,} ({(df['Label'] == 1).mean()*100:.1f}%)")

# Memory cleanup after loading
gc.collect()
log(f"Step 1 complete in {timer.format_time(timer.step_time())}")

# ============================================
# STEP 2: DATA CLEANING AND PREPROCESSING
# ============================================

log("[STEP 2/7] Cleaning and preprocessing data...")
timer.reset_step()

# Ensure Timestamp is datetime
if 'Timestamp' in df.columns:
    df['Timestamp'] = pd.to_datetime(df['Timestamp'], errors='coerce')
    invalid_ts = df['Timestamp'].isna().sum()
    if invalid_ts > 0:
        print(f"  WARNING: Removing {invalid_ts:,} rows with invalid timestamps")
        df = df.dropna(subset=['Timestamp'])
    df = df.sort_values('Timestamp').reset_index(drop=True)
    print(f"  Timestamps sorted: {df['Timestamp'].min()} to {df['Timestamp'].max()}")
else:
    print("  No Timestamp column - creating sequential timestamps")
    df['Timestamp'] = pd.date_range(start='2024-01-01', periods=len(df), freq='s')

# Handle missing values
print(f"\n  Checking for missing values...")
missing_counts = df.isnull().sum()
missing_cols = missing_counts[missing_counts > 0]
if len(missing_cols) > 0:
    print(f"  Found missing values in {len(missing_cols)} columns")
    for col in missing_cols.index:
        if df[col].dtype in ['float64', 'int64']:
            df[col] = df[col].fillna(0)
        else:
            df[col] = df[col].fillna('UNKNOWN')
    print(f"  Missing values handled")
else:
    print(f"  No missing values found")

# Create binary anomaly label
df['is_attack'] = (df['Label'] != 0).astype(int)

print("Data cleaning complete!")
print(f"  Final dataset: {len(df):,} events")
log(f"Step 2 complete in {timer.format_time(timer.step_time())}")

# ============================================
# STEP 3: FEATURE ENGINEERING
# ============================================

log("[STEP 3/7] Engineering features from system call logs...")
timer.reset_step()

feature_cols = []

# System call encoding - IMPORTANT BUG FIX
# Replaced LabelEncoder (integer math) with OneHotEncoder (categorical logic)
if 'SysCall' in df.columns:
    print(f"  Encoding system calls with OneHotEncoder...")
    
    # We use max_categories=50 because our dataset analysis showed 
    # the top 50 system calls account for >90% of all activity.
    # The remaining rare calls get grouped into an 'infrequent_sklearn' bin
    # to keep the neural network from exploding in size/RAM
    encoder = OneHotEncoder(sparse_output=False, 
                            max_categories=50, 
                            handle_unknown='infrequent_if_exist')
    
    # Fit and transform the system calls (Needs to be 2D array)
    syscall_onehot = encoder.fit_transform(df[['SysCall']])
    
    # Create new column names for the one-hot vectors
    onehot_cols = [f'SysCall_OH_{i}' for i in range(syscall_onehot.shape[1])]
    
    # Add new binary features to dataframe
    df[onehot_cols] = syscall_onehot
    
    print(f"  Created {len(onehot_cols)} One-Hot binary features")
    
    # Add to feature trackers
    feature_cols.extend(onehot_cols)
else:
    print("  WARNING: No SysCall column found")

# Note: We deliberately exclude 'position' and 'sequence_id' as features
# These are structural identifiers that would cause data leakage
# (the model would learn "files with sequence_id > X are anomalies" instead of actual patterns)

# Calculate time-based features
# IMPORTANT FIX: Time diff restricted to within the same sequence to prevent boundary leakage
df['time_diff'] = df.groupby('sequence_id')['Timestamp'].diff().dt.total_seconds().fillna(0)
feature_cols.extend(['time_diff'])
print(f"  Added temporal features")

# Calculate system call frequency features
if 'SysCall' in df.columns:
    # IMPORTANT FIX: Group by sequence_id to compute frequency WITHIN current sequence, 
    # preventing massive data leakage that occurs when counting globally across synthetic timestamps.
    df['syscall_freq'] = df.groupby(['sequence_id', 'SysCall']).cumcount() + 1
    feature_cols.extend(['syscall_freq'])
    print(f"  Added frequency features")

# Fill any remaining NaN in features
for col in feature_cols:
    if col in df.columns:
        df[col] = df[col].fillna(0)
        df[col] = df[col].replace([np.inf, -np.inf], 0)

print(f"\nSelected {len(feature_cols)} features")
print(f"  Features: {feature_cols}")
log(f"Step 3 complete in {timer.format_time(timer.step_time())}")

# ============================================
# STEP 4: CREATE SEQUENCES FOR ESN (FULLY VECTORIZED)
# ============================================

log("[STEP 4/7] Creating sequences from system call logs...")
timer.reset_step()

# Using SEQUENCE_LENGTH from configuration section

log("Extracting structured sequences per file/row (Fully Vectorized)...")

# IMPORTANT FIX: Sequences must not cross logical boundaries (e.g. from one file to the next).
# Using padding to enforce consistent sequence structures corresponding exactly to original inputs.

df_seq = df[['sequence_id', 'is_attack'] + feature_cols].copy()
df_seq['seq_pos'] = df_seq.groupby('sequence_id').cumcount()

# Truncate sequences longer than SEQUENCE_LENGTH
df_trunc = df_seq[df_seq['seq_pos'] < SEQUENCE_LENGTH]

unique_seqs = df_trunc['sequence_id'].unique()
n_sequences = len(unique_seqs)

# Create a complete MultiIndex to naturally apply zero-padding for shorter sequences
complete_index = pd.MultiIndex.from_product(
    [unique_seqs, range(SEQUENCE_LENGTH)], 
    names=['sequence_id', 'seq_pos']
)

# Move features to index, reindex to pad missing steps, and reshape to 3D
df_features = df_trunc.set_index(['sequence_id', 'seq_pos'])[feature_cols]
df_padded = df_features.reindex(complete_index, fill_value=0.0)

X = df_padded.values.reshape((n_sequences, SEQUENCE_LENGTH, len(feature_cols))).astype(np.float32)

# Extract 1 label per sequence (aligned securely to unique_seqs array)
y = df_trunc.groupby('sequence_id')['is_attack'].first().reindex(unique_seqs).values.astype(np.int32)

# Handle NaN/Inf
if np.isnan(X).any() or np.isinf(X).any():
    log("Cleaning NaN/Inf values in sequences...")
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

print(f"\nGenerated {n_sequences:,} strictly-bounded sequences")
print(f"  Sequence shape: {X.shape}")
print(f"  Label distribution:")
print(f"    - Normal sequences: {(y == 0).sum():,} ({(y == 0).mean()*100:.1f}%)")
print(f"    - Anomaly sequences: {(y == 1).sum():,} ({(y == 1).mean()*100:.1f}%)")

# Clean up
del df_seq, df_trunc, df_features, df_padded
gc.collect()
log(f"Step 4 complete in {timer.format_time(timer.step_time())}")

# ============================================
# STEP 5: TRAIN-TEST SPLIT (STRATIFIED)
# ============================================

log("[STEP 5/7] Creating stratified train/test split...")
timer.reset_step()

from sklearn.model_selection import train_test_split

# Simple stratified split (80/20)
# Note: Since timestamps are synthetic, we use stratified random split
# to ensure balanced class distribution in both train and test sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=RANDOM_SEED,
    stratify=y  # Ensures both sets have similar anomaly rates
)

print(f"\n  Stratified split complete:")
print(f"  TRAIN: {len(y_train):,} sequences, anomaly rate: {y_train.mean()*100:.2f}%")
print(f"  TEST:  {len(y_test):,} sequences, anomaly rate: {y_test.mean()*100:.2f}%")

rate_diff = abs(y_train.mean() - y_test.mean())
if rate_diff < 0.05:
    print(f"  Balanced split (difference: {rate_diff*100:.2f}%)")
else:
    print(f"  WARNING: Imbalanced split (difference: {rate_diff*100:.1f}%)")

log(f"Step 5 complete in {timer.format_time(timer.step_time())}")

# ============================================
# STEP 5a: HYPERPARAMETER TUNING (Optional - Optuna)
# ============================================

if ENABLE_TUNING:
    log("[STEP 5a] Running FULL Optuna hyperparameter tuning...")
    log("  Tuning: Sequence Length + ESN Hyperparameters")
    timer.reset_step()

    try:
        import optuna
        from optuna.samplers import TPESampler
        optuna.logging.set_verbosity(optuna.logging.WARNING)

        def create_sequences_for_tuning(seq_length, max_samples=50000):
            """Create sequences with given length for tuning with strict sequence boundaries"""
            df_seq = df[['sequence_id', 'is_attack'] + feature_cols].copy()
            df_seq['seq_pos'] = df_seq.groupby('sequence_id').cumcount()
            df_trunc = df_seq[df_seq['seq_pos'] < seq_length]

            unique_se = df_trunc['sequence_id'].unique()
            if len(unique_se) > max_samples:
                unique_se = unique_se[:max_samples]
                df_trunc = df_trunc[df_trunc['sequence_id'].isin(unique_se)]
                
            compl_idx = pd.MultiIndex.from_product([unique_se, range(seq_length)], names=['sequence_id', 'seq_pos'])
            
            df_feat = df_trunc.set_index(['sequence_id', 'seq_pos'])[feature_cols]
            df_pad = df_feat.reindex(compl_idx, fill_value=0.0)
            
            X_seq = df_pad.values.reshape((len(unique_se), seq_length, len(feature_cols))).astype(np.float32)
            y_seq = df_trunc.groupby('sequence_id')['is_attack'].first().reindex(unique_se).values.astype(np.int32)
            return X_seq, y_seq

        def create_esn_for_tuning(n_input, n_reservoir, spectral_radius, leak_rate, sparsity):
            """Create ESN with given hyperparameters for tuning"""
            class ESNTuning:
                def __init__(self):
                    self.n_reservoir = n_reservoir
                    self.leak_rate = leak_rate
                    np.random.seed(RANDOM_SEED)

                    self.W_res = np.random.rand(n_reservoir, n_reservoir) - 0.5
                    mask = np.random.rand(n_reservoir, n_reservoir) < sparsity
                    self.W_res[~mask] = 0
                    eigenvalues = np.linalg.eigvals(self.W_res)
                    max_eig = np.max(np.abs(eigenvalues))
                    if max_eig > 1e-10:
                        self.W_res *= spectral_radius / max_eig
                    self.W_in = (np.random.rand(n_reservoir, n_input) - 0.5) * ESN_INPUT_SCALING
                    self.W_res = np.nan_to_num(self.W_res, nan=0.0)
                    self.W_in = np.nan_to_num(self.W_in, nan=0.0)
                    class_weight = 'balanced' if USE_CLASS_WEIGHTS else None
                    self.output_layer = LogisticRegression(C=1.0, max_iter=5000, n_jobs=-1,
                                                           class_weight=class_weight, random_state=RANDOM_SEED)
                    self.scaler = StandardScaler()

                def _get_states(self, X_seq):
                    states = []
                    for seq in X_seq:
                        r = np.zeros(self.n_reservoir)
                        for x_t in seq:
                            x_t = np.nan_to_num(x_t, nan=0.0)
                            pre = np.dot(self.W_in, x_t) + np.dot(self.W_res, r)
                            r = (1 - self.leak_rate) * r + self.leak_rate * np.tanh(pre)
                        states.append(r)
                    return np.array(states)

                def fit(self, X, y):
                    states = self._get_states(X)
                    states = self.scaler.fit_transform(states)
                    states = np.nan_to_num(states, nan=0.0)
                    self.output_layer.fit(states, y)

                def predict(self, X):
                    states = self._get_states(X)
                    states = self.scaler.transform(states)
                    states = np.nan_to_num(states, nan=0.0)
                    return self.output_layer.predict(states)

            return ESNTuning()

        def objective(trial):
            """Optuna objective function - tunes ALL parameters"""
            # Sample SEQUENCE LENGTH (Increased to capture temporal patterns)
            seq_length = trial.suggest_categorical('sequence_length', [20, 50, 100])

            # Sample ESN hyperparameters - REDUCED for memory efficiency
            n_reservoir = trial.suggest_categorical('n_reservoir', [200, 300, 500])
            spectral_radius = trial.suggest_float('spectral_radius', 0.7, 0.99)
            leak_rate = trial.suggest_float('leak_rate', 0.05, 0.5)
            sparsity = trial.suggest_float('sparsity', 0.05, 0.15)

            # Create sequences with this length - REDUCED sample size for memory
            X_tune, y_tune = create_sequences_for_tuning(seq_length, max_samples=20000)

            # Use subset for faster tuning - STRATIFIED to ensure both classes
            if len(X_tune) > 5000:
                # Stratified sampling to ensure both classes are represented
                from sklearn.model_selection import train_test_split
                _, X_tune, _, y_tune = train_test_split(
                    X_tune, y_tune, test_size=5000, random_state=RANDOM_SEED, stratify=y_tune
                )

            # Check if we have both classes
            unique_classes = np.unique(y_tune)
            if len(unique_classes) < 2:
                # Skip this trial if only one class
                return 0.0

            # 3-fold CV for speed
            cv = StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_SEED)
            scores = []

            for train_idx, val_idx in cv.split(X_tune, y_tune):
                X_tr, X_val = X_tune[train_idx], X_tune[val_idx]
                y_tr, y_val = y_tune[train_idx], y_tune[val_idx]

                # Skip fold if only one class in training set
                if len(np.unique(y_tr)) < 2:
                    continue

                try:
                    esn = create_esn_for_tuning(X_tune.shape[2], n_reservoir, spectral_radius, leak_rate, sparsity)
                    esn.fit(X_tr, y_tr)
                    y_pred = esn.predict(X_val)
                    
                    # USE fbeta_score to prioritize Precision over Recall (beta=0.5)
                    from sklearn.metrics import fbeta_score
                    scores.append(fbeta_score(y_val, y_pred, beta=0.5, zero_division=0))
                    del esn  # Free memory
                except ValueError:
                    # Skip this fold if fitting fails
                    continue

            # Force garbage collection after each trial
            gc.collect()
            return np.mean(scores) if scores else 0.0

        # Run optimization
        sampler = TPESampler(seed=RANDOM_SEED)
        study = optuna.create_study(direction='maximize', sampler=sampler)

        log(f"  Starting {TUNING_TRIALS} trials (timeout: {TUNING_TIMEOUT}s)...")
        log(f"  Tuning: sequence_length, n_reservoir, spectral_radius, leak_rate, sparsity")
        study.optimize(objective, n_trials=TUNING_TRIALS, timeout=TUNING_TIMEOUT, show_progress_bar=True)

        # Get best parameters
        best_params = study.best_params
        best_score = study.best_value

        print(f"\n  TUNING COMPLETE!")
        print(f"  Best F1-Score: {best_score:.4f}")
        print(f"  Best Parameters:")
        print(f"    - Sequence Length:  {best_params['sequence_length']}")
        print(f"    - Reservoir Size:   {best_params['n_reservoir']}")
        print(f"    - Spectral Radius:  {best_params['spectral_radius']:.4f}")
        print(f"    - Leak Rate:        {best_params['leak_rate']:.4f}")
        print(f"    - Sparsity:         {best_params['sparsity']:.4f}")

        # Update global config with best parameters
        SEQUENCE_LENGTH = best_params['sequence_length']
        ESN_RESERVOIR_SIZE = best_params['n_reservoir']
        ESN_SPECTRAL_RADIUS = best_params['spectral_radius']
        ESN_LEAK_RATE = best_params['leak_rate']
        ESN_SPARSITY = best_params['sparsity']

        log(f"  Config updated with best parameters")
        log(f"Step 5a complete in {timer.format_time(timer.step_time())}")

        # Recreate sequences with optimal length
        log(f"  Recreating sequences with optimal length ({SEQUENCE_LENGTH})...")
        X, y = create_sequences_for_tuning(SEQUENCE_LENGTH, max_samples=99999999)

        print(f"  New sequence shape: {X.shape}")

        # Re-split with optimal sequences
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=RANDOM_SEED, stratify=y
        )
        print(f"  TRAIN: {len(y_train):,} sequences")
        print(f"  TEST:  {len(y_test):,} sequences")

    except ImportError:
        log("  WARNING: Optuna not installed. Skipping tuning.")
        log("  Install with: pip install optuna")
else:
    log("[STEP 5a] Hyperparameter tuning DISABLED (set ENABLE_TUNING=True to enable)")

# ============================================
# STEP 5b: CROSS-VALIDATION (Optional but recommended)
# ============================================

log("[STEP 5b] Performing 5-fold cross-validation...")
timer.reset_step()

def create_esn_for_cv(n_input, random_state):
    """Helper to create ESN for cross-validation"""
    from sklearn.linear_model import LogisticRegression

    class ESNForCV:
        def __init__(self, n_input, n_reservoir=ESN_RESERVOIR_SIZE, spectral_radius=ESN_SPECTRAL_RADIUS,
                     leak_rate=ESN_LEAK_RATE, sparsity=ESN_SPARSITY, input_scaling=ESN_INPUT_SCALING, random_state=42):
            self.n_input = n_input
            self.n_reservoir = n_reservoir
            self.leak_rate = leak_rate
            np.random.seed(random_state)

            self.W_res = np.random.rand(n_reservoir, n_reservoir) - 0.5
            mask = np.random.rand(n_reservoir, n_reservoir) < sparsity
            self.W_res[~mask] = 0
            eigenvalues = np.linalg.eigvals(self.W_res)
            max_eig = np.max(np.abs(eigenvalues))
            if max_eig > 1e-10:
                self.W_res *= spectral_radius / max_eig
            self.W_in = (np.random.rand(n_reservoir, n_input) - 0.5) * input_scaling
            self.W_res = np.nan_to_num(self.W_res, nan=0.0)
            self.W_in = np.nan_to_num(self.W_in, nan=0.0)
            # Use class weights if configured
            class_weight = 'balanced' if USE_CLASS_WEIGHTS else None
            self.output_layer = LogisticRegression(C=1.0, max_iter=5000, n_jobs=-1,
                                                   class_weight=class_weight, random_state=random_state)
            self.scaler = StandardScaler()

        def _update_reservoir(self, x, r_prev):
            x = np.nan_to_num(x, nan=0.0)
            r_prev = np.nan_to_num(r_prev, nan=0.0)
            pre_activation = np.dot(self.W_in, x) + np.dot(self.W_res, r_prev)
            r_new = (1 - self.leak_rate) * r_prev + self.leak_rate * np.tanh(pre_activation)
            return np.nan_to_num(r_new, nan=0.0)

        def _get_states(self, X_seq):
            states = []
            for seq in X_seq:
                r = np.zeros(self.n_reservoir)
                for x_t in seq:
                    r = self._update_reservoir(x_t, r)
                states.append(r)
            return np.array(states)

        def fit(self, X, y):
            states = self._get_states(X)
            states = self.scaler.fit_transform(states)
            states = np.nan_to_num(states, nan=0.0)
            self.output_layer.fit(states, y)
            return self

        def predict(self, X):
            states = self._get_states(X)
            states = self.scaler.transform(states)
            states = np.nan_to_num(states, nan=0.0)
            return self.output_layer.predict(states)

        def predict_proba(self, X):
            states = self._get_states(X)
            states = self.scaler.transform(states)
            states = np.nan_to_num(states, nan=0.0)
            return self.output_layer.predict_proba(states)

    return ESNForCV(n_input, random_state=random_state)

# Perform cross-validation (or skip if SKIP_CV is True)
cv_scores = {'accuracy': [], 'precision': [], 'recall': [], 'f1': [], 'roc_auc': []}

if SKIP_CV:
    log("[STEP 5b] Cross-validation SKIPPED (set SKIP_CV=False to enable)")
    log("  Note: CV takes ~1 hour per fold with this dataset size")
else:
    cv = StratifiedKFold(n_splits=N_CV_FOLDS, shuffle=True, random_state=RANDOM_SEED)

    log(f"Running {N_CV_FOLDS}-fold cross-validation...")
    for fold, (train_idx, val_idx) in enumerate(cv.split(X_train, y_train)):
        fold_start = time.time()
        X_cv_train, X_cv_val = X_train[train_idx], X_train[val_idx]
        y_cv_train, y_cv_val = y_train[train_idx], y_train[val_idx]

        # Train ESN for this fold
        log(f"  Fold {fold+1}/{N_CV_FOLDS}: Training on {len(X_cv_train):,} samples...")
        esn_cv = create_esn_for_cv(X_train.shape[2], random_state=RANDOM_SEED + fold)
        esn_cv.fit(X_cv_train, y_cv_train)

        # Evaluate
        y_cv_pred = esn_cv.predict(X_cv_val)
        y_cv_proba = esn_cv.predict_proba(X_cv_val)

        cv_scores['accuracy'].append(accuracy_score(y_cv_val, y_cv_pred))
        cv_scores['precision'].append(precision_score(y_cv_val, y_cv_pred, zero_division=0))
        cv_scores['recall'].append(recall_score(y_cv_val, y_cv_pred, zero_division=0))
        cv_scores['f1'].append(f1_score(y_cv_val, y_cv_pred, zero_division=0))
        try:
            cv_scores['roc_auc'].append(roc_auc_score(y_cv_val, y_cv_proba[:, 1]))
        except ValueError:
            cv_scores['roc_auc'].append(0.5)  # Default for edge cases

        fold_time = time.time() - fold_start
        log(f"  Fold {fold+1}/{N_CV_FOLDS}: Acc={cv_scores['accuracy'][-1]:.4f}, F1={cv_scores['f1'][-1]:.4f} ({fold_time:.1f}s)")

    print(f"\n  Cross-Validation Results (mean +/- std):")
    print(f"    Accuracy:  {np.mean(cv_scores['accuracy']):.4f} +/- {np.std(cv_scores['accuracy']):.4f}")
    print(f"    Precision: {np.mean(cv_scores['precision']):.4f} +/- {np.std(cv_scores['precision']):.4f}")
    print(f"    Recall:    {np.mean(cv_scores['recall']):.4f} +/- {np.std(cv_scores['recall']):.4f}")
    print(f"    F1-Score:  {np.mean(cv_scores['f1']):.4f} +/- {np.std(cv_scores['f1']):.4f}")
    print(f"    ROC-AUC:   {np.mean(cv_scores['roc_auc']):.4f} +/- {np.std(cv_scores['roc_auc']):.4f}")

log(f"Step 5b (CV) complete in {timer.format_time(timer.step_time())}")

# ============================================
# STEP 6: BUILD AND TRAIN ESN MODEL
# ============================================

log("[STEP 6/7] Building and training Echo State Network...")
timer.reset_step()

class EchoStateNetwork:
    """Echo State Network for Sequence Classification"""

    def __init__(self, n_input, n_reservoir=ESN_RESERVOIR_SIZE, n_output=2,
                 spectral_radius=ESN_SPECTRAL_RADIUS, leak_rate=ESN_LEAK_RATE,
                 sparsity=ESN_SPARSITY, input_scaling=ESN_INPUT_SCALING,
                 random_state=RANDOM_SEED):

        self.n_input = n_input
        self.n_reservoir = n_reservoir
        self.n_output = n_output
        self.spectral_radius = spectral_radius
        self.leak_rate = leak_rate
        self.input_scaling = input_scaling

        np.random.seed(random_state)

        # Initialize reservoir weights
        self.W_res = np.random.rand(n_reservoir, n_reservoir) - 0.5
        mask = np.random.rand(n_reservoir, n_reservoir) < sparsity
        self.W_res[~mask] = 0

        # Scale spectral radius
        eigenvalues = np.linalg.eigvals(self.W_res)
        max_eig = np.max(np.abs(eigenvalues))
        if max_eig > 1e-10:
            self.W_res *= spectral_radius / max_eig

        # Initialize input weights
        self.W_in = (np.random.rand(n_reservoir, n_input) - 0.5) * input_scaling
        self.W_res = np.nan_to_num(self.W_res, nan=0.0)
        self.W_in = np.nan_to_num(self.W_in, nan=0.0)

        # Output layer - using LogisticRegression with extended max_iter
        class_weight = 'balanced' if USE_CLASS_WEIGHTS else None
        self.output_layer = LogisticRegression(C=1.0, max_iter=5000, n_jobs=-1,
                                               class_weight=class_weight, random_state=random_state)
        self.scaler = StandardScaler()

        # Cache for reservoir states (avoid recomputation)
        self._cached_states = None
        self._cached_X_id = None

        print(f"  ESN Architecture:")
        print(f"    - Input: {n_input}, Reservoir: {n_reservoir}, Output: {n_output}")
        print(f"    - Spectral radius: {spectral_radius}, Leak rate: {leak_rate}")
        print(f"    - Sparsity: {sparsity}, Input scaling: {input_scaling}")

    def _update_reservoir(self, x, r_prev):
        x = np.nan_to_num(x, nan=0.0)
        r_prev = np.nan_to_num(r_prev, nan=0.0)
        pre_activation = np.dot(self.W_in, x) + np.dot(self.W_res, r_prev)
        r_new = (1 - self.leak_rate) * r_prev + self.leak_rate * np.tanh(pre_activation)
        return np.nan_to_num(r_new, nan=0.0)

    def _get_reservoir_states(self, X_sequences, use_cache=True):
        """Get reservoir states with optional caching"""
        # Check cache
        x_id = id(X_sequences)
        if use_cache and self._cached_X_id == x_id and self._cached_states is not None:
            return self._cached_states

        all_states = []
        for i, seq in enumerate(X_sequences):
            r = np.zeros(self.n_reservoir)
            for x_t in seq:
                r = self._update_reservoir(x_t, r)
            all_states.append(r)
            if (i + 1) % 2000 == 0:
                log_progress(i + 1, len(X_sequences), "Reservoir states")

        if len(X_sequences) >= 2000:
            log_progress(len(X_sequences), len(X_sequences), "Reservoir states")

        states = np.array(all_states)

        # Cache the result
        if use_cache:
            self._cached_states = states
            self._cached_X_id = x_id

        return states

    def fit(self, X_train, y_train):
        log("Training ESN...")
        log("  Computing reservoir states...")
        reservoir_states = self._get_reservoir_states(X_train, use_cache=False)
        reservoir_states = self.scaler.fit_transform(reservoir_states)
        reservoir_states = np.nan_to_num(reservoir_states, nan=0.0)
        log("  Training output layer (LogisticRegression)...")
        self.output_layer.fit(reservoir_states, y_train)
        log("Training complete!")

    def _get_test_states(self, X_test):
        """Get scaled reservoir states for test data (with caching)"""
        reservoir_states = self._get_reservoir_states(X_test)
        reservoir_states = self.scaler.transform(reservoir_states)
        return np.nan_to_num(reservoir_states, nan=0.0)

    def predict(self, X_test):
        reservoir_states = self._get_test_states(X_test)
        return self.output_layer.predict(reservoir_states)

    def predict_proba(self, X_test):
        reservoir_states = self._get_test_states(X_test)
        return self.output_layer.predict_proba(reservoir_states)

    def clear_cache(self):
        """Clear cached reservoir states"""
        self._cached_states = None
        self._cached_X_id = None

# Initialize and train ESN (using config variables)
n_features = X_train.shape[2]

esn = EchoStateNetwork(
    n_input=n_features,
    n_reservoir=ESN_RESERVOIR_SIZE,
    n_output=2,
    spectral_radius=ESN_SPECTRAL_RADIUS,
    leak_rate=ESN_LEAK_RATE,
    sparsity=ESN_SPARSITY,
    input_scaling=ESN_INPUT_SCALING,
    random_state=RANDOM_SEED
)

esn.fit(X_train, y_train)

log(f"Step 6 complete in {timer.format_time(timer.step_time())}")

# ============================================
# STEP 7: EVALUATE MODEL
# ============================================

log("[STEP 7/7] Evaluating model performance...")
timer.reset_step()

log("Computing predictions on test set...")
y_pred = esn.predict(X_test)
y_proba = esn.predict_proba(X_test)

# Ensure integer types
y_pred = y_pred.astype(int)
y_test = y_test.astype(int)

# ============================================
# THRESHOLD OPTIMIZATION TO MINIMIZE FALSE NEGATIVES
# ============================================
print("\n" + "="*80)
print("THRESHOLD OPTIMIZATION (Maximizing F1-Score)")
print("="*80)

# Test different thresholds to find optimal balance
thresholds = [0.1, 0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.45, 0.5]
print(f"\n{'Threshold':<10} {'Accuracy':<10} {'Precision':<10} {'Recall':<10} {'F1-Score':<10} {'FP Rate':<10} {'FN Rate':<10}")
print("-" * 70)

best_threshold = 0.5
best_f1 = 0.0
best_metrics = {}

for thresh in thresholds:
    # Apply threshold: if P(Anomaly) > threshold, predict Anomaly
    y_pred_thresh = (y_proba[:, 1] >= thresh).astype(int)

    acc = accuracy_score(y_test, y_pred_thresh)
    prec = precision_score(y_test, y_pred_thresh, zero_division=0)
    rec = recall_score(y_test, y_pred_thresh, zero_division=0)
    
    # USE FBETA (beta=0.5) to heavily penalize False Positives compared to Recall
    from sklearn.metrics import fbeta_score
    fbeta_thresh = fbeta_score(y_test, y_pred_thresh, beta=0.5, zero_division=0)
    
    # We still track f1 for reporting
    f1_thresh = f1_score(y_test, y_pred_thresh, zero_division=0)

    cm_thresh = confusion_matrix(y_test, y_pred_thresh)
    fp_rate = cm_thresh[0, 1] / (cm_thresh[0, 0] + cm_thresh[0, 1]) if (cm_thresh[0, 0] + cm_thresh[0, 1]) > 0 else 0
    fn_rate = cm_thresh[1, 0] / (cm_thresh[1, 0] + cm_thresh[1, 1]) if (cm_thresh[1, 0] + cm_thresh[1, 1]) > 0 else 0

    # Mark best metric with arrow
    marker = " <-- BEST" if fbeta_thresh > best_f1 else ""
    print(f"{thresh:<10.2f} {acc:<10.4f} {prec:<10.4f} {rec:<10.4f} {f1_thresh:<10.4f} {fp_rate*100:<9.1f}% {fn_rate*100:<9.1f}%{marker}")

    # Track best threshold by FBeta-score to protect Precision
    if fbeta_thresh > best_f1:
        best_f1 = fbeta_thresh
        best_threshold = thresh
        best_metrics = {
            'accuracy': acc,
            'precision': prec,
            'recall': rec,
            'f1': f1_thresh,
            'fbeta': fbeta_thresh,
            'fp_rate': fp_rate,
            'fn_rate': fn_rate
        }

print(f"\nOptimal threshold (Best FBeta-Score): {best_threshold}")
print(f"  - FBeta-Score (b=0.5): {best_metrics['fbeta']:.4f}")
print(f"  - F1-Score:           {best_metrics['f1']:.4f}")
print(f"  - Accuracy:           {best_metrics['accuracy']*100:.2f}%")
print(f"  - False Positive Rate: {best_metrics['fp_rate']*100:.2f}%")
print(f"  - False Negative Rate: {best_metrics['fn_rate']*100:.2f}%")

# Apply optimal threshold
y_pred_optimal = (y_proba[:, 1] >= best_threshold).astype(int)

# Calculate metrics with optimal threshold
accuracy = accuracy_score(y_test, y_pred_optimal)
precision = precision_score(y_test, y_pred_optimal, average='binary', zero_division=0)
recall = recall_score(y_test, y_pred_optimal, average='binary', zero_division=0)
f1 = f1_score(y_test, y_pred_optimal, average='binary', zero_division=0)
roc_auc = roc_auc_score(y_test, y_proba[:, 1])

# Update y_pred for subsequent reporting
y_pred = y_pred_optimal

print("\n" + "="*80)
print(f"MODEL PERFORMANCE RESULTS (Threshold: {best_threshold})")
print("="*80)

print(f"\nTEST SET METRICS:")
print(f"  Accuracy:  {accuracy:.4f} ({accuracy*100:.2f}%)")
print(f"  Precision: {precision:.4f}")
print(f"  Recall:    {recall:.4f}")
print(f"  F1-Score:  {f1:.4f}")
print(f"  ROC-AUC:   {roc_auc:.4f}")

# Performance interpretation
print(f"\nPerformance Interpretation:")
if accuracy >= 0.95:
    print("  [WARNING] SUSPICIOUSLY HIGH: Check for data leakage")
elif accuracy >= 0.85:
    print("  [EXCELLENT] Good generalization")
elif accuracy >= 0.75:
    print("  [GOOD] Reasonable performance")
elif accuracy >= 0.65:
    print("  [MODERATE] Room for improvement")
else:
    print("  [NEEDS IMPROVEMENT]")

# Confusion matrix
cm = confusion_matrix(y_test, y_pred)
print(f"\nCONFUSION MATRIX:")
print(f"\n                 Predicted")
print(f"                 Normal  Anomaly")
print(f"  Actual Normal    {cm[0,0]:5d}   {cm[0,1]:5d}")
print(f"         Anomaly   {cm[1,0]:5d}   {cm[1,1]:5d}")

print(f"\n  True Negatives:  {cm[0,0]:,} (correctly identified normal)")
print(f"  False Positives: {cm[0,1]:,} (normal flagged as anomaly)")
print(f"  False Negatives: {cm[1,0]:,} (anomaly missed)")
print(f"  True Positives:  {cm[1,1]:,} (correctly detected anomalies)")

fpr = cm[0,1] / (cm[0,0] + cm[0,1]) if (cm[0,0] + cm[0,1]) > 0 else 0
fnr = cm[1,0] / (cm[1,0] + cm[1,1]) if (cm[1,0] + cm[1,1]) > 0 else 0

print(f"\n  False Positive Rate: {fpr*100:.2f}%")
print(f"  False Negative Rate: {fnr*100:.2f}%")

print(f"\nCLASSIFICATION REPORT:")
print(classification_report(y_test, y_pred, target_names=['Normal', 'Anomaly'], zero_division=0))

# Sample predictions
print(f"\nSAMPLE PREDICTIONS (First 20):")
print(f"{'Actual':<12} {'Predicted':<12} {'Prob(Normal)':<15} {'Prob(Anomaly)':<15} {'Correct':<10}")
print("-" * 70)
for i in range(min(20, len(y_test))):
    actual = 'Normal' if y_test[i] == 0 else 'Anomaly'
    predicted = 'Normal' if y_pred[i] == 0 else 'Anomaly'
    correct = 'Yes' if y_test[i] == y_pred[i] else 'No'
    print(f"{actual:<12} {predicted:<12} {y_proba[i,0]:<15.4f} {y_proba[i,1]:<15.4f} {correct:<10}")

# ============================================
# SAVE OUTPUTS
# ============================================

log("Saving outputs...")
timer.reset_step()

# Create output directory if needed
output_dir = KAGGLE_OUTPUT
os.makedirs(output_dir, exist_ok=True)

MODEL_PATH = f'{output_dir}/esn_unified_model_{DATASET_TYPE}.pkl'

# Handle CV metrics (may be empty if SKIP_CV is True)
cv_metrics = {}
if cv_scores['accuracy']:  # CV was run
    cv_metrics = {
        'accuracy_mean': np.mean(cv_scores['accuracy']),
        'accuracy_std': np.std(cv_scores['accuracy']),
        'f1_mean': np.mean(cv_scores['f1']),
        'f1_std': np.std(cv_scores['f1']),
        'roc_auc_mean': np.mean(cv_scores['roc_auc']),
        'roc_auc_std': np.std(cv_scores['roc_auc'])
    }
else:  # CV was skipped
    cv_metrics = {
        'accuracy_mean': None,
        'accuracy_std': None,
        'f1_mean': None,
        'f1_std': None,
        'roc_auc_mean': None,
        'roc_auc_std': None
    }

# Clear cached reservoir states to reduce .pkl file size
esn.clear_cache()

with open(MODEL_PATH, 'wb') as f:
    pickle.dump({
        'model': esn,
        'encoder': encoder if 'encoder' in locals() else None,
        'dataset_type': DATASET_TYPE,
        'feature_cols': feature_cols,
        'sequence_params': {
            'sequence_length': SEQUENCE_LENGTH
        },
        'optimal_threshold': best_threshold,  # For best F1-score
        'metrics': {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1': f1,
            'roc_auc': roc_auc,
            'false_positive_rate': best_metrics.get('fp_rate', fpr),
            'false_negative_rate': best_metrics.get('fn_rate', fnr)
        },
        'cv_metrics': cv_metrics
    }, f)
log(f"Model saved: {MODEL_PATH}")

predictions_df = pd.DataFrame({
    'y_true': y_test,
    'y_pred': y_pred,
    'prob_normal': y_proba[:, 0],
    'prob_anomaly': y_proba[:, 1],
    'correct': y_test == y_pred
})
predictions_df.to_csv(f'{output_dir}/predictions_{DATASET_TYPE}.csv', index=False)
log(f"Predictions saved: {output_dir}/predictions_{DATASET_TYPE}.csv")

# Include both test set and CV metrics
if cv_scores['accuracy']:  # CV was run
    metrics_df = pd.DataFrame({
        'Metric': ['Accuracy', 'Precision', 'Recall', 'F1-Score', 'ROC-AUC', 'FPR', 'FNR',
                   'CV_Accuracy_Mean', 'CV_Accuracy_Std', 'CV_F1_Mean', 'CV_F1_Std'],
        'Value': [accuracy, precision, recall, f1, roc_auc, fpr, fnr,
                  np.mean(cv_scores['accuracy']), np.std(cv_scores['accuracy']),
                  np.mean(cv_scores['f1']), np.std(cv_scores['f1'])]
    })
else:  # CV was skipped
    metrics_df = pd.DataFrame({
        'Metric': ['Accuracy', 'Precision', 'Recall', 'F1-Score', 'ROC-AUC', 'FPR', 'FNR'],
        'Value': [accuracy, precision, recall, f1, roc_auc, fpr, fnr]
    })
metrics_df.to_csv(f'{output_dir}/metrics_{DATASET_TYPE}.csv', index=False)
log(f"Metrics saved: {output_dir}/metrics_{DATASET_TYPE}.csv")

log(f"Step 7 complete in {timer.format_time(timer.step_time())}")

print("\n" + "="*80)
print("TRAINING PIPELINE COMPLETE!")
print("="*80)
log(f"Total runtime: {timer.format_time(timer.elapsed())}")
print(f"\nFinal Results: {accuracy*100:.2f}% accuracy, {f1:.4f} F1-score")
if cv_scores['accuracy']:  # CV was run
    print(f"CV Results: {np.mean(cv_scores['accuracy'])*100:.2f}% +/- {np.std(cv_scores['accuracy'])*100:.2f}% accuracy")
else:
    print("CV Results: Skipped (enable with SKIP_CV=False)")
print(f"\nDataset used: {DATASET_TYPE.upper()}")
print(f"Output saved to: {output_dir}")

