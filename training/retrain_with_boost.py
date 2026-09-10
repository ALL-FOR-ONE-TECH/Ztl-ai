#!/usr/bin/env python3
"""
Retrain with weak heads boost data merged
"""
import sys
sys.path.insert(0, str(Path(__file__).parent))

from train_v2 import (
    load_training_data, train_all_heads, export_binary, print_feature_importance,
    FEATURE_COLS, ALL_OUTPUT_HEADS, HEAD_PARAMS, BASE_PARAMS, WEAK_PARAMS, STRONG_PARAMS
)
import pandas as pd
import numpy as np
import time
from pathlib import Path

# Add boost data
boost_path = Path(__file__).parent / "data" / "weak_heads_boost.csv"
if boost_path.exists():
    boost_df = pd.read_csv(boost_path)
    print(f"Loaded boost data: {len(boost_df)} rows")

# Monkey-patch load_training_data to include boost
original_load = load_training_data

def load_with_boost(script_dir):
    df = original_load(script_dir)
    if boost_path.exists():
        boost_df = pd.read_csv(boost_path)
        # Ensure columns match
        if set(df.columns) == set(boost_df.columns):
            df = pd.concat([df, boost_df], ignore_index=True)
            print(f"Merged boost data: {len(df)} total rows")
        else:
            print(f"Column mismatch, skipping boost. df={set(df.columns)}, boost={set(boost_df.columns)}")
    return df

import train_v2
train_v2.load_training_data = load_with_boost

if __name__ == "__main__":
    # Run the modified training
    import train_v2 as tv2
    tv2.main()