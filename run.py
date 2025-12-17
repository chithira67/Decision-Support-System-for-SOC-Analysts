#!/usr/bin/env python3

import subprocess
import time
import sys
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent

def main():
    os.chdir(PROJECT_ROOT)
    
    print("Starting API Server on http://localhost:8000")
    api_process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"],
        cwd=PROJECT_ROOT
    )
    
    time.sleep(3)
    
    print("Starting Streamlit Dashboard on http://localhost:8501")
    print()
    
    try:
        streamlit_process = subprocess.Popen(
            [sys.executable, "-m", "streamlit", "run", "ui/app.py"],
            cwd=PROJECT_ROOT
        )
        streamlit_process.wait()
        api_process.terminate()
    except KeyboardInterrupt:
        print("\nShutting down...")
        streamlit_process.terminate()
        api_process.terminate()

if __name__ == "__main__":
    main()
