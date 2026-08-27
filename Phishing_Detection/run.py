import subprocess
import sys
import os

def run():
    print("==================================================")
    print("     Phishing Detection System Bootstrapper       ")
    print("==================================================")
    
    # Add project root to path
    sys.path.append(os.path.dirname(os.path.abspath(__file__)))
    
    # Check if models are trained, if not run trainer
    model_file = os.path.join("backend", "models", "email_model.joblib")
    url_file = os.path.join("backend", "models", "url_model.joblib")
    
    if not os.path.exists(model_file) or not os.path.exists(url_file):
        print("\n[+] Training machine learning models for the first time...")
        trainer_path = os.path.join("backend", "model_trainer.py")
        result = subprocess.run([sys.executable, trainer_path])
        if result.returncode != 0:
            print("[-] Error: Model training failed. Check requirements installation.")
            sys.exit(1)
        print("[+] Model training completed successfully.")
    else:
        print("\n[+] Models already trained and verified.")
        
    print("\n[+] Starting FastAPI server via Uvicorn...")
    print("[*] Dashboard available at: http://127.0.0.1:8000")
    print("[*] Press Ctrl+C to terminate the server.\n")
    
    try:
        # Start uvicorn server
        backend_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend")
        subprocess.run([
            sys.executable, "-m", "uvicorn", 
            "main:app", 
            "--host", "127.0.0.1", 
            "--port", "8000"
        ], cwd=backend_dir)
    except KeyboardInterrupt:
        print("\n[-] Server terminated by keyboard interrupt.")
    except Exception as e:
        print(f"\n[-] Server execution error: {e}")

if __name__ == "__main__":
    run()
