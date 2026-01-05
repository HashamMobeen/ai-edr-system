"""
AI-EDR System - Main Entry Point
================================
AI-Based Endpoint Detection and Response System
Monitors endpoint behavior, detects anomalies using ML, and responds to threats.

"""

import sys
import os
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).parent
sys.path.insert(0, str(PROJECT_ROOT))

# Create necessary directories
for dir_name in ["data", "logs", "models", "reports", "quarantine"]:
    (PROJECT_ROOT / dir_name).mkdir(exist_ok=True)


def check_dependencies():
    """Check if required dependencies are installed."""
    missing = []
    
    required = [
        ("psutil", "psutil"),
        ("customtkinter", "customtkinter"),
        ("sklearn", "scikit-learn"),
        ("pandas", "pandas"),
        ("numpy", "numpy"),
        ("joblib", "joblib"),
    ]
    
    for module, package in required:
        try:
            __import__(module)
        except ImportError:
            missing.append(package)
    
    if missing:
        print("=" * 60)
        print("Missing required packages!")
        print("=" * 60)
        print("\nPlease install the following packages:")
        print(f"\n  pip install {' '.join(missing)}")
        print("\nOr install all requirements:")
        print("\n  pip install -r requirements.txt")
        print("=" * 60)
        return False
    
    return True


def main():
    """Main entry point for the AI-EDR system."""
    
    print("""
    ================================================================
    |                                                              |
    |     AI-EDR: Endpoint Detection & Response System             |
    |                                                              |
    |     AI-Powered Security Monitoring & Threat Detection        |
    |                                                              |
    ================================================================
    """)
    
    # Check dependencies
    if not check_dependencies():
        input("\nPress Enter to exit...")
        sys.exit(1)
    
    print("[*] Initializing AI-EDR System...")
    
    try:
        # Import after dependency check
        from core.controller import EDRController
        from gui.dashboard import EDRDashboard
        
        # Create controller (monitoring OFF by default)
        print("[*] Initializing EDR Controller...")
        controller = EDRController()
        
        # DON'T start monitoring automatically - user will click "Start Monitoring"
        print("[*] Monitoring is OFF by default.")
        print("[*] Click 'Start Monitoring' button to begin.")
        
        # Create and run GUI
        print("[*] Launching dashboard...")
        print("-" * 60)
        
        app = EDRDashboard(controller)
        app.mainloop()
        
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
    except Exception as e:
        print(f"\n[ERROR] {e}")
        import traceback
        traceback.print_exc()
    finally:
        print("\n[*] Shutting down...")
        try:
            controller.stop()
        except:
            pass
        print("[*] Goodbye!")


if __name__ == "__main__":
    main()

