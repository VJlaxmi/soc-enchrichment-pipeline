"""
Setup script for SOC Alert Enrichment System

This script helps set up the environment and test the basic functionality.
"""

import os
import sys
import subprocess
from pathlib import Path

def check_python_version():
    """Check if Python version is compatible."""
    version = sys.version_info
    if version.major < 3 or (version.major == 3 and version.minor < 8):
        print("❌ Python 3.8+ is required")
        return False
    print(f"✅ Python {version.major}.{version.minor}.{version.micro} detected")
    return True

def install_requirements():
    """Install required packages."""
    print("\n📦 Installing requirements...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        print("✅ Requirements installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to install requirements: {e}")
        return False

def create_directories():
    """Create necessary directories."""
    print("\n📁 Creating directories...")
    directories = [
        "data/raw",
        "data/processed", 
        "data/models",
        "logs",
        "experiments/results",
        "notebooks"
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        print(f"  ✅ {directory}")

def check_env_file():
    """Check if .env file exists and provide guidance."""
    env_file = Path(".env")
    if env_file.exists():
        print("✅ .env file found")
        return True
    else:
        print("⚠️  .env file not found")
        print("   Please create a .env file with your API keys:")
        print("   Copy env_template.txt to .env and fill in your keys")
        return False

def test_imports():
    """Test if key modules can be imported."""
    print("\n🧪 Testing imports...")
    
    modules_to_test = [
        "pandas",
        "numpy", 
        "requests",
        "azure.storage.blob",
        "dotenv"
    ]
    
    failed_imports = []
    
    for module in modules_to_test:
        try:
            __import__(module)
            print(f"  ✅ {module}")
        except ImportError as e:
            print(f"  ❌ {module}: {e}")
            failed_imports.append(module)
    
    if failed_imports:
        print(f"\n❌ Failed to import: {', '.join(failed_imports)}")
        return False
    
    print("✅ All imports successful")
    return True

def main():
    """Main setup function."""
    print("🚀 SOC Alert Enrichment System - Setup")
    print("=" * 50)
    
    # Check Python version
    if not check_python_version():
        return
    
    # Create directories
    create_directories()
    
    # Check environment file
    env_exists = check_env_file()
    
    # Install requirements
    if not install_requirements():
        return
    
    # Test imports
    if not test_imports():
        print("\n❌ Setup incomplete - some modules failed to import")
        return
    
    print("\n🎉 Setup completed successfully!")
    
    if not env_exists:
        print("\n📝 Next steps:")
        print("1. Copy env_template.txt to .env")
        print("2. Add your API keys to .env file")
        print("3. Run: python scripts/test_pipeline.py")
    else:
        print("\n📝 Next steps:")
        print("1. Run: python scripts/test_pipeline.py")
        print("2. Run: python scripts/data_ingestion.py")
        print("3. Run: python scripts/evaluate_results.py")

if __name__ == "__main__":
    main()
