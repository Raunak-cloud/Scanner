#!/bin/bash
# Setup script for DOOOOOD Web Security Scanner

echo "Setting up Web Security Scanner..."

# Create virtual environment
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt

echo ""
echo "Setup complete!"
echo ""
echo "To use the scanner:"
echo "1. Activate the virtual environment: source venv/bin/activate"
echo "2. Run the scanner: python scanner.py scan <target-url>"
echo ""
echo "Examples:"
echo "  python scanner.py scan https://example.com"
echo "  python scanner.py scan https://example.com --headers-only"
echo "  python scanner.py scan https://example.com -v -o report.json"
echo ""
echo "For help: python scanner.py --help"
echo ""
