# CicFlowMeter Setup Guide

This guide will walk you through setting up the CicFlowMeter project on your local machine.

## Prerequisites

- Python 3.12.10 (specifically required)
- Git
- Administrative/sudo privileges (for packet capture)

## Installation Steps

### 1. Create Project Directory

First, create a new directory for the project and navigate to it:

```bash
mkdir cicflowmeter-project
cd cicflowmeter-project
```

### 2. Install Python 3.12.10

Make sure you have **Python 3.12.10** installed on your system (this specific version is required). You can check your Python version with:

```bash
python3 --version
```

If you don't have Python 3.12.10, download and install this specific version from [python.org](https://www.python.org/downloads/).

### 3. Create Virtual Environment

Create and activate a virtual environment:

```bash
# Create virtual environment
python3.12 -m venv venv

# Activate virtual environment
# On macOS/Linux:
source venv/bin/activate

# On Windows:
# venv\Scripts\activate
```

### 4. Clone the Repository

Clone the CicFlowMeter repository:

```bash
git clone https://github.com/haider0708/CicFlowMeter-MyWay-.git
```

### 5. Navigate to Project Directory

```bash
cd CicFlowMeter-MyWay-
```

### 6. Install the Package

With your virtual environment activated, install the package in development mode:

```bash
pip install -e .
```

### 7. Install Testing Dependencies

Install pytest for running tests:

```bash
pip install pytest
```

### 8. Run Tests

Verify the installation by running the tests:

```bash
pytest -q
```

You should see a green "OK" status indicating all tests passed.

### 9. Run the Network Sniffer

Finally, run the CicFlowMeter sniffer with the following command:

**For macOS:**
```bash
sudo "$(python -c 'import sys; print(sys.executable)')" -m cicflowmeter.sniffer -i en0 --api http://0.0.0.0:8000/predict/all --per-packet
```

**For Linux:**
```bash
# Replace 'eth0' with your network interface (use 'ip link show' to list interfaces)
sudo "$(python -c 'import sys; print(sys.executable)')" -m cicflowmeter.sniffer -i eth0 --api http://0.0.0.0:8000/predict/all --per-packet
```

**For Windows:**
```cmd
# Run Command Prompt as Administrator
# Replace 'Ethernet' with your network interface name
python -m cicflowmeter.sniffer -i "Ethernet" --api http://0.0.0.0:8000/predict/all --per-packet
```

## Finding Your Network Interface

### macOS:
```bash
networksetup -listallhardwareports
```
or
```bash
ifconfig -l
```

### Linux:
```bash
ip link show
```
or
```bash
ifconfig -a
```

### Windows:
```cmd
ipconfig /all
```

## Troubleshooting

- **Permission Issues**: Make sure you're running the sniffer command with appropriate privileges (sudo on macOS/Linux, Administrator on Windows)
- **Network Interface**: Ensure you're using the correct network interface name for your system
- **Virtual Environment**: Always make sure your virtual environment is activated before running commands
- **Python Version**: Verify you're using Python 3.12.10 specifically as other versions may cause compatibility issues

## Notes

- The `--api` parameter points to a prediction endpoint. Make sure this service is running if you need real-time predictions.
- The `--per-packet` flag enables per-packet analysis mode.
- Network packet capture requires elevated privileges on most operating systems.

## Support

If you encounter any issues, please check that:
1. All dependencies are properly installed
2. Your virtual environment is activated
3. You have the necessary permissions for packet capture
4. The correct network interface is specified

---

*This setup guide is specifically tested for macOS but includes instructions for other operating systems.*
