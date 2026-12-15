# Shelly Device Manager

A Python application that automatically discovers Shelly smart home devices on your local network, checks for available firmware updates, and can perform bulk updates using the official Shelly APIs.

## Features

- 🔍 **Network Discovery**: Automatically scans all local network interfaces to find Shelly devices
- 🔄 **Update Checking**: Checks for available firmware updates using official Shelly APIs
- 🚀 **Bulk Updates**: Install updates on multiple devices with a single command
- 🏠 **Device Information**: Displays detailed information about each discovered device
- ⚡ **Fast Scanning**: Uses asynchronous I/O for efficient network scanning
- 🔧 **Cross-Generation Support**: Works with both Gen1 and Gen2+ Shelly devices
- 🤖 **Automation Support**: Can run in auto-update mode for unattended operation
- 🔑 **Password Support**: Supports password protected devices

## Supported Devices

This application works with all Shelly devices that expose the standard Shelly HTTP API, including:

- Shelly 1/1PM/1L (passwords not supported)
- Shelly 2.5/Plus 2PM
- Shelly 4Pro
- Shelly Plug/Plug S/Plus Plug US/IT
- Shelly Dimmer/Dimmer 2/Plus Dimmer
- Shelly RGBW2/RGB
- Shelly Uni
- Shelly EM/3EM
- Shelly Door/Window/Motion sensors
- And many more...

## Requirements

- Python 3.7+
- Network connectivity to Shelly devices

## Installation

1. Clone or download this repository
2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### Basic Scan

Simply run the application to scan for devices and check for updates:

```bash
python app.py
```

### Advanced Options

```bash
# Enable debug mode for troubleshooting
python app.py --debug

# Use shorter timeout for faster scanning
python app.py --timeout 3

# Auto-update mode (installs updates without prompting)
python app.py --auto-update

# Include beta/development versions when checking for updates
python app.py --include-beta

# Scan a specific network range (repeatable)
python app.py -n 10.10.2.0/24

# Scan a specific network range and use the password file
python app.py -n 10.10.2.0/24 --password-file shelly-passwords

# Wait longer for a device to come back on the new firmware
python app.py --auto-update --verify-timeout 300

# Update several devices simultaneously (faster, but less reliable)
python app.py --auto-update --batch-size 3

# Serve firmware on a fixed address/port (e.g. to open a firewall rule for it)
python app.py --auto-update --serve-host 10.10.1.178 --serve-port 8765

# Let devices download firmware from Shelly themselves (the old behaviour)
python app.py --auto-update --no-local-firmware

# Combine options
python app.py --debug --timeout 3 --auto-update --include-beta
```

### Unattended / cron

`--auto-update` is the flag that removes all interaction: it installs the updates
without prompting. Combine it with `-n` so discovery does not depend on which
interfaces the cron user happens to see:

```cron
# Check for Shelly firmware updates every night at 03:30
30 3 * * * cd /Users/benjaminblau/Documents/vscode/shelly-manager && .venv/bin/python app.py -n 10.10.2.0/24 --auto-update >> /var/log/shelly-manager.log 2>&1
```

The exit status tells you whether the run was clean, so cron (or any monitoring)
notices when devices are left behind:

| Code | Meaning |
| ---- | ------- |
| `0`  | Nothing to do, or every update was verified on the new firmware |
| `1`  | Devices still need updating: an update failed, or updates were found but not installed |
| `2`  | No Shelly devices were found at all (wrong network range, or a connectivity problem) |
| `130`| Interrupted |

Run without `--auto-update` and with no terminal attached, the app reports what
needs updating and exits `1` rather than silently doing nothing.

Because each device is verified, a cron run takes as long as the updates really
take rather than returning immediately, and devices are updated one at a time by
default. Budget roughly a minute per device that needs updating; `--verify-timeout`
bounds how long a single device may take, and `--batch-size` trades reliability
for speed.

Concurrent updates looked unreliable in earlier runs, but those were measured
while devices downloaded firmware from Shelly's CDN themselves, which was the
actual problem (see below). Leave `--batch-size` at 1 unless you have a reason.

### Scanning a routed subnet

Automatic discovery uses `netifaces`, which only ever sees subnets this host is
directly attached to. If the devices live on a different subnet that is merely
routed (a separate IoT VLAN, for example), discovery finds nothing and you must
name the range explicitly:

```bash
python app.py -n 10.10.2.0/24 --auto-update
```

### Creating the password file

Create a file e.g. shelly-passwords with chmod 600.
It uses the following format:

```
shelly1minig4-aabbccddeeff:passwordA
192.168.1.30:passwordB
*:default-password
```

If the devices are password protected, you have to specity the password file

```bash
python app.py --password-file ~/.shelly-passwords
```

### Bulk Updates

After scanning, if devices with available updates are found, you'll be prompted:

```
============================================================
BULK UPDATE AVAILABLE
============================================================
Found 3 device(s) with available updates:
  • shellyplus1pm-cc7b5c8173e4 (SNSW-001P16EU)
    Current: v1.6.2 → Available: v1.7.0
  • shelly1pmminig3-54320440a4a0 (S3SW-001P8EU)
    Current: v1.6.2 → Available: v1.7.0

⚠️  Important notes:
   • Devices will reboot during the update process
   • Updates typically take 2-5 minutes per device
   • Do not power off devices during the update
   • Network connectivity is required throughout the process

Do you want to install updates on all 3 device(s)? [y/N]:
```

Choose `y` to proceed with bulk updates or `n` to skip.

The application will:

1. Automatically detect all local network interfaces
2. Scan each network for Shelly devices
3. Retrieve detailed information from each device
4. Check for available firmware updates
5. Display a comprehensive summary
6. Offer to install updates on all devices that need them

### Beta Version Support

By default, the application only checks for stable firmware versions. To include beta/development versions:

```bash
python app.py --include-beta
```

**Important considerations for beta versions:**
- Beta versions may contain bugs or incomplete features
- Only use beta versions if you need specific new features or bug fixes
- Beta versions are intended for testing and development purposes
- Always backup device configurations before updating to beta versions

When beta mode is enabled, the application will:
- Check both stable and beta versions during scanning
- Prioritize beta versions when available (if newer than stable)
- Install beta versions when performing updates
- Clearly mark beta versions in the output with "(beta)" label

### Example Output

```
Shelly Device Manager
====================
Starting Shelly device discovery...
Found network: 192.168.1.0/24
Scanning network range: 192.168.1.0/24
Checking 254 IP addresses...
Found Shelly device: Shelly-Kitchen (SHSW-25) at 192.168.1.150
Found Shelly device: Shelly-Living Room (SHPLG-S) at 192.168.1.151

Discovery complete! Found 2 Shelly device(s)

Getting detailed information for 2 device(s)...

--- Shelly-Kitchen (192.168.1.150) ---
WiFi: MyNetwork (RSSI: -45)
Uptime: 72 hours
✅ Up to date: 20230913-114008/v1.14.0-gcb84623

--- Shelly-Living Room (192.168.1.151) ---
WiFi: MyNetwork (RSSI: -52)
Uptime: 168 hours
🔄 UPDATE AVAILABLE: 20231107-162056/v1.14.1-gfa1bc37 (current: 20230913-114008/v1.14.0-gcb84623)

============================================================
SHELLY DEVICE SUMMARY (2 device(s) found)
============================================================
1. Shelly-Kitchen
   Type: SHSW-25
   IP: 192.168.1.150
   MAC: AA:BB:CC:DD:EE:FF
   Firmware: 20230913-114008/v1.14.0-gcb84623
   Status: ✅ Up to date

2. Shelly-Living Room
   Type: SHPLG-S
   IP: 192.168.1.151
   MAC: AA:BB:CC:DD:EE:01
   Firmware: 20230913-114008/v1.14.0-gcb84623
   Status: 🔄 UPDATE AVAILABLE

🔔 1 device(s) have updates available!

⏱️  Scan completed in 12.3 seconds
```

## How It Works

1. **Network Detection**: The app uses `netifaces` to detect all available network interfaces and their IP ranges
2. **Device Discovery**: Asynchronously scans each IP address in the network ranges, looking for devices that respond to `http://[ip]/shelly`
3. **Device Verification**: Validates that responding devices are actual Shelly devices by checking the response format
4. **Status Retrieval**: Fetches detailed status information from `http://[ip]/status`
5. **Update Checking**: Uses both Gen2+ (`Shelly.CheckForUpdate`) and Gen1 (`/ota/check`) APIs to check for updates
6. **Bulk Updates**: Uses Gen2+ (`Shelly.Update`) and Gen1 (`/ota?update=true`) APIs to install updates

Gen2+ RPC calls are posted as a JSON-RPC envelope to `/rpc`. This matters: posting
the same envelope to `/rpc/<Method>` makes the device read the whole envelope as
the *params* object, so arguments such as `stage` are silently dropped.

## Update Process

When you choose to install updates:

1. **Safety Checks**: The app verifies update availability before proceeding
2. **Local Firmware**: For Gen2+ devices the app downloads the latest firmware for
   each model once (from `updates.shelly.cloud`), checks it against the SHA-256 in
   its CDN URL, serves it from a small built-in web server and tells each device to
   install it from there (`Shelly.Update` with `url`). See *Local firmware serving*
3. **Batched Updates**: Devices are updated one at a time by default
3. **Reboot Management**: Devices automatically reboot during the update process
4. **Verification**: After triggering an update the app polls the device until it
   actually reports the new firmware version. This is essential - a Shelly answers
   the update request the moment the OTA *starts*, and an OTA that later fails is
   never reported back, so an unverified run reports success for devices that never
   updated
5. **Retry**: A device that accepts the update but does not install it is rebooted
   and retried once
6. **Error Handling**: The summary distinguishes devices that were verified on the
   new firmware, devices that accepted the update but never installed it, and
   devices that refused the request

### Local firmware serving

Letting a device download its firmware from Shelly's CDN can fail on networks that
truncate its downloads (observed on an IoT VLAN): the OTA stops partway with
`DATA_LOSS: ZIP flush error : premature end of data`, keeps the old firmware and
reports nothing over HTTP. The same file downloads intact on the host running this
app, and a device pointed at a local copy updates fine, so that is what the app
does by default.

- The server runs only while updates are installing, serves only the downloaded
  firmware files (`/fw/<model>-<version>.zip`) and is removed afterwards
- The devices must be able to reach this host on the serve port. The address is
  detected per device from the route to it; override it with `--serve-host` and
  pin the port with `--serve-port` if a firewall sits in between. macOS may ask
  once to allow incoming connections for Python
- Shelly's update servers use certificates from Allterco's private CA, which is not
  in the system trust store, so certificate validation is disabled for these
  downloads. The SHA-256 check guards against corrupted or truncated files
- If a model's firmware cannot be downloaded, or the build differs from the one
  the device was offered, that device falls back to downloading directly
- Gen1 devices always update directly

**Important**: During updates, devices will:
- Temporarily lose network connectivity
- Reboot automatically (takes 1-2 minutes)
- Resume normal operation with new firmware

## Configuration

You can modify the following parameters in the `ShellyDeviceManager` class:

- `timeout`: HTTP request timeout (default: 5 seconds)
- `concurrent_limit`: Maximum concurrent network requests (default: 50)

## Troubleshooting

### Update Issues

**Common update scenarios:**

- **"Accepted the update but did not install it"**: The device took the OTA request,
  downloaded the firmware and then aborted without rebooting. It reports nothing
  about the failure. This is usually transient - the app reboots the device and
  retries once - but a device that keeps doing it needs a local flash
- **"Already in progress"**: An OTA is running. This is *not* proof of success: a
  device stuck in a failed OTA answers the same way, which is why the outcome is
  always verified against the reported firmware version
- **Connection Timeout**: Device might be rebooting or network congested
- **No Response**: Device could be in AP mode or disconnected
- **"No update info available"**: Device may need manual update check first

**Solutions:**

1. **Retry Later**: Wait 5-10 minutes and run the scan again
2. **Individual Updates**: Target one device with `-n 10.10.2.6/32`
3. **Check Network**: Ensure stable WiFi connection for all devices
4. **Manual Update**: Flash locally via the device web UI (Settings → Firmware →
   upload), or use the Shelly app for problematic devices

### Discovery Issues

If no devices are found:

1. **Network Connectivity**: Ensure Shelly devices are connected to the same network as your computer
2. **Device Status**: Verify devices are powered on and connected to WiFi
3. **AP Mode**: Make sure devices are not in Access Point mode
4. **Firewall**: Check that your firewall isn't blocking HTTP requests
5. **Network Size**: Very large networks (>1000 hosts) are automatically skipped to prevent network flooding

## Security Notes

- This application only reads device information and checks for updates by default
- Bulk update functionality requires explicit user confirmation (unless `--auto-update` is used)
- All communication uses standard HTTP requests to the local network
- Updates are downloaded directly from Shelly servers by the devices themselves
- No device settings or configuration are modified beyond firmware updates
- The app respects device authentication if enabled

## Command Line Options

```bash
# Show help
python app.py --help

# Basic scan (safe, read-only)
python app.py

# Debug mode (shows detailed API responses)
python app.py --debug

# Faster scanning with shorter timeout
python app.py --timeout 2

# Fully automated mode (scans and updates without prompts)
python app.py --auto-update

# Combined options for automation with debugging
python app.py --debug --auto-update --timeout 3
```

## License

This project is provided as-is for educational and personal use.

## Contributing

Feel free to submit issues, feature requests, or pull requests to improve this tool!
