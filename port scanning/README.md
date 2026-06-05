# Network Port Scanner

A web-based application for scanning network ports with a clean, responsive UI.

## Features

- Scan IP addresses or hostnames for open ports
- Multiple scan types (Quick, Common Ports, Full, Custom Range)
- Identify service names running on open ports
- Dark/Light mode toggle
- Export results as CSV
- View scan history
- Responsive design for mobile and desktop

## Installation

1. Clone the repository:
   ```
   git clone <repository-url>
   cd port-scanning
   ```

2. Install required packages:
   ```
   pip install flask
   ```

3. Run the application:
   ```
   python app.py
   ```

4. Open your browser and navigate to:
   ```
   http://localhost:5000
   ```

## Usage

1. Enter a target IP address or hostname
2. Select a scan type or define a custom port range
3. Click "Scan Ports" and wait for the results
4. View identified open ports and their associated services

## Command Line Usage

The port scanning module can also be used directly from the command line:

```
python port.py -t example.com -s 1 -e 1024
```

Arguments:
- `-t, --target`: Target IP or hostname (required)
- `-s, --start`: Starting port number (default: 1)
- `-e, --end`: Ending port number (default: 1024)
- `--threads`: Number of threads to use (default: 100)
- `--timeout`: Connection timeout in seconds (default: 1.0)
- `-v, --verbose`: Enable verbose output

## Security Considerations

- Only scan systems you own or have explicit permission to scan
- Rate limiting is implemented to prevent abuse
- Input validation is performed on all user inputs

## License

This project is open source and available under the [MIT License](LICENSE).
