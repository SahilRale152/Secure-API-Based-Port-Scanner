from flask import Flask, request, jsonify, render_template, make_response
from flask_socketio import SocketIO
from port import run_port_scan, get_service_name, get_service_details, ScanType
import os
import re
import ipaddress
import logging
from datetime import datetime
import uuid
import json
from threading import Thread
from scan_queue import ScanQueue, ScanStatus, ScanRequest
import platform
import logging

# Configure logging
logging.basicConfig(
    filename='scanner.log',
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024  # Limit request size to 16kb
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-key-for-sessions')

# Initialize SocketIO
socketio = SocketIO(app, cors_allowed_origins="*")

# Initialize scan queue
scan_queue = ScanQueue(max_concurrent=3)

# Track IP addresses and request counts for rate limiting
request_tracker = {}
rate_limit = {'max_requests': 10, 'window_seconds': 60}

# Store scan profiles (normally would be in a database)
scan_profiles = {}

def is_valid_target(target):
    """Check if the target is a valid IP address or hostname"""
    # Check if it's a valid IP address
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass
    
    # Check if it's a valid hostname
    if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$', target):
        return True
    
    return False

def check_rate_limit(ip):
    """Check if an IP address has exceeded the rate limit"""
    now = datetime.now()
    
    if ip not in request_tracker:
        request_tracker[ip] = []
    
    # Remove old requests
    request_tracker[ip] = [timestamp for timestamp in request_tracker[ip] 
                          if (now - timestamp).total_seconds() < rate_limit['window_seconds']]
    
    # Check if limit exceeded
    if len(request_tracker[ip]) >= rate_limit['max_requests']:
        return False
    
    # Record new request
    request_tracker[ip].append(now)
    return True

def process_scan_job(scan_id, scan_params):
    """Process a scan job from the queue"""
    try:
        # Get parameters from request
        target = scan_params.get('target')
        start_port = scan_params.get('start_port')
        end_port = scan_params.get('end_port')
        timeout = scan_params.get('timeout')
        scan_type = scan_params.get('scan_type', 'TCP_CONNECT')
        threads = scan_params.get('threads', 50)

        # Update status to running
        scan_queue.update_status(scan_id, ScanStatus.RUNNING)
        
        # Emit start event
        socketio.emit('scan_update', {'scan_id': scan_id, 'status': 'running', 'progress': 0})
        
        # Define a progress callback for the scanner
        def progress_callback(percentage, current_port, open_ports):
            socketio.emit('scan_update', {
                'scan_id': scan_id,
                'status': 'running',
                'progress': percentage,
                'current_port': current_port,
                'open_ports_count': len(open_ports),
                'latest_ports': [{'port': p, 'service': get_service_name(p)} for p in open_ports[-5:]] if open_ports else []
            })
        
        # Run the scan with progress callback
        scan_type_enum = ScanType[scan_type]
        open_ports = run_port_scan(
            target=target,
            start_port=start_port,
            end_port=end_port,
            threads=threads,
            timeout=timeout,
            scan_type=scan_type_enum,
            progress_callback=progress_callback
        )
        
        # Get detailed service information
        port_details = []
        for port in open_ports:
            service_name = get_service_name(port)
            service_details = get_service_details(port)
            port_details.append({
                'port': port, 
                'service': service_name,
                'details': service_details
            })
        
        # Complete the scan
        result = {
            'open_ports': port_details,
            'scan_info': {
                'target': target,
                'start_port': start_port,
                'end_port': end_port,
                'scan_type': scan_type,
                'timestamp': datetime.now().isoformat()
            }
        }
        
        # Update status to completed
        scan_queue.update_status(scan_id, ScanStatus.COMPLETED, result)
        
        # Emit completion event
        socketio.emit('scan_update', {
            'scan_id': scan_id, 
            'status': 'completed',
            'progress': 100,
            'result': result
        })
        
        logging.info(f"Scan {scan_id} completed for {target}. Found {len(open_ports)} open ports")
        
    except Exception as e:
        error_msg = f"Error during scan: {str(e)}"
        logging.error(f"Scan {scan_id} error: {error_msg}")
        
        # Update status to error
        scan_queue.update_status(scan_id, ScanStatus.ERROR, {"error": error_msg})
        
        # Emit error event
        socketio.emit('scan_update', {
            'scan_id': scan_id,
            'status': 'error',
            'error': error_msg
        })

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route("/scan", methods=["POST"])
def scan():
    # Get client IP
    client_ip = request.remote_addr
    
    # Check rate limiting
    if not check_rate_limit(client_ip):
        logging.warning(f"Rate limit exceeded for {client_ip}")
        return jsonify({"error": "Rate limit exceeded. Please try again later."}), 429
    
    # Get and validate input
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({"error": "Invalid request format"}), 400
            
        target = data.get("target", "").strip()
        start_port = int(data.get("start_port", 1))
        end_port = int(data.get("end_port", 1024))
        timeout = float(data.get("timeout", 2.0))
        scan_type = data.get("scan_type", "TCP_CONNECT")
        threads = int(data.get("threads", 50))
        
        # Validate scan type
        if scan_type not in [t.name for t in ScanType]:
            return jsonify({"error": f"Invalid scan type. Options are: {', '.join([t.name for t in ScanType])}"}), 400
        
        # Validate target
        if not target or not is_valid_target(target):
            return jsonify({"error": "Invalid target specified"}), 400
            
        # Validate port range
        if not (1 <= start_port <= 65535) or not (1 <= end_port <= 65535):
            return jsonify({"error": "Ports must be between 1-65535"}), 400
            
        if start_port > end_port:
            return jsonify({"error": "Start port must be less than or equal to end port"}), 400
            
        # Limit number of ports to scan - more descriptive error
        port_count = end_port - start_port + 1
        if port_count > 1000:
            return jsonify({
                "error": f"Maximum 1000 ports can be scanned at once. Your range ({start_port}-{end_port}) includes {port_count} ports. Please reduce your range."
            }), 400
            
        # Validate timeout
        if not (0.5 <= timeout <= 10):
            return jsonify({"error": "Timeout must be between 0.5 and 10 seconds"}), 400
        
        # Validate threads
        if not (10 <= threads <= 200):
            return jsonify({"error": "Thread count must be between 10-200"}), 400
    
    except (TypeError, ValueError) as e:
        logging.error(f"Input validation error: {str(e)}")
        return jsonify({"error": f"Invalid input parameters: {str(e)}"}), 400
    
    # Generate a unique scan ID
    scan_id = str(uuid.uuid4())
    
    # Create scan parameters
    scan_params = {
        'target': target,
        'start_port': start_port,
        'end_port': end_port,
        'timeout': timeout,
        'scan_type': scan_type,
        'threads': threads,
        'client_ip': client_ip
    }
    
    # Log scan request
    logging.info(f"Scan {scan_id} initiated by {client_ip} for target {target} ports {start_port}-{end_port} (type: {scan_type})")
    
    # Add scan to queue
    scan_request = ScanRequest(scan_id, scan_params, process_scan_job)
    position = scan_queue.add(scan_request)
    
    return jsonify({
        "scan_id": scan_id,
        "queue_position": position,
        "message": "Scan queued successfully"
    })

@app.route("/scan-status/<scan_id>", methods=["GET"])
def get_scan_status(scan_id):
    """Get the status of a scan by ID"""
    status = scan_queue.get_status(scan_id)
    if not status:
        return jsonify({"error": "Scan ID not found"}), 404
        
    return jsonify({
        "scan_id": scan_id,
        "status": status.status.name,
        "queue_position": status.queue_position,
        "result": status.result
    })

@app.route("/cancel-scan/<scan_id>", methods=["POST"])
def cancel_scan(scan_id):
    """Cancel a queued scan"""
    success = scan_queue.cancel(scan_id)
    
    if success:
        logging.info(f"Scan {scan_id} cancelled by user")
        return jsonify({"success": True, "message": "Scan cancelled successfully"})
    else:
        logging.warning(f"Failed to cancel scan {scan_id} - may already be running")
        return jsonify({"success": False, "message": "Scan could not be cancelled, it may already be running"}), 400

@app.route("/profiles", methods=["GET"])
def get_profiles():
    """Get all saved scan profiles"""
    return jsonify(list(scan_profiles.values()))

@app.route("/profiles", methods=["POST"])
def save_profile():
    """Save a new scan profile"""
    try:
        data = request.get_json()
        
        if not data or "name" not in data or "settings" not in data:
            return jsonify({"error": "Invalid profile format"}), 400
            
        profile_id = str(uuid.uuid4())
        profile = {
            "id": profile_id,
            "name": data["name"],
            "settings": data["settings"],
            "created": datetime.now().isoformat()
        }
        
        scan_profiles[profile_id] = profile
        
        return jsonify(profile)
        
    except Exception as e:
        return jsonify({"error": f"Error saving profile: {str(e)}"}), 500

@app.route("/profiles/<profile_id>", methods=["GET"])
def get_profile(profile_id):
    """Get a specific profile by ID"""
    if profile_id in scan_profiles:
        return jsonify(scan_profiles[profile_id])
    return jsonify({"error": "Profile not found"}), 404

@app.route("/profiles/<profile_id>", methods=["DELETE"])
def delete_profile(profile_id):
    """Delete a scan profile"""
    if profile_id in scan_profiles:
        del scan_profiles[profile_id]
        return "", 204
    return jsonify({"error": "Profile not found"}), 404

@app.route("/statistics", methods=["GET"])
def get_statistics():
    """Get scan statistics for the dashboard"""
    return jsonify({
        "total_scans": scan_queue.get_total_scans(),
        "active_scans": scan_queue.get_active_count(),
        "queued_scans": scan_queue.get_queue_length(),
        "recent_scans": scan_queue.get_recent_scans(10)
    })

def get_network_interfaces():
    """Get list of network interfaces"""
    try:
        if platform.system() == "Windows":
            # On Windows, use ipconfig
            import subprocess
            result = subprocess.run(['ipconfig'], capture_output=True, text=True)
            return result.stdout
        else:
            # On Linux/Mac, use ifconfig or ip addr
            try:
                import subprocess
                result = subprocess.run(['ifconfig'], capture_output=True, text=True)
                return result.stdout
            except FileNotFoundError:
                result = subprocess.run(['ip', 'addr'], capture_output=True, text=True)
                return result.stdout
    except Exception as e:
        logging.error(f"Error getting network interfaces: {e}")
        return "Error retrieving network interface information"

@app.route("/network-info", methods=["GET"])
def get_network_info():
    """Get local network information"""
    try:
        network_info = get_network_interfaces()
        return jsonify({"success": True, "info": network_info})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@socketio.on('connect')
def handle_connect(auth):
    """Handle socket connection - note: socketio 4+ includes an auth parameter"""
    logging.info(f"Client connected: {request.sid}")

@socketio.on('disconnect')
def handle_disconnect():
    logging.info(f"Client disconnected: {request.sid}")

@app.errorhandler(404)
def not_found(error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def server_error(error):
    logging.error(f"Server error: {str(error)}")
    return render_template('500.html'), 500

if __name__ == "__main__":
    # Get port from environment or use default
    port = int(os.environ.get('PORT', 5000))
    
    # Only enable debug mode in development
    debug = os.environ.get('FLASK_ENV') == 'development'
    
    # Run with SocketIO instead of regular Flask run
    socketio.run(app, host='0.0.0.0', port=port, debug=debug)
