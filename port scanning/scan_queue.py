import threading
import time
import enum
import logging
from typing import Dict, List, Callable, Any, Optional
from collections import deque

logger = logging.getLogger(__name__)

class ScanStatus(enum.Enum):
    """Status of a scan in the queue"""
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    ERROR = "error"
    CANCELED = "canceled"

class ScanStatusInfo:
    """Information about a scan's status"""
    def __init__(self, scan_id: str, status: ScanStatus, queue_position: int = 0):
        self.scan_id = scan_id
        self.status = status
        self.queue_position = queue_position
        self.result = None
        self.error = None
        self.start_time = None
        self.end_time = None

class ScanRequest:
    """A request for a port scan"""
    def __init__(self, scan_id: str, params: Dict[str, Any], process_func: Callable):
        self.scan_id = scan_id
        self.params = params
        self.process_func = process_func
        self.timestamp = time.time()

class ScanQueue:
    """Queue system for managing concurrent scans"""
    def __init__(self, max_concurrent: int = 3):
        self.max_concurrent = max_concurrent
        self.queue = deque()  # Queue of pending scans
        self.running = {}  # Currently running scans
        self.status = {}  # Status of all scans by ID
        self.history = {}  # Completed scan results
        self.queue_lock = threading.Lock()
        self.status_lock = threading.Lock()
        self.worker_thread = threading.Thread(target=self._process_queue, daemon=True)
        self.shutdown_flag = threading.Event()
        self.total_scans = 0
        
        # Start the worker thread
        self.worker_thread.start()
    
    def add(self, scan_request: ScanRequest) -> int:
        """Add a scan to the queue and return its position"""
        with self.queue_lock:
            # Create a status entry
            position = len(self.queue) + 1  # Position is 1-based
            
            with self.status_lock:
                self.status[scan_request.scan_id] = ScanStatusInfo(
                    scan_request.scan_id, 
                    ScanStatus.QUEUED,
                    position
                )
                self.total_scans += 1
            
            # Add to the queue
            self.queue.append(scan_request)
            
            logger.info(f"Scan {scan_request.scan_id} added to queue at position {position}")
            
            return position
    
    def get_status(self, scan_id: str) -> Optional[ScanStatusInfo]:
        """Get the status of a scan by ID"""
        with self.status_lock:
            return self.status.get(scan_id)
    
    def update_status(self, scan_id: str, status: ScanStatus, result: Any = None) -> bool:
        """Update the status of a scan"""
        with self.status_lock:
            if scan_id in self.status:
                self.status[scan_id].status = status
                
                if status == ScanStatus.RUNNING:
                    self.status[scan_id].start_time = time.time()
                elif status in (ScanStatus.COMPLETED, ScanStatus.ERROR, ScanStatus.CANCELED):
                    self.status[scan_id].end_time = time.time()
                    self.status[scan_id].result = result
                    
                    # Add to history
                    self.history[scan_id] = self.status[scan_id]
                
                return True
            return False
    
    def _process_queue(self):
        """Worker thread to process the scan queue"""
        while not self.shutdown_flag.is_set():
            with self.queue_lock:
                # Check if we can run more scans
                if self.queue and len(self.running) < self.max_concurrent:
                    # Get the next scan
                    scan_request = self.queue.popleft()
                    
                    # Update queue positions for remaining items
                    for i, queued in enumerate(self.queue):
                        with self.status_lock:
                            if queued.scan_id in self.status:
                                self.status[queued.scan_id].queue_position = i + 1
                    
                    # Start the scan in a new thread
                    logger.info(f"Starting scan {scan_request.scan_id}")
                    self.running[scan_request.scan_id] = scan_request
                    
                    thread = threading.Thread(
                        target=self._run_scan, 
                        args=(scan_request,),
                        daemon=True
                    )
                    thread.start()
            
            # Sleep a bit to avoid high CPU usage
            time.sleep(0.1)
    
    def _run_scan(self, scan_request: ScanRequest):
        """Run a scan in a separate thread"""
        try:
            # Process the scan
            scan_request.process_func(scan_request.scan_id, scan_request.params)
        except Exception as e:
            logger.error(f"Error processing scan {scan_request.scan_id}: {str(e)}")
            self.update_status(
                scan_request.scan_id, 
                ScanStatus.ERROR, 
                {"error": str(e)}
            )
        finally:
            # Remove from running list
            with self.queue_lock:
                if scan_request.scan_id in self.running:
                    del self.running[scan_request.scan_id]
    
    def cancel(self, scan_id: str) -> bool:
        """Cancel a queued scan"""
        with self.queue_lock:
            # Find in queue
            for i, scan in enumerate(self.queue):
                if scan.scan_id == scan_id:
                    self.queue.remove(scan)
                    with self.status_lock:
                        self.update_status(scan_id, ScanStatus.CANCELED)
                    
                    # Update positions
                    for j, queued in enumerate(self.queue):
                        with self.status_lock:
                            if queued.scan_id in self.status:
                                self.status[queued.scan_id].queue_position = j + 1
                    
                    return True
        
        # Can't cancel running scans in this implementation
        return False
    
    def get_queue_length(self) -> int:
        """Get the current length of the queue"""
        with self.queue_lock:
            return len(self.queue)
    
    def get_active_count(self) -> int:
        """Get the number of active scans"""
        with self.queue_lock:
            return len(self.running)
    
    def get_total_scans(self) -> int:
        """Get the total number of scans processed"""
        with self.status_lock:
            return self.total_scans
    
    def get_recent_scans(self, count: int = 10) -> List[Dict[str, Any]]:
        """Get recent scan results"""
        recent = []
        with self.status_lock:
            # Convert to list and sort by timestamp (newest first)
            sorted_history = sorted(
                self.history.values(), 
                key=lambda x: x.end_time if x.end_time else 0,
                reverse=True
            )
            
            for i, scan in enumerate(sorted_history):
                if i >= count:
                    break
                
                if scan.result:
                    # Extract relevant information
                    scan_info = scan.result.get('scan_info', {})
                    open_ports_count = len(scan.result.get('open_ports', []))
                    
                    recent.append({
                        'id': scan.scan_id,
                        'target': scan_info.get('target', 'Unknown'),
                        'ports': f"{scan_info.get('start_port', 0)}-{scan_info.get('end_port', 0)}",
                        'scan_type': scan_info.get('scan_type', 'Unknown'),
                        'timestamp': scan_info.get('timestamp', ''),
                        'open_ports': open_ports_count,
                        'status': scan.status.name
                    })
        
        return recent
    
    def shutdown(self):
        """Shutdown the queue processor"""
        self.shutdown_flag.set()
        if self.worker_thread.is_alive():
            self.worker_thread.join(timeout=2.0)
