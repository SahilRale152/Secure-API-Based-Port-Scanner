// Store scan results for sorting and exporting
let currentScanResults = [];
let scanHistory = [];
let currentScanId = null;

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    // Check for saved theme
    const currentTheme = localStorage.getItem('theme') || 'light';
    document.documentElement.setAttribute('data-theme', currentTheme);
    
    if (currentTheme === 'dark') {
        document.getElementById('checkbox').checked = true;
        document.getElementById('theme-label').textContent = 'Light Mode';
    }
    
    // Load scan history from localStorage
    loadScanHistory();
    
    // Handle thread count slider
    document.getElementById('threads').addEventListener('input', function() {
        document.getElementById('threads-value').textContent = this.value;
    });
    
    // Handle delay slider
    document.getElementById('scan-delay').addEventListener('input', function() {
        document.getElementById('delay-value').textContent = this.value;
    });
    
    // Setup modal close buttons
    document.querySelectorAll('.close-button').forEach(button => {
        button.addEventListener('click', function() {
            // Find the closest modal or scan details panel
            const modal = this.closest('.modal');
            const detailsPanel = this.closest('#scan-details-panel');
            
            if (modal) modal.style.display = 'none';
            if (detailsPanel) {
                detailsPanel.style.display = 'none';
                document.getElementById('overlay') && (document.getElementById('overlay').style.display = 'none');
            }
        });
    });
    
    // Add overlay for scan details panel if it doesn't exist
    if (!document.getElementById('overlay')) {
        const overlay = document.createElement('div');
        overlay.id = 'overlay';
        overlay.className = 'overlay';
        overlay.addEventListener('click', function() {
            document.getElementById('scan-details-panel').style.display = 'none';
            this.style.display = 'none';
        });
        document.body.appendChild(overlay);
    }
    
    // Add click event for open port items to show details
    document.getElementById('results').addEventListener('click', function(e) {
        const portItem = e.target.closest('.open-port');
        if (portItem && currentScanResults.length > 0) {
            const portNumber = parseInt(portItem.getAttribute('data-port'));
            if (portNumber) {
                showPortDetails(portNumber);
            }
        }
    });
});

// Theme switcher
document.getElementById('checkbox').addEventListener('change', function() {
    if(this.checked) {
        document.documentElement.setAttribute('data-theme', 'dark');
        document.getElementById('theme-label').textContent = 'Light Mode';
        localStorage.setItem('theme', 'dark');
    } else {
        document.documentElement.setAttribute('data-theme', 'light');
        document.getElementById('theme-label').textContent = 'Dark Mode';
        localStorage.setItem('theme', 'light');
    }
});

function startScan() {
    let target = document.getElementById("target").value.trim();
    let scanType = document.getElementById("scan_type").value;
    let timeout = parseFloat(document.getElementById("scan_timeout").value);
    let threads = parseInt(document.getElementById("threads").value);
    
    let start_port = parseInt(document.getElementById("start_port").value);
    let end_port = parseInt(document.getElementById("end_port").value);

    // Validate inputs
    if (!target) {
        showError("Please enter a target IP or hostname!");
        return;
    }
    
    if (isNaN(start_port) || isNaN(end_port) || start_port < 1 || end_port > 65535 || start_port > end_port) {
        showError("Please enter valid port numbers (1-65535)!");
        return;
    }

    // Check port range
    const portCount = end_port - start_port + 1;
    if (portCount > 1000) {
        const confirmLarge = confirm(`You're attempting to scan ${portCount} ports, which exceeds the recommended limit of 1000 ports.\n\nOptions:\n1. Click OK to scan only the first 1000 ports (${start_port}-${start_port + 999})\n2. Click Cancel to adjust your range manually`);
        
        if (confirmLarge) {
            // Adjust to scan only first 1000 ports
            end_port = start_port + 999;
            document.getElementById("end_port").value = end_port;
        } else {
            return; // User chose to cancel and adjust manually
        }
    }

    // Show loading state
    const button = document.getElementById("scan-button");
    const buttonText = button.querySelector(".button-text");
    const spinner = button.querySelector(".spinner");
    
    buttonText.textContent = "Scanning...";
    spinner.style.display = "inline-block";
    button.disabled = true;
    
    // Reset results area
    document.getElementById("results").innerHTML = "<p class='empty-state'>Scanning in progress...</p>";
    document.getElementById("export-btn").disabled = true;
    document.getElementById("visualize-btn").disabled = true;
    
    // Show progress bar
    const progressContainer = document.querySelector('.progress-container');
    const progressBar = document.querySelector('.progress-fill');
    const progressText = document.querySelector('.progress-text');
    const currentPortSpan = document.querySelector('.current-port span');
    const foundPortsSpan = document.querySelector('.found-ports span');
    
    progressContainer.style.display = 'block';
    progressBar.style.width = '0%';
    progressText.textContent = '0%';
    currentPortSpan.textContent = '-';
    foundPortsSpan.textContent = '0';

    fetch("/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ 
            target,
            start_port,
            end_port,
            timeout,
            scan_type: scanType,
            threads
        })
    })
    .then(response => {
        if (!response.ok) {
            return response.json().then(err => {
                throw new Error(err.error || "Network response was not ok");
            });
        }
        return response.json();
    })
    .then(data => {
        // Save scan ID for status checks
        currentScanId = data.scan_id;
        
        // Update status message
        document.getElementById("results").innerHTML = `
            <p class='scan-status'>
                Scan queued successfully. Position in queue: ${data.queue_position}
                <br>
                <small>Scan ID: ${data.scan_id}</small>
            </p>
        `;
    })
    .catch(error => {
        showError(`Error: ${error.message}`);
        console.error("Error:", error);
        
        // Reset button state
        buttonText.textContent = "Scan Ports";
        spinner.style.display = "none";
        button.disabled = false;
        
        // Hide progress
        progressContainer.style.display = 'none';
    });
}

function displayResults(results) {
    let resultDiv = document.getElementById("results");
    
    if (!results || results.length === 0) {
        resultDiv.innerHTML = "<p class='empty-state'>No open ports found.</p>";
        document.getElementById("export-btn").disabled = true;
        document.getElementById("visualize-btn").disabled = true;
        return;
    }
    
    document.getElementById("export-btn").disabled = false;
    document.getElementById("visualize-btn").disabled = false;
    
    resultDiv.innerHTML = "";
    results.forEach(port => {
        const portDiv = document.createElement("div");
        portDiv.className = "open-port";
        portDiv.setAttribute('data-port', port.port);
        
        // Determine risk level for color coding
        let riskClass = '';
        if (port.details && port.details.risk_level) {
            riskClass = `risk-${port.details.risk_level.toLowerCase()}`;
        }
        
        portDiv.innerHTML = `
            <span>Port ${port.port}</span>
            <span class="${riskClass}">${port.service || 'Unknown'}</span>
        `;
        resultDiv.appendChild(portDiv);
    });
}

function showPortDetails(portNumber) {
    const detailsPanel = document.getElementById('scan-details-panel');
    const portDetails = document.getElementById('port-details');
    const overlay = document.getElementById('overlay');
    
    // Find port in current results
    const portInfo = currentScanResults.find(p => p.port === portNumber);
    if (!portInfo) return;
    
    portDetails.innerHTML = `
        <div class="detail-item">
            <h3>Port ${portInfo.port}</h3>
            <div class="detail-row"><span>Service:</span> <span>${portInfo.service || 'Unknown'}</span></div>
            <div class="detail-row"><span>Status:</span> <span class="status-open">Open</span></div>
            ${portInfo.details ? `
                <div class="detail-row"><span>Description:</span> <span>${portInfo.details.description || 'N/A'}</span></div>
                <div class="detail-row"><span>Risk Level:</span> <span class="risk-${portInfo.details.risk_level?.toLowerCase() || 'unknown'}">${portInfo.details.risk_level || 'Unknown'}</span></div>
                <div class="detail-row"><span>Common Uses:</span> <span>${portInfo.details.common_uses || 'N/A'}</span></div>
                <div class="detail-row"><span>Recommendation:</span> <span>${portInfo.details.recommendation || 'N/A'}</span></div>
            ` : ''}
        </div>
    `;
    
    overlay.style.display = 'block';
    detailsPanel.style.display = 'block';
}

function sortResults() {
    if (currentScanResults.length === 0) return;
    
    const sortType = document.getElementById('sort-results').value;
    let sortedResults = [...currentScanResults];
    
    switch(sortType) {
        case 'port-asc':
            sortedResults.sort((a, b) => a.port - b.port);
            break;
        case 'port-desc':
            sortedResults.sort((a, b) => b.port - a.port);
            break;
        case 'service':
            sortedResults.sort((a, b) => a.service.localeCompare(b.service));
            break;
        case 'risk':
            // Sort by risk level (high → medium → low → unknown)
            const riskOrder = { 'High': 0, 'Medium': 1, 'Low': 2, 'Unknown': 3 };
            sortedResults.sort((a, b) => {
                const riskA = a.details?.risk_level || 'Unknown';
                const riskB = b.details?.risk_level || 'Unknown';
                return (riskOrder[riskA] || 3) - (riskOrder[riskB] || 3);
            });
            break;
    }
    
    displayResults(sortedResults);
}

function exportResults() {
    if (currentScanResults.length === 0) return;
    
    const target = document.getElementById("target").value;
    const dateStr = new Date().toISOString().split('T')[0];
    
    // Prepare data
    let rows = [["Port", "Service", "Risk Level", "Description"]];
    
    currentScanResults.forEach(port => {
        const riskLevel = port.details?.risk_level || 'Unknown';
        const description = port.details?.description || '';
        rows.push([port.port, port.service, riskLevel, description]);
    });
    
    // Generate CSV
    let csvContent = "data:text/csv;charset=utf-8,";
    
    rows.forEach(row => {
        // Quote fields that contain commas
        const formattedRow = row.map(field => {
            if (String(field).includes(',')) {
                return `"${field}"`;
            }
            return field;
        });
        csvContent += formattedRow.join(',') + '\n';
    });
    
    // Create and click download link
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", `portscan_${target}_${dateStr}.csv`);
    document.body.appendChild(link);
    
    link.click();
    document.body.removeChild(link);
}

function updateScanProgress(data) {
    if (!data || !data.scan_id) return;
    
    // Update progress elements
    const progressContainer = document.querySelector('.progress-container');
    const progressBar = document.querySelector('.progress-fill');
    const progressText = document.querySelector('.progress-text');
    const currentPortSpan = document.querySelector('.current-port span');
    const foundPortsSpan = document.querySelector('.found-ports span');
    
    // Show progress container if hidden
    if (progressContainer.style.display === 'none') {
        progressContainer.style.display = 'block';
    }
    
    // Update progress bar
    if (data.progress !== undefined) {
        const progressValue = Math.round(data.progress);
        progressBar.style.width = `${progressValue}%`;
        progressText.textContent = `${progressValue}%`;
    }
    
    // Update current port
    if (data.current_port) {
        currentPortSpan.textContent = data.current_port;
    }
    
    // Update found ports count
    if (data.open_ports_count !== undefined) {
        foundPortsSpan.textContent = data.open_ports_count;
    }
    
    // Handle scan completion
    if (data.status === 'completed' && data.result) {
        // Store results
        currentScanResults = data.result.open_ports || [];
        
        // Display results
        displayResults(currentScanResults);
        
        // Add to scan history
        addToScanHistory(data.result);
        
        // Hide progress after a delay
        setTimeout(() => {
            progressContainer.style.display = 'none';
        }, 1000);
        
        // Reset scan button
        const button = document.getElementById("scan-button");
        const buttonText = button.querySelector(".button-text");
        const spinner = button.querySelector(".spinner");
        buttonText.textContent = "Scan Ports";
        spinner.style.display = "none";
        button.disabled = false;
        
        // Reset current scan ID
        currentScanId = null;
    }
    // Handle scan error
    else if (data.status === 'error') {
        showError(`Scan Error: ${data.error || 'Unknown error occurred'}`);
        
        // Hide progress
        progressContainer.style.display = 'none';
        
        // Reset scan button
        const button = document.getElementById("scan-button");
        const buttonText = button.querySelector(".button-text");
        const spinner = button.querySelector(".spinner");
        buttonText.textContent = "Scan Ports";
        spinner.style.display = "none";
        button.disabled = false;
        
        // Reset current scan ID
        currentScanId = null;
    }
}

function addToScanHistory(result) {
    if (!result || !result.scan_info) return;
    
    const scanInfo = result.scan_info;
    const scanRecord = {
        timestamp: scanInfo.timestamp || new Date().toISOString(),
        target: scanInfo.target || document.getElementById("target").value,
        portRange: `${scanInfo.start_port || 0}-${scanInfo.end_port || 0}`,
        scanType: scanInfo.scan_type || document.getElementById("scan_type").value,
        foundPorts: result.open_ports?.length || 0,
        results: result.open_ports || []
    };
    
    scanHistory.unshift(scanRecord);
    
    // Keep only 10 most recent
    if (scanHistory.length > 10) scanHistory.pop();
    
    saveScanHistory();
    updateHistoryDisplay();
}

function showError(message) {
    const results = document.getElementById("results");
    results.innerHTML = `<div class="error-message">${message}</div>`;
}

function loadScanHistory() {
    const savedHistory = localStorage.getItem('scanHistory');
    if (savedHistory) {
        try {
            scanHistory = JSON.parse(savedHistory);
            updateHistoryDisplay();
        } catch (e) {
            console.error("Error parsing scan history:", e);
            scanHistory = [];
        }
    }
}

function saveScanHistory() {
    localStorage.setItem('scanHistory', JSON.stringify(scanHistory));
}

function updateHistoryDisplay() {
    const historyContainer = document.getElementById('scan-history');
    
    if (!historyContainer) return;
    
    if (scanHistory.length === 0) {
        historyContainer.innerHTML = "<p class='empty-state'>No previous scans found.</p>";
        return;
    }
    
    historyContainer.innerHTML = "";
    scanHistory.forEach((scan, index) => {
        const scanDate = new Date(scan.timestamp).toLocaleString();
        const historyItem = document.createElement('div');
        historyItem.className = 'history-item';
        historyItem.innerHTML = `
            <div class="history-item-header">
                <span>${scan.target}</span>
                <span>${scanDate}</span>
            </div>
            <div class="history-item-details">
                <span>Type: ${scan.scanType}</span> | <span>Ports: ${scan.portRange}</span> | <span>Found: ${scan.foundPorts} open ports</span>
            </div>
        `;
        historyItem.addEventListener('click', () => loadHistoricalScan(index));
        historyContainer.appendChild(historyItem);
    });
}

function loadHistoricalScan(index) {
    const scan = scanHistory[index];
    currentScanResults = scan.results;
    
    document.getElementById('target').value = scan.target;
    const [startPort, endPort] = scan.portRange.split('-');
    document.getElementById('start_port').value = startPort;
    document.getElementById('end_port').value = endPort;
    
    // Try to set scan type if it exists
    if (scan.scanType) {
        const scanTypeSelect = document.getElementById('scan_type');
        // Find option with matching value
        for (let i = 0; i < scanTypeSelect.options.length; i++) {
            if (scanTypeSelect.options[i].value === scan.scanType) {
                scanTypeSelect.selectedIndex = i;
                break;
            }
        }
    }
    
    displayResults(scan.results);
    
    // Enable export and visualize buttons
    document.getElementById("export-btn").disabled = false;
    document.getElementById("visualize-btn").disabled = scan.results.length === 0;
    
    // Scroll to results
    document.querySelector('.results-card').scrollIntoView({
        behavior: 'smooth'
    });
}

function loadPreset(type) {
    const startPort = document.getElementById('start_port');
    const endPort = document.getElementById('end_port');
    const scanType = document.getElementById('scan_type');
    const timeout = document.getElementById('scan_timeout');
    
    switch(type) {
        case 'quick':
            startPort.value = '1';
            endPort.value = '1024';
            scanType.value = 'TCP_CONNECT';
            timeout.value = '1.0';
            break;
        case 'common':
            startPort.value = '20';
            endPort.value = '25565';
            scanType.value = 'TCP_CONNECT';
            timeout.value = '2.0';
            break;
        case 'full':
            startPort.value = '1';
            endPort.value = '65535';
            scanType.value = 'TCP_CONNECT';
            timeout.value = '1.0';
            break;
        case 'web':
            startPort.value = '80';
            endPort.value = '8080';
            scanType.value = 'SERVICE_DETECT';
            timeout.value = '3.0';
            break;
        case 'mail':
            startPort.value = '25';
            endPort.value = '587';
            scanType.value = 'SERVICE_DETECT';
            timeout.value = '2.5';
            break;
    }
}

function showTab(tabId) {
    const tabs = document.querySelectorAll('.tab-content');
    tabs.forEach(tab => tab.classList.remove('active'));
    
    const buttons = document.querySelectorAll('.tab-button');
    buttons.forEach(btn => btn.classList.remove('active'));
    
    document.getElementById(tabId).classList.add('active');
    event.currentTarget.classList.add('active');
}

function saveProfile() {
    document.getElementById('profile-modal').style.display = 'flex';
}

function closeProfileModal() {
    document.getElementById('profile-modal').style.display = 'none';
}

function saveProfileConfirm() {
    const name = document.getElementById('profile-name').value;
    if (!name) {
        alert('Please enter a profile name');
        return;
    }
    
    const settings = {
        target: document.getElementById('target').value,
        start_port: parseInt(document.getElementById('start_port').value),
        end_port: parseInt(document.getElementById('end_port').value),
        scan_type: document.getElementById('scan_type').value,
        timeout: parseFloat(document.getElementById('scan_timeout').value),
        threads: parseInt(document.getElementById('threads').value),
        description: document.getElementById('profile-description').value
    };
    
    fetch('/profiles', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, settings })
    })
    .then(response => response.json())
    .then(data => {
        closeProfileModal();
        loadProfiles();
        
        // Show confirmation message
        const resultsDiv = document.getElementById('results');
        resultsDiv.innerHTML = `
            <div class="success-message">
                Profile "${name}" saved successfully.
            </div>
        `;
        
        // Clear form
        document.getElementById('profile-name').value = '';
        document.getElementById('profile-description').value = '';
    })
    .catch(error => {
        alert('Error saving profile: ' + error.message);
    });
}

function loadProfiles() {
    fetch('/profiles')
    .then(response => response.json())
    .then(profiles => {
        const container = document.getElementById('profiles-list');
        
        if (!profiles || profiles.length === 0) {
            container.innerHTML = "<p class='empty-state'>No saved profiles. Create a profile by configuring a scan and clicking \"Save as Profile\".</p>";
            return;
        }
        
        container.innerHTML = "";
        profiles.forEach(profile => {
            const profileDiv = document.createElement('div');
            profileDiv.className = 'profile-item';
            profileDiv.innerHTML = `
                <div class="profile-header">
                    <span class="profile-name">${profile.name}</span>
                    <div class="profile-actions">
                        <button class="icon-btn load-btn" onclick="loadProfile('${profile.id}')">Load</button>
                        <button class="icon-btn delete-btn" onclick="deleteProfile('${profile.id}')">Delete</button>
                    </div>
                </div>
                <div class="profile-details">
                    <span>${profile.settings.scan_type}</span>
                    <span>Ports: ${profile.settings.start_port}-${profile.settings.end_port}</span>
                    ${profile.settings.description ? `<div class="profile-description">${profile.settings.description}</div>` : ''}
                </div>
            `;
            container.appendChild(profileDiv);
        });
    })
    .catch(error => {
        console.error('Error loading profiles:', error);
        const container = document.getElementById('profiles-list');
        container.innerHTML = `<p class='error-message'>Error loading profiles: ${error.message}</p>`;
    });
}

function loadProfile(profileId) {
    fetch(`/profiles/${profileId}`)
    .then(response => {
        if (!response.ok) throw new Error('Profile not found');
        return response.json();
    })
    .then(profile => {
        if (!profile || !profile.settings) throw new Error('Invalid profile data');
        
        // Apply profile settings
        const settings = profile.settings;
        
        document.getElementById('target').value = settings.target || '';
        document.getElementById('start_port').value = settings.start_port || 1;
        document.getElementById('end_port').value = settings.end_port || 1024;
        document.getElementById('scan_type').value = settings.scan_type || 'TCP_CONNECT';
        document.getElementById('scan_timeout').value = settings.timeout || 2.0;
        
        if (settings.threads) {
            const threadsSlider = document.getElementById('threads');
            threadsSlider.value = settings.threads;
            document.getElementById('threads-value').textContent = settings.threads;
        }
        
        // Switch to scan tab
        showTab('scan-tab');
        
        // Show confirmation message
        const resultsDiv = document.getElementById('results');
        resultsDiv.innerHTML = `<div class="success-message">Profile "${profile.name}" loaded successfully.</div>`;
    })
    .catch(error => {
        console.error('Error loading profile:', error);
        alert('Error loading profile: ' + error.message);
    });
}

function deleteProfile(profileId) {
    if (!confirm('Are you sure you want to delete this profile?')) return;
    
    fetch(`/profiles/${profileId}`, {
        method: 'DELETE'
    })
    .then(response => {
        if (!response.ok) throw new Error('Failed to delete profile');
        loadProfiles();
    })
    .catch(error => {
        console.error('Error deleting profile:', error);
        alert('Error deleting profile: ' + error.message);
    });
}

function clearForm() {
    document.getElementById('target').value = '';
    document.getElementById('start_port').value = '1';
    document.getElementById('end_port').value = '1024';
    document.getElementById('scan_type').value = 'TCP_CONNECT';
    document.getElementById('scan_timeout').value = '2';
    
    // Reset sliders
    document.getElementById('threads').value = '50';
    document.getElementById('threads-value').textContent = '50';
    document.getElementById('scan-delay').value = '0';
    document.getElementById('delay-value').textContent = '0';
    
    // Reset checkboxes
    document.getElementById('aggressive-scan').checked = false;
    document.getElementById('auto-save-results').checked = true;
    
    // Clear results
    document.getElementById('results').innerHTML = "<p class='empty-state'>Configure and start a scan above.</p>";
    document.getElementById('export-btn').disabled = true;
    document.getElementById('visualize-btn').disabled = true;
}

function closeDetails() {
    document.getElementById('scan-details-panel').style.display = 'none';
    document.getElementById('overlay').style.display = 'none';
}

function clearHistory() {
    if (confirm('Are you sure you want to clear scan history?')) {
        scanHistory = [];
        localStorage.removeItem('scanHistory');
        updateHistoryDisplay();
    }
}

function showAbout() {
    const modal = document.getElementById('modal');
    const modalTitle = document.getElementById('modal-title');
    const modalBody = document.getElementById('modal-body');
    
    modalTitle.textContent = 'About Port Scanner';
    modalBody.innerHTML = `
        <p>This application allows you to scan for open ports on a target system. Use it responsibly and only on systems you own or have permission to scan.</p>
        <h3>Features:</h3>
        <ul>
            <li>Multiple scan types (TCP connect, SYN, FIN, UDP)</li>
            <li>Identify common services on open ports</li>
            <li>Service fingerprinting for better identification</li>
            <li>Export results in CSV format</li>
            <li>Visual representation of scan results</li>
            <li>Save and load scan profiles</li>
        </ul>
        <p><strong>Note:</strong> Some scan types require administrator privileges.</p>
        <p>Version 1.0</p>
    `;
    
    modal.style.display = 'flex';
}

function showHelp() {
    const modal = document.getElementById('modal');
    const modalTitle = document.getElementById('modal-title');
    const modalBody = document.getElementById('modal-body');
    
    modalTitle.textContent = 'Help & Instructions';
    modalBody.innerHTML = `
        <h3>How to use the port scanner:</h3>
        <ol>
            <li>Enter a target IP address or hostname</li>
            <li>Select a scan type or use a preset</li>
            <li>Configure port range and other options</li>
            <li>Click "Scan Ports" and wait for results</li>
            <li>View open ports and click on them for details</li>
            <li>Export or visualize your results</li>
        </ol>
        <h3>Scan Types:</h3>
        <ul>
            <li><strong>TCP Connect:</strong> Standard scan that completes the TCP handshake</li>
            <li><strong>SYN Scan:</strong> "Half-open" scan that doesn't complete connections (requires admin)</li>
            <li><strong>FIN Scan:</strong> Stealthy scan using FIN packets (requires admin)</li>
            <li><strong>UDP Scan:</strong> Check for open UDP ports (less reliable)</li>
            <li><strong>Service Detection:</strong> Attempts to identify running services</li>
        </ul>
        <h3>Presets:</h3>
        <ul>
            <li><strong>Quick Scan:</strong> Checks common ports (1-1024)</li>
            <li><strong>Common Ports:</strong> Extended scan of frequently used ports</li>
            <li><strong>Full Scan:</strong> Scans all possible ports (slow)</li>
            <li><strong>Web Services:</strong> Focuses on web-related ports</li>
            <li><strong>Mail Servers:</strong> Checks email-related ports</li>
        </ul>
    `;
    
    modal.style.display = 'flex';
}

function closeModal() {
    document.getElementById('modal').style.display = 'none';
}

// Add an overlay click handler to close modals
window.addEventListener('click', (event) => {
    const modals = document.querySelectorAll('.modal');
    modals.forEach(modal => {
        if (event.target === modal) {
            modal.style.display = 'none';
        }
    });
});
