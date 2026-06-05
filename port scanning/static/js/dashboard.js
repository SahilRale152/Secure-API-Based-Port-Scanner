/**
 * Dashboard functionality for the port scanner application
 */

// Initialize variables
let socket;
let activeScansList = {};
let statsUpdateInterval;
let activityChart;
let portsChart;

// Initialize the dashboard when the page loads
document.addEventListener('DOMContentLoaded', function() {
    // Initialize the socket connection
    initializeSocket();
    
    // Load initial data
    loadDashboardData();
    
    // Set up periodic refresh
    statsUpdateInterval = setInterval(loadDashboardData, 10000); // Refresh every 10 seconds
    
    // Check for saved theme
    const currentTheme = localStorage.getItem('theme') || 'light';
    document.documentElement.setAttribute('data-theme', currentTheme);
    
    if (currentTheme === 'dark') {
        document.getElementById('checkbox').checked = true;
        document.getElementById('theme-label').textContent = 'Light Mode';
    }
    
    // Set up the theme toggle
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
        
        // Redraw charts when theme changes
        if (activityChart) initActivityChart();
        if (portsChart) initPortsDistributionChart();
    });
});

// Clean up when the page is unloaded
window.addEventListener('beforeunload', function() {
    if (statsUpdateInterval) {
        clearInterval(statsUpdateInterval);
    }
});

function initializeSocket() {
    socket = io();
    
    socket.on('connect', function() {
        console.log('Connected to server');
    });
    
    socket.on('scan_update', function(data) {
        updateActiveScanStatus(data);
    });
}

function loadDashboardData() {
    // Add a spinner effect to the refresh button
    const refreshButton = document.getElementById('refresh-button');
    if (refreshButton) {
        refreshButton.classList.add('refreshing');
    }
    
    // Fetch statistics data
    fetch('/statistics')
        .then(response => response.json())
        .then(data => {
            updateDashboardStats(data);
            updateRecentScansTable(data.recent_scans);
            initCharts(data);
            
            // Remove the spinner effect
            if (refreshButton) {
                refreshButton.classList.remove('refreshing');
            }
        })
        .catch(error => {
            console.error('Error fetching dashboard data:', error);
            if (refreshButton) {
                refreshButton.classList.remove('refreshing');
            }
        });
}

function updateDashboardStats(data) {
    // Update statistics displays
    document.getElementById('total-scans').textContent = data.total_scans;
    document.getElementById('active-scans').textContent = data.active_scans;
    document.getElementById('queued-scans').textContent = data.queued_scans;
    
    // Calculate completed scans (total - active - queued)
    const completedScans = data.total_scans - data.active_scans - data.queued_scans;
    document.getElementById('completed-scans').textContent = completedScans;
}

function updateRecentScansTable(recentScans) {
    const tableBody = document.getElementById('recent-scans-body');
    
    if (!recentScans || recentScans.length === 0) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="7" class="empty-state">No recent scans found.</td>
            </tr>
        `;
        return;
    }
    
    tableBody.innerHTML = '';
    
    recentScans.forEach(scan => {
        const row = document.createElement('tr');
        
        // Format the timestamp
        let timestamp = scan.timestamp;
        if (timestamp) {
            const date = new Date(timestamp);
            timestamp = date.toLocaleString();
        }
        
        // Create a status badge with appropriate styling
        const statusClass = `status-${scan.status.toLowerCase()}`;
        const statusBadge = `<span class="status-badge ${statusClass}">${scan.status}</span>`;
        
        row.innerHTML = `
            <td>${scan.target || 'Unknown'}</td>
            <td>${scan.ports || 'N/A'}</td>
            <td>${scan.scan_type || 'N/A'}</td>
            <td>${scan.open_ports !== undefined ? scan.open_ports : 'N/A'}</td>
            <td>${timestamp || 'N/A'}</td>
            <td>${statusBadge}</td>
            <td>
                <button class="action-btn secondary-btn" onclick="viewScanDetails('${scan.id}')">Details</button>
            </td>
        `;
        
        tableBody.appendChild(row);
    });
}

function updateActiveScanStatus(data) {
    if (!data || !data.scan_id) return;
    
    // Update our active scans list
    if (data.status === 'running') {
        // Add or update
        activeScansList[data.scan_id] = {
            id: data.scan_id,
            progress: data.progress || 0,
            current_port: data.current_port,
            open_ports_count: data.open_ports_count || 0,
            status: 'running'
        };
    } else if (data.status === 'completed' || data.status === 'error') {
        // Remove from active list after a delay
        setTimeout(() => {
            delete activeScansList[data.scan_id];
            updateActiveScansDisplay();
            
            // Also refresh dashboard data
            loadDashboardData();
        }, 2000);
    }
    
    // Update the display
    updateActiveScansDisplay();
}

function updateActiveScansDisplay() {
    const container = document.getElementById('active-scans-container');
    
    if (Object.keys(activeScansList).length === 0) {
        container.innerHTML = '<div class="empty-state">No active scans at the moment.</div>';
        return;
    }
    
    container.innerHTML = '';
    
    for (const scanId in activeScansList) {
        const scan = activeScansList[scanId];
        const scanItem = document.createElement('div');
        scanItem.className = 'active-scan-item';
        
        scanItem.innerHTML = `
            <div class="active-scan-header">
                <strong>Scan ID: ${scanId.substring(0, 8)}...</strong>
                <div class="action-buttons">
                    <button class="action-btn secondary-btn" onclick="cancelScan('${scanId}')">Cancel</button>
                </div>
            </div>
            <div>Progress: ${Math.round(scan.progress)}%</div>
            <div class="scan-progress">
                <div class="scan-progress-fill" style="width: ${scan.progress}%"></div>
            </div>
            <div style="margin-top: 8px;">
                <small>Current Port: ${scan.current_port || 'N/A'} | Open Ports Found: ${scan.open_ports_count || 0}</small>
            </div>
        `;
        
        container.appendChild(scanItem);
    }
}

function initCharts(data) {
    // Initialize activity chart (showing scans over time)
    initActivityChart(data);
    
    // Initialize ports distribution chart
    initPortsDistributionChart(data.recent_scans);
}

function initActivityChart(data) {
    const chartContainer = document.getElementById('activity-chart');
    chartContainer.innerHTML = '';
    
    if (!data || !data.recent_scans || data.recent_scans.length < 2) {
        chartContainer.innerHTML = '<div class="empty-state">Need more scan data to display activity chart.</div>';
        return;
    }
    
    // Extract timestamp and open port count data
    const chartData = data.recent_scans
        .filter(scan => scan.status === 'COMPLETED')
        .map(scan => ({
            timestamp: new Date(scan.timestamp),
            openPorts: scan.open_ports || 0,
            target: scan.target
        }))
        .sort((a, b) => a.timestamp - b.timestamp);
    
    if (chartData.length < 2) {
        chartContainer.innerHTML = '<div class="empty-state">Need more completed scans to display activity chart.</div>';
        return;
    }
    
    // Set dimensions
    const width = chartContainer.clientWidth;
    const height = 250;
    const margin = { top: 20, right: 30, bottom: 40, left: 50 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;
    
    // Create SVG container
    const svg = d3.select('#activity-chart')
        .append('svg')
        .attr('width', width)
        .attr('height', height);
    
    // Create X and Y scales
    const xScale = d3.scaleTime()
        .domain(d3.extent(chartData, d => d.timestamp))
        .range([0, innerWidth]);
    
    const yScale = d3.scaleLinear()
        .domain([0, d3.max(chartData, d => d.openPorts) * 1.2])
        .range([innerHeight, 0]);
    
    // Create the group for the chart
    const g = svg.append('g')
        .attr('transform', `translate(${margin.left},${margin.top})`);
    
    // Add axes
    g.append('g')
        .attr('transform', `translate(0,${innerHeight})`)
        .call(d3.axisBottom(xScale)
            .ticks(5)
            .tickFormat(d3.timeFormat('%m/%d %H:%M')))
        .selectAll('text')
        .attr('transform', 'rotate(-30)')
        .style('text-anchor', 'end')
        .attr('dx', '-.8em')
        .attr('dy', '.15em');
    
    g.append('g')
        .call(d3.axisLeft(yScale));
    
    // Create line generator
    const line = d3.line()
        .x(d => xScale(d.timestamp))
        .y(d => yScale(d.openPorts))
        .curve(d3.curveMonotoneX);
    
    // Add the line path
    g.append('path')
        .datum(chartData)
        .attr('fill', 'none')
        .attr('stroke', 'var(--secondary-color)')
        .attr('stroke-width', 2)
        .attr('d', line);
    
    // Add dots for data points
    g.selectAll('.dot')
        .data(chartData)
        .enter()
        .append('circle')
        .attr('class', 'dot')
        .attr('cx', d => xScale(d.timestamp))
        .attr('cy', d => yScale(d.openPorts))
        .attr('r', 4)
        .attr('fill', 'var(--secondary-color)')
        .on('mouseover', function(event, d) {
            // Show tooltip on dot hover
            const tooltip = d3.select('#activity-chart')
                .append('div')
                .attr('class', 'chart-tooltip')
                .style('position', 'absolute')
                .style('background-color', 'rgba(0, 0, 0, 0.8)')
                .style('color', 'white')
                .style('padding', '5px 10px')
                .style('border-radius', '4px')
                .style('font-size', '12px')
                .style('pointer-events', 'none')
                .style('left', `${event.pageX + 10}px`)
                .style('top', `${event.pageY - 25}px`)
                .html(`
                    <strong>${d.target}</strong><br>
                    Date: ${d.timestamp.toLocaleString()}<br>
                    Open Ports: ${d.openPorts}
                `);
            
            // Highlight the current dot
            d3.select(this)
                .attr('r', 6)
                .attr('stroke', '#fff')
                .attr('stroke-width', 2);
        })
        .on('mouseout', function() {
            // Remove tooltip
            d3.select('#activity-chart').selectAll('.chart-tooltip').remove();
            
            // Reset dot style
            d3.select(this)
                .attr('r', 4)
                .attr('stroke', 'none');
        });
    
    // Save the chart for later updates
    activityChart = {
        svg,
        data: chartData
    };
}

function initPortsDistributionChart(recentScans) {
    const chartContainer = document.getElementById('ports-chart');
    chartContainer.innerHTML = '';
    
    if (!recentScans || recentScans.length === 0) {
        chartContainer.innerHTML = '<div class="empty-state">No data available for port distribution.</div>';
        return;
    }
    
    // Collect all open ports from recent scans
    let portFrequency = {};
    let totalPorts = 0;
    
    recentScans.forEach(scan => {
        if (scan.status === 'COMPLETED' && scan.result && scan.result.open_ports) {
            scan.result.open_ports.forEach(port => {
                const portNum = port.port;
                portFrequency[portNum] = (portFrequency[portNum] || 0) + 1;
                totalPorts++;
            });
        }
    });
    
    if (totalPorts === 0) {
        chartContainer.innerHTML = '<div class="empty-state">No open ports found in recent scans.</div>';
        return;
    }
    
    // Convert to array and sort by frequency
    const portData = Object.keys(portFrequency).map(port => ({
        port: parseInt(port),
        count: portFrequency[port],
        percentage: (portFrequency[port] / totalPorts) * 100
    })).sort((a, b) => b.count - a.count);
    
    // Limit to top 10 ports for clarity
    const topPorts = portData.slice(0, 10);
    
    // Set dimensions
    const width = chartContainer.clientWidth;
    const height = 250;
    const margin = { top: 20, right: 30, bottom: 50, left: 40 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;
    
    // Create SVG container
    const svg = d3.select('#ports-chart')
        .append('svg')
        .attr('width', width)
        .attr('height', height);
    
    // Create X and Y scales
    const xScale = d3.scaleBand()
        .domain(topPorts.map(d => d.port.toString()))
        .range([0, innerWidth])
        .padding(0.2);
    
    const yScale = d3.scaleLinear()
        .domain([0, d3.max(topPorts, d => d.percentage)])
        .range([innerHeight, 0]);
    
    // Create the group for the chart
    const g = svg.append('g')
        .attr('transform', `translate(${margin.left},${margin.top})`);
    
    // Add bars
    g.selectAll('.bar')
        .data(topPorts)
        .enter()
        .append('rect')
        .attr('class', 'bar')
        .attr('x', d => xScale(d.port.toString()))
        .attr('y', d => yScale(d.percentage))
        .attr('width', xScale.bandwidth())
        .attr('height', d => innerHeight - yScale(d.percentage))
        .attr('fill', (d, i) => d3.schemeCategory10[i % 10])
        .on('mouseover', function(event, d) {
            // Get service name for the port
            const serviceName = getServiceNameForPort(d.port);
            
            // Show tooltip on bar hover
            const tooltip = d3.select('#ports-chart')
                .append('div')
                .attr('class', 'chart-tooltip')
                .style('position', 'absolute')
                .style('background-color', 'rgba(0, 0, 0, 0.8)')
                .style('color', 'white')
                .style('padding', '5px 10px')
                .style('border-radius', '4px')
                .style('font-size', '12px')
                .style('pointer-events', 'none')
                .style('left', `${event.pageX + 10}px`)
                .style('top', `${event.pageY - 25}px`)
                .html(`
                    <strong>Port ${d.port}</strong> (${serviceName})<br>
                    Frequency: ${d.count} times<br>
                    ${d.percentage.toFixed(1)}% of open ports
                `);
                
            // Highlight the current bar
            d3.select(this)
                .attr('opacity', 0.8)
                .attr('stroke', '#fff')
                .attr('stroke-width', 2);
        })
        .on('mouseout', function() {
            // Remove tooltip
            d3.select('#ports-chart').selectAll('.chart-tooltip').remove();
            
            // Reset bar style
            d3.select(this)
                .attr('opacity', 1)
                .attr('stroke', 'none');
        });
    
    // Add axes
    g.append('g')
        .attr('transform', `translate(0,${innerHeight})`)
        .call(d3.axisBottom(xScale))
        .selectAll('text')
        .style('text-anchor', 'end')
        .attr('dx', '-.8em')
        .attr('dy', '.15em')
        .attr('transform', 'rotate(-30)');
    
    g.append('g')
        .call(d3.axisLeft(yScale)
            .tickFormat(d => `${d.toFixed(0)}%`));
    
    // Add title
    g.append('text')
        .attr('x', innerWidth / 2)
        .attr('y', innerHeight + 45)
        .attr('text-anchor', 'middle')
        .text('Most Common Open Ports');
    
    // Save the chart for later updates
    portsChart = {
        svg,
        data: topPorts
    };
}

// Helper function to get service name for a port number
function getServiceNameForPort(port) {
    const commonPorts = {
        20: "FTP-data",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        8080: "HTTP-Alt"
    };
    
    return commonPorts[port] || "Unknown";
}

function viewScanDetails(scanId) {
    // Fetch scan details from the server
    fetch(`/scan-status/${scanId}`)
        .then(response => {
            if (!response.ok) {
                throw new Error('Scan not found');
            }
            return response.json();
        })
        .then(data => {
            displayScanDetailsModal(data);
        })
        .catch(error => {
            console.error('Error fetching scan details:', error);
            alert('Error retrieving scan details: ' + error.message);
        });
}

function displayScanDetailsModal(scanData) {
    const detailsContent = document.getElementById('scan-details-content');
    const modal = document.getElementById('scan-details-modal');
    
    if (!scanData || !scanData.result) {
        detailsContent.innerHTML = '<div class="empty-state">No details available for this scan.</div>';
        modal.style.display = 'flex';
        return;
    }
    
    const result = scanData.result;
    const scanInfo = result.scan_info || {};
    const openPorts = result.open_ports || [];
    
    // Format the timestamp
    let timestamp = scanInfo.timestamp;
    if (timestamp) {
        const date = new Date(timestamp);
        timestamp = date.toLocaleString();
    }
    
    // Build the HTML content
    let content = `
        <div class="details-section">
            <h3>Scan Information</h3>
            <div class="details-grid">
                <div class="details-item">
                    <div class="details-item-label">Target</div>
                    <div class="details-item-value">${scanInfo.target || 'Unknown'}</div>
                </div>
                <div class="details-item">
                    <div class="details-item-label">Port Range</div>
                    <div class="details-item-value">${scanInfo.start_port || 0} - ${scanInfo.end_port || 0}</div>
                </div>
                <div class="details-item">
                    <div class="details-item-label">Scan Type</div>
                    <div class="details-item-value">${scanInfo.scan_type || 'Unknown'}</div>
                </div>
                <div class="details-item">
                    <div class="details-item-label">Timestamp</div>
                    <div class="details-item-value">${timestamp || 'Unknown'}</div>
                </div>
                <div class="details-item">
                    <div class="details-item-label">Status</div>
                    <div class="details-item-value">${scanData.status || 'Unknown'}</div>
                </div>
                <div class="details-item">
                    <div class="details-item-label">Open Ports</div>
                    <div class="details-item-value">${openPorts.length}</div>
                </div>
            </div>
        </div>
    `;
    
    if (openPorts.length > 0) {
        content += `
            <div class="details-section">
                <h3>Open Ports</h3>
                <table>
                    <thead>
                        <tr>
                            <th>Port</th>
                            <th>Service</th>
                            <th>Risk Level</th>
                            <th>Description</th>
                        </tr>
                    </thead>
                    <tbody>
        `;
        
        openPorts.forEach(port => {
            const details = port.details || {};
            content += `
                <tr>
                    <td>${port.port}</td>
                    <td>${port.service || 'Unknown'}</td>
                    <td>${details.risk_level || 'Unknown'}</td>
                    <td>${details.description || 'N/A'}</td>
                </tr>
            `;
        });
        
        content += `
                    </tbody>
                </table>
            </div>
        `;
    }
    
    detailsContent.innerHTML = content;
    modal.style.display = 'flex';
}

function closeDetailsModal() {
    document.getElementById('scan-details-modal').style.display = 'none';
}

function cancelScan(scanId) {
    if (confirm('Are you sure you want to cancel this scan?')) {
        // Call the API to cancel the scan
        fetch(`/cancel-scan/${scanId}`, {
            method: 'POST'
        })
        .then(response => {
            if (!response.ok) {
                throw new Error('Failed to cancel scan');
            }
            return response.json();
        })
        .then(data => {
            // Remove from our active list
            delete activeScansList[scanId];
            updateActiveScansDisplay();
            alert('Scan cancelled successfully');
        })
        .catch(error => {
            console.error('Error cancelling scan:', error);
            alert('Error cancelling scan: ' + error.message);
        });
    }
}

function refreshData() {
    loadDashboardData();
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
            <li>Scan custom port ranges</li>
            <li>Identify common services</li>
            <li>Export scan results</li>
            <li>View scan history</li>
        </ul>
        <p>Version 1.0</p>
    `;
    
    modal.style.display = 'flex';
}

function showHelp() {
    const modal = document.getElementById('modal');
    const modalTitle = document.getElementById('modal-title');
    const modalBody = document.getElementById('modal-body');
    
    modalTitle.textContent = 'Dashboard Help';
    modalBody.innerHTML = `
        <h3>Using the Dashboard:</h3>
        <ul>
            <li>View active scans and their progress</li>
            <li>See overall statistics about scan activity</li>
            <li>Browse recent scan results</li>
            <li>View detailed reports for completed scans</li>
        </ul>
        <p>The dashboard automatically refreshes every 10 seconds, but you can manually refresh using the Refresh button.</p>
    `;
    
    modal.style.display = 'flex';
}

function closeModal() {
    document.getElementById('modal').style.display = 'none';
}
