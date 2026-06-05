/**
 * Port scan visualization using D3.js
 */

let zoomLevel = 1;
let svg, portScale, simulation;
let currentVisualizationMode = 'scatter';

function visualizeResults(data) {
    if (!data || data.length === 0) {
        document.getElementById('visualization').innerHTML = '<p class="empty-state">No data to visualize</p>';
        return;
    }
    
    // Clear previous visualization
    document.getElementById('visualization').innerHTML = '';
    
    // Add visualization type selector if not exists
    if (!document.getElementById('vis-type-selector')) {
        const selectorDiv = document.createElement('div');
        selectorDiv.className = 'vis-selector';
        selectorDiv.innerHTML = `
            <label for="vis-type">Visualization Type:</label>
            <select id="vis-type" onchange="changeVisualizationType()">
                <option value="scatter">Scatter Plot</option>
                <option value="bar">Bar Chart</option>
                <option value="tree">Hierarchical Tree</option>
                <option value="heatmap">Port Heatmap</option>
            </select>
        `;
        document.getElementById('visualization').appendChild(selectorDiv);
    }
    
    // Choose visualization type
    currentVisualizationMode = document.getElementById('vis-type')?.value || 'scatter';
    
    switch (currentVisualizationMode) {
        case 'bar':
            createBarChart(data);
            break;
        case 'tree':
            createHierarchicalTree(data);
            break;
        case 'heatmap':
            createHeatmap(data);
            break;
        case 'scatter':
        default:
            createScatterPlot(data);
            break;
    }
}

function changeVisualizationType() {
    const newType = document.getElementById('vis-type').value;
    if (newType !== currentVisualizationMode && currentScanResults.length > 0) {
        currentVisualizationMode = newType;
        visualizeResults(currentScanResults);
    }
}

function createScatterPlot(data) {
    // Set dimensions
    const containerWidth = document.getElementById('visualization').clientWidth;
    const width = containerWidth;
    const height = 400;
    
    // Create SVG container
    svg = d3.select('#visualization')
        .append('svg')
        .attr('width', width)
        .attr('height', height);
    
    // Create port scale
    portScale = d3.scaleLinear()
        .domain([0, 65535])
        .range([50, width - 50]);
    
    // Group ports by service
    const services = {};
    data.forEach(port => {
        if (!services[port.service]) {
            services[port.service] = [];
        }
        services[port.service].push(port.port);
    });
    
    // Create nodes for each port
    const nodes = data.map(port => {
        return {
            port: port.port,
            service: port.service,
            details: port.details || {},
            radius: getRiskRadius(port.details?.risk_level || 'Unknown'),
            color: getServiceColor(port.service)
        };
    });
    
    // Create force simulation
    simulation = d3.forceSimulation(nodes)
        .force('x', d3.forceX(d => portScale(d.port)).strength(1))
        .force('y', d3.forceY(height / 2).strength(0.1))
        .force('collide', d3.forceCollide(d => d.radius + 2).iterations(2))
        .force('charge', d3.forceManyBody().strength(-10))
        .on('tick', ticked);
    
    // Create port nodes
    const portNodes = svg.selectAll('circle')
        .data(nodes)
        .enter()
        .append('circle')
        .attr('r', d => d.radius)
        .attr('fill', d => d.color)
        .attr('stroke', '#fff')
        .attr('stroke-width', 1)
        .attr('cursor', 'pointer')
        .on('mouseover', showTooltip)
        .on('mouseout', hideTooltip)
        .on('click', showPortDetails);
    
    // Create port axis
    const xAxis = d3.axisBottom(portScale)
        .tickValues([0, 10000, 20000, 30000, 40000, 50000, 60000, 65535]);
    
    svg.append('g')
        .attr('transform', `translate(0, ${height - 30})`)
        .call(xAxis);
    
    // Label the axis
    svg.append('text')
        .attr('x', width / 2)
        .attr('y', height - 5)
        .style('text-anchor', 'middle')
        .text('Port Number');
    
    // Create legend
    createLegend(services);
    
    // Update node positions on tick
    function ticked() {
        portNodes
            .attr('cx', d => d.x)
            .attr('cy', d => d.y);
    }
}

function createBarChart(data) {
    // Set dimensions
    const containerWidth = document.getElementById('visualization').clientWidth;
    const width = containerWidth;
    const height = 400;
    const margin = { top: 20, right: 30, bottom: 60, left: 80 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;
    
    // Create SVG container
    svg = d3.select('#visualization')
        .append('svg')
        .attr('width', width)
        .attr('height', height);
    
    // Group data by service
    const serviceGroups = {};
    data.forEach(port => {
        if (!serviceGroups[port.service]) {
            serviceGroups[port.service] = [];
        }
        serviceGroups[port.service].push(port);
    });
    
    // Convert to array for charting
    const serviceData = Object.keys(serviceGroups).map(service => ({
        service,
        count: serviceGroups[service].length,
        color: getServiceColor(service)
    }));
    
    // Sort by count descending
    serviceData.sort((a, b) => b.count - a.count);
    
    // Create X and Y scales
    const xScale = d3.scaleBand()
        .domain(serviceData.map(d => d.service))
        .range([0, innerWidth])
        .padding(0.2);
    
    const yScale = d3.scaleLinear()
        .domain([0, d3.max(serviceData, d => d.count)])
        .range([innerHeight, 0]);
    
    // Create the group for the chart
    const g = svg.append('g')
        .attr('transform', `translate(${margin.left},${margin.top})`);
    
    // Add bars
    g.selectAll('.bar')
        .data(serviceData)
        .enter()
        .append('rect')
        .attr('class', 'bar')
        .attr('x', d => xScale(d.service))
        .attr('y', d => yScale(d.count))
        .attr('width', xScale.bandwidth())
        .attr('height', d => innerHeight - yScale(d.count))
        .attr('fill', d => d.color)
        .attr('cursor', 'pointer')
        .on('mouseover', (event, d) => {
            // Show tooltip on bar hover
            const tooltip = d3.select('#visualization')
                .append('div')
                .attr('class', 'tooltip')
                .style('position', 'absolute')
                .style('background-color', 'rgba(0, 0, 0, 0.8)')
                .style('color', 'white')
                .style('padding', '5px 10px')
                .style('border-radius', '4px')
                .style('font-size', '12px')
                .style('pointer-events', 'none')
                .style('left', `${event.pageX + 10}px`)
                .style('top', `${event.pageY - 25}px`)
                .html(`${d.service}: ${d.count} open ports`);
        })
        .on('mouseout', () => {
            d3.select('#visualization').selectAll('.tooltip').remove();
        })
        .on('click', (event, d) => {
            // Show ports of this service
            const ports = serviceGroups[d.service].map(p => p.port).join(', ');
            alert(`${d.service} ports: ${ports}`);
        });
    
    // Add axes
    g.append('g')
        .attr('transform', `translate(0,${innerHeight})`)
        .call(d3.axisBottom(xScale))
        .selectAll('text')
        .attr('transform', 'rotate(-45)')
        .style('text-anchor', 'end')
        .attr('dx', '-.8em')
        .attr('dy', '.15em');
    
    g.append('g')
        .call(d3.axisLeft(yScale));
    
    // Add title
    g.append('text')
        .attr('x', innerWidth / 2)
        .attr('y', -5)
        .attr('text-anchor', 'middle')
        .text('Open Ports by Service');
    
    // Add X axis label
    g.append('text')
        .attr('x', innerWidth / 2)
        .attr('y', innerHeight + 50)
        .attr('text-anchor', 'middle')
        .text('Service');
    
    // Add Y axis label
    g.append('text')
        .attr('transform', 'rotate(-90)')
        .attr('x', -innerHeight / 2)
        .attr('y', -40)
        .attr('text-anchor', 'middle')
        .text('Number of Open Ports');
}

function createHierarchicalTree(data) {
    // Set dimensions
    const containerWidth = document.getElementById('visualization').clientWidth;
    const width = containerWidth;
    const height = 400;
    
    // Create SVG container
    svg = d3.select('#visualization')
        .append('svg')
        .attr('width', width)
        .attr('height', height);
    
    // Create hierarchical data structure
    const root = {
        name: "Open Ports",
        children: []
    };
    
    // Group by service
    const serviceGroups = {};
    data.forEach(port => {
        if (!serviceGroups[port.service]) {
            serviceGroups[port.service] = [];
        }
        serviceGroups[port.service].push(port);
    });
    
    // Create hierarchy
    Object.keys(serviceGroups).forEach(service => {
        const serviceNode = {
            name: service,
            children: serviceGroups[service].map(port => ({
                name: `Port ${port.port}`,
                value: 1,
                port: port
            }))
        };
        root.children.push(serviceNode);
    });
    
    // Create tree layout
    const treeLayout = d3.tree()
        .size([height - 100, width - 160]);
    
    // Create hierarchy and calculate positions
    const hierarchyData = d3.hierarchy(root);
    treeLayout(hierarchyData);
    
    // Add container for the tree
    const g = svg.append('g')
        .attr('transform', `translate(100, 50)`);
    
    // Add links between nodes
    g.selectAll('.link')
        .data(hierarchyData.links())
        .enter()
        .append('path')
        .attr('class', 'link')
        .attr('d', d3.linkHorizontal()
            .x(d => d.y)
            .y(d => d.x))
        .attr('fill', 'none')
        .attr('stroke', '#999')
        .attr('stroke-width', 1.5);
    
    // Add nodes
    const nodes = g.selectAll('.node')
        .data(hierarchyData.descendants())
        .enter()
        .append('g')
        .attr('class', 'node')
        .attr('transform', d => `translate(${d.y},${d.x})`)
        .attr('cursor', 'pointer')
        .on('click', (event, d) => {
            if (d.data.port) {
                showPortDetails(event, d.data.port);
            }
        });
    
    // Add circles to nodes
    nodes.append('circle')
        .attr('r', d => d.data.value ? 5 : (d.depth === 0 ? 8 : 6))
        .attr('fill', d => {
            if (d.depth === 0) return '#555';
            if (d.depth === 1) return getServiceColor(d.data.name);
            return '#999';
        })
        .on('mouseover', (event, d) => {
            // Show tooltip on node hover
            const tooltip = d3.select('#visualization')
                .append('div')
                .attr('class', 'tooltip')
                .style('position', 'absolute')
                .style('background-color', 'rgba(0, 0, 0, 0.8)')
                .style('color', 'white')
                .style('padding', '5px 10px')
                .style('border-radius', '4px')
                .style('font-size', '12px')
                .style('pointer-events', 'none')
                .style('z-index', '1000')
                .style('box-shadow', '0 2px 10px rgba(0, 0, 0, 0.2)')
                .style('opacity', '0')
                .style('transition', 'opacity 0.2s');
                
            // Calculate position to avoid clipping at edges
            const tooltipNode = tooltip.node();
            const viewportWidth = window.innerWidth;
            const viewportHeight = window.innerHeight;
            
            // Set initial content
            if (d.data.port) {
                tooltip.html(`Port: ${d.data.port.port}<br>Service: ${d.data.port.service}`);
            } else if (d.depth === 1) {
                tooltip.html(`${d.data.name}: ${d.data.children.length} ports`);
            } else {
                tooltip.html(d.data.name);
            }
            
            // Position after content is set to get proper dimensions
            setTimeout(() => {
                const tooltipWidth = tooltipNode.offsetWidth;
                const tooltipHeight = tooltipNode.offsetHeight;
                let left = event.pageX + 10;
                let top = event.pageY - 10;
                
                // Check right edge
                if (left + tooltipWidth + 20 > viewportWidth) {
                    left = event.pageX - tooltipWidth - 10;
                }
                
                // Check bottom edge
                if (top + tooltipHeight + 20 > viewportHeight) {
                    top = event.pageY - tooltipHeight - 10;
                }
                
                tooltip
                    .style('left', `${left}px`)
                    .style('top', `${top}px`)
                    .style('opacity', '1');
            }, 0);
        })
        .on('mouseout', () => {
            d3.select('#visualization').selectAll('.tooltip').remove();
        });
    
    // Add labels
    nodes.append('text')
        .attr('dy', d => d.depth === 0 ? -12 : (d.children ? -8 : 15))
        .attr('x', d => d.children ? -5 : 8)
        .attr('text-anchor', d => d.children ? 'end' : 'start')
        .text(d => d.data.name)
        .style('font-size', '12px')
        .style('fill', 'var(--text-color)')
        .style('font-weight', d => d.depth < 2 ? 'bold' : 'normal');
}

function createHeatmap(data) {
    // Set dimensions
    const containerWidth = document.getElementById('visualization').clientWidth;
    const width = containerWidth;
    const height = 300;
    const margin = { top: 40, right: 20, bottom: 40, left: 50 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;
    
    // Create SVG container
    svg = d3.select('#visualization')
        .append('svg')
        .attr('width', width)
        .attr('height', height);
    
    // Create port ranges for heatmap
    const portRanges = [];
    const rangeSize = 4096; // Size of each range
    for (let i = 0; i < 65536; i += rangeSize) {
        portRanges.push({
            start: i,
            end: Math.min(i + rangeSize - 1, 65535),
            label: `${i}-${Math.min(i + rangeSize - 1, 65535)}`,
            count: 0
        });
    }
    
    // Count ports in each range
    data.forEach(port => {
        const rangeIndex = Math.floor(port.port / rangeSize);
        if (rangeIndex < portRanges.length) {
            portRanges[rangeIndex].count++;
        }
    });
    
    // Filter out ranges with no ports
    const nonEmptyRanges = portRanges.filter(range => range.count > 0);
    
    // If no ports in any range, show message
    if (nonEmptyRanges.length === 0) {
        svg.append('text')
            .attr('x', width / 2)
            .attr('y', height / 2)
            .attr('text-anchor', 'middle')
            .style('fill', 'var(--text-color)')
            .text('No data for heatmap visualization');
        return;
    }
    
    // Create scales
    const xScale = d3.scaleBand()
        .domain(nonEmptyRanges.map(d => d.label))
        .range([0, innerWidth])
        .padding(0.1);
    
    const maxCount = d3.max(nonEmptyRanges, d => d.count);
    
    const colorScale = d3.scaleSequential()
        .domain([0, maxCount])
        .interpolator(d3.interpolateYlOrRd);
    
    // Create group for the heatmap
    const g = svg.append('g')
        .attr('transform', `translate(${margin.left},${margin.top})`);
    
    // Add heatmap rectangles
    g.selectAll('.heatmap-cell')
        .data(nonEmptyRanges)
        .enter()
        .append('rect')
        .attr('class', 'heatmap-cell')
        .attr('x', d => xScale(d.label))
        .attr('y', 0)
        .attr('width', xScale.bandwidth())
        .attr('height', innerHeight)
        .attr('fill', d => colorScale(d.count))
        .attr('stroke', 'white')
        .attr('stroke-width', 1)
        .attr('cursor', 'pointer')
        .on('mouseover', (event, d) => {
            // Show tooltip with range details
            const tooltip = d3.select('#visualization')
                .append('div')
                .attr('class', 'tooltip')
                .style('position', 'absolute')
                .style('background-color', 'rgba(0, 0, 0, 0.8)')
                .style('color', 'white')
                .style('padding', '5px 10px')
                .style('border-radius', '4px')
                .style('font-size', '12px')
                .style('pointer-events', 'none')
                .style('z-index', '1000')
                .style('left', `${event.pageX + 10}px`)
                .style('top', `${event.pageY - 25}px`)
                .html(`
                    Port range: ${d.label}<br>
                    Open ports: ${d.count}<br>
                    Density: ${(d.count / (d.end - d.start + 1) * 100).toFixed(2)}%
                `);
        })
        .on('mouseout', () => {
            d3.select('#visualization').selectAll('.tooltip').remove();
        });
    
    // Add x-axis
    g.append('g')
        .attr('transform', `translate(0,${innerHeight})`)
        .call(d3.axisBottom(xScale))
        .selectAll('text')
        .attr('transform', 'rotate(-45)')
        .style('text-anchor', 'end')
        .attr('dx', '-.8em')
        .attr('dy', '.15em');
    
    // Add title
    g.append('text')
        .attr('x', innerWidth / 2)
        .attr('y', -15)
        .attr('text-anchor', 'middle')
        .style('fill', 'var(--text-color)')
        .style('font-size', '14px')
        .text('Port Range Heatmap');
    
    // Add color legend
    const legendWidth = 200;
    const legendHeight = 10;
    
    const legendX = innerWidth - legendWidth;
    const legendY = innerHeight + 30;
    
    const legendScale = d3.scaleLinear()
        .domain([0, maxCount])
        .range([0, legendWidth]);
    
    const defs = svg.append('defs');
    const gradient = defs.append('linearGradient')
        .attr('id', 'heatmap-gradient')
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '100%')
        .attr('y2', '0%');
    
    // Add gradient stops
    const stops = [0, 0.25, 0.5, 0.75, 1];
    stops.forEach(stop => {
        gradient.append('stop')
            .attr('offset', `${stop * 100}%`)
            .attr('stop-color', colorScale(stop * maxCount));
    });
    
    // Add the gradient rectangle
    g.append('rect')
        .attr('x', legendX)
        .attr('y', legendY)
        .attr('width', legendWidth)
        .attr('height', legendHeight)
        .style('fill', 'url(#heatmap-gradient)');
    
    // Add legend axis
    const legendAxis = d3.axisBottom(legendScale)
        .ticks(5)
        .tickFormat(d => d);
    
    g.append('g')
        .attr('transform', `translate(${legendX},${legendY + legendHeight})`)
        .call(legendAxis);
    
    // Add legend title
    g.append('text')
        .attr('x', legendX + legendWidth / 2)
        .attr('y', legendY + legendHeight + 25)
        .attr('text-anchor', 'middle')
        .style('fill', 'var(--text-color)')
        .style('font-size', '12px')
        .text('Number of Open Ports');
}

function showTooltip(event, d) {
    // Create or update tooltip
    const tooltip = d3.select('#visualization')
        .append('div')
        .attr('class', 'tooltip')
        .style('position', 'absolute')
        .style('background-color', 'rgba(0, 0, 0, 0.8)')
        .style('color', 'white')
        .style('padding', '5px 10px')
        .style('border-radius', '4px')
        .style('font-size', '12px')
        .style('pointer-events', 'none')
        .style('left', `${event.pageX + 10}px`)
        .style('top', `${event.pageY - 25}px`);
    
    // Build tooltip content
    let tooltipContent = `<strong>Port ${d.port}</strong><br>Service: ${d.service}`;
    
    if (d.details && d.details.risk_level) {
        tooltipContent += `<br>Risk: <span class="risk-${d.details.risk_level.toLowerCase()}">${d.details.risk_level}</span>`;
    }
    
    tooltip.html(tooltipContent);
}

function hideTooltip() {
    d3.select('#visualization').selectAll('.tooltip').remove();
}

function showPortDetails(event, d) {
    // Find the port in the current scan results
    const portInfo = typeof d.port === 'number' ? 
        currentScanResults.find(p => p.port === d.port) : 
        currentScanResults.find(p => p.port === d.port?.port || p.port === d);
    
    if (!portInfo) return;
    
    // Show port details panel
    const detailsPanel = document.getElementById('scan-details-panel');
    const portDetails = document.getElementById('port-details');
    const overlay = document.getElementById('overlay');
    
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

function createLegend(services) {
    const svg = d3.select('#visualization svg');
    const legend = svg.append('g')
        .attr('class', 'legend')
        .attr('transform', 'translate(20, 20)');
    
    let i = 0;
    for (const service in services) {
        const legendItem = legend.append('g')
            .attr('transform', `translate(0, ${i * 20})`);
        
        legendItem.append('circle')
            .attr('r', 6)
            .attr('fill', getServiceColor(service));
        
        legendItem.append('text')
            .attr('x', 15)
            .attr('y', 4)
            .text(service || 'Unknown');
        
        i++;
    }
}

function getServiceColor(service) {
    if (!service || service === 'unknown') return '#999';
    
    // Generate a deterministic color based on the service name
    let hash = 0;
    for (let i = 0; i < service.length; i++) {
        hash = service.charCodeAt(i) + ((hash << 5) - hash);
    }
    
    // Generate a hue between 0 and 360
    const hue = hash % 360;
    return `hsl(${hue}, 70%, 60%)`;
}

function getRiskRadius(risk) {
    // Default radius if risk level is unknown
    if (!risk) return 6;
    
    // Assign radius based on risk level
    switch(risk.toLowerCase()) {
        case 'high': return 9;
        case 'medium': return 7;
        case 'low': return 5;
        default: return 6;
    }
}

function zoomIn() {
    zoomLevel *= 1.2;
    applyZoom();
}

function zoomOut() {
    zoomLevel /= 1.2;
    applyZoom();
}

function resetZoom() {
    zoomLevel = 1;
    applyZoom();
}

function applyZoom() {
    if (!svg || !portScale) return;
    
    // Update scale based on zoom level
    const width = document.getElementById('visualization').clientWidth;
    portScale.range([50, (width - 50) * zoomLevel]);
    
    // Update simulation
    if (simulation) {
        simulation.force('x', d3.forceX(d => portScale(d.port)).strength(1));
        simulation.alpha(0.3).restart();
    }
    
    // Update axis
    svg.select('g')
        .call(d3.axisBottom(portScale)
            .tickValues([0, 10000, 20000, 30000, 40000, 50000, 60000, 65535]));
}
