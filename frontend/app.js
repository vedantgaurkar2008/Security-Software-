// ============================================
// SCOPE - FORENSIC COMMAND CENTER
// ============================================

let analysisData = null;
let protocolChart = null;

const $ = id => document.getElementById(id);


// ============================================
// CLOCK
// ============================================

function updateClock() {
    $("clock").textContent = new Date().toLocaleTimeString();
}

setInterval(updateClock, 1000);
updateClock();


// ============================================
// NAVIGATION
// ============================================

document.querySelectorAll(".rail-btn[data-view]").forEach(button => {

    button.addEventListener("click", () => {

        const target = button.dataset.view;

        document.querySelectorAll(".rail-btn").forEach(btn =>
            btn.classList.remove("active")
        );

        document.querySelectorAll(".view").forEach(view =>
            view.classList.remove("active")
        );

        button.classList.add("active");

        const view = $(target);

        if (view) view.classList.add("active");

        const headings = {
            overview: ["Command Center", "Network intelligence and forensic analysis workspace."],
            traffic: ["Traffic Intelligence", "Investigate observed network communication."],
            protocols: ["Protocol Intelligence", "Explore observed network protocols."],
            network: ["Network Topology", "Explore endpoint relationships."],
            threats: ["Threat Investigation", "Review heuristic security indicators."],
            incidents: ["Incident Correlation", "Investigate correlated security events."],
            paths: ["Path Investigation", "Explore potential communication paths."],
            reports: ["Forensic Reports", "Access generated investigation reports."],
            settings: ["System Configuration", "Application information and configuration."]
        };

        if (headings[target]) {
            $("page-title").textContent = headings[target][0];
            $("page-description").textContent = headings[target][1];
        }
    });
});


// ============================================
// FILE UPLOAD
// ============================================

$("upload-button").addEventListener("click", () => {
    $("csv-file").click();
});

$("csv-file").addEventListener("change", async event => {

    const file = event.target.files[0];

    if (!file) return;

    if (!file.name.toLowerCase().endsWith(".csv")) {
        alert("Please select a CSV file.");
        event.target.value = "";
        return;
    }

    await analyzeCapture(file);

    event.target.value = "";
});


// ============================================
// API ANALYSIS
// ============================================

async function analyzeCapture(file) {

    const button = $("upload-button");

    button.disabled = true;
    button.textContent = "ANALYZING...";

    $("system-status").textContent = "ANALYSIS RUNNING";

    const form = new FormData();
    form.append("file", file);

    try {

        const response = await fetch("/api/analyze", {
            method: "POST",
            body: form
        });

        const result = await response.json();

        if (!response.ok || result.status !== "success") {
            throw new Error(result.message || "Analysis failed.");
        }

        analysisData = result.analysis;

        $("capture-name").textContent = result.file_information.filename;

        renderDashboard(analysisData);
        renderReport(result.report);

        $("system-status").textContent = "ANALYSIS COMPLETE";

        alert("SCOPE analysis completed successfully.");

    } catch (error) {

        console.error(error);

        $("system-status").textContent = "ANALYSIS ERROR";

        alert(error.message);

    } finally {

        button.disabled = false;
        button.textContent = "+ IMPORT CAPTURE";
    }
}


// ============================================
// DASHBOARD
// ============================================

function renderDashboard(data) {

    const packet = data.packet_analysis || {};
    const traffic = data.traffic_analysis || {};
    const threat = data.threat_analysis || {};

    const summary = traffic.summary || {};

    const alerts = threat.alerts || [];

    set("total-packets", packet.total_packets ?? data.file_information?.total_packets ?? 0);
    set("unique-ips", packet.unique_ips ?? summary.unique_communicating_ips ?? 0);
    set("total-conversations", summary.total_conversations ?? 0);
    set("total-alerts", summary.total_alerts ?? alerts.length);

    set("traffic-conversations", summary.total_conversations ?? 0);
    set("internal-ips", summary.internal_ip_count ?? 0);
    set("external-ips", summary.external_ip_count ?? 0);
    set("traffic-bytes", formatBytes(summary.total_conversation_bytes ?? 0));

    renderChart(data.protocol_analysis || {});
    renderAlerts(alerts);
    renderTraffic(traffic);
    renderProtocols(data.protocol_analysis || {});
    renderThreats(alerts);
    renderIncidents(data.incident_analysis || {});
    renderPaths(data.attack_path_analysis || {});
    renderNetwork(data.graph_analysis || {});
}


// ============================================
// HELPERS
// ============================================

function set(id, value) {

    const element = $(id);

    if (element) element.textContent = value;
}

function formatBytes(bytes) {

    if (!bytes) return "0 B";

    const units = ["B", "KB", "MB", "GB"];

    const index = Math.min(
        Math.floor(Math.log(bytes) / Math.log(1024)),
        units.length - 1
    );

    return `${(bytes / Math.pow(1024, index)).toFixed(2)} ${units[index]}`;
}

function addEntry(container, title, value) {

    const entry = document.createElement("div");

    entry.className = "data-entry";

    const heading = document.createElement("strong");
    heading.textContent = title + ": ";

    const content = document.createElement("span");

    content.textContent = typeof value === "object"
        ? JSON.stringify(value)
        : String(value ?? "N/A");

    entry.append(heading, content);
    container.appendChild(entry);
}

function renderList(id, items, message) {

    const container = $(id);

    if (!container) return;

    container.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {

        container.className = "data-content empty";
        container.textContent = message;

        return;
    }

    container.className = "data-content";

    items.forEach((item, index) => {
        addEntry(container, `RECORD ${index + 1}`, item);
    });
}


// ============================================
// PROTOCOL CHART
// ============================================

function renderChart(data) {

    const canvas = $("protocol-chart");

    if (!canvas || typeof Chart === "undefined") return;

    const distribution = data.protocol_distribution || {};

    const labels = Object.keys(distribution);

    const values = Object.values(distribution).map(value =>
        typeof value === "object" ? value.count || 0 : value
    );

    if (protocolChart) protocolChart.destroy();

    protocolChart = new Chart(canvas, {

        type: "doughnut",

        data: {
            labels,
            datasets: [{
                data: values,
                backgroundColor: [
                    "#00d5ed",
                    "#3979d8",
                    "#9165db",
                    "#ffb547",
                    "#38d9a9",
                    "#ff5367"
                ],
                borderColor: "#10171f",
                borderWidth: 3
            }]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        color: "#aab9c5",
                        padding: 16,
                        font: {
                            size: 10
                        }
                    }
                }
            }
        }
    });
}


// ============================================
// ALERTS
// ============================================

function renderAlerts(alerts) {

    const tbody = $("recent-alerts");

    tbody.replaceChildren();

    if (!alerts.length) {

        const row = tbody.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 4;
        cell.className = "empty";
        cell.textContent = "No configured detection rules were triggered.";

        return;
    }

    alerts.slice(0, 12).forEach(alert => {

        const row = tbody.insertRow();

        const values = [
            alert.title || alert.name || alert.description || "Security indicator",
            alert.source_ip || alert.source || "Unknown",
            alert.category || "General",
            alert.severity || "Unclassified"
        ];

        values.forEach(value => {

            const cell = row.insertCell();

            cell.textContent = value;
        });
    });
}


// ============================================
// TRAFFIC
// ============================================

function renderTraffic(traffic) {

    const items = traffic.top_conversations || [];

    renderList(
        "traffic-content",
        items,
        "No conversation records available."
    );
}


// ============================================
// PROTOCOLS
// ============================================

function renderProtocols(data) {

    const container = $("protocol-content");

    container.replaceChildren();

    const distribution = data.protocol_distribution || {};

    Object.entries(distribution).forEach(([name, value]) => {

        const count = typeof value === "object"
            ? value.count || 0
            : value;

        addEntry(container, name, count);
    });

    if (!container.children.length) {
        container.textContent = "No protocol information available.";
    }
}


// ============================================
// THREATS
// ============================================

function renderThreats(alerts) {

    renderList(
        "threat-content",
        alerts,
        "No configured threat indicators detected."
    );
}


// ============================================
// INCIDENTS
// ============================================

function renderIncidents(data) {

    renderList(
        "incident-content",
        data.incidents,
        "No correlated incidents available."
    );
}


// ============================================
// ATTACK PATHS
// ============================================

function renderPaths(data) {

    renderList(
        "path-content",
        data.attack_paths,
        "No potential communication paths identified."
    );
}


// ============================================
// NETWORK VISUALIZATION
// ============================================

function renderNetwork(graph) {

    drawNetwork(
        "network-graph",
        graph.nodes || [],
        graph.edges || []
    );

    drawNetwork(
        "network-full",
        graph.nodes || [],
        graph.edges || []
    );
}

function drawNetwork(containerId, nodes, edges) {

    const container = $(containerId);

    if (!container) return;

    container.replaceChildren();

    if (!nodes.length) {

        container.innerHTML = `
            <div class="graph-placeholder">
                <div class="graph-placeholder-icon">◎</div>
                <p>No network nodes available.</p>
            </div>
        `;

        return;
    }

    if (typeof d3 === "undefined") {
        container.textContent = "D3 visualization library unavailable.";
        return;
    }

    const width = container.clientWidth || 700;
    const height = container.clientHeight || 400;

    const svg = d3.select(container)
        .append("svg")
        .attr("viewBox", `0 0 ${width} ${height}`)
        .attr("preserveAspectRatio", "xMidYMid meet");

    const nodeData = nodes.map(node => ({ ...node }));

    const nodeIds = new Set(
        nodeData.map(node => node.id ?? node.ip ?? node.address)
    );

    const links = edges.map(edge => ({
        ...edge,
        source: edge.source,
        target: edge.target
    })).filter(edge => {
        const source = typeof edge.source === "object"
            ? edge.source.id : edge.source;

        const target = typeof edge.target === "object"
            ? edge.target.id : edge.target;

        return nodeIds.has(source) && nodeIds.has(target);
    });

    const simulation = d3.forceSimulation(nodeData)
        .force("link", d3.forceLink(links).id(d => d.id ?? d.ip ?? d.address).distance(110))
        .force("charge", d3.forceManyBody().strength(-240))
        .force("center", d3.forceCenter(width / 2, height / 2))
        .force("collision", d3.forceCollide(34));

    const link = svg.append("g")
        .selectAll("line")
        .data(links)
        .join("line")
        .attr("stroke", "#28788a")
        .attr("stroke-opacity", .65)
        .attr("stroke-width", 1.5);

    const node = svg.append("g")
        .selectAll("circle")
        .data(nodeData)
        .join("circle")
        .attr("r", 8)
        .attr("fill", d => {
            const classification = String(d.classification || "").toLowerCase();
            return classification.includes("external") ? "#ffb547" : "#00d5ed";
        })
        .attr("stroke", "#d5faff")
        .attr("stroke-width", 1)
        .style("cursor", "pointer")
        .call(d3.drag()
            .on("start", dragStarted)
            .on("drag", dragged)
            .on("end", dragEnded)
        );

    node.append("title")
        .text(d => d.id ?? d.ip ?? d.address ?? "Unknown endpoint");

    const labels = svg.append("g")
        .selectAll("text")
        .data(nodeData)
        .join("text")
        .text(d => d.id ?? d.ip ?? d.address ?? "Unknown")
        .attr("fill", "#b9d1dc")
        .attr("font-size", "9px")
        .attr("dx", 12)
        .attr("dy", 3);

    simulation.on("tick", () => {

        link
            .attr("x1", d => d.source.x)
            .attr("y1", d => d.source.y)
            .attr("x2", d => d.target.x)
            .attr("y2", d => d.target.y);

        node
            .attr("cx", d => d.x)
            .attr("cy", d => d.y);

        labels
            .attr("x", d => d.x)
            .attr("y", d => d.y);
    });

    function dragStarted(event, d) {

        if (!event.active) simulation.alphaTarget(.3).restart();

        d.fx = d.x;
        d.fy = d.y;
    }

    function dragged(event, d) {

        d.fx = event.x;
        d.fy = event.y;
    }

    function dragEnded(event, d) {

        if (!event.active) simulation.alphaTarget(0);

        d.fx = null;
        d.fy = null;
    }
}


// ============================================
// REPORT
// ============================================

function renderReport(report) {

    if (!report) return;

    const container = $("report-content");

    container.replaceChildren();
    container.className = "data-content";

    addEntry(container, "REPORT", report.filename);

    const link = document.createElement("a");

    link.href = report.download_url;
    link.textContent = "DOWNLOAD PDF REPORT";
    link.className = "primary-btn";
    link.style.display = "inline-block";
    link.style.marginTop = "15px";
    link.style.textDecoration = "none";

    container.appendChild(link);
}


// ============================================
// API STATUS
// ============================================

async function checkAPI() {

    try {

        const response = await fetch("/api/health");

        if (!response.ok) throw new Error("API unavailable");

        $("system-status").textContent = "ENGINE ONLINE";

    } catch {

        $("system-status").textContent = "ENGINE OFFLINE";
    }
}

checkAPI();