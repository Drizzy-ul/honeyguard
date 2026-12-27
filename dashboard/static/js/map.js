// HoneyGuard Interactive Attack Map (Leaflet.js)
let attackMap = null;
let markerLayer = null;
const markersByIP = new Map();
const MAX_MAP_MARKERS = 300;

function initAttackMap() {
    const mapElement = document.getElementById("attack-map");
    if (!mapElement) return;

    attackMap = L.map("attack-map", {
        center: [20, 0],
        zoom: 2,
        minZoom: 1,
        maxZoom: 12,
        worldCopyJump: true,
        zoomControl: true,
    });

    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
        attribution: '&copy; <a href="https://carto.com/">CARTO</a> | HoneyGuard SOC',
        subdomains: "abcd",
        maxZoom: 19,
    }).addTo(attackMap);

    markerLayer = L.layerGroup().addTo(attackMap);
}

function getMarkerColor(severity) {
    switch (severity) {
        case "CRITICAL": return "#f85149";
        case "HIGH": return "#db6d28";
        case "MEDIUM": return "#d29922";
        default: return "#58a6ff";
    }
}

function buildMarkerPopupNode(event, color) {
    const root = document.createElement("div");
    root.style.fontSize = "12px";
    root.style.lineHeight = "1.45";

    const title = document.createElement("div");
    title.style.fontWeight = "700";
    title.style.color = color;
    title.style.marginBottom = "4px";
    title.textContent = `🚨 ${event.severity || "LOW"} Attack on ${event.service || "Service"}`;
    root.appendChild(title);

    const addRow = (label, value, asCode = false) => {
        const line = document.createElement("div");
        const strong = document.createElement("strong");
        strong.textContent = `${label}: `;
        line.appendChild(strong);
        if (asCode) {
            const code = document.createElement("code");
            code.textContent = value;
            line.appendChild(code);
        } else {
            line.appendChild(document.createTextNode(value));
        }
        root.appendChild(line);
    };

    addRow("IP", String(event.src_ip || "Unknown"), true);
    addRow(
        "Location",
        `${event.city || "Unknown"}, ${event.country || "Unknown"} (${event.country_code || "XX"})`
    );
    addRow("ISP", String(event.org || "Unknown"));
    addRow("Risk Score", `${event.risk_score ?? 0}/100`);

    const timeVal = event.timestamp ? new Date(event.timestamp).toLocaleTimeString() : "-";
    addRow("Time", timeVal);

    return root;
}

function addAttackMarker(event, shouldPulse = true) {
    if (!attackMap || !markerLayer) return;
    const lat = parseFloat(event.lat);
    const lon = parseFloat(event.lon);

    if (Number.isNaN(lat) || Number.isNaN(lon) || (lat === 0 && lon === 0)) {
        return;
    }

    const color = getMarkerColor(event.severity);
    const ip = String(event.src_ip || `${lat},${lon}`);
    const popupNode = buildMarkerPopupNode(event, color);

    // Update existing marker per IP instead of stacking unbounded duplicate circles
    if (markersByIP.has(ip)) {
        const existing = markersByIP.get(ip);
        existing.setLatLng([lat, lon]);
        existing.setStyle({ fillColor: color });
        existing.bindPopup(popupNode);
    } else {
        if (markersByIP.size >= MAX_MAP_MARKERS) {
            const oldestKey = markersByIP.keys().next().value;
            const oldestMarker = markersByIP.get(oldestKey);
            if (oldestMarker) markerLayer.removeLayer(oldestMarker);
            markersByIP.delete(oldestKey);
        }
        const marker = L.circleMarker([lat, lon], {
            radius: 8,
            fillColor: color,
            color: "#fff",
            weight: 1.5,
            opacity: 0.9,
            fillOpacity: 0.75,
        }).bindPopup(popupNode);

        markerLayer.addLayer(marker);
        markersByIP.set(ip, marker);
    }

    if (shouldPulse) {
        const pulseCircle = L.circleMarker([lat, lon], {
            radius: 8,
            fillColor: color,
            color: color,
            weight: 2,
            opacity: 1,
            fillOpacity: 0.4,
        }).addTo(markerLayer);

        let currentRadius = 8;
        let opacity = 1;
        const interval = setInterval(() => {
            currentRadius += 4;
            opacity -= 0.1;
            if (opacity <= 0) {
                clearInterval(interval);
                markerLayer.removeLayer(pulseCircle);
            } else {
                pulseCircle.setRadius(currentRadius);
                pulseCircle.setStyle({ opacity: opacity, fillOpacity: opacity * 0.4 });
            }
        }, 60);
    }
}

function loadHistoricalMarkers(events) {
    if (!markerLayer) return;
    markerLayer.clearLayers();
    markersByIP.clear();

    const seenIPs = new Set();
    events.forEach((e) => {
        if (!seenIPs.has(e.src_ip)) {
            seenIPs.add(e.src_ip);
            addAttackMarker(e, false);
        }
    });
}
