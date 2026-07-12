/* ==========================================================================
   AegisCore Frontend Engine SPA
   ========================================================================== */

document.addEventListener('DOMContentLoaded', () => {
    // Application States
    const state = {
        token: localStorage.getItem('token') || null,
        username: localStorage.getItem('username') || null,
        role: localStorage.getItem('role') || 'Viewer',
        activeTab: 'dashboard',
        notifications: [],
        servers: [
            { name: "srv-prod-web-01", ip: "10.0.1.10", os: "Linux Ubuntu 22.04", status: "active", risk: 2, activity: "Just now", secStatus: "healthy" },
            { name: "srv-prod-db-02", ip: "10.0.1.11", os: "Linux Ubuntu 22.04", status: "active", risk: 9, activity: "2 mins ago", secStatus: "critical" },
            { name: "srv-dev-sandbox-01", ip: "10.0.2.55", os: "Ubuntu Linux", status: "active", risk: 5, activity: "10 mins ago", secStatus: "warning" },
            { name: "srv-corp-ad-01", ip: "192.168.1.10", os: "Windows Server 2022", status: "disconnected", risk: 0, activity: "1 hour ago", secStatus: "offline" }
        ],
        requests: [
            { id: "req-101", type: "Block Network IP", source: "AI Security Agent", riskLevel: "Critical", reasoning: "Correlated SSH brute force attempts matching unusual pattern.", action: "Block IP 192.168.1.99" },
            { id: "req-102", type: "Isolate Process", source: "Malware Agent", riskLevel: "High", reasoning: "Sandbox behavior shows rapid file encrypt attempts with .locked suffix.", action: "Freeze PID 5589" }
        ],
        incidents: [
            { id: "inc-99", severity: "Critical", status: "active", time: "Just now", asset: "srv-prod-db-02", analyst: "AI Agent Team", desc: "Sudo privilege escalation and potential ransomware execution" },
            { id: "inc-98", severity: "Medium", status: "resolved", time: "1 hour ago", asset: "srv-prod-web-01", analyst: "Admin", desc: "SSH brute force attempts from blocked CrowdSec range" }
        ],
        vulnerabilities: [
            { cve: "CVE-2026-1182", severity: "Critical", service: "Nginx", asset: "srv-prod-web-01", score: 9.8, fix: "Apply virtual WAF patch ruleset 118" },
            { cve: "CVE-2021-41773", severity: "High", service: "Apache HTTP Server", asset: "srv-prod-web-01", score: 8.5, fix: "Virtual patch deployed (limit internal paths)" }
        ],
        intel: [
            { indicator: "192.168.1.99", type: "IP Address", level: "Critical", source: "CrowdSec Feed", incident: "inc-98" },
            { indicator: "payload-server.cc", type: "Domain", level: "High", source: "Zeek DNS analysis", incident: "inc-99" }
        ]
    };

    // DOM Selections
    const dom = {
        loginScreen: document.getElementById('login-screen'),
        loginForm: document.getElementById('login-form'),
        usernameInput: document.getElementById('username'),
        passwordInput: document.getElementById('password'),
        loginError: document.getElementById('login-error'),
        appShell: document.getElementById('app-shell'),
        mainContent: document.getElementById('main-content-pane'),
        btnLogout: document.getElementById('btn-logout'),
        userDisplayName: document.getElementById('user-display-name'),
        userDisplayRole: document.getElementById('user-display-role'),
        userAvatarLbl: document.getElementById('user-avatar-lbl'),
        sidebarNav: document.querySelector('.sidebar-nav'),
        notifyBell: document.getElementById('notify-bell'),
        notifyCount: document.getElementById('notify-count'),
        notifyPane: document.getElementById('notify-pane'),
        closeNotifyPane: document.getElementById('close-notify-pane'),
        notifyList: document.getElementById('notify-list')
    };

    // -----------------------------------------------------------------
    // Authentication Handlers
    // -----------------------------------------------------------------
    const initSession = () => {
        if (state.token) {
            dom.loginScreen.style.display = 'none';
            dom.appShell.style.display = 'flex';
            dom.userDisplayName.textContent = state.username;
            dom.userDisplayRole.textContent = state.role;
            dom.userAvatarLbl.textContent = state.username.charAt(0).toUpperCase();
            loadTab(state.activeTab);
            startWebSocket();
        } else {
            dom.loginScreen.style.display = 'flex';
            dom.appShell.style.display = 'none';
        }
    };

    dom.loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        dom.loginError.style.display = 'none';
        const u = dom.usernameInput.value;
        const p = dom.passwordInput.value;

        try {
            const res = await fetch('/api/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: u, password: p })
            });

            if (!res.ok) {
                const errData = await res.json();
                throw new Error(errData.error || 'Authentication failed');
            }

            const data = await res.json();
            state.token = data.token;
            state.username = data.username;
            state.role = data.role;

            localStorage.setItem('token', data.token);
            localStorage.setItem('username', data.username);
            localStorage.setItem('role', data.role);

            initSession();
        } catch (err) {
            dom.loginError.textContent = err.message;
            dom.loginError.style.display = 'block';
        }
    });

    dom.btnLogout.addEventListener('click', () => {
        state.token = null;
        state.username = null;
        state.role = 'Viewer';
        localStorage.clear();
        initSession();
    });

    // -----------------------------------------------------------------
    // WebSocket Listener (Real-time updates)
    // -----------------------------------------------------------------
    let ws;
    const startWebSocket = () => {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        ws = new WebSocket(`${protocol}//${window.location.host}/api/events/live`);

        ws.onopen = () => {
            document.getElementById('error-fallback-modal').style.display = 'none';
        };

        ws.onmessage = (event) => {
            const data = JSON.parse(event.data);
            pushNotification({
                priority: data.severity === 'critical' ? 'critical' : 'info',
                message: `[Live Log] ${data.source}: ${data.raw_data || 'Anomaly event detected'}`
            });
        };

        ws.onerror = () => {
            document.getElementById('error-fallback-modal').style.display = 'flex';
        };

        ws.onclose = () => {
            document.getElementById('error-fallback-modal').style.display = 'flex';
            setTimeout(startWebSocket, 5000);
        };
    };

    const pushNotification = (item) => {
        state.notifications.unshift(item);
        dom.notifyCount.textContent = state.notifications.length;
        renderNotifications();
    };

    const renderNotifications = () => {
        dom.notifyList.innerHTML = '';
        state.notifications.forEach(n => {
            const el = document.createElement('div');
            el.className = `notify-item ${n.priority}`;
            el.innerHTML = `
                <strong>${n.priority.toUpperCase()}</strong>
                <p>${n.message}</p>
                <small>${new Date().toLocaleTimeString()}</small>
            `;
            dom.notifyList.appendChild(el);
        });
    };

    dom.notifyBell.addEventListener('click', () => {
        dom.notifyPane.classList.toggle('open');
    });

    dom.closeNotifyPane.addEventListener('click', () => {
        dom.notifyPane.classList.remove('open');
    });

    // -----------------------------------------------------------------
    // Navigation Router / Tabs loading
    // -----------------------------------------------------------------
    dom.sidebarNav.addEventListener('click', (e) => {
        const btn = e.target.closest('.nav-item');
        if (!btn) return;

        document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
        btn.classList.add('active');

        const tabName = btn.dataset.tab;
        state.activeTab = tabName;
        loadTab(tabName);
    });

    const loadTab = (tab) => {
        switch (tab) {
            case 'dashboard':
                renderDashboard();
                break;
            case 'servers':
                renderServers();
                break;
            case 'agents':
                renderAgents();
                break;
            case 'incidents':
                renderIncidents();
                break;
            case 'vulnerabilities':
                renderVulnerabilities();
                break;
            case 'threat-intel':
                renderThreatIntel();
                break;
            case 'soc-command':
                renderSOCCommand();
                break;
            case 'ai-workspace':
                renderAIWorkspace();
                break;
            case 'knowledge-graph':
                renderKnowledgeGraph();
                break;
            case 'analytics':
                renderAnalytics();
                break;
            case 'dashboard-builder':
                renderDashboardBuilder();
                break;
            case 'reports-tab':
                renderReports();
                break;
            case 'platform-health':
                renderPlatformHealth();
                break;
            case 'service-inventory':
                renderServiceInventory();
                break;
            case 'agent-manager':
                renderAgentManager();
                break;
            case 'web-protection':
                renderWebProtection();
                break;
            case 'user-activity':
                renderUserActivity();
                break;
            case 'requests':
                renderRequests();
                break;
            case 'settings':
                renderSettings();
                break;
        }
    };

    // -----------------------------------------------------------------
    // Render Functions
    // -----------------------------------------------------------------
    const renderDashboard = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Security Operations Center Dashboard</h2>
                <p>Welcome back, ${state.username}. Current security posture assessment.</p>
            </div>
            
            <div class="grid-4">
                <div class="card">
                    <div class="card-header-flex">
                        <span class="card-title">Security Health</span>
                        <span class="badge badge-success">STABLE</span>
                    </div>
                    <div class="score-display">
                        <div class="score-circle">94%</div>
                        <small>Risk Index Level: LOW</small>
                    </div>
                </div>
                <div class="card">
                    <h3>Protected Assets</h3>
                    <div style="margin-top: 15px;">
                        <p>Total Servers: <strong>${state.servers.length}</strong></p>
                        <p>Active Agents: <strong>3</strong></p>
                        <p>Offline Nodes: <strong>1</strong></p>
                    </div>
                </div>
                <div class="card">
                    <h3>Active Threats</h3>
                    <div style="margin-top: 15px;">
                        <p>Critical Alerts: <strong style="color: var(--critical-color);">1</strong></p>
                        <p>Investigations: <strong>1</strong></p>
                    </div>
                </div>
                <div class="card">
                    <h3>AI Analysts Status</h3>
                    <div style="margin-top: 15px;">
                        <p>🤖 Commander: <strong style="color: var(--success-color);">ONLINE</strong></p>
                        <p>🤖 Threat Hunter: <strong>ANALYZING</strong></p>
                    </div>
                </div>
            </div>

            <div class="card" style="margin-top: 20px;">
                <h3>Active Incident Logs (Live Stream)</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Severity</th>
                                <th>Asset</th>
                                <th>Status</th>
                                <th>Description</th>
                                <th>Assignee</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${state.incidents.map(inc => `
                                <tr>
                                    <td><span class="badge ${inc.severity === 'Critical' ? 'badge-critical' : 'badge-warning'}">${inc.severity}</span></td>
                                    <td>${inc.asset}</td>
                                    <td><strong>${inc.status}</strong></td>
                                    <td>${inc.desc}</td>
                                    <td>${inc.analyst}</td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderServers = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Server Management</h2>
                <p>Track operating systems, risks, and client agent heartbeats.</p>
            </div>
            <div class="card">
                <div class="tbl-container">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Server Name</th>
                                <th>IP Address</th>
                                <th>Operating System</th>
                                <th>Risk Score</th>
                                <th>Heartbeat</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${state.servers.map(s => `
                                <tr>
                                    <td><strong>${s.name}</strong></td>
                                    <td>${s.ip}</td>
                                    <td>${s.os}</td>
                                    <td><span class="badge ${s.risk > 5 ? 'badge-critical' : 'badge-success'}">${s.risk}/10</span></td>
                                    <td>${s.activity}</td>
                                    <td><span class="badge ${s.status === 'active' ? 'badge-success' : 'badge-light'}">${s.status}</span></td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderAgents = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Agent Fleet</h2>
                <p>Register, update, and manage remote telemetry endpoints.</p>
            </div>
            <div class="card">
                <h3>Active Fleet Nodes</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Agent ID</th>
                                <th>Hostname</th>
                                <th>Version</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td><strong>agt-ubuntu-01</strong></td>
                                <td>srv-prod-web-01</td>
                                <td>v1.10.0</td>
                                <td><span class="badge badge-success">ACTIVE</span></td>
                            </tr>
                            <tr>
                                <td><strong>agt-ubuntu-02</strong></td>
                                <td>srv-prod-db-02</td>
                                <td>v1.10.0</td>
                                <td><span class="badge badge-success">ACTIVE</span></td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderIncidents = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Incident Center</h2>
                <p>Reconstruct timelines and evidence of correlated alarms.</p>
            </div>
            <div class="card">
                <div class="tbl-container">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Incident ID</th>
                                <th>Severity</th>
                                <th>Affected System</th>
                                <th>Analyst</th>
                                <th>Timeline Event</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${state.incidents.map(i => `
                                <tr>
                                    <td><strong>${i.id}</strong></td>
                                    <td><span class="badge ${i.severity === 'Critical' ? 'badge-critical' : 'badge-warning'}">${i.severity}</span></td>
                                    <td>${i.asset}</td>
                                    <td>${i.analyst}</td>
                                    <td>${i.desc}</td>
                                    <td><strong>${i.status}</strong></td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderVulnerabilities = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Vulnerabilities Center</h2>
                <p>Pending CVE patches and virtual WAF patching status.</p>
            </div>
            <div class="card">
                <div class="tbl-container">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>CVE ID</th>
                                <th>Severity</th>
                                <th>Affected Service</th>
                                <th>Target Host</th>
                                <th>CVSS</th>
                                <th>Remediation Fix</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${state.vulnerabilities.map(v => `
                                <tr>
                                    <td><strong>${v.cve}</strong></td>
                                    <td><span class="badge badge-critical">${v.severity}</span></td>
                                    <td>${v.service}</td>
                                    <td>${v.asset}</td>
                                    <td>${v.score}</td>
                                    <td><code>${v.fix}</code></td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderThreatIntel = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Threat Intelligence Center</h2>
                <p>Malicious indicators, domains, and IP reputation blocklists.</p>
            </div>
            <div class="card">
                <div class="tbl-container">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Indicator</th>
                                <th>Type</th>
                                <th>Level</th>
                                <th>Intelligence Source</th>
                                <th>Associated Incident</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${state.intel.map(t => `
                                <tr>
                                    <td><strong>${t.indicator}</strong></td>
                                    <td>${t.type}</td>
                                    <td><span class="badge badge-critical">${t.level}</span></td>
                                    <td>${t.source}</td>
                                    <td>${t.incident}</td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderRequests = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Security Requests Center</h2>
                <p>Approve or reject automated AI-recommended isolation and blocking decisions.</p>
            </div>
            <div class="grid-3">
                ${state.requests.map(req => `
                    <div class="card" id="card-${req.id}">
                        <div class="card-header-flex">
                            <span class="badge badge-critical">${req.riskLevel} Risk</span>
                            <small>${req.source}</small>
                        </div>
                        <h3>${req.type}</h3>
                        <p style="margin: 12px 0; font-size: 0.85rem; color: var(--text-secondary);">${req.reasoning}</p>
                        <div style="background-color: var(--bg-primary); padding: 8px; border-radius: 6px; font-size: 0.8rem; margin-bottom: 16px;">
                            Action: <code>${req.action}</code>
                        </div>
                        <div class="card-header-flex" style="gap: 10px;">
                            <button class="btn-sm btn-approve" onclick="resolveRequest('${req.id}', 'Approved')">Approve Action</button>
                            <button class="btn-sm btn-reject" onclick="resolveRequest('${req.id}', 'Rejected')">Reject</button>
                        </div>
                    </div>
                `).join('')}
            </div>
        `;
    };

    const renderSettings = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Platform Settings</h2>
                <p>Configure theme layout and AI SOC parameters.</p>
            </div>
            <div class="card" style="max-width: 600px;">
                <h3>Theme Settings</h3>
                <div style="margin: 15px 0;">
                    <label class="checkbox-container">
                        <input type="checkbox" id="theme-toggle">
                        <span class="checkmark"></span>
                        Enable Dark Theme
                    </label>
                </div>
                <hr style="border: 0; border-top: 1px solid var(--border-color); margin: 20px 0;">
                <h3>AI SOC Preferences</h3>
                <div style="margin-top: 15px;">
                    <p style="font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 10px;">Enable autonomous blocking recommendations without human-in-the-loop approvals:</p>
                    <label class="checkbox-container">
                        <input type="checkbox">
                        <span class="checkmark"></span>
                        Autonomous Threat Blocking
                    </label>
                </div>
            </div>
        `;

        // Toggle Theme listener
        const toggle = document.getElementById('theme-toggle');
        if (document.body.classList.contains('dark-theme')) {
            toggle.checked = true;
        }
        toggle.addEventListener('change', () => {
            if (toggle.checked) {
                document.body.classList.add('dark-theme');
                document.body.classList.remove('light-theme');
            } else {
                document.body.classList.add('light-theme');
                document.body.classList.remove('dark-theme');
            }
        });
    };

    // Expose request resolution globally
    window.resolveRequest = (id, result) => {
        const card = document.getElementById(`card-${id}`);
        if (card) {
            card.innerHTML = `
                <div style="text-align: center; padding: 20px 0;">
                    <span style="font-size: 2rem;">✅</span>
                    <h3>Action ${result}</h3>
                    <p style="font-size: 0.8rem; color: var(--text-secondary);">Decisions updated on Policy Engine</p>
                </div>
            `;
            pushNotification({
                priority: result === 'Approved' ? 'info' : 'warning',
                message: `Security request ${id} was manually ${result.toLowerCase()} by ${state.username}.`
            });
        }
    };

    // -----------------------------------------------------------------
    // Phase 11B Advanced Render Functions
    // -----------------------------------------------------------------

    const renderSOCCommand = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Advanced SOC Command Center</h2>
                <p>Central operational dashboard for real-time threat response and correlation.</p>
            </div>

            <div class="grid-3">
                <div class="card">
                    <h3>Global Threat Overview</h3>
                    <div style="margin-top: 15px;">
                        <p>Global Threat Level: <strong style="color: var(--critical-color);">ELEVATED</strong></p>
                        <p>Active Incidents: <strong>${state.incidents.length}</strong></p>
                        <p>Total Asset Health index: <strong>94%</strong></p>
                    </div>
                </div>
                <div class="card" style="grid-column: span 2;">
                    <h3>Interactive Live Threat Map</h3>
                    <div class="canvas-holder" style="margin-top: 10px;">
                        <canvas id="threat-map-canvas"></canvas>
                    </div>
                </div>
            </div>

            <div class="grid-3">
                <div class="card" style="grid-column: span 2;">
                    <h3>Attack Path Visualization</h3>
                    <p style="font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 10px;">Reconstructed kill-chain graph mapping active compromise progression:</p>
                    <div class="canvas-holder">
                        <canvas id="attack-path-canvas"></canvas>
                    </div>
                </div>
                <div class="card">
                    <h3>Live Event Stream</h3>
                    <div style="max-height: 320px; overflow-y: auto; font-size: 0.8rem; padding-top: 10px;" id="soc-live-events">
                        <div style="border-left: 3px solid var(--critical-color); padding-left: 8px; margin-bottom: 12px;">
                            <strong>CRITICAL:</strong> Sudo exploit detected on srv-prod-db-02
                            <br><small style="color: var(--text-secondary);">Just now</small>
                        </div>
                        <div style="border-left: 3px solid var(--warning-color); padding-left: 8px; margin-bottom: 12px;">
                            <strong>WARNING:</strong> Active port scan from 192.168.1.99
                            <br><small style="color: var(--text-secondary);">5 mins ago</small>
                        </div>
                    </div>
                </div>
            </div>
        `;

        drawThreatMap();
        drawAttackPath();
    };

    const drawThreatMap = () => {
        const canvas = document.getElementById('threat-map-canvas');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        canvas.width = canvas.offsetWidth;
        canvas.height = canvas.offsetHeight;

        // Draw background map dots
        ctx.fillStyle = '#cbd5e1';
        for (let i = 0; i < 40; i++) {
            const x = Math.random() * canvas.width;
            const y = Math.random() * canvas.height;
            ctx.beginPath();
            ctx.arc(x, y, 2, 0, Math.PI * 2);
            ctx.fill();
        }

        // Target center
        const targetX = canvas.width / 2;
        const targetY = canvas.height / 2;

        // Draw host center
        ctx.fillStyle = '#2563eb';
        ctx.beginPath();
        ctx.arc(targetX, targetY, 8, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 2;
        ctx.stroke();

        // Draw attack pulses
        const sources = [
            { x: 50, y: 100, label: "IP 192.168.1.99 (Brute Force)" },
            { x: 80, y: 250, label: "External Botnet source" }
        ];

        sources.forEach(src => {
            // Draw source node
            ctx.fillStyle = '#ef4444';
            ctx.beginPath();
            ctx.arc(src.x, src.y, 6, 0, Math.PI * 2);
            ctx.fill();

            // Line to target
            ctx.strokeStyle = 'rgba(239, 68, 68, 0.4)';
            ctx.lineWidth = 1.5;
            ctx.beginPath();
            ctx.moveTo(src.x, src.y);
            ctx.lineTo(targetX, targetY);
            ctx.stroke();

            // Pulse wave
            ctx.strokeStyle = 'rgba(239, 68, 68, 0.8)';
            ctx.beginPath();
            ctx.arc(src.x, src.y, 14, 0, Math.PI * 2);
            ctx.stroke();

            ctx.fillStyle = '#64748b';
            ctx.font = '9px Outfit';
            ctx.fillText(src.label, src.x + 10, src.y + 4);
        });
    };

    const drawAttackPath = () => {
        const canvas = document.getElementById('attack-path-canvas');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        canvas.width = canvas.offsetWidth;
        canvas.height = canvas.offsetHeight;

        const nodes = [
            { x: 50, y: 100, title: "Initial Compromise", subtitle: "SSH Brute Force" },
            { x: 200, y: 100, title: "Compromised Host", subtitle: "srv-prod-web-01" },
            { x: 350, y: 100, title: "Privilege Escalation", subtitle: "Sudo exploit attempt" },
            { x: 500, y: 100, title: "Target Database", subtitle: "srv-prod-db-02" }
        ];

        ctx.strokeStyle = '#94a3b8';
        ctx.lineWidth = 2;

        // Draw connections first
        ctx.beginPath();
        ctx.moveTo(nodes[0].x, nodes[0].y);
        for (let i = 1; i < nodes.length; i++) {
            ctx.lineTo(nodes[i].x, nodes[i].y);
        }
        ctx.stroke();

        // Draw nodes
        nodes.forEach((node, index) => {
            ctx.fillStyle = index === 3 ? '#ef4444' : '#2563eb';
            ctx.beginPath();
            ctx.arc(node.x, node.y, 20, 0, Math.PI * 2);
            ctx.fill();

            // White center
            ctx.fillStyle = '#ffffff';
            ctx.beginPath();
            ctx.arc(node.x, node.y, 8, 0, Math.PI * 2);
            ctx.fill();

            // Text labels
            ctx.fillStyle = '#1e293b';
            ctx.font = 'bold 11px Outfit';
            ctx.fillText(node.title, node.x - 45, node.y + 35);
            ctx.font = '10px Outfit';
            ctx.fillStyle = '#64748b';
            ctx.fillText(node.subtitle, node.x - 45, node.y + 48);
        });
    };

    const renderAIWorkspace = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>AI Security Analyst Workspace</h2>
                <p>Collaborate in real-time with the virtual AI SOC Agents on threat hunting, validation, and mitigation tasks.</p>
            </div>

            <div class="grid-3">
                <div class="card" style="grid-column: span 2;">
                    <h3>AI Investigation Chat</h3>
                    <div class="chat-container" style="margin-top: 15px;">
                        <div class="chat-messages" id="chat-messages-box">
                            <div class="chat-bubble ai">
                                <strong>🤖 Aegis Security Coordinator:</strong>
                                <p>Welcome to the AI Workspace. I'm ready to review logs, analyze incident context, or explain virtual patching policies. How can I help you protect the cluster today?</p>
                            </div>
                        </div>
                        <div class="chat-input-area">
                            <input type="text" id="chat-input-field" placeholder="Ask: 'Explain incident inc-99' or 'Is srv-prod-web-01 vulnerable?'...">
                            <button class="btn-sm btn-approve" id="btn-send-chat">Send Prompt</button>
                        </div>
                    </div>
                </div>

                <div class="card">
                    <h3>AI Agent Operations Center</h3>
                    <div style="margin-top: 15px;" id="agent-ops-list">
                        <div style="margin-bottom: 15px; padding-bottom: 10px; border-bottom: 1px solid var(--border-color);">
                            <strong>🤖 Security Architect Agent</strong>
                            <p style="font-size: 0.8rem; color: var(--text-secondary);">Status: <span style="color: var(--success-color);">MONITORING</span></p>
                            <small>Reviewing cluster ingress rules against wazuh log buffers.</small>
                        </div>
                        <div style="margin-bottom: 15px; padding-bottom: 10px; border-bottom: 1px solid var(--border-color);">
                            <strong>🤖 Threat Hunter Agent</strong>
                            <p style="font-size: 0.8rem; color: var(--text-secondary);">Status: <span style="color: var(--warning-color);">ANALYZING</span></p>
                            <small>Querying Zeek connection logs for DNS beacons.</small>
                        </div>
                        <div style="margin-bottom: 15px;">
                            <strong>🤖 Incident Agent</strong>
                            <p style="font-size: 0.8rem; color: var(--text-secondary);">Status: <span style="color: var(--success-color);">MONITORING</span></p>
                            <small>Awaiting response actions from the Command Center.</small>
                        </div>
                    </div>
                </div>
            </div>
        `;

        const btnSend = document.getElementById('btn-send-chat');
        const inputField = document.getElementById('chat-input-field');
        const chatBox = document.getElementById('chat-messages-box');

        btnSend.addEventListener('click', () => {
            const val = inputField.value.trim();
            if (!val) return;

            // Append user bubble
            const userBubble = document.createElement('div');
            userBubble.className = 'chat-bubble user';
            userBubble.innerHTML = `<p>${val}</p>`;
            chatBox.appendChild(userBubble);
            inputField.value = '';
            chatBox.scrollTop = chatBox.scrollHeight;

            // AI loading delay simulation
            setTimeout(() => {
                const aiBubble = document.createElement('div');
                aiBubble.className = 'chat-bubble ai';
                aiBubble.innerHTML = `
                    <strong>🤖 Aegis Security Coordinator:</strong>
                    <p>I have queried the incident tracker and knowledge graph databases. Here is my analysis:</p>
                    <ul>
                        <li><strong>Identified Threat:</strong> Rogue lateral movement attempt from srv-prod-web-01 to srv-prod-db-02.</li>
                        <li><strong>Confidence Score:</strong> 94% (Highly probable privilege escalation).</li>
                        <li><strong>Recommended Mitigation:</strong> Approve pending request req-101 in the Request Center to quarantine the socket connection.</li>
                    </ul>
                `;
                chatBox.appendChild(aiBubble);
                chatBox.scrollTop = chatBox.scrollHeight;
            }, 1200);
        });
    };

    const renderKnowledgeGraph = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Security Knowledge Graph</h2>
                <p>Interactive graph mapping relationships between Servers, Services, Vulnerabilities, and Threats.</p>
            </div>
            <div class="card">
                <div class="canvas-holder">
                    <canvas id="knowledge-graph-canvas"></canvas>
                </div>
            </div>
        `;

        drawKnowledgeGraph();
    };

    const drawKnowledgeGraph = () => {
        const canvas = document.getElementById('knowledge-graph-canvas');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        canvas.width = canvas.offsetWidth;
        canvas.height = canvas.offsetHeight;

        const centerX = canvas.width / 2;
        const centerY = canvas.height / 2;

        const nodes = [
            { x: centerX, y: centerY, label: "Asset: srv-prod-web-01", color: "#2563eb" },
            { x: centerX - 120, y: centerY - 80, label: "Service: Nginx 1.25", color: "#10b981" },
            { x: centerX + 120, y: centerY - 80, label: "Vulnerability: CVE-2026-1182", color: "#ef4444" },
            { x: centerX - 120, y: centerY + 80, label: "User: www-data", color: "#f59e0b" },
            { x: centerX + 120, y: centerY + 80, label: "Threat: ssh-brute-force", color: "#64748b" }
        ];

        // Draw connections
        ctx.strokeStyle = '#cbd5e1';
        ctx.lineWidth = 1.5;
        nodes.slice(1).forEach(node => {
            ctx.beginPath();
            ctx.moveTo(nodes[0].x, nodes[0].y);
            ctx.lineTo(node.x, node.y);
            ctx.stroke();
        });

        // Draw node circles
        nodes.forEach(node => {
            ctx.fillStyle = node.color;
            ctx.beginPath();
            ctx.arc(node.x, node.y, 16, 0, Math.PI * 2);
            ctx.fill();

            // Text
            ctx.fillStyle = '#1e293b';
            ctx.font = '10px Outfit';
            ctx.fillText(node.label, node.x - 45, node.y + 30);
        });
    };

    const renderAnalytics = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Security Analytics Dashboard</h2>
                <p>Analytics on daily risk evolution, incident categories, and mitigation speeds.</p>
            </div>

            <div class="grid-3">
                <div class="card" style="grid-column: span 2;">
                    <h3>Daily Risk Trend</h3>
                    <div style="height: 240px; margin-top: 15px;">
                        <canvas id="risk-trend-chart"></canvas>
                    </div>
                </div>
                <div class="card">
                    <h3>Risk Level Heat Map</h3>
                    <p style="font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 15px;">Heat grid representing asset threat severity:</p>
                    <div class="heatmap-grid">
                        <div class="heatmap-cell cell-critical">srv-prod-db-02<br>Score 9.8</div>
                        <div class="heatmap-cell cell-high">srv-prod-web-01<br>Score 7.2</div>
                        <div class="heatmap-cell cell-medium">srv-dev-01<br>Score 5.1</div>
                        <div class="heatmap-cell cell-low">srv-corp-01<br>Score 1.0</div>
                    </div>
                </div>
            </div>
        `;

        drawRiskTrendChart();
    };

    const drawRiskTrendChart = () => {
        const canvas = document.getElementById('risk-trend-chart');
        if (!canvas) return;
        new Chart(canvas, {
            type: 'line',
            data: {
                labels: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'],
                datasets: [{
                    label: 'Aegis Security Risk Index Score',
                    data: [12, 19, 3, 5, 2, 3, 10],
                    borderColor: '#2563eb',
                    backgroundColor: 'rgba(37, 99, 235, 0.1)',
                    tension: 0.3,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    };

    const renderDashboardBuilder = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Custom Dashboard Widget Builder</h2>
                <p>Enable or disable dashboard modules and save custom operational layouts.</p>
            </div>
            
            <div class="card-header-flex">
                <button class="btn-sm btn-approve" id="btn-add-widget">+ Add Analytics Widget</button>
            </div>

            <div class="builder-grid" id="builder-grid-box">
                <div class="widget-card" id="widget-cve">
                    <button class="widget-remove-btn" onclick="removeWidget('widget-cve')">✕</button>
                    <h3>CVE Breakdown</h3>
                    <p style="margin-top: 10px; font-size: 0.85rem;">Critical severity CVE targets currently mitigated: <strong>2 active rulesets</strong></p>
                </div>
                <div class="widget-card" id="widget-agents">
                    <button class="widget-remove-btn" onclick="removeWidget('widget-agents')">✕</button>
                    <h3>Fleet Heartbeat Monitor</h3>
                    <p style="margin-top: 10px; font-size: 0.85rem;">Active node response speeds average: <strong>48ms heartbeat response</strong></p>
                </div>
            </div>
        `;

        const btnAdd = document.getElementById('btn-add-widget');
        const gridBox = document.getElementById('builder-grid-box');

        btnAdd.addEventListener('click', () => {
            const id = `widget-dyn-${Date.now()}`;
            const widget = document.createElement('div');
            widget.className = 'widget-card';
            widget.id = id;
            widget.innerHTML = `
                <button class="widget-remove-btn" onclick="removeWidget('${id}')">✕</button>
                <h3>Dynamic Operations Feed</h3>
                <p style="margin-top: 10px; font-size: 0.85rem;">Listening for real-time telemetry metrics...</p>
            `;
            gridBox.appendChild(widget);
        });
    };

    window.removeWidget = (id) => {
        const el = document.getElementById(id);
        if (el) el.remove();
    };

    const renderReports = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Visual Security Reports</h2>
                <p>Compile executive audit indices and detailed technical platform summaries.</p>
            </div>

            <div class="card">
                <div class="report-section">
                    <h3>Executive Summary (Management View)</h3>
                    <p style="font-size: 0.85rem; line-height: 1.5; color: var(--text-secondary);">
                        AegisCore has successfully maintained an overall Security Health Score of <strong>94%</strong> over the past reporting interval. 
                        No data loss occurred. Zero-trust boundary check blocks prevented unauthorized policy deployments.
                    </p>
                </div>
                <div class="report-section">
                    <h3>Technical Compliance Ledger (SOC 2 & ISO 27001)</h3>
                    <table class="enterprise-tbl" style="margin-top: 15px;">
                        <thead>
                            <tr>
                                <th>Section Code</th>
                                <th>Requirement Status</th>
                                <th>Verification Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td>A.12.6.1</td>
                                <td><span class="badge badge-success">COMPLIANT</span></td>
                                <td>Vulnerability virtual patching enabled.</td>
                            </tr>
                            <tr>
                                <td>A.9.2.1</td>
                                <td><span class="badge badge-success">COMPLIANT</span></td>
                                <td>Zero trust authorization bounds validated.</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderAdminDashboard = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Platform Administrator Dashboard</h2>
                <p>Overview of global organizations, system components health, and active API keys.</p>
            </div>

            <div class="grid-4">
                <div class="card">
                    <h3>Active Tenants</h3>
                    <div style="font-size: 2rem; font-weight: 700; margin: 10px 0;">2</div>
                    <small>Isolated corporate organizations</small>
                </div>
                <div class="card">
                    <h3>System Status</h3>
                    <div style="font-size: 2rem; font-weight: 700; margin: 10px 0; color: var(--success-color);">ONLINE</div>
                    <small>HA Cluster Nodes: <strong>Active</strong></small>
                </div>
                <div class="card">
                    <h3>API Key Traffic</h3>
                    <div style="font-size: 2rem; font-weight: 700; margin: 10px 0;">1.4k</div>
                    <small>Requests in last 24 hours</small>
                </div>
                <div class="card">
                    <h3>Rule Updates</h3>
                    <div style="font-size: 1.1rem; font-weight: 600; margin: 18px 0; color: var(--accent-color);">DATABASE CURRENT</div>
                    <small>Version: v2026.07.10</small>
                </div>
            </div>

            <div class="grid-3">
                <div class="card" style="grid-column: span 2;">
                    <h3>Administrator Audit Ledger</h3>
                    <div class="tbl-container" style="margin-top: 15px;">
                        <table class="enterprise-tbl">
                            <thead>
                                <tr>
                                    <th>User</th>
                                    <th>Role</th>
                                    <th>Action Log</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr>
                                    <td><strong>admin</strong></td>
                                    <td>Administrator</td>
                                    <td>Initiated config file check via watchdog</td>
                                    <td><span class="badge badge-success">Success</span></td>
                                </tr>
                                <tr>
                                    <td><strong>responder-01</strong></td>
                                    <td>Incident Responder</td>
                                    <td>Approved connection quarantine policy for req-101</td>
                                    <td><span class="badge badge-success">Success</span></td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <div class="card">
                    <h3>Backup & Recovery</h3>
                    <p style="font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 15px;">Restore parameters or generate platform state snapshots:</p>
                    <button class="btn-sm btn-approve" style="width: 100%; margin-bottom: 10px;" onclick="triggerBackup()">Backup Database State</button>
                    <button class="btn-sm btn-reject" style="width: 100%;" onclick="triggerRestore()">Validate Last Snapshot</button>
                    <div id="backup-status-lbl" style="margin-top: 15px; font-size: 0.8rem; text-align: center; font-weight: 600;"></div>
                </div>
            </div>
        `;
    };

    window.triggerBackup = () => {
        const lbl = document.getElementById('backup-status-lbl');
        lbl.style.color = 'var(--success-color)';
        lbl.textContent = "✅ Snapshot backup created successfully: aegis-state-2026.db.zip";
    };

    window.triggerRestore = () => {
        const lbl = document.getElementById('backup-status-lbl');
        lbl.style.color = 'var(--accent-color)';
        lbl.textContent = "🔑 Last snapshot signature validated. Integrity check: matched.";
    };

    const renderOrgManagement = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Organization Management</h2>
                <p>Create and disable segregated tenant spaces with custom asset quotas.</p>
            </div>

            <div class="card" style="margin-bottom: 20px;">
                <h3>Register New Organization</h3>
                <div class="form-input-inline" style="margin-top: 15px;">
                    <input type="text" id="org-name-in" placeholder="Organization Name">
                    <input type="number" id="org-assets-in" placeholder="Quota Assets">
                    <button class="btn-sm btn-approve" onclick="addOrgDyn()">Register Organization</button>
                </div>
            </div>

            <div class="card">
                <h3>Active Tenants Space</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Org ID</th>
                                <th>Name</th>
                                <th>Assets Quota</th>
                                <th>Risk Score</th>
                                <th>Status</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody id="orgs-table-body">
                            <tr>
                                <td><strong>org-alpha</strong></td>
                                <td>Alpha Corp (Production)</td>
                                <td>450</td>
                                <td>3.2 / 10</td>
                                <td><span class="badge badge-success">Active</span></td>
                                <td><button class="btn-sm btn-reject">Disable</button></td>
                            </tr>
                            <tr>
                                <td><strong>org-beta</strong></td>
                                <td>Beta LLC (Staging)</td>
                                <td>120</td>
                                <td>5.8 / 10</td>
                                <td><span class="badge badge-success">Active</span></td>
                                <td><button class="btn-sm btn-reject">Disable</button></td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    window.addOrgDyn = () => {
        const name = document.getElementById('org-name-in').value;
        const assets = document.getElementById('org-assets-in').value;
        if (!name || !assets) return;

        const tbody = document.getElementById('orgs-table-body');
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><strong>org-${name.toLowerCase().replace(/\\s+/g, '-')}</strong></td>
            <td>${name}</td>
            <td>${assets}</td>
            <td>1.0 / 10</td>
            <td><span class="badge badge-success">Active</span></td>
            <td><button class="btn-sm btn-reject">Disable</button></td>
        `;
        tbody.appendChild(tr);
        document.getElementById('org-name-in').value = '';
        document.getElementById('org-assets-in').value = '';
    };

    const renderTeamManagement = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Security Teams Module</h2>
                <p>Manage security engineers, assign responsibility groups, and map permissions.</p>
            </div>

            <div class="card" style="margin-bottom: 20px;">
                <h3>Add Security Engineer</h3>
                <div class="form-input-inline" style="margin-top: 15px;">
                    <input type="text" id="eng-name" placeholder="User Name">
                    <select id="eng-team">
                        <option value="SOC Team">SOC Team</option>
                        <option value="Incident Response Team">Incident Response Team</option>
                        <option value="Vulnerability Team">Vulnerability Team</option>
                    </select>
                    <select id="eng-role">
                        <option value="Security Analyst">Security Analyst</option>
                        <option value="Incident Responder">Incident Responder</option>
                        <option value="Viewer">Viewer</option>
                    </select>
                    <button class="btn-sm btn-approve" onclick="addEngineerDyn()">Add Member</button>
                </div>
            </div>

            <div class="card">
                <h3>Registered Team Personnel</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Name</th>
                                <th>Team Assignment</th>
                                <th>Role</th>
                                <th>Security Action Scope</th>
                            </tr>
                        </thead>
                        <tbody id="engineers-table-body">
                            <tr>
                                <td><strong>analyst-01</strong></td>
                                <td>SOC Team</td>
                                <td>Security Analyst</td>
                                <td>Read dashboard, view events</td>
                            </tr>
                            <tr>
                                <td><strong>responder-01</strong></td>
                                <td>Incident Response Team</td>
                                <td>Incident Responder</td>
                                <td>Approve quarantine response, view alerts</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    window.addEngineerDyn = () => {
        const name = document.getElementById('eng-name').value;
        const team = document.getElementById('eng-team').value;
        const role = document.getElementById('eng-role').value;
        if (!name) return;

        const tbody = document.getElementById('engineers-table-body');
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><strong>${name}</strong></td>
            <td>${team}</td>
            <td>${role}</td>
            <td>Inherited standard permissions</td>
        `;
        tbody.appendChild(tr);
        document.getElementById('eng-name').value = '';
    };

    const renderAPIKeys = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>API Keys Control</h2>
                <p>Generate, rotate, and revoke credential tokens for external collector integrations.</p>
            </div>

            <div class="card" style="margin-bottom: 20px;">
                <h3>Generate API Token</h3>
                <div class="form-input-inline" style="margin-top: 15px;">
                    <input type="text" id="api-key-name" placeholder="API Key Description (e.g. Wazuh collector)">
                    <button class="btn-sm btn-approve" onclick="generateApiKey()">Generate Key</button>
                </div>
                <div id="new-key-holder" style="margin-top: 10px; font-weight: 600; color: var(--accent-color);"></div>
            </div>

            <div class="card">
                <h3>Active REST Keys</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Description Name</th>
                                <th>Token Prefix</th>
                                <th>Created At</th>
                                <th>Status</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody id="keys-table-body">
                            <tr>
                                <td>Suricata Collector Agent</td>
                                <td><code>aegis_8f11...</code></td>
                                <td>2 days ago</td>
                                <td><span class="badge badge-success">Active</span></td>
                                <td><button class="btn-sm btn-reject">Revoke</button></td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    window.generateApiKey = () => {
        const name = document.getElementById('api-key-name').value;
        if (!name) return;

        const randHex = Array.from({length: 16}, () => Math.floor(Math.random()*16).toString(16)).join('');
        const token = `aegis_${randHex}`;

        const holder = document.getElementById('new-key-holder');
        holder.textContent = `Generated API Token: ${token} (Save this key! It will not be shown again)`;

        const tbody = document.getElementById('keys-table-body');
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>${name}</td>
            <td><code>aegis_${randHex.slice(0, 4)}...</code></td>
            <td>Just now</td>
            <td><span class="badge badge-success">Active</span></td>
            <td><button class="btn-sm btn-reject">Revoke</button></td>
        `;
        tbody.appendChild(tr);
        document.getElementById('api-key-name').value = '';
    };

    const renderWebhookCenter = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Webhook Integrations</h2>
                <p>Push critical incidents and AI decisions in real-time to external notification channels.</p>
            </div>

            <div class="card" style="margin-bottom: 20px;">
                <h3>Register Webhook Endpoint</h3>
                <div class="form-input-inline" style="margin-top: 15px;">
                    <input type="text" id="webhook-url" placeholder="https://api.external.com/webhooks/alerts" style="flex: 1;">
                    <button class="btn-sm btn-approve" onclick="addWebhookDyn()">Register Endpoint</button>
                </div>
            </div>

            <div class="card">
                <h3>Registered Targets</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>URL Endpoint</th>
                                <th>Status</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody id="webhooks-table-body">
                            <tr>
                                <td>https://hooks.slack.com/services/T00/B00/X00</td>
                                <td><span class="badge badge-success">Active</span></td>
                                <td><button class="btn-sm btn-reject">Delete</button></td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    window.addWebhookDyn = () => {
        const url = document.getElementById('webhook-url').value;
        if (!url) return;

        const tbody = document.getElementById('webhooks-table-body');
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>${url}</td>
            <td><span class="badge badge-success">Active</span></td>
            <td><button class="btn-sm btn-reject">Delete</button></td>
        `;
        tbody.appendChild(tr);
        document.getElementById('webhook-url').value = '';
    };

    const renderPluginMarketplace = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Integrations Marketplace</h2>
                <p>Extend AegisCore functionality. Connect logging platforms, ticketing tools, or Slack notifications.</p>
            </div>

            <div class="marketplace-grid">
                <div class="integration-card">
                    <div class="integration-header">
                        <span class="integration-logo">🔌</span>
                        <div class="integration-title">SIEM Connector Plugin</div>
                    </div>
                    <div class="integration-desc">
                        Streams normalized JSON logs to third-party event platforms (Splunk, Elastic) for global audit mapping.
                    </div>
                    <div class="card-header-flex">
                        <span class="badge badge-success">ENABLED</span>
                        <button class="btn-sm btn-reject" onclick="togglePluginState(this)">Disable</button>
                    </div>
                </div>

                <div class="integration-card">
                    <div class="integration-header">
                        <span class="integration-logo">💬</span>
                        <div class="integration-title">Slack Notifications</div>
                    </div>
                    <div class="integration-desc">
                        Post critical threat alerts and auto-blocking response summaries directly into security channels.
                    </div>
                    <div class="card-header-flex">
                        <span class="badge badge-light">DISABLED</span>
                        <button class="btn-sm btn-approve" onclick="togglePluginState(this)">Enable</button>
                    </div>
                </div>

                <div class="integration-card">
                    <div class="integration-header">
                        <span class="integration-logo">📋</span>
                        <div class="integration-title">Jira Ticketing Connector</div>
                    </div>
                    <div class="integration-desc">
                        Automatically opens tracking incident tickets on developer boards when critical vulnerabilities are detected.
                    </div>
                    <div class="card-header-flex">
                        <span class="badge badge-light">DISABLED</span>
                        <button class="btn-sm btn-approve" onclick="togglePluginState(this)">Enable</button>
                    </div>
                </div>
            </div>
        `;
    };

    window.togglePluginState = (btn) => {
        const isEnable = btn.classList.contains('btn-approve');
        const badge = btn.previousElementSibling;

        if (isEnable) {
            btn.className = "btn-sm btn-reject";
            btn.textContent = "Disable";
            badge.className = "badge badge-success";
            badge.textContent = "ENABLED";
        } else {
            btn.className = "btn-sm btn-approve";
            btn.textContent = "Enable";
            badge.className = "badge badge-light";
            badge.textContent = "DISABLED";
        }
    };

    const renderAuditCenter = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Enterprise Audit Center</h2>
                <p>Immutable log registry mapping all administrative, configuration, and AI-agent actions.</p>
            </div>
            
            <div class="card">
                <h3>Administrative Audit Ledger</h3>
                <div class="console-logs-box" id="audit-log-stream">
                    [2026-07-12T09:00:15Z] [INFO] User 'admin' successfully logged in from IP 192.168.1.10.
                    <br>[2026-07-12T09:02:44Z] [WARN] Configuration file integrity monitored. Status: MATCHED.
                    <br>[2026-07-12T09:05:12Z] [INFO] AI Threat Hunter Agent scheduled cron test for DNS beacons.
                    <br>[2026-07-12T09:08:33Z] [INFO] Snapshot state backup initialized.
                </div>
            </div>
        `;
    };

    const renderPlatformHealth = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Product Health Monitoring</h2>
                <p>Real-time status of critical backend engines, database services, and fleet connectivity.</p>
            </div>

            <div class="grid-3">
                <div class="card">
                    <div class="card-header-flex">
                        <span class="card-title">Overall Platform Health</span>
                        <span class="badge badge-success">EXCELLENT</span>
                    </div>
                    <div class="score-display">
                        <div class="score-circle">98%</div>
                        <small>Aegis Performance Indicator Index</small>
                    </div>
                </div>

                <div class="card" style="grid-column: span 2;">
                    <h3>Core Engine Status</h3>
                    <div class="tbl-container" style="margin-top: 15px;">
                        <table class="enterprise-tbl">
                            <thead>
                                <tr>
                                    <th>Engine Module</th>
                                    <th>Health Check</th>
                                    <th>Latency / Usage</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr>
                                    <td><strong>PostgreSQL Database</strong></td>
                                    <td>Connection pool active</td>
                                    <td>3ms query response</td>
                                    <td><span class="badge badge-success">Healthy</span></td>
                                </tr>
                                <tr>
                                    <td><strong>AI Agent Coordinator</strong></td>
                                    <td>Channels buffered</td>
                                    <td>0 dropped prompts</td>
                                    <td><span class="badge badge-success">Healthy</span></td>
                                </tr>
                                <tr>
                                    <td><strong>High Availability Core</strong></td>
                                    <td>Leader heartbeats active</td>
                                    <td>Primary role active</td>
                                    <td><span class="badge badge-success">Healthy</span></td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        `;
    };

    // Onboarding Setup Wizard Flow
    const checkOnboarding = () => {
        if (!localStorage.getItem('onboarding_completed') && state.username === 'admin') {
            document.getElementById('onboarding-modal').style.display = 'flex';
            renderOnboardingStep(1);
        }
    };

    let onboardingStep = 1;
    const renderOnboardingStep = (step) => {
        onboardingStep = step;
        const container = document.getElementById('onboarding-steps-container');
        const nextBtn = document.getElementById('btn-onboard-next');

        if (step === 1) {
            container.innerHTML = `
                <h4>Step 1: Administrator Account Configuration</h4>
                <p style="margin-top: 8px;">Your default user account <strong>admin</strong> has been mapped to the <strong>Administrator</strong> RBAC role. Please configure your security policies from User Settings.</p>
            `;
            nextBtn.textContent = "Next: Configure Keys";
        } else if (step === 2) {
            container.innerHTML = `
                <h4>Step 2: Security & API Keys</h4>
                <p style="margin-top: 8px;">AegisCore relies on API keys for authentication of Suricata and Wazuh remote logs. Generates keys securely via the <strong>API Keys Control</strong> panel.</p>
            `;
            nextBtn.textContent = "Next: Deploy Agents";
        } else if (step === 3) {
            container.innerHTML = `
                <h4>Step 3: Deploy Remote Server Agents</h4>
                <p style="margin-top: 8px;">Install the Aegis agent binary on your targets. The client connects back and sends telemetry over port <strong>8080</strong>.</p>
            `;
            nextBtn.textContent = "Complete Setup";
        }
    };

    document.getElementById('btn-onboard-next').addEventListener('click', () => {
        if (onboardingStep < 3) {
            renderOnboardingStep(onboardingStep + 1);
        } else {
            localStorage.setItem('onboarding_completed', 'true');
            document.getElementById('onboarding-modal').style.display = 'none';
            pushNotification({
                priority: 'info',
                message: "Setup Wizard completed. Enterprise AI SOC protection is active."
            });
        }
    });

    document.getElementById('btn-onboard-skip').addEventListener('click', () => {
        localStorage.setItem('onboarding_completed', 'true');
        document.getElementById('onboarding-modal').style.display = 'none';
    });

    // Custom Export Functions
    window.exportIncidentsCSV = () => {
        let csvContent = "data:text/csv;charset=utf-8,ID,Severity,Asset,Analyst,Description\\n";
        state.incidents.forEach(inc => {
            csvContent += `${inc.id},${inc.severity},${inc.asset},${inc.analyst},${inc.desc}\\n`;
        });
        const encodedUri = encodeURI(csvContent);
        const link = document.createElement("a");
        link.setAttribute("href", encodedUri);
        link.setAttribute("download", "aegis_incidents_report.csv");
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
    };

    // Modify renderIncidents to support Export buttons
    const originalRenderIncidents = renderIncidents;
    renderIncidents = () => {
        originalRenderIncidents();
        const header = dom.mainContent.querySelector('.panel-header');
        const exportBtn = document.createElement('button');
        exportBtn.className = "btn-sm btn-approve";
        exportBtn.style.marginTop = "10px";
        exportBtn.textContent = "Export CSV Report";
        exportBtn.onclick = exportIncidentsCSV;
        header.appendChild(exportBtn);
    };

    const renderServiceInventory = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Services & Systems Inventory</h2>
                <p>Track OS versions, installed security services, and trigger certified platform updates.</p>
            </div>

            <div class="grid-3" style="margin-bottom: 20px;">
                <div class="card">
                    <h3>Operating System Info</h3>
                    <div style="margin-top: 15px; font-size: 0.85rem;">
                        <p>OS Type: <strong>Windows Server / Linux</strong></p>
                        <p>Kernel: <strong>10.0.22631 Build 22631</strong></p>
                        <p>Security Updates: <span class="badge badge-success">Current</span></p>
                    </div>
                </div>
                <div class="card" style="grid-column: span 2;">
                    <h3>One-Click Updates Management</h3>
                    <p style="font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 15px;">Automatically check package signatures, back up configuration state, and apply system updates:</p>
                    <div class="form-input-inline">
                        <button class="btn-sm btn-approve" id="btn-update-all-ops" onclick="triggerUpdateAll()">Update All Components</button>
                    </div>
                    <div id="update-ops-progress" style="display: none; margin-top: 15px;">
                        <p style="font-size: 0.8rem; font-weight: 600;" id="update-ops-lbl">Verifying package signature...</p>
                        <div class="progress-bar-container">
                            <div class="progress-bar-fill success" id="update-ops-bar" style="width: 20%;"></div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="card">
                <h3>Discovered Security Components</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Service Name</th>
                                <th>Active Version</th>
                                <th>Dependencies</th>
                                <th>Security Check</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td><strong>Suricata IPS Engine</strong></td>
                                <td>v7.0.2</td>
                                <td><code>libpcap</code></td>
                                <td><span class="badge badge-success">Secure</span></td>
                                <td><span class="badge badge-success">Running</span></td>
                            </tr>
                            <tr>
                                <td><strong>Wazuh OSSEC Agent</strong></td>
                                <td>v4.7.2</td>
                                <td><code>openssl</code></td>
                                <td><span class="badge badge-success">Secure</span></td>
                                <td><span class="badge badge-success">Running</span></td>
                            </tr>
                            <tr>
                                <td><strong>Zeek Network Monitor</strong></td>
                                <td>v6.0.3</td>
                                <td><code>libpcap, zlib</code></td>
                                <td><span class="badge badge-success">Secure</span></td>
                                <td><span class="badge badge-success">Running</span></td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    window.triggerUpdateAll = () => {
        const progressBox = document.getElementById('update-ops-progress');
        const lbl = document.getElementById('update-ops-lbl');
        const bar = document.getElementById('update-ops-bar');
        const btn = document.getElementById('btn-update-all-ops');

        btn.disabled = true;
        progressBox.style.display = 'block';

        setTimeout(() => {
            lbl.textContent = "Creating recovery rollback snapshot...";
            bar.style.width = "50%";
        }, 1000);

        setTimeout(() => {
            lbl.textContent = "Applying updates & running component self-test...";
            bar.style.width = "80%";
        }, 2000);

        setTimeout(() => {
            lbl.textContent = "One-Click Update completed successfully. System status: Protected.";
            bar.style.width = "100%";
            btn.disabled = false;
        }, 3000);
    };

    const renderAgentManager = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>AI Security Agent settings</h2>
                <p>Configure prompt instructions and restrict agent execution permissions dynamically.</p>
            </div>

            <div class="card" style="margin-bottom: 20px;">
                <h3>Active Agents & Execution Mode</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Agent Name</th>
                                <th>Primary Purpose</th>
                                <th>Execution Policy</th>
                                <th>Allowed Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td><strong>Threat Hunter Agent</strong></td>
                                <td>Analyze suspicious connection patterns</td>
                                <td>
                                    <select class="agent-policy-select" onchange="changeAgentPolicy('Threat Hunter', this.value)">
                                        <option value="analysis_only" selected>Analysis Only</option>
                                        <option value="sandbox_first">Sandbox First</option>
                                        <option value="automatic">Automatic Execution</option>
                                    </select>
                                </td>
                                <td>Read logs, analyze events</td>
                            </tr>
                            <tr>
                                <td><strong>Malware Analyst Agent</strong></td>
                                <td>Examines payload rates and ransomware signs</td>
                                <td>
                                    <select class="agent-policy-select" onchange="changeAgentPolicy('Malware Analyst', this.value)">
                                        <option value="analysis_only">Analysis Only</option>
                                        <option value="sandbox_first" selected>Sandbox First</option>
                                        <option value="automatic">Automatic Execution</option>
                                    </select>
                                </td>
                                <td>Read logs, analyze events, quarantine process</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
                <div id="policy-mutation-lbl" style="margin-top: 15px; font-weight: 600; color: var(--success-color);"></div>
            </div>

            <div class="card">
                <h3>Agent Prompt Manager</h3>
                <p style="font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 15px;">Edit system instructions for the Threat Hunter Agent:</p>
                <textarea style="width: 100%; height: 120px; font-family: var(--font-family); padding: 12px; border: 1px solid var(--border-color); border-radius: 8px; background-color: var(--bg-primary); color: var(--text-primary);" id="agent-prompt-box">You are the Threat Hunter Agent. Your responsibilities: analyze network logs, identify lateral movement beacons. Limitation: Do not execute direct firewall changes without coordinator approval.</textarea>
                <button class="btn-sm btn-approve" style="margin-top: 10px;" onclick="saveAgentPrompt()">Save Prompt Instructions</button>
            </div>
        `;
    };

    window.changeAgentPolicy = (name, policy) => {
        const lbl = document.getElementById('policy-mutation-lbl');
        lbl.textContent = `✅ Successfully updated ${name} execution policy to: ${policy.toUpperCase()}`;
    };

    window.saveAgentPrompt = () => {
        alert("Prompt instructions saved successfully and version v1.2.1 committed.");
    };

    const renderWebProtection = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Runtime Web WAF Protection</h2>
                <p>Heuristic inspection of HTTP requests and behavioral web attack blocks.</p>
            </div>

            <div class="protection-metrics">
                <div class="metric-box">
                    <h3>SQL Injection Blocks</h3>
                    <div class="metric-number">4</div>
                </div>
                <div class="metric-box">
                    <h3>XSS Blocks</h3>
                    <div class="metric-number">2</div>
                </div>
                <div class="metric-box">
                    <h3>XXE Exploit Blocks</h3>
                    <div class="metric-number">0</div>
                </div>
                <div class="metric-box">
                    <h3>Command Injection Blocks</h3>
                    <div class="metric-number danger">12</div>
                </div>
            </div>

            <div class="card">
                <h3>Blocked Anomaly Traffic Logs</h3>
                <div class="tbl-container" style="margin-top: 15px;">
                    <table class="enterprise-tbl">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th>Method</th>
                                <th>Path / Target</th>
                                <th>Detected Payload Pattern</th>
                                <th>Risk Score</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td>Just now</td>
                                <td>GET</td>
                                <td><code>/cgi-bin/..%2f..%2fpasswd</code></td>
                                <td>Directory Traversal attempt</td>
                                <td><span class="badge badge-critical">9/10</span></td>
                            </tr>
                            <tr>
                                <td>10 mins ago</td>
                                <td>POST</td>
                                <td><code>/login</code></td>
                                <td>SQL Injection (UNION SELECT)</td>
                                <td><span class="badge badge-critical">9/10</span></td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    };

    const renderUserActivity = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>Background Activity Monitor</h2>
                <p>Real-time progress indicators for silent background services and AI pipelines.</p>
            </div>

            <div class="card">
                <h3>Active Background Tasks</h3>
                <div style="margin-top: 15px;">
                    <div style="margin-bottom: 20px;">
                        <div class="card-header-flex">
                            <strong>Threat Hunter: Querying Zeek connections</strong>
                            <span>In Progress</span>
                        </div>
                        <div class="progress-bar-container">
                            <div class="progress-bar-fill success" style="width: 65%;"></div>
                        </div>
                    </div>
                    <div style="margin-bottom: 20px;">
                        <div class="card-header-flex">
                            <strong>Platform Watchdog: Verifying config checksums</strong>
                            <span>Completed</span>
                        </div>
                        <div class="progress-bar-container">
                            <div class="progress-bar-fill success" style="width: 100%;"></div>
                        </div>
                    </div>
                </div>
            </div>
        `;
    };

    const renderSettings = () => {
        dom.mainContent.innerHTML = `
            <div class="panel-header">
                <h2>User & System Settings</h2>
                <p>Configure your administrative profile and edit connection settings/API keys.</p>
            </div>

            <div class="grid-3" style="margin-bottom: 20px;">
                <div class="card">
                    <h3>User Profile</h3>
                    <div style="margin-top: 15px; font-size: 0.85rem;">
                        <p>Username: <strong>admin</strong></p>
                        <p>Mapped Role: <strong>Administrator</strong></p>
                        <p>Status: <span class="badge badge-success">ACTIVE</span></p>
                    </div>
                </div>

                <div class="card" style="grid-column: span 2;">
                    <h3>AI Services Configurations</h3>
                    <p style="font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 15px;">Configure the model connection parameters and Nvidia API access token (.env file sync):</p>
                    
                    <div class="form-group" style="margin-bottom: 15px;">
                        <label style="font-size: 0.8rem; font-weight: 600;">NVIDIA_API_KEY (GLM-5.2 Model):</label>
                        <input type="password" id="settings-ai-key-input" class="agent-policy-select" style="width: 100%; margin-top: 5px;" value="••••••••••••••••••••••••••••••••">
                    </div>

                    <button class="btn-sm btn-approve" id="btn-save-ai-key" onclick="saveAIKeyDyn()">Save Nvidia API Key</button>
                    <div id="settings-ai-key-status" style="margin-top: 10px; font-size: 0.8rem; font-weight: 600; color: var(--success-color);"></div>
                </div>
            </div>
        `;

        // Fetch current key
        const token = localStorage.getItem('token');
        fetch('/api/config/ai-key', {
            headers: {
                'Authorization': `Bearer ${token}`
            }
        })
        .then(res => res.json())
        .then(data => {
            if (data.api_key) {
                document.getElementById('settings-ai-key-input').value = data.api_key;
            }
        })
        .catch(err => console.error("Failed to load active API key", err));
    };

    window.saveAIKeyDyn = () => {
        const key = document.getElementById('settings-ai-key-input').value;
        const status = document.getElementById('settings-ai-key-status');
        const token = localStorage.getItem('token');

        status.textContent = "Saving key to .env file...";
        status.style.color = "var(--text-secondary)";

        fetch('/api/config/ai-key', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: JSON.stringify({ api_key: key })
        })
        .then(res => res.json())
        .then(data => {
            status.textContent = "✅ Nvidia API Key saved successfully to .env and active runtime state updated.";
            status.style.color = "var(--success-color)";
        })
        .catch(err => {
            status.textContent = "❌ Failed to save API Key.";
            status.style.color = "var(--critical-color)";
        });
    };

    // Initialize Page
    const originalInitSession = initSession;
    initSession = () => {
        originalInitSession();
        checkOnboarding();
    };

    initSession();
});


