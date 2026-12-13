/**
 * FitFlow — Main Dashboard Application Controller
 * Phase 2: User Authentication & Personal Fitness Analytics
 * Manages UI interactions, Chart.js rendering, date synchronization,
 * input validation, toast notifications, auth modals, and API communication via FitFlowAPI.
 */

// Application State
const AppState = {
    selectedDate: new Date().toISOString().split("T")[0],
    currentRecord: null,
    historyRecords: [],
    goals: {
        steps: 10000,
        calories: 2500,
        protein: 120,
        water: 3000
    },
    analyticsPeriod: 'weekly',
    userGoals: null,
    achievements: [],
    pipeline: {
        selectedFile: null,
        previewData: null,
        currentRunIdForErrors: null,
        runs: []
    },
    monitoring: {
        scheduler: null,
        quality: null,
        anomalies: [],
        telemetry: [],
        isExecuting: false
    },
    isLoading: false,
    isAuthenticated: false,
    currentUser: null,
    charts: {
        fitness: null,
        nutrition: null
    }
};

// ==========================================================================
// INITIALIZATION
// ==========================================================================

document.addEventListener("DOMContentLoaded", () => {
    initializeDateControls();
    initializeSidebar();
    initializeEventListeners();

    if (typeof FitFlowAPI.setSlowWakeupHandler === "function") {
        FitFlowAPI.setSlowWakeupHandler((payload = {}) => {
            if (payload.active) {
                const seconds = Math.max(1, Math.round((payload.elapsedMs || 4000) / 1000));
                updateApiStatusUI("checking", `Waking server (${seconds}s)...`);
                showServerStatusBanner(
                    "waking",
                    "Waking up FitFlow server. The first visit may take around a minute.",
                    false
                );
            } else if (payload.ok) {
                hideServerStatusBanner();
            }
        });
    }

    // Initial health check & data load
    checkBackendHealthAndLoad();
});

/**
 * Configure default date in top navigation & form
 */
function initializeDateControls() {
    const todayStr = new Date().toISOString().split("T")[0];
    const dateInput = document.getElementById("currentDateInput");
    const formDateInput = document.getElementById("formRecordDate");

    if (dateInput) {
        dateInput.value = todayStr;
        AppState.selectedDate = todayStr;
        dateInput.addEventListener("change", (e) => {
            if (e.target.value) {
                setSelectedDate(e.target.value);
            }
        });
    }

    if (formDateInput) {
        formDateInput.value = todayStr;
    }

    const btnSetToday = document.getElementById("btnSetToday");
    if (btnSetToday) {
        btnSetToday.addEventListener("click", () => {
            setSelectedDate(todayStr);
        });
    }
}

/**
 * Configure mobile sidebar toggling
 */
function initializeSidebar() {
    const mobileBtn = document.getElementById("mobileMenuBtn");
    const sidebar = document.getElementById("appSidebar");

    if (mobileBtn && sidebar) {
        mobileBtn.addEventListener("click", () => {
            sidebar.classList.toggle("mobile-open");
        });

        // Close sidebar when clicking outside on mobile
        document.addEventListener("click", (e) => {
            if (window.innerWidth <= 768 && 
                sidebar.classList.contains("mobile-open") &&
                !sidebar.contains(e.target) &&
                !mobileBtn.contains(e.target)) {
                sidebar.classList.remove("mobile-open");
            }
        });
    }
}

/**
 * Global event listener bindings
 */
function initializeEventListeners() {
    // Escape key closes open modals
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            closeArchitectureModal();
            closePhaseModal();
            closeSettingsModal();
            closeAuthModal();
            closePipelineErrorModal();
        }
    });

    // Modal backdrop click-to-close
    const archBackdrop = document.getElementById("architectureModalBackdrop");
    if (archBackdrop) {
        archBackdrop.addEventListener("click", (e) => {
            if (e.target === archBackdrop) closeArchitectureModal();
        });
    }

    const phaseBackdrop = document.getElementById("phaseModalBackdrop");
    if (phaseBackdrop) {
        phaseBackdrop.addEventListener("click", (e) => {
            if (e.target === phaseBackdrop) closePhaseModal();
        });
    }

    const settingsBackdrop = document.getElementById("settingsModalBackdrop");
    if (settingsBackdrop) {
        settingsBackdrop.addEventListener("click", (e) => {
            if (e.target === settingsBackdrop) closeSettingsModal();
        });
    }

    const authBackdrop = document.getElementById("authModalBackdrop");
    if (authBackdrop) {
        authBackdrop.addEventListener("click", (e) => {
            if (e.target === authBackdrop) closeAuthModal();
        });
    }

    const errorBackdrop = document.getElementById("pipelineErrorModalBackdrop");
    if (errorBackdrop) {
        errorBackdrop.addEventListener("click", (e) => {
            if (e.target === errorBackdrop) closePipelineErrorModal();
        });
    }

    // Drag-and-drop file ingestion bindings
    const dropzone = document.getElementById("pipelineDropzone");
    if (dropzone) {
        ["dragenter", "dragover"].forEach(eventName => {
            dropzone.addEventListener(eventName, (e) => {
                e.preventDefault();
                e.stopPropagation();
                dropzone.classList.add("dragover");
            }, false);
        });

        ["dragleave", "drop"].forEach(eventName => {
            dropzone.addEventListener(eventName, (e) => {
                e.preventDefault();
                e.stopPropagation();
                dropzone.classList.remove("dragover");
            }, false);
        });

        dropzone.addEventListener("drop", (e) => {
            const dt = e.dataTransfer;
            if (dt && dt.files && dt.files.length) {
                handleFileSelect({ target: { files: dt.files } });
            }
        });
    }
}

// ==========================================================================
// DATA LOADING & HEALTH CHECKS
// ==========================================================================

function showServerStatusBanner(mode, message, showRetry = false) {
    const banner = document.getElementById("serverStatusBanner");
    const dot = document.getElementById("serverBannerDot");
    const msgEl = document.getElementById("serverBannerMessage");
    const retryBtn = document.getElementById("btnRetryServer");
    if (!banner || !msgEl) return;

    banner.className = `auth-callout-banner server-status-banner ${mode}`;
    banner.style.display = "flex";
    if (dot) {
        dot.className = mode === "waking" ? "status-dot checking" : "status-dot offline";
    }
    msgEl.textContent = message;
    if (retryBtn) {
        retryBtn.style.display = showRetry ? "inline-flex" : "none";
        retryBtn.disabled = false;
    }
}

function hideServerStatusBanner() {
    const banner = document.getElementById("serverStatusBanner");
    if (banner) {
        banner.style.display = "none";
    }
}

async function retryBackendConnection() {
    const retryBtn = document.getElementById("btnRetryServer");
    const sidebarRetryBtn = document.getElementById("sidebarRetryBtn");
    if (retryBtn) retryBtn.disabled = true;
    if (sidebarRetryBtn) sidebarRetryBtn.disabled = true;

    try {
        await checkBackendHealthAndLoad();
    } finally {
        if (retryBtn) retryBtn.disabled = false;
        if (sidebarRetryBtn) sidebarRetryBtn.disabled = false;
    }
}

/**
 * Perform backend health check and initiate data fetch
 */
async function checkBackendHealthAndLoad() {
    hideServerStatusBanner();
    updateApiStatusUI("checking", "Connecting to API...");

    const hostLabel = window.location.host || "Same Origin";
    const endpointLabel = document.getElementById("apiEndpointLabel");
    if (endpointLabel) {
        endpointLabel.textContent = hostLabel;
    }

    try {
        const health = await FitFlowAPI.checkHealth();
        if (health.ok) {
            hideServerStatusBanner();
            updateApiStatusUI("online", `Connected: ${hostLabel}`);
            if (health.wasSlow) {
                showToast("FitFlow server is awake and connected.", "success");
            }
            // Check session authentication and load data
            await refreshDashboardData({ skipHealthFallback: true });
        } else {
            const offlineMsg = health.isTimeout
                ? "Server wake-up timed out. Cold starts can take around a minute — please retry."
                : (health.error || "Could not reach the FitFlow server. Please try again.");
            updateApiStatusUI("offline", health.isTimeout ? "Wake-up Timed Out" : "Backend Offline");
            showServerStatusBanner("error", offlineMsg, true);
            const dateBadge = document.getElementById("dateStatusLabel");
            if (dateBadge && !AppState.isAuthenticated) {
                dateBadge.textContent = "Server Unavailable";
                dateBadge.className = "badge badge-neutral";
            }
            showToast(offlineMsg, "error", 6000);
        }
    } catch (err) {
        updateApiStatusUI("offline", "Connection Failed");
        console.error("Backend health error:", err);
        const offlineMsg = formatApiErrorMessage(err, "Backend connection error. Please verify the server is running.");
        showServerStatusBanner("error", offlineMsg, true);
        showToast(offlineMsg, "error", 6000);
    }
}

/**
 * Update the UI status indicators in sidebar and topbar
 */
function updateApiStatusUI(status, label) {
    const dot = document.getElementById("sidebarStatusDot");
    const text = document.getElementById("sidebarStatusText");
    const pipelineBadge = document.getElementById("pipelineStatusBadge");
    const sidebarRetryBtn = document.getElementById("sidebarRetryBtn");

    if (dot && text) {
        dot.className = `status-dot ${status}`;
        text.textContent = label;
    }

    if (sidebarRetryBtn) {
        sidebarRetryBtn.style.display = status === "offline" ? "inline-flex" : "none";
    }

    if (pipelineBadge) {
        if (status === "online") {
            pipelineBadge.className = "table-badge badge-success";
            pipelineBadge.textContent = "Database Active";
        } else if (status === "checking") {
            pipelineBadge.className = "table-badge badge-warning";
            pipelineBadge.textContent = "Waking / Checking...";
        } else {
            pipelineBadge.className = "table-badge badge-neutral";
            pipelineBadge.textContent = "Disconnected";
        }
    }
}

/**
 * Check authentication status with backend
 */
async function checkAuthStatus() {
    try {
        const user = await FitFlowAPI.getCurrentUser();
        AppState.isAuthenticated = true;
        AppState.currentUser = user;
        updateAuthUI(true, user);
        return true;
    } catch (err) {
        AppState.isAuthenticated = false;
        AppState.currentUser = null;
        if (err.isTimeout || err.isNetworkError || err.isTransientServerError) {
            throw err;
        }
        updateAuthUI(false);
        return false;
    }
}

/**
 * Update Topbar and Callout UI based on Authentication state
 */
function updateAuthUI(isAuthenticated, user = null) {
    const avatar = document.getElementById("topbarAvatar");
    const userName = document.getElementById("topbarUserName");
    const userRole = document.getElementById("topbarUserRole");
    const btnAuth = document.getElementById("btnTopAuth");
    const btnLogout = document.getElementById("btnTopLogout");
    const unauthBanner = document.getElementById("unauthBanner");
    const pipelineSession = document.getElementById("pipelineSessionStatus");

    if (isAuthenticated && user) {
        // Compute 2-letter initials
        const parts = user.full_name.trim().split(/\s+/);
        const initials = parts.length > 1
            ? (parts[0][0] + parts[parts.length - 1][0]).toUpperCase()
            : user.full_name.slice(0, 2).toUpperCase();

        if (avatar) avatar.textContent = initials;
        if (userName) userName.textContent = user.full_name;
        if (userRole) userRole.textContent = user.email;
        if (btnAuth) btnAuth.style.display = "none";
        if (btnLogout) btnLogout.style.display = "inline-flex";
        if (unauthBanner) unauthBanner.style.display = "none";
        if (pipelineSession) {
            pipelineSession.textContent = `User #${user.id}`;
            pipelineSession.style.color = "var(--color-primary)";
        }
    } else {
        if (avatar) avatar.textContent = "GU";
        if (userName) userName.textContent = "Guest User";
        if (userRole) userRole.textContent = "Not Signed In";
        if (btnAuth) btnAuth.style.display = "inline-flex";
        if (btnLogout) btnLogout.style.display = "none";
        if (unauthBanner) unauthBanner.style.display = "flex";
        if (pipelineSession) {
            pipelineSession.textContent = "Unauthenticated";
            pipelineSession.style.color = "var(--color-text-secondary)";
        }
    }
}

/**
 * Render clean placeholder state when unauthenticated
 */
function renderUnauthenticatedState() {
    renderMetricCards({ steps: 0, calories: 0, protein: 0, water: 0 });
    prefillForm({ steps: 0, calories: 0, protein: 0, water: 0 });
    renderCharts([]);
    renderHistoryTable([]);
    renderAnalyticsSummaryUI(null);
    renderGoalsProgressUI(null);
    renderAchievementCards([]);
    renderPipelineRunsTable([]);
    clearSelectedFile();

    const totalBadge = document.getElementById("totalRecordsCount");
    const tableBadge = document.getElementById("historyTableCountBadge");
    const trendBadge = document.getElementById("trendCountBadge");

    if (totalBadge) totalBadge.textContent = "0";
    if (tableBadge) tableBadge.textContent = "0 Records";
    if (trendBadge) trendBadge.textContent = "0 entries";

    const heading = document.getElementById("bannerHeading");
    const subtext = document.getElementById("bannerSubtext");
    const badge = document.getElementById("dateStatusBadge");
    const badgeLabel = document.getElementById("dateStatusLabel");

    if (heading) heading.textContent = "Personal Fitness Overview";
    if (subtext) subtext.textContent = "Sign in or create an account to view and record your personalized health metrics.";
    if (badge && badgeLabel) {
        badge.className = "table-badge badge-neutral";
        badgeLabel.textContent = "Sign In Required";
    }
}

/**
 * Synchronize date selection across the entire dashboard
 */
async function setSelectedDate(dateStr) {
    AppState.selectedDate = dateStr;

    // Update topbar input if not already matching
    const dateInput = document.getElementById("currentDateInput");
    if (dateInput && dateInput.value !== dateStr) {
        dateInput.value = dateStr;
    }

    // Update form date input
    const formDateInput = document.getElementById("formRecordDate");
    if (formDateInput) {
        formDateInput.value = dateStr;
    }

    // Load data for this date
    await loadDailyRecord(dateStr);
    highlightTableRow(dateStr);
}

/**
 * Load fitness metrics for a specific date
 */
async function loadDailyRecord(dateStr) {
    if (!AppState.isAuthenticated) {
        renderUnauthenticatedState();
        return;
    }

    try {
        const data = await FitFlowAPI.getFitnessByDate(dateStr);
        AppState.currentRecord = data;

        // Render metrics cards
        renderMetricCards(data);

        // Pre-fill inputs with existing day's data
        prefillForm(data);

        // Update banner text
        updateBannerSummary(dateStr, data);

        // Update target progress for this date
        await loadGoalsProgress(dateStr);
    } catch (err) {
        if (err.status === 401) {
            AppState.isAuthenticated = false;
            AppState.currentUser = null;
            updateAuthUI(false);
            renderUnauthenticatedState();
            return;
        }
        console.error(`Error loading fitness data for ${dateStr}:`, err);
        showToast(`Failed to load data for ${dateStr}`, "error");
    }
}

/**
 * Refresh all dashboard components: single day record + history + charts
 */
async function refreshDashboardData(options = {}) {
    if (!options.skipHealthFallback && !FitFlowAPI.getConnectionStatus()) {
        await checkBackendHealthAndLoad();
        return;
    }

    const refreshBtn = document.getElementById("btnRefreshAll");
    if (refreshBtn) refreshBtn.disabled = true;

    try {
        await checkAuthStatus();
        hideServerStatusBanner();

        if (AppState.isAuthenticated) {
            await Promise.all([
                loadGoals(),
                loadDailyRecord(AppState.selectedDate),
                loadHistoryAndRenderCharts(),
                loadAnalyticsSummary(AppState.analyticsPeriod),
                loadAchievements(),
                loadPipelineRuns(),
                loadMonitoringDashboard()
            ]);
        } else {
            renderUnauthenticatedState();
        }

        const lastSync = document.getElementById("lastSyncTime");
        if (lastSync) {
            lastSync.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        }
    } catch (err) {
        console.error("Refresh failed:", err);
        const msg = formatApiErrorMessage(err, "Unable to reach the FitFlow server. Please retry.");
        updateApiStatusUI("offline", err.isTimeout ? "Wake-up Timed Out" : "Connection Lost");
        showServerStatusBanner("error", msg, true);
        const dateBadge = document.getElementById("dateStatusLabel");
        if (dateBadge) {
            dateBadge.textContent = "Server Unavailable";
            dateBadge.className = "badge badge-neutral";
        }
        showToast(msg, "error", 6000);
    } finally {
        if (refreshBtn) refreshBtn.disabled = false;
    }
}

/**
 * Fetch history records, populate data table, and draw Chart.js visualizations
 */
async function loadHistoryAndRenderCharts() {
    if (!AppState.isAuthenticated) {
        renderHistoryTable([]);
        renderCharts([]);
        return;
    }

    try {
        const history = await FitFlowAPI.getFitnessHistory();
        AppState.historyRecords = Array.isArray(history) ? history : [];

        // Update records counters
        const totalCount = AppState.historyRecords.length;
        const totalBadge = document.getElementById("totalRecordsCount");
        const tableBadge = document.getElementById("historyTableCountBadge");
        const trendBadge = document.getElementById("trendCountBadge");

        if (totalBadge) totalBadge.textContent = totalCount;
        if (tableBadge) tableBadge.textContent = `${totalCount} Record${totalCount === 1 ? "" : "s"}`;
        if (trendBadge) trendBadge.textContent = `${totalCount} Entr${totalCount === 1 ? "y" : "ies"}`;

        // Render Table
        renderHistoryTable(AppState.historyRecords);

        // Render Charts
        renderCharts(AppState.historyRecords);

    } catch (err) {
        if (err.status === 401) {
            AppState.isAuthenticated = false;
            AppState.currentUser = null;
            updateAuthUI(false);
            renderUnauthenticatedState();
            return;
        }
        console.error("Error loading fitness history:", err);
        showToast("Could not load fitness history records.", "error");
    }
}

// ==========================================================================
// UI RENDERING: METRICS & BANNER
// ==========================================================================

/**
 * Render metric values and goal progress bars
 */
function renderMetricCards(record) {
    const steps = Number(record.steps) || 0;
    const calories = Number(record.calories) || 0;
    const protein = Number(record.protein) || 0;
    const water = Number(record.water) || 0;

    // Steps
    const valSteps = document.getElementById("valSteps");
    const pctSteps = document.getElementById("pctSteps");
    const barSteps = document.getElementById("barSteps");
    const stepPct = Math.min(100, Math.round((steps / AppState.goals.steps) * 100));
    if (valSteps) valSteps.textContent = steps.toLocaleString();
    if (pctSteps) pctSteps.textContent = `${stepPct}%`;
    if (barSteps) barSteps.style.width = `${stepPct}%`;

    // Calories
    const valCalories = document.getElementById("valCalories");
    const pctCalories = document.getElementById("pctCalories");
    const barCalories = document.getElementById("barCalories");
    const calPct = Math.min(100, Math.round((calories / AppState.goals.calories) * 100));
    if (valCalories) valCalories.textContent = calories.toLocaleString();
    if (pctCalories) pctCalories.textContent = `${calPct}%`;
    if (barCalories) barCalories.style.width = `${calPct}%`;

    // Protein
    const valProtein = document.getElementById("valProtein");
    const pctProtein = document.getElementById("pctProtein");
    const barProtein = document.getElementById("barProtein");
    const protPct = Math.min(100, Math.round((protein / AppState.goals.protein) * 100));
    if (valProtein) valProtein.textContent = protein.toLocaleString();
    if (pctProtein) pctProtein.textContent = `${protPct}%`;
    if (barProtein) barProtein.style.width = `${protPct}%`;

    // Water
    const valWater = document.getElementById("valWater");
    const pctWater = document.getElementById("pctWater");
    const barWater = document.getElementById("barWater");
    const waterPct = Math.min(100, Math.round((water / AppState.goals.water) * 100));
    if (valWater) valWater.textContent = water.toLocaleString();
    if (pctWater) pctWater.textContent = `${waterPct}%`;
    if (barWater) barWater.style.width = `${waterPct}%`;
}

/**
 * Update the top overview banner text and status badge
 */
function updateBannerSummary(dateStr, record) {
    if (!AppState.isAuthenticated) {
        renderUnauthenticatedState();
        return;
    }

    const heading = document.getElementById("bannerHeading");
    const subtext = document.getElementById("bannerSubtext");
    const badge = document.getElementById("dateStatusBadge");
    const badgeLabel = document.getElementById("dateStatusLabel");

    const formattedDate = formatDateDisplay(dateStr);
    const hasData = record && (record.steps > 0 || record.calories > 0 || record.protein > 0 || record.water > 0);
    const userName = AppState.currentUser ? AppState.currentUser.full_name : "User";

    if (heading) {
        heading.textContent = `Activity Overview — ${formattedDate}`;
    }

    if (subtext) {
        if (hasData) {
            subtext.textContent = `Metrics for ${userName}: ${record.steps.toLocaleString()} steps, ${record.calories.toLocaleString()} kcal recorded.`;
        } else {
            subtext.textContent = `No activity recorded yet for ${userName} on this date. Defaulting to zero metrics.`;
        }
    }

    if (badge && badgeLabel) {
        if (hasData) {
            badge.className = "table-badge badge-success";
            badgeLabel.textContent = "Data Recorded";
        } else {
            badge.className = "table-badge badge-neutral";
            badgeLabel.textContent = "Unrecorded Date";
        }
    }
}

// ==========================================================================
// UI RENDERING: CHART.JS VISUALIZATIONS
// ==========================================================================

/**
 * Render Chart.js charts adhering to the strict SaaS design system
 * Palette: #236B50 (Primary Green), #D99A2B (Warning Gold), #2F7DB3 (Blue-Green)
 */
function renderCharts(history) {
    // If no history exists, provide an empty timeline
    const labels = history.map(item => formatDateShort(item.record_date));
    const stepsData = history.map(item => item.steps);
    const caloriesData = history.map(item => item.calories);
    const proteinData = history.map(item => item.protein);
    const waterData = history.map(item => item.water);

    // Destroy existing chart instances before re-rendering
    if (AppState.charts.fitness) {
        AppState.charts.fitness.destroy();
        AppState.charts.fitness = null;
    }
    if (AppState.charts.nutrition) {
        AppState.charts.nutrition.destroy();
        AppState.charts.nutrition = null;
    }

    const fitnessCanvas = document.getElementById("fitnessChart");
    const nutritionCanvas = document.getElementById("nutritionChart");

    if (fitnessCanvas) {
        const ctx = fitnessCanvas.getContext("2d");
        AppState.charts.fitness = new Chart(ctx, {
            type: "line",
            data: {
                labels: labels.length ? labels : ["No data"],
                datasets: [
                    {
                        label: "Steps",
                        data: stepsData.length ? stepsData : [0],
                        borderColor: "#236B50",
                        backgroundColor: "rgba(35, 107, 80, 0.08)",
                        borderWidth: 2,
                        tension: 0.25,
                        pointBackgroundColor: "#236B50",
                        pointRadius: 4,
                        pointHoverRadius: 6,
                        yAxisID: "ySteps"
                    },
                    {
                        label: "Calories (kcal)",
                        data: caloriesData.length ? caloriesData : [0],
                        borderColor: "#D99A2B",
                        backgroundColor: "rgba(217, 154, 43, 0.08)",
                        borderWidth: 2,
                        tension: 0.25,
                        pointBackgroundColor: "#D99A2B",
                        pointRadius: 4,
                        pointHoverRadius: 6,
                        yAxisID: "yCalories"
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: {
                    mode: "index",
                    intersect: false
                },
                plugins: {
                    legend: {
                        position: "top",
                        labels: {
                            font: { family: "'Plus Jakarta Sans', sans-serif", size: 12 },
                            color: "#202923",
                            usePointStyle: true,
                            boxWidth: 8
                        }
                    },
                    tooltip: {
                        backgroundColor: "#202923",
                        titleFont: { family: "'Plus Jakarta Sans', sans-serif", size: 12, weight: "bold" },
                        bodyFont: { family: "'Plus Jakarta Sans', sans-serif", size: 12 },
                        padding: 10,
                        cornerRadius: 6
                    }
                },
                scales: {
                    x: {
                        grid: { color: "#ECEFEA" },
                        ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" }
                    },
                    ySteps: {
                        type: "linear",
                        position: "left",
                        title: { display: true, text: "Steps", color: "#236B50", font: { size: 11, weight: "bold" } },
                        grid: { color: "#ECEFEA" },
                        ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" },
                        beginAtZero: true
                    },
                    yCalories: {
                        type: "linear",
                        position: "right",
                        title: { display: true, text: "Calories (kcal)", color: "#D99A2B", font: { size: 11, weight: "bold" } },
                        grid: { drawOnChartArea: false },
                        ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" },
                        beginAtZero: true
                    }
                }
            }
        });
    }

    if (nutritionCanvas) {
        const ctx = nutritionCanvas.getContext("2d");
        AppState.charts.nutrition = new Chart(ctx, {
            type: "bar",
            data: {
                labels: labels.length ? labels : ["No data"],
                datasets: [
                    {
                        label: "Protein (g)",
                        data: proteinData.length ? proteinData : [0],
                        backgroundColor: "#236B50",
                        borderRadius: 4,
                        barPercentage: 0.6,
                        yAxisID: "yProtein"
                    },
                    {
                        label: "Water (ml)",
                        data: waterData.length ? waterData : [0],
                        backgroundColor: "#2F7DB3",
                        borderRadius: 4,
                        barPercentage: 0.6,
                        yAxisID: "yWater"
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: {
                    mode: "index",
                    intersect: false
                },
                plugins: {
                    legend: {
                        position: "top",
                        labels: {
                            font: { family: "'Plus Jakarta Sans', sans-serif", size: 12 },
                            color: "#202923",
                            usePointStyle: true,
                            boxWidth: 8
                        }
                    },
                    tooltip: {
                        backgroundColor: "#202923",
                        titleFont: { family: "'Plus Jakarta Sans', sans-serif", size: 12, weight: "bold" },
                        bodyFont: { family: "'Plus Jakarta Sans', sans-serif", size: 12 },
                        padding: 10,
                        cornerRadius: 6
                    }
                },
                scales: {
                    x: {
                        grid: { color: "#ECEFEA" },
                        ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" }
                    },
                    yProtein: {
                        type: "linear",
                        position: "left",
                        title: { display: true, text: "Protein (g)", color: "#236B50", font: { size: 11, weight: "bold" } },
                        grid: { color: "#ECEFEA" },
                        ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" },
                        beginAtZero: true
                    },
                    yWater: {
                        type: "linear",
                        position: "right",
                        title: { display: true, text: "Water (ml)", color: "#2F7DB3", font: { size: 11, weight: "bold" } },
                        grid: { drawOnChartArea: false },
                        ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" },
                        beginAtZero: true
                    }
                }
            }
        });
    }
}

// ==========================================================================
// UI RENDERING: HISTORY TABLE
// ==========================================================================

/**
 * Populate history records table with reverse chronological rows
 */
function renderHistoryTable(records) {
    const tbody = document.getElementById("recordsTableBody");
    const emptyState = document.getElementById("tableEmptyState");
    const tableEl = document.getElementById("recordsTable");

    if (!tbody) return;
    tbody.innerHTML = "";

    if (!records || records.length === 0) {
        if (emptyState) {
            emptyState.style.display = "flex";
            const emptyTitle = emptyState.querySelector("h4");
            const emptyDesc = emptyState.querySelector("p");
            if (emptyTitle && emptyDesc) {
                if (!AppState.isAuthenticated) {
                    emptyTitle.textContent = "Sign In to Access Your Activity";
                    emptyDesc.textContent = "Your fitness records are private. Please sign in or create an account to view and log daily metrics.";
                } else {
                    emptyTitle.textContent = "No Activity Records Found";
                    emptyDesc.textContent = "No fitness data exists for your account yet. Use the form above to log your daily fitness metrics.";
                }
            }
        }
        if (tableEl) tableEl.style.display = "none";
        return;
    }

    if (emptyState) emptyState.style.display = "none";
    if (tableEl) tableEl.style.display = "table";

    // Show newest first
    const sorted = [...records].sort((a, b) => b.record_date.localeCompare(a.record_date));

    sorted.forEach((item) => {
        const tr = document.createElement("tr");
        tr.id = `row-${item.record_date}`;
        if (item.record_date === AppState.selectedDate) {
            tr.classList.add("selected-row");
        }

        // Compliance check
        const stepTargetMet = item.steps >= AppState.goals.steps;
        const calTargetMet = item.calories >= AppState.goals.calories;
        const statusBadge = stepTargetMet && calTargetMet
            ? `<span class="table-badge badge-success">Target Met</span>`
            : `<span class="table-badge badge-warning">In Progress</span>`;

        tr.innerHTML = `
            <td style="font-weight: 600;">${formatDateDisplay(item.record_date)}</td>
            <td>${Number(item.steps).toLocaleString()}</td>
            <td>${Number(item.calories).toLocaleString()} kcal</td>
            <td>${Number(item.protein).toLocaleString()} g</td>
            <td>${Number(item.water).toLocaleString()} ml</td>
            <td>${statusBadge}</td>
            <td style="text-align: right;">
                <button type="button" class="btn btn-secondary btn-sm" onclick="handleSelectDateRow('${item.record_date}')">
                    Inspect Day
                </button>
            </td>
        `;

        tbody.appendChild(tr);
    });
}

/**
 * Handle clicking 'Inspect Day' on a table row
 */
function handleSelectDateRow(dateStr) {
    setSelectedDate(dateStr);
    window.scrollTo({ top: 0, behavior: "smooth" });
    showToast(`Loaded metrics for ${formatDateDisplay(dateStr)}`, "success");
}

/**
 * Highlight currently selected date row in the table
 */
function highlightTableRow(dateStr) {
    const rows = document.querySelectorAll("#recordsTableBody tr");
    rows.forEach(r => r.classList.remove("selected-row"));

    const targetRow = document.getElementById(`row-${dateStr}`);
    if (targetRow) {
        targetRow.classList.add("selected-row");
    }
}

// ==========================================================================
// FORM HANDLING & VALIDATION
// ==========================================================================

/**
 * Pre-fill inputs with data from the current record
 */
function prefillForm(record) {
    const stepsInput = document.getElementById("steps");
    const caloriesInput = document.getElementById("calories");
    const proteinInput = document.getElementById("protein");
    const waterInput = document.getElementById("water");

    if (stepsInput) stepsInput.value = record ? record.steps : 0;
    if (caloriesInput) caloriesInput.value = record ? record.calories : 0;
    if (proteinInput) proteinInput.value = record ? record.protein : 0;
    if (waterInput) waterInput.value = record ? record.water : 0;
}

/**
 * Quick fill goals button helper
 */
function populateSampleGoals() {
    document.getElementById("steps").value = AppState.goals.steps;
    document.getElementById("calories").value = AppState.goals.calories;
    document.getElementById("protein").value = AppState.goals.protein;
    document.getElementById("water").value = AppState.goals.water;
    showToast("Filled form with standard target goals.", "warning");
}

/**
 * Reset form back to currently loaded record
 */
function resetFormToCurrentRecord() {
    if (AppState.currentRecord) {
        prefillForm(AppState.currentRecord);
        showToast("Form reset to saved record values.", "warning");
    }
}

/**
 * Smoothly scroll and focus the logging form
 */
function focusLogForm() {
    if (!AppState.isAuthenticated) {
        showToast("Please sign in or create an account to log fitness metrics.", "warning");
        openAuthModal("login");
        return;
    }

    const formCard = document.getElementById("loggingCard");
    const stepsInput = document.getElementById("steps");
    if (formCard) {
        formCard.scrollIntoView({ behavior: "smooth", block: "center" });
        if (stepsInput) {
            setTimeout(() => stepsInput.focus(), 300);
        }
    }
}

/**
 * Submit handler for the fitness logging form
 */
async function handleFormSubmit(event) {
    event.preventDefault();

    if (!AppState.isAuthenticated) {
        showToast("Please sign in or register before logging fitness activity.", "warning");
        openAuthModal("login");
        return;
    }

    const recordDate = document.getElementById("formRecordDate").value;
    const steps = Number(document.getElementById("steps").value);
    const calories = Number(document.getElementById("calories").value);
    const protein = Number(document.getElementById("protein").value);
    const water = Number(document.getElementById("water").value);

    // Validation
    if (!recordDate) {
        showToast("Please choose a valid record date.", "error");
        return;
    }

    if (!Number.isFinite(steps) || steps < 0 || steps > 200000) {
        showToast("Steps must be between 0 and 200,000.", "error");
        return;
    }

    if (!Number.isFinite(calories) || calories < 0 || calories > 20000) {
        showToast("Calories must be between 0 and 20,000.", "error");
        return;
    }

    if (!Number.isFinite(protein) || protein < 0 || protein > 1000) {
        showToast("Protein must be between 0 and 1,000 grams.", "error");
        return;
    }

    if (!Number.isFinite(water) || water < 0 || water > 20000) {
        showToast("Water must be between 0 and 20,000 ml.", "error");
        return;
    }

    const submitBtn = document.getElementById("btnSubmitRecord");
    const submitText = document.getElementById("btnSubmitText");

    if (submitBtn) submitBtn.disabled = true;
    if (submitText) submitText.textContent = "Saving to SQLite...";

    try {
        const payload = {
            record_date: recordDate,
            steps: Math.round(steps),
            calories: Math.round(calories),
            protein: parseFloat(protein.toFixed(1)),
            water: Math.round(water)
        };

        const result = await FitFlowAPI.saveFitness(payload);
        showToast(result.message || `Activity saved successfully for ${recordDate}!`, "success");

        // Synchronize selected date to saved date if different
        await setSelectedDate(recordDate);

        // Refresh history, charts, analytics summary & achievements
        await Promise.all([
            loadHistoryAndRenderCharts(),
            loadAnalyticsSummary(AppState.analyticsPeriod),
            loadAchievements(),
            loadGoalsProgress(recordDate)
        ]);

    } catch (err) {
        console.error("Save error:", err);
        if (err.status === 401) {
            showToast("Session expired. Please sign in again.", "error");
            openAuthModal("login");
        } else {
            const msg = formatApiErrorMessage(err, "Failed to save fitness record.", true);
            if (err.isTimeout || err.isNetworkError || err.isTransientServerError) {
                showServerStatusBanner("error", msg, true);
            }
            showToast(msg, "error", 6000);
        }
    } finally {
        if (submitBtn) submitBtn.disabled = false;
        if (submitText) submitText.textContent = "Save Daily Record";
    }
}

// ==========================================================================
// AUTHENTICATION MODAL & FORM HANDLERS (Phase 2)
// ==========================================================================

function openAuthModal(defaultTab = "login") {
    const backdrop = document.getElementById("authModalBackdrop");
    switchAuthTab(defaultTab);
    clearAuthAlert();
    if (backdrop) backdrop.classList.add("open");

    // Focus input
    setTimeout(() => {
        if (defaultTab === "login") {
            const el = document.getElementById("loginEmail");
            if (el) el.focus();
        } else {
            const el = document.getElementById("regFullName");
            if (el) el.focus();
        }
    }, 150);
}

function closeAuthModal() {
    const backdrop = document.getElementById("authModalBackdrop");
    if (backdrop) backdrop.classList.remove("open");
    clearAuthAlert();
}

function switchAuthTab(tab) {
    const tabLogin = document.getElementById("tabBtnLogin");
    const tabRegister = document.getElementById("tabBtnRegister");
    const formLogin = document.getElementById("loginForm");
    const formRegister = document.getElementById("registerForm");
    const title = document.getElementById("authModalTitle");

    clearAuthAlert();

    if (tab === "login") {
        if (tabLogin) tabLogin.classList.add("active");
        if (tabRegister) tabRegister.classList.remove("active");
        if (formLogin) formLogin.style.display = "block";
        if (formRegister) formRegister.style.display = "none";
        if (title) title.textContent = "Sign In to FitFlow";
    } else {
        if (tabLogin) tabLogin.classList.remove("active");
        if (tabRegister) tabRegister.classList.add("active");
        if (formLogin) formLogin.style.display = "none";
        if (formRegister) formRegister.style.display = "block";
        if (title) title.textContent = "Create FitFlow Account";
    }
}

function showAuthAlert(message, type = "error") {
    const box = document.getElementById("authAlertBox");
    const msg = document.getElementById("authAlertMsg");
    if (box && msg) {
        box.className = `auth-alert ${type}`;
        msg.textContent = message;
        box.style.display = "flex";
    }
}

function clearAuthAlert() {
    const box = document.getElementById("authAlertBox");
    if (box) {
        box.className = "auth-alert";
        box.style.display = "none";
    }
}

async function handleLoginSubmit(event) {
    event.preventDefault();
    clearAuthAlert();

    const email = document.getElementById("loginEmail").value.trim();
    const password = document.getElementById("loginPassword").value;

    if (!email || !password) {
        showAuthAlert("Please provide both email and password.", "error");
        return;
    }

    const btn = document.getElementById("btnLoginSubmit");
    const btnText = document.getElementById("btnLoginSubmitText");
    if (btn) btn.disabled = true;
    if (btnText) btnText.textContent = "Signing In...";

    try {
        const resp = await FitFlowAPI.login({ email, password });
        AppState.isAuthenticated = true;
        AppState.currentUser = resp.user;
        updateAuthUI(true, resp.user);
        closeAuthModal();
        showToast(`Welcome back, ${resp.user.full_name}!`, "success");
        await refreshDashboardData();
    } catch (err) {
        showAuthAlert(formatApiErrorMessage(err, "Invalid email or password.", true), "error");
    } finally {
        if (btn) btn.disabled = false;
        if (btnText) btnText.textContent = "Sign In";
    }
}

async function handleRegisterSubmit(event) {
    event.preventDefault();
    clearAuthAlert();

    const fullName = document.getElementById("regFullName").value.trim();
    const email = document.getElementById("regEmail").value.trim();
    const password = document.getElementById("regPassword").value;
    const confirmPassword = document.getElementById("regConfirmPassword").value;

    if (!fullName || fullName.length < 2) {
        showAuthAlert("Full name must contain at least 2 characters.", "error");
        return;
    }

    if (!email) {
        showAuthAlert("Please provide a valid email address.", "error");
        return;
    }

    if (password.length < 8) {
        showAuthAlert("Password must be at least 8 characters long.", "error");
        return;
    }

    if (password !== confirmPassword) {
        showAuthAlert("Passwords do not match.", "error");
        return;
    }

    const btn = document.getElementById("btnRegisterSubmit");
    const btnText = document.getElementById("btnRegisterSubmitText");
    if (btn) btn.disabled = true;
    if (btnText) btnText.textContent = "Creating Account...";

    try {
        const resp = await FitFlowAPI.register({
            full_name: fullName,
            email: email,
            password: password,
            confirm_password: confirmPassword
        });

        AppState.isAuthenticated = true;
        AppState.currentUser = resp.user;
        updateAuthUI(true, resp.user);
        closeAuthModal();
        showToast(`Account created! Welcome, ${resp.user.full_name}!`, "success");
        await refreshDashboardData();
    } catch (err) {
        showAuthAlert(formatApiErrorMessage(err, "Registration failed. Please check your inputs.", true), "error");
    } finally {
        if (btn) btn.disabled = false;
        if (btnText) btnText.textContent = "Create Account";
    }
}

async function handleLogout() {
    try {
        await FitFlowAPI.logout();
    } catch (err) {
        console.warn("Logout error:", err);
    } finally {
        AppState.isAuthenticated = false;
        AppState.currentUser = null;
        updateAuthUI(false);
        renderUnauthenticatedState();
        showToast("You have been signed out.", "success");
    }
}

function handleNavMyActivity() {
    if (!AppState.isAuthenticated) {
        showToast("Please sign in to view your activity feed.", "warning");
        openAuthModal("login");
    } else {
        const overviewEl = document.getElementById("overview");
        if (overviewEl) overviewEl.scrollIntoView({ behavior: "smooth" });
    }
}

// ==========================================================================
// TOAST NOTIFICATIONS
// ==========================================================================

function formatApiErrorMessage(err, fallback, preserveNote = false) {
    if (!err) return fallback;
    const suffix = preserveNote ? " Your entered data has been preserved." : "";
    if (err.isTimeout) {
        return `Server took too long to respond (cold starts can take around a minute). Please retry.${suffix}`;
    }
    if (err.isTransientServerError) {
        return `The server is starting up or temporarily unavailable. Please try again shortly.${suffix}`;
    }
    if (err.isNetworkError) {
        return `Unable to reach the FitFlow server. Check your connection and retry.${suffix}`;
    }
    return err.message || fallback;
}

function showToast(message, type = "success", durationMs = 4000) {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `toast ${type}`;

    const iconSvg = type === "success" 
        ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="color: var(--color-success); flex-shrink: 0;"><polyline points="20 6 9 17 4 12"></polyline></svg>`
        : type === "warning"
        ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="color: var(--color-warning); flex-shrink: 0;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>`
        : type === "info"
        ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="color: var(--color-primary); flex-shrink: 0;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>`
        : `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="color: var(--color-error); flex-shrink: 0;"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>`;

    toast.innerHTML = `
        ${iconSvg}
        <span class="toast-message">${escapeHtml(message)}</span>
        <button type="button" class="toast-close" onclick="this.parentElement.remove()" aria-label="Close notification">&times;</button>
    `;

    container.appendChild(toast);

    setTimeout(() => {
        if (toast.parentElement) {
            toast.remove();
        }
    }, durationMs);
}

// ==========================================================================
// MODALS & ROADMAP PREVIEW
// ==========================================================================

function showPhaseModal(title, description) {
    if (title && (title.includes("Architecture") || title.includes("Phase 5"))) {
        openArchitectureModal();
        return;
    }
    const backdrop = document.getElementById("phaseModalBackdrop");
    const modalTitle = document.getElementById("phaseModalTitle");
    const modalBody = document.getElementById("phaseModalBody");

    if (modalTitle) modalTitle.textContent = title;
    if (modalBody) {
        modalBody.innerHTML = `
            <p style="margin-bottom: 12px; color: var(--color-text-main); font-size: 14px;">${escapeHtml(description)}</p>
            <div style="background-color: var(--color-bg-main); border: 1px solid var(--color-border); border-radius: var(--radius-md); padding: 12px; font-size: 12.5px; color: var(--color-text-secondary);">
                <strong>Engineering Architecture Note:</strong><br>
                FitFlow Phase 2 incorporates genuine multi-tenant SQLite persistence with bcrypt password hashing and server-managed session tokens.
            </div>
        `;
    }

    if (backdrop) backdrop.classList.add("open");
}

function closePhaseModal() {
    const backdrop = document.getElementById("phaseModalBackdrop");
    if (backdrop) backdrop.classList.remove("open");
}

function openSettingsModal() {
    const backdrop = document.getElementById("settingsModalBackdrop");
    const input = document.getElementById("settingsApiUrl");
    const resultSpan = document.getElementById("settingsTestResult");

    if (input) input.value = FitFlowAPI.getBaseUrl() || window.location.origin;
    if (resultSpan) resultSpan.textContent = "";
    if (backdrop) backdrop.classList.add("open");
}

function closeSettingsModal() {
    const backdrop = document.getElementById("settingsModalBackdrop");
    if (backdrop) backdrop.classList.remove("open");
}

async function testCustomApiUrl() {
    const resultSpan = document.getElementById("settingsTestResult");
    const testBtn = document.getElementById("btnTestApiConnection");
    if (!resultSpan) return;

    resultSpan.textContent = "Checking same-origin /health...";
    resultSpan.style.color = "var(--color-text-secondary)";
    if (testBtn) testBtn.disabled = true;

    try {
        const health = await FitFlowAPI.checkHealth();
        if (health.ok) {
            resultSpan.textContent = "✓ Connected healthy (same origin)!";
            resultSpan.style.color = "var(--color-success)";
        } else {
            resultSpan.textContent = `✗ ${health.error || "Unreachable"}`;
            resultSpan.style.color = "var(--color-error)";
        }
    } catch (_) {
        resultSpan.textContent = "✗ Connection failed";
        resultSpan.style.color = "var(--color-error)";
    } finally {
        if (testBtn) testBtn.disabled = false;
    }
}

function saveSettings() {
    FitFlowAPI.setBaseUrl("");
    closeSettingsModal();
    retryBackendConnection();
    showToast("Reconnecting to same-origin API...", "info");
}

// ==========================================================================
// HELPERS
// ==========================================================================

function formatDateDisplay(dateStr) {
    if (!dateStr) return "";
    try {
        const [year, month, day] = dateStr.split("-").map(Number);
        const date = new Date(year, month - 1, day);
        return date.toLocaleDateString("en-US", {
            weekday: "short",
            month: "short",
            day: "numeric",
            year: "numeric"
        });
    } catch (_) {
        return dateStr;
    }
}

function formatDateShort(dateStr) {
    if (!dateStr) return "";
    try {
        const [year, month, day] = dateStr.split("-").map(Number);
        const date = new Date(year, month - 1, day);
        return date.toLocaleDateString("en-US", {
            month: "short",
            day: "numeric"
        });
    } catch (_) {
        return dateStr;
    }
}

function escapeHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// ==========================================================================
// PHASE 3: ADVANCED ANALYTICS, GOALS & ACHIEVEMENTS IMPLEMENTATION
// ==========================================================================

/**
 * Navigation helper to smoothly scroll to any dashboard section
 */
function navigateToSection(sectionId) {
    const el = document.getElementById(sectionId);
    if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
}

/**
 * Switch analytics reporting period (daily, weekly, monthly, all_time)
 */
async function switchAnalyticsPeriod(period) {
    AppState.analyticsPeriod = period;

    // Update button active states
    const btnIds = {
        daily: "periodBtnDaily",
        weekly: "periodBtnWeekly",
        monthly: "periodBtnMonthly",
        all_time: "periodBtnAllTime"
    };

    Object.keys(btnIds).forEach(k => {
        const btn = document.getElementById(btnIds[k]);
        if (btn) {
            if (k === period) {
                btn.classList.add("active");
            } else {
                btn.classList.remove("active");
            }
        }
    });

    // Update range label
    const rangeLabel = document.getElementById("analyticsDateRangeLabel");
    if (rangeLabel) {
        if (period === "daily") rangeLabel.textContent = "Daily Timeline View";
        else if (period === "weekly") rangeLabel.textContent = "Last 7 Days Rolling Window";
        else if (period === "monthly") rangeLabel.textContent = "Last 30 Days Rolling Window";
        else if (period === "all_time") rangeLabel.textContent = "All Historical Logs";
    }

    if (!AppState.isAuthenticated) return;

    if (period === "daily") {
        await loadAnalyticsSummary("weekly"); // Show 7D rolling KPI context
        await loadHistoryAndRenderCharts();
    } else {
        await Promise.all([
            loadAnalyticsSummary(period),
            loadAnalyticsTrends(period)
        ]);
    }
}

/**
 * Load aggregated analytics summary from /analytics/summary
 */
async function loadAnalyticsSummary(period = "weekly") {
    if (!AppState.isAuthenticated) {
        renderAnalyticsSummaryUI(null);
        return;
    }

    // Backend accepts weekly, monthly, all_time
    const apiPeriod = period === "daily" ? "weekly" : period;

    try {
        const data = await FitFlowAPI.getAnalyticsSummary(apiPeriod);
        renderAnalyticsSummaryUI(data);
    } catch (err) {
        console.error("Error loading analytics summary:", err);
        renderAnalyticsSummaryUI(null);
    }
}

/**
 * Render Analytics Summary KPI Cards & Trend Comparisons
 */
function renderAnalyticsSummaryUI(data) {
    const totalStepsEl = document.getElementById("summaryTotalSteps");
    const totalCalEl = document.getElementById("summaryTotalCalories");
    const activeDaysEl = document.getElementById("summaryActiveDays");
    const activeTotalDaysEl = document.getElementById("summaryActiveTotalDays");
    const avgStepsEl = document.getElementById("summaryAvgSteps");
    const avgCalEl = document.getElementById("summaryAvgCalories");
    const stepsDeltaBadge = document.getElementById("summaryStepsDeltaBadge");
    const stepsDelta = document.getElementById("summaryStepsDelta");
    const calDeltaBadge = document.getElementById("summaryCaloriesDeltaBadge");
    const calDelta = document.getElementById("summaryCaloriesDelta");
    const activeRatio = document.getElementById("summaryActiveRatio");

    if (!data) {
        if (totalStepsEl) totalStepsEl.textContent = "0";
        if (totalCalEl) totalCalEl.textContent = "0";
        if (activeDaysEl) activeDaysEl.textContent = "0";
        if (activeTotalDaysEl) activeTotalDaysEl.textContent = "/ —";
        if (avgStepsEl) avgStepsEl.textContent = "0";
        if (avgCalEl) avgCalEl.textContent = "0";
        if (stepsDelta) stepsDelta.textContent = "—";
        if (calDelta) calDelta.textContent = "—";
        if (activeRatio) activeRatio.textContent = "0%";
        if (stepsDeltaBadge) stepsDeltaBadge.className = "analytics-comparison-badge trend-neutral";
        if (calDeltaBadge) calDeltaBadge.className = "analytics-comparison-badge trend-neutral";
        return;
    }

    if (totalStepsEl) totalStepsEl.textContent = Number(data.total_steps || 0).toLocaleString();
    if (totalCalEl) totalCalEl.textContent = Number(data.total_calories || 0).toLocaleString();
    if (activeDaysEl) activeDaysEl.textContent = Number(data.active_days || 0).toLocaleString();

    const periodDays = data.period === "weekly" ? 7 : (data.period === "monthly" ? 30 : data.record_count);
    if (activeTotalDaysEl) {
        activeTotalDaysEl.textContent = data.period === "all_time" 
            ? `active of ${data.record_count} total` 
            : `/ ${periodDays} days`;
    }

    if (avgStepsEl) avgStepsEl.textContent = Math.round(data.avg_daily_steps || 0).toLocaleString();
    if (avgCalEl) avgCalEl.textContent = Math.round(data.avg_daily_calories || 0).toLocaleString();

    // Active Ratio
    if (activeRatio) {
        const ratio = periodDays ? Math.min(100, Math.round((data.active_days / periodDays) * 100)) : 0;
        activeRatio.textContent = `${ratio}%`;
    }

    // Step Comparison with previous period
    if (stepsDelta && stepsDeltaBadge) {
        if (data.prev_total_steps && data.prev_total_steps > 0) {
            const diff = data.total_steps - data.prev_total_steps;
            const pct = Math.round((diff / data.prev_total_steps) * 100);
            const sign = pct >= 0 ? "+" : "";
            stepsDelta.textContent = `${sign}${pct}%`;
            stepsDeltaBadge.className = `analytics-comparison-badge ${pct >= 0 ? "trend-up" : "trend-down"}`;
        } else if (data.prev_total_steps === 0 && data.total_steps > 0) {
            stepsDelta.textContent = "New activity";
            stepsDeltaBadge.className = "analytics-comparison-badge trend-up";
        } else {
            stepsDelta.textContent = "No prior history";
            stepsDeltaBadge.className = "analytics-comparison-badge trend-neutral";
        }
    }

    // Calorie Comparison with previous period
    if (calDelta && calDeltaBadge) {
        if (data.prev_total_calories && data.prev_total_calories > 0) {
            const diff = data.total_calories - data.prev_total_calories;
            const pct = Math.round((diff / data.prev_total_calories) * 100);
            const sign = pct >= 0 ? "+" : "";
            calDelta.textContent = `${sign}${pct}%`;
            calDeltaBadge.className = `analytics-comparison-badge ${pct >= 0 ? "trend-up" : "trend-down"}`;
        } else if (data.prev_total_calories === 0 && data.total_calories > 0) {
            calDelta.textContent = "New activity";
            calDeltaBadge.className = "analytics-comparison-badge trend-up";
        } else {
            calDelta.textContent = "No prior history";
            calDeltaBadge.className = "analytics-comparison-badge trend-neutral";
        }
    }
}

/**
 * Load trend aggregation data and redraw interactive charts
 */
async function loadAnalyticsTrends(period = "weekly") {
    if (!AppState.isAuthenticated) return;
    if (period !== "weekly" && period !== "monthly") return;

    try {
        const trends = await FitFlowAPI.getAnalyticsTrends(period, 12);
        if (!Array.isArray(trends) || trends.length === 0) {
            // Fall back to historical records view
            renderCharts(AppState.historyRecords);
            return;
        }

        const labels = trends.map(t => t.week_label || t.month_label || t.label);
        const stepsData = trends.map(t => t.total_steps);
        const caloriesData = trends.map(t => t.total_calories);

        // Update chart title & subtitle
        const titleEl = document.getElementById("trendChartTitle");
        const subtitleEl = document.getElementById("trendChartSubtitle");
        const badgeEl = document.getElementById("trendCountBadge");

        if (titleEl) {
            titleEl.textContent = period === "weekly" ? "Weekly Aggregated Trends" : "Monthly Aggregated Trends";
        }
        if (subtitleEl) {
            subtitleEl.textContent = `Aggregated total steps and calories across ${trends.length} ${period === "weekly" ? "weeks" : "months"}`;
        }
        if (badgeEl) {
            badgeEl.textContent = `${trends.length} Buckets`;
        }

        // Destroy and redraw fitness trend chart with aggregated buckets
        if (AppState.charts.fitness) {
            AppState.charts.fitness.destroy();
            AppState.charts.fitness = null;
        }

        const fitnessCanvas = document.getElementById("fitnessChart");
        if (fitnessCanvas) {
            const ctx = fitnessCanvas.getContext("2d");
            AppState.charts.fitness = new Chart(ctx, {
                type: "line",
                data: {
                    labels: labels,
                    datasets: [
                        {
                            label: "Total Steps",
                            data: stepsData,
                            borderColor: "#236B50",
                            backgroundColor: "rgba(35, 107, 80, 0.08)",
                            borderWidth: 2.5,
                            tension: 0.25,
                            pointBackgroundColor: "#236B50",
                            pointRadius: 5,
                            pointHoverRadius: 7,
                            yAxisID: "ySteps"
                        },
                        {
                            label: "Total Calories (kcal)",
                            data: caloriesData,
                            borderColor: "#D99A2B",
                            backgroundColor: "rgba(217, 154, 43, 0.08)",
                            borderWidth: 2.5,
                            tension: 0.25,
                            pointBackgroundColor: "#D99A2B",
                            pointRadius: 5,
                            pointHoverRadius: 7,
                            yAxisID: "yCalories"
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    interaction: { mode: "index", intersect: false },
                    plugins: {
                        legend: {
                            position: "top",
                            labels: {
                                font: { family: "'Plus Jakarta Sans', sans-serif", size: 12 },
                                color: "#202923",
                                usePointStyle: true,
                                boxWidth: 8
                            }
                        },
                        tooltip: {
                            backgroundColor: "#202923",
                            titleFont: { family: "'Plus Jakarta Sans', sans-serif", size: 12, weight: "bold" },
                            bodyFont: { family: "'Plus Jakarta Sans', sans-serif", size: 12 },
                            padding: 10,
                            cornerRadius: 6
                        }
                    },
                    scales: {
                        x: {
                            grid: { color: "#ECEFEA" },
                            ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" }
                        },
                        ySteps: {
                            type: "linear",
                            position: "left",
                            title: { display: true, text: "Total Steps", color: "#236B50", font: { size: 11, weight: "bold" } },
                            grid: { color: "#ECEFEA" },
                            ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" },
                            beginAtZero: true
                        },
                        yCalories: {
                            type: "linear",
                            position: "right",
                            title: { display: true, text: "Total Calories (kcal)", color: "#D99A2B", font: { size: 11, weight: "bold" } },
                            grid: { drawOnChartArea: false },
                            ticks: { font: { family: "'Plus Jakarta Sans', sans-serif", size: 11 }, color: "#727A73" },
                            beginAtZero: true
                        }
                    }
                }
            });
        }
    } catch (err) {
        console.error("Error loading analytics trends:", err);
    }
}

/**
 * Load user goals from /goals and populate form & state
 */
async function loadGoals() {
    if (!AppState.isAuthenticated) return;

    try {
        const goals = await FitFlowAPI.getGoals();
        AppState.userGoals = goals;
        AppState.goals = {
            steps: goals.steps_goal || 10000,
            calories: goals.calories_goal || 2500,
            protein: goals.protein_goal || 120,
            water: goals.water_goal || 3000
        };

        // Populate goal inputs
        const inputSteps = document.getElementById("goalInputSteps");
        const inputCalories = document.getElementById("goalInputCalories");
        const inputProtein = document.getElementById("goalInputProtein");
        const inputWater = document.getElementById("goalInputWater");

        if (inputSteps) inputSteps.value = AppState.goals.steps;
        if (inputCalories) inputCalories.value = AppState.goals.calories;
        if (inputProtein) inputProtein.value = AppState.goals.protein;
        if (inputWater) inputWater.value = AppState.goals.water;

        // Re-render metric cards to update goal progress percentages
        if (AppState.currentRecord) {
            renderMetricCards(AppState.currentRecord);
        }
    } catch (err) {
        console.error("Error loading goals:", err);
    }
}

/**
 * Submit handler for the goals configuration form
 */
async function handleGoalsSubmit(event) {
    event.preventDefault();

    if (!AppState.isAuthenticated) {
        showToast("Please sign in to update fitness goals.", "warning");
        openAuthModal("login");
        return;
    }

    const steps = Number(document.getElementById("goalInputSteps").value);
    const calories = Number(document.getElementById("goalInputCalories").value);
    const protein = Number(document.getElementById("goalInputProtein").value);
    const water = Number(document.getElementById("goalInputWater").value);

    // Strict validation
    if (!Number.isFinite(steps) || steps < 100 || steps > 100000) {
        showToast("Steps goal must be between 100 and 100,000.", "error");
        return;
    }
    if (!Number.isFinite(calories) || calories < 100 || calories > 10000) {
        showToast("Calories goal must be between 100 and 10,000.", "error");
        return;
    }
    if (!Number.isFinite(protein) || protein < 10 || protein > 500) {
        showToast("Protein goal must be between 10 and 500 grams.", "error");
        return;
    }
    if (!Number.isFinite(water) || water < 100 || water > 10000) {
        showToast("Water goal must be between 100 and 10,000 ml.", "error");
        return;
    }

    const saveBtn = document.getElementById("btnSaveGoals");
    if (saveBtn) saveBtn.disabled = true;

    try {
        const payload = {
            steps_goal: Math.round(steps),
            calories_goal: Math.round(calories),
            protein_goal: parseFloat(protein.toFixed(1)),
            water_goal: Math.round(water)
        };

        const updated = await FitFlowAPI.updateGoals(payload);
        AppState.userGoals = updated;
        AppState.goals = {
            steps: updated.steps_goal,
            calories: updated.calories_goal,
            protein: updated.protein_goal,
            water: updated.water_goal
        };

        showToast("Fitness targets saved and updated successfully!", "success");

        // Refresh live progress & metric cards
        await Promise.all([
            loadGoalsProgress(AppState.selectedDate),
            loadAchievements()
        ]);
        if (AppState.currentRecord) {
            renderMetricCards(AppState.currentRecord);
        }
    } catch (err) {
        console.error("Error saving goals:", err);
        showToast(formatApiErrorMessage(err, "Failed to update fitness goals.", true), "error", 6000);
    } finally {
        if (saveBtn) saveBtn.disabled = false;
    }
}

/**
 * Reset goals form fields to standard defaults
 */
function resetGoalsToDefaults() {
    const inputSteps = document.getElementById("goalInputSteps");
    const inputCalories = document.getElementById("goalInputCalories");
    const inputProtein = document.getElementById("goalInputProtein");
    const inputWater = document.getElementById("goalInputWater");

    if (inputSteps) inputSteps.value = 10000;
    if (inputCalories) inputCalories.value = 2500;
    if (inputProtein) inputProtein.value = 120;
    if (inputWater) inputWater.value = 3000;

    showToast("Goal fields reset to system standard targets.", "warning");
}

/**
 * Load goals progress for a specific date from /goals/progress
 */
async function loadGoalsProgress(dateStr) {
    if (!AppState.isAuthenticated) {
        renderGoalsProgressUI(null);
        return;
    }

    try {
        const progress = await FitFlowAPI.getGoalsProgress(dateStr);
        renderGoalsProgressUI(progress);
    } catch (err) {
        console.error("Error loading goals progress:", err);
        renderGoalsProgressUI(null);
    }
}

/**
 * Render Live Goals Progress Indicators
 */
function renderGoalsProgressUI(data) {
    const dateLabel = document.getElementById("goalsProgressDate");
    const complianceBadge = document.getElementById("goalsOverallCompliance");

    if (!data) {
        if (dateLabel) dateLabel.textContent = "Selected Date";
        if (complianceBadge) complianceBadge.textContent = "0 / 4 Met";

        // Reset individual cards
        const ids = ["gpSteps", "gpCalories", "gpProtein", "gpWater"];
        ids.forEach(id => {
            const cur = document.getElementById(`${id}Cur`);
            const pct = document.getElementById(`${id}Pct`);
            const bar = document.getElementById(`${id}Bar`);
            const rem = document.getElementById(`${id}Rem`);
            if (cur) cur.textContent = "0";
            if (pct) pct.textContent = "0%";
            if (bar) bar.style.width = "0%";
            if (rem) rem.textContent = "— left";
        });
        return;
    }

    if (dateLabel) dateLabel.textContent = formatDateDisplay(data.record_date);

    let metCount = 0;

    // Steps
    const sp = data.steps_progress || { goal: 10000, current: 0, pct: 0, remaining: 10000 };
    const curSteps = document.getElementById("gpStepsCur");
    const targetSteps = document.getElementById("gpStepsTarget");
    const pctSteps = document.getElementById("gpStepsPct");
    const barSteps = document.getElementById("gpStepsBar");
    const remSteps = document.getElementById("gpStepsRem");
    if (curSteps) curSteps.textContent = Number(sp.current).toLocaleString();
    if (targetSteps) targetSteps.textContent = `/ ${Number(sp.goal).toLocaleString()}`;
    if (pctSteps) pctSteps.textContent = `${sp.pct}%`;
    if (barSteps) barSteps.style.width = `${Math.min(100, sp.pct)}%`;
    if (remSteps) remSteps.textContent = sp.remaining > 0 ? `${Number(sp.remaining).toLocaleString()} left` : "Goal Achieved!";
    if (sp.pct >= 100) metCount++;

    // Calories
    const cp = data.calories_progress || { goal: 2500, current: 0, pct: 0, remaining: 2500 };
    const curCal = document.getElementById("gpCaloriesCur");
    const targetCal = document.getElementById("gpCaloriesTarget");
    const pctCal = document.getElementById("gpCaloriesPct");
    const barCal = document.getElementById("gpCaloriesBar");
    const remCal = document.getElementById("gpCaloriesRem");
    if (curCal) curCal.textContent = Number(cp.current).toLocaleString();
    if (targetCal) targetCal.textContent = `/ ${Number(cp.goal).toLocaleString()} kcal`;
    if (pctCal) pctCal.textContent = `${cp.pct}%`;
    if (barCal) barCal.style.width = `${Math.min(100, cp.pct)}%`;
    if (remCal) remCal.textContent = cp.remaining > 0 ? `${Number(cp.remaining).toLocaleString()} kcal left` : "Goal Achieved!";
    if (cp.pct >= 100) metCount++;

    // Protein
    const pp = data.protein_progress || { goal: 120, current: 0, pct: 0, remaining: 120 };
    const curProt = document.getElementById("gpProteinCur");
    const targetProt = document.getElementById("gpProteinTarget");
    const pctProt = document.getElementById("gpProteinPct");
    const barProt = document.getElementById("gpProteinBar");
    const remProt = document.getElementById("gpProteinRem");
    if (curProt) curProt.textContent = Number(pp.current).toLocaleString();
    if (targetProt) targetProt.textContent = `/ ${Number(pp.goal).toLocaleString()} g`;
    if (pctProt) pctProt.textContent = `${pp.pct}%`;
    if (barProt) barProt.style.width = `${Math.min(100, pp.pct)}%`;
    if (remProt) remProt.textContent = pp.remaining > 0 ? `${Number(pp.remaining).toLocaleString()} g left` : "Goal Achieved!";
    if (pp.pct >= 100) metCount++;

    // Water
    const wp = data.water_progress || { goal: 3000, current: 0, pct: 0, remaining: 3000 };
    const curWater = document.getElementById("gpWaterCur");
    const targetWater = document.getElementById("gpWaterTarget");
    const pctWater = document.getElementById("gpWaterPct");
    const barWater = document.getElementById("gpWaterBar");
    const remWater = document.getElementById("gpWaterRem");
    if (curWater) curWater.textContent = Number(wp.current).toLocaleString();
    if (targetWater) targetWater.textContent = `/ ${Number(wp.goal).toLocaleString()} ml`;
    if (pctWater) pctWater.textContent = `${wp.pct}%`;
    if (barWater) barWater.style.width = `${Math.min(100, wp.pct)}%`;
    if (remWater) remWater.textContent = wp.remaining > 0 ? `${Number(wp.remaining).toLocaleString()} ml left` : "Goal Achieved!";
    if (wp.pct >= 100) metCount++;

    if (complianceBadge) {
        complianceBadge.textContent = `${metCount} / 4 Met`;
        complianceBadge.className = `table-badge ${metCount === 4 ? "badge-success" : (metCount > 0 ? "badge-warning" : "badge-neutral")}`;
    }
}

/**
 * Load achievements and streaks from /achievements
 */
async function loadAchievements() {
    if (!AppState.isAuthenticated) {
        renderAchievementCards([]);
        return;
    }

    try {
        const achievements = await FitFlowAPI.getAchievements();
        AppState.achievements = Array.isArray(achievements) ? achievements : [];
        renderAchievementCards(AppState.achievements);
    } catch (err) {
        console.error("Error loading achievements:", err);
        renderAchievementCards([]);
    }
}

/**
 * Render Achievement cards into grid
 */
function renderAchievementCards(achievements) {
    const container = document.getElementById("achievementsContainer");
    const countBadge = document.getElementById("achievementsEarnedCount");

    if (!container) return;
    container.innerHTML = "";

    const list = Array.isArray(achievements) ? achievements : [];
    const earnedCount = list.filter(a => a.is_earned).length;

    if (countBadge) {
        countBadge.textContent = `${earnedCount} of ${list.length || 8} Unlocked`;
        countBadge.className = `table-badge ${earnedCount > 0 ? "badge-success" : "badge-neutral"}`;
    }

    if (list.length === 0) {
        container.innerHTML = `
            <div style="grid-column: 1 / -1; padding: 24px; text-align: center; color: var(--color-text-secondary);">
                Sign in to track fitness milestones, streaks, and achievement badges.
            </div>
        `;
        return;
    }

    // Icon SVGs mapped by key
    const icons = {
        first_log: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"></path></svg>`,
        step_goal_once: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 14 14"></polyline></svg>`,
        "3_day_streak": `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"></path></svg>`,
        "7_day_streak": `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon></svg>`,
        "10k_steps_5_times": `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z"></path></svg>`,
        calorie_goal_once: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><circle cx="12" cy="12" r="6"></circle><circle cx="12" cy="12" r="2"></circle></svg>`,
        hydration_goal_once: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2.69l5.66 5.66a8 8 0 1 1-11.31 0z"></path></svg>`,
        active_week: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="2" ry="2"></rect><line x1="16" y1="2" x2="16" y2="6"></line><line x1="8" y1="2" x2="8" y2="6"></line><line x1="3" y1="10" x2="21" y2="10"></line></svg>`
    };

    list.forEach(a => {
        const card = document.createElement("div");
        const isEarned = !!a.is_earned;
        card.className = `achievement-card ${isEarned ? "earned" : "locked"}`;

        const iconSvg = icons[a.key || a.achievement_key] || icons.first_log;
        const statusBadge = isEarned
            ? `<span class="achievement-status-badge badge-unlocked">Unlocked</span>`
            : `<span class="achievement-status-badge badge-locked">Locked</span>`;

        let footerText = "";
        if (isEarned && a.achieved_at) {
            const dateStr = a.achieved_at.split("T")[0];
            footerText = `<span style="color: var(--color-success);">Earned ${formatDateShort(dateStr)}</span>`;
        } else if (a.progress_hint) {
            footerText = `<span class="achievement-hint">${escapeHtml(a.progress_hint)}</span>`;
        }

        card.innerHTML = `
            <div class="achievement-icon-wrap">
                ${iconSvg}
            </div>
            <div class="achievement-name">${escapeHtml(a.name)}</div>
            <div class="achievement-desc">${escapeHtml(a.description)}</div>
            <div class="achievement-footer">
                ${statusBadge}
                ${footerText}
            </div>
        `;

        container.appendChild(card);
    });
}

// ==========================================================================
// PHASE 4: DATASET INGESTION, ETL PIPELINE & VALIDATION MONITORING
// ==========================================================================

const MAX_CSV_UPLOAD_BYTES = 3500000; // Exact 3.5 MB raw CSV limit (3,500,000 bytes)

/**
 * Handle CSV file selection (via browse dialog or drag-and-drop)
 */
async function handleFileSelect(event) {
    if (!AppState.isAuthenticated) {
        showToast("Please sign in or create an account to import datasets.", "warning");
        openAuthModal("login");
        return;
    }

    const files = event.target.files;
    if (!files || !files.length) return;

    const file = files[0];

    if (file.size > MAX_CSV_UPLOAD_BYTES) {
        showToast(
            `Maximum CSV file size: 3.5 MB (${MAX_CSV_UPLOAD_BYTES.toLocaleString()} bytes). Selected file is ${(file.size / 1000000).toFixed(2)} MB.`,
            "error",
            6000
        );
        const fileInput = document.getElementById("csvFileInput");
        if (fileInput) fileInput.value = "";
        return;
    }

    if (!file.name.toLowerCase().endsWith(".csv") && file.type && !file.type.includes("csv") && !file.type.includes("text")) {
        showToast("Please select a valid .csv file.", "error");
        const fileInput = document.getElementById("csvFileInput");
        if (fileInput) fileInput.value = "";
        return;
    }

    AppState.pipeline.selectedFile = file;

    // Show file pill
    const pillWrap = document.getElementById("pipelineFilePillWrap");
    const nameEl = document.getElementById("pipelineFileName");
    const sizeEl = document.getElementById("pipelineFileSize");
    const dropzone = document.getElementById("pipelineDropzone");

    if (nameEl) nameEl.textContent = file.name;
    if (sizeEl) sizeEl.textContent = `(${(file.size / 1024).toFixed(1)} KB)`;
    if (pillWrap) pillWrap.style.display = "flex";
    if (dropzone) dropzone.classList.add("uploading");

    try {
        showToast(`Uploading and inspecting ${file.name}...`, "info");
        const preview = await FitFlowAPI.previewPipeline(file, {
            filename: file.name,
            maxPreviewRows: 10
        });

        AppState.pipeline.previewData = preview;
        renderPipelinePreview(preview);
        showToast(`Dataset loaded: ${preview.total_rows} rows detected.`, "success");
    } catch (err) {
        console.error("Preview error:", err);
        const fallbackMsg = err && err.status === 413
            ? "Maximum CSV file size: 3.5 MB (3,500,000 bytes)."
            : "Failed to inspect CSV file.";
        const msg = formatApiErrorMessage(err, fallbackMsg, true);
        showToast(msg, "error", 6000);
        // Retain selected file & any existing mapping UI cleanly after failed requests
    } finally {
        if (dropzone) dropzone.classList.remove("uploading");
    }
}

/**
 * Clear selected file & reset preview container
 */
function clearSelectedFile() {
    AppState.pipeline.selectedFile = null;
    AppState.pipeline.previewData = null;

    const fileInput = document.getElementById("csvFileInput");
    if (fileInput) fileInput.value = "";

    const pillWrap = document.getElementById("pipelineFilePillWrap");
    if (pillWrap) pillWrap.style.display = "none";

    const previewSec = document.getElementById("pipelinePreviewSection");
    if (previewSec) previewSec.style.display = "none";
}

/**
 * Render dataset preview, summary counts, mapping controls, and table
 */
function renderPipelinePreview(data) {
    const previewSec = document.getElementById("pipelinePreviewSection");
    if (!previewSec || !data) return;

    previewSec.style.display = "block";

    // Validation summary cards
    const summary = data.validation_summary || {};
    const totalEl = document.getElementById("valSumTotalRows");
    const validEl = document.getElementById("valSumValidRows");
    const invalidEl = document.getElementById("valSumInvalidRows");
    const dupsEl = document.getElementById("valSumInternalDups");
    const confEl = document.getElementById("valSumDbConflicts");

    if (totalEl) totalEl.textContent = Number(data.total_rows || 0).toLocaleString();
    if (validEl) validEl.textContent = Number(summary.valid_rows || 0).toLocaleString();
    if (invalidEl) invalidEl.textContent = Number(summary.invalid_rows || 0).toLocaleString();
    if (dupsEl) dupsEl.textContent = Number(summary.internal_duplicates || 0).toLocaleString();
    if (confEl) confEl.textContent = Number(summary.existing_db_conflicts || 0).toLocaleString();

    // Mapping Grid
    renderMappingGrid(data.columns || [], data.detected_mapping || {});

    // First 10 rows table
    renderPreviewTable(data.columns || [], data.preview_rows || []);

    // Sample errors list
    const errWrap = document.getElementById("pipelineSampleErrorsWrap");
    const errList = document.getElementById("pipelineSampleErrorsList");
    if (errWrap && errList) {
        if (data.sample_errors && data.sample_errors.length) {
            errWrap.style.display = "block";
            errList.innerHTML = data.sample_errors.map(e => `
                <li>Row ${e.row_number}: <strong>${escapeHtml(e.field_name)}</strong> — ${escapeHtml(e.error_reason)}</li>
            `).join("");
        } else {
            errWrap.style.display = "none";
            errList.innerHTML = "";
        }
    }

    // Scroll preview smoothly into view
    previewSec.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/**
 * Render source-to-destination column mapping selectors
 */
function renderMappingGrid(columns, detectedMapping) {
    const grid = document.getElementById("pipelineMappingGrid");
    if (!grid) return;
    grid.innerHTML = "";

    const destOptions = [
        { value: "record_date", label: "record_date (Required)" },
        { value: "steps", label: "steps (Integer)" },
        { value: "calories", label: "calories (kcal)" },
        { value: "protein", label: "protein (grams)" },
        { value: "water", label: "water (ml)" },
        { value: "", label: "[ Ignore Column ]" }
    ];

    columns.forEach(col => {
        const item = document.createElement("div");
        item.className = "mapping-item";

        const mappedDest = detectedMapping[col] || "";

        let optionsHtml = destOptions.map(opt => `
            <option value="${opt.value}" ${opt.value === mappedDest ? "selected" : ""}>
                ${opt.label}
            </option>
        `).join("");

        item.innerHTML = `
            <div class="mapping-source-label">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <polyline points="9 18 15 12 9 6"></polyline>
                </svg>
                <span>${escapeHtml(col)}</span>
            </div>
            <select class="mapping-select" data-source-col="${escapeHtml(col)}">
                ${optionsHtml}
            </select>
        `;

        grid.appendChild(item);
    });
}

/**
 * Render the first 10 rows in preview table (all cells strictly escaped)
 */
function renderPreviewTable(columns, rows) {
    const thead = document.getElementById("pipelinePreviewThead");
    const tbody = document.getElementById("pipelinePreviewTbody");
    if (!thead || !tbody) return;

    thead.innerHTML = "";
    tbody.innerHTML = "";

    // Header row
    const trHead = document.createElement("tr");
    columns.forEach(col => {
        const th = document.createElement("th");
        th.textContent = col;
        trHead.appendChild(th);
    });
    thead.appendChild(trHead);

    // Body rows
    if (!rows || rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="${columns.length}" style="text-align: center; color: var(--color-text-secondary);">No preview rows available.</td></tr>`;
        return;
    }

    rows.forEach(row => {
        const tr = document.createElement("tr");
        columns.forEach(col => {
            const td = document.createElement("td");
            td.textContent = row[col] !== undefined && row[col] !== null ? row[col] : "";
            tr.appendChild(td);
        });
        tbody.appendChild(tr);
    });
}

/**
 * Execute the full ETL pipeline import
 */
async function executeImportPipeline() {
    if (!AppState.isAuthenticated) {
        showToast("Please sign in to execute data import.", "warning");
        openAuthModal("login");
        return;
    }

    if (!AppState.pipeline.selectedFile) {
        showToast("No CSV file selected for import.", "error");
        return;
    }

    if (AppState.pipeline.selectedFile.size > MAX_CSV_UPLOAD_BYTES) {
        showToast(
            `Maximum CSV file size: 3.5 MB (${MAX_CSV_UPLOAD_BYTES.toLocaleString()} bytes).`,
            "error",
            6000
        );
        return;
    }

    // Collect mappings from select inputs
    const selects = document.querySelectorAll(".mapping-select");
    const columnMapping = {};
    let dateMapped = false;
    const destSet = new Set();

    for (const sel of selects) {
        const srcCol = sel.getAttribute("data-source-col");
        const destField = sel.value;
        if (destField) {
            if (destSet.has(destField)) {
                showToast(`Ambiguous mapping: destination '${destField}' is assigned multiple times.`, "error");
                sel.focus();
                return;
            }
            destSet.add(destField);
            columnMapping[srcCol] = destField;
            if (destField === "record_date") {
                dateMapped = true;
            }
        }
    }

    if (!dateMapped) {
        showToast("You must map one source column to the required destination field 'record_date'.", "error");
        return;
    }

    // Read duplicate policy
    const dupRadio = document.querySelector('input[name="dupPolicy"]:checked');
    const duplicatePolicy = dupRadio ? dupRadio.value : "skip";

    const btn = document.getElementById("btnExecuteImport");
    const btnText = document.getElementById("btnExecuteImportText");

    if (btn) btn.disabled = true;
    if (btnText) btnText.textContent = "Executing ETL Ingestion...";

    try {
        const result = await FitFlowAPI.importPipeline(AppState.pipeline.selectedFile, {
            filename: AppState.pipeline.selectedFile.name || "fitness_data.csv",
            columnMapping,
            duplicatePolicy
        });

        if (result.status === "completed") {
            showToast(`Pipeline Completed! ${result.successful_rows} rows imported successfully.`, "success");
        } else if (result.status === "completed_with_errors") {
            showToast(`Pipeline Finished: ${result.successful_rows} imported, ${result.rejected_rows} rejected with errors.`, "warning");
        } else {
            showToast(`Pipeline ${result.status}: ${result.message}`, "error");
        }

        // Reset file selection
        clearSelectedFile();

        // Refresh pipeline run history & dashboard
        await Promise.all([
            loadPipelineRuns(),
            refreshDashboardData()
        ]);

    } catch (err) {
        console.error("Import error:", err);
        const fallbackMsg = err && err.status === 413
            ? "Maximum CSV file size: 3.5 MB (3,500,000 bytes)."
            : "Failed to execute pipeline import.";
        showToast(formatApiErrorMessage(err, fallbackMsg, true), "error", 6000);
    } finally {
        if (btn) btn.disabled = false;
        if (btnText) btnText.textContent = "Execute Import Pipeline";
    }
}

/**
 * Fetch and render pipeline execution runs
 */
async function loadPipelineRuns() {
    if (!AppState.isAuthenticated) {
        renderPipelineRunsTable([]);
        return;
    }

    try {
        const runs = await FitFlowAPI.getPipelineRuns(50);
        AppState.pipeline.runs = Array.isArray(runs) ? runs : [];
        renderPipelineRunsTable(AppState.pipeline.runs);
    } catch (err) {
        console.error("Error loading pipeline runs:", err);
        renderPipelineRunsTable([]);
    }
}

/**
 * Render Pipeline Execution Runs Table
 */
function renderPipelineRunsTable(runs) {
    const tbody = document.getElementById("pipelineRunsTbody");
    const emptyState = document.getElementById("pipelineRunsEmptyState");
    const countBadge = document.getElementById("pipelineRunsCountBadge");
    const tableEl = document.getElementById("pipelineRunsTable");

    if (!tbody) return;
    tbody.innerHTML = "";

    const list = Array.isArray(runs) ? runs : [];

    if (countBadge) {
        countBadge.textContent = `${list.length} Run${list.length === 1 ? "" : "s"} Logged`;
        countBadge.className = `table-badge ${list.length > 0 ? "badge-success" : "badge-neutral"}`;
    }

    if (list.length === 0) {
        if (emptyState) emptyState.style.display = "block";
        if (tableEl) tableEl.style.display = "none";
        return;
    }

    if (emptyState) emptyState.style.display = "none";
    if (tableEl) tableEl.style.display = "table";

    list.forEach(run => {
        const tr = document.createElement("tr");

        let statusClass = "badge-status-completed";
        let statusLabel = "Completed";
        if (run.status === "completed_with_errors") {
            statusClass = "badge-status-completed_with_errors";
            statusLabel = "With Errors";
        } else if (run.status === "failed") {
            statusClass = "badge-status-failed";
            statusLabel = "Failed";
        } else if (run.status === "running") {
            statusClass = "badge-status-running";
            statusLabel = "Running";
        }

        const dateStr = run.started_at ? run.started_at.replace("T", " ").substring(0, 19) : "—";

        // Diagnostic action buttons
        let actionsHtml = "";
        if (run.rejected_rows > 0) {
            actionsHtml = `
                <div style="display: flex; gap: 6px; justify-content: flex-end;">
                    <button type="button" class="btn btn-secondary btn-sm" onclick="openPipelineErrorModal('${escapeHtml(run.run_id)}')">
                        View ${run.rejected_rows} Errors
                    </button>
                    <a href="${FitFlowAPI.getPipelineErrorsDownloadUrl(run.run_id)}" class="btn btn-secondary btn-sm" title="Download Errors CSV" download>
                        CSV
                    </a>
                </div>
            `;
        } else {
            actionsHtml = `<span style="color: var(--color-text-secondary); font-size: 11.5px;">Clean (0 errors)</span>`;
        }

        tr.innerHTML = `
            <td style="font-family: var(--font-family-mono); font-size: 11px; font-weight: 600;">
                ${escapeHtml(run.run_id)}
            </td>
            <td style="font-weight: 600;">${escapeHtml(run.filename)}</td>
            <td><span class="table-badge ${statusClass}">${statusLabel}</span></td>
            <td>${Number(run.total_rows || 0).toLocaleString()}</td>
            <td style="color: var(--color-success); font-weight: 700;">${Number(run.successful_rows || 0).toLocaleString()}</td>
            <td style="color: ${run.rejected_rows > 0 ? "var(--color-error)" : "inherit"}; font-weight: 700;">
                ${Number(run.rejected_rows || 0).toLocaleString()}
            </td>
            <td>${Number(run.duplicate_rows || 0).toLocaleString()}</td>
            <td style="font-size: 12px; color: var(--color-text-secondary);">${escapeHtml(dateStr)}</td>
            <td style="text-align: right;">${actionsHtml}</td>
        `;

        tbody.appendChild(tr);
    });
}

/**
 * Open row-level error diagnostics modal for a pipeline run
 */
async function openPipelineErrorModal(runId) {
    if (!AppState.isAuthenticated) return;

    AppState.pipeline.currentRunIdForErrors = runId;

    const modal = document.getElementById("pipelineErrorModalBackdrop");
    const subTitle = document.getElementById("pipelineErrorModalSubtitle");
    const tbody = document.getElementById("pipelineErrorModalTbody");

    if (subTitle) subTitle.textContent = `Diagnostics for Run: ${runId}`;
    if (tbody) tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; padding: 20px;">Loading diagnostic error log...</td></tr>`;
    if (modal) modal.style.display = "flex";

    try {
        const errors = await FitFlowAPI.getPipelineRunErrors(runId, 200);
        if (!tbody) return;
        tbody.innerHTML = "";

        if (!errors || errors.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; padding: 20px; color: var(--color-text-secondary);">No row errors logged for this execution.</td></tr>`;
            return;
        }

        errors.forEach(err => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td style="font-weight: 700;">${err.row_number}</td>
                <td><span class="table-badge badge-neutral" style="font-size: 11px;">${escapeHtml(err.field_name || "row")}</span></td>
                <td style="color: var(--color-error);">${escapeHtml(err.error_reason)}</td>
                <td class="raw-data-cell" title="${escapeHtml(err.raw_data || "")}">
                    ${escapeHtml(err.raw_data || "—")}
                </td>
            `;
            tbody.appendChild(tr);
        });
    } catch (e) {
        console.error("Error loading run errors:", e);
        if (tbody) tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--color-error);">Failed to load error log: ${escapeHtml(e.message)}</td></tr>`;
    }
}

/**
 * Close pipeline error diagnostics modal
 */
function closePipelineErrorModal() {
    const modal = document.getElementById("pipelineErrorModalBackdrop");
    if (modal) modal.style.display = "none";
    AppState.pipeline.currentRunIdForErrors = null;
}

/**
 * Trigger download of CSV error report for current run
 */
function downloadCurrentRunErrors() {
    const runId = AppState.pipeline.currentRunIdForErrors;
    if (runId) {
        window.location.href = FitFlowAPI.getPipelineErrorsDownloadUrl(runId);
    }
}


// ==========================================================================
// PHASE 5: DATA QUALITY, SCHEDULER & PIPELINE MONITORING CONTROLLER
// ==========================================================================

/**
 * Loads all Phase 5 monitoring cards & tables in parallel
 */
async function loadMonitoringDashboard() {
    if (!AppState.isAuthenticated) {
        renderUnauthenticatedMonitoring();
        return;
    }

    try {
        await Promise.allSettled([
            loadSchedulerStatus(),
            loadDataQualitySummary(),
            loadAnomalies(),
            loadPipelineMonitoring()
        ]);
    } catch (e) {
        console.error("Error loading monitoring dashboard:", e);
    }
}

/**
 * Render empty/logged-out state for monitoring section
 */
function renderUnauthenticatedMonitoring() {
    const schedBadge = document.getElementById("schedActiveBadge");
    if (schedBadge) {
        schedBadge.className = "table-badge badge-neutral";
        schedBadge.textContent = "Sign In Required";
    }

    const dqNumber = document.getElementById("dqScoreNumber");
    if (dqNumber) dqNumber.textContent = "--";

    const dqPill = document.getElementById("dqScorePill");
    if (dqPill) dqPill.textContent = "-- / 100";

    const anomPill = document.getElementById("anomaliesCountPill");
    if (anomPill) anomPill.textContent = "0 Flags";

    const anomBody = document.getElementById("anomaliesTableBody");
    if (anomBody) {
        anomBody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--color-text-secondary); padding: 20px;">Please sign in to view your data quality diagnostics and detected anomalies.</td></tr>`;
    }

    const telBody = document.getElementById("telemetryTableBody");
    if (telBody) {
        telBody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--color-text-secondary); padding: 20px;">Please sign in to view automated pipeline telemetry.</td></tr>`;
    }
}

/**
 * Fetch and display current scheduler status and next execution time
 */
async function loadSchedulerStatus() {
    if (!AppState.isAuthenticated) return;

    try {
        const data = await FitFlowAPI.getSchedulerStatus();
        AppState.monitoring.scheduler = data;

        const toggle = document.getElementById("schedToggle");
        const intervalSelect = document.getElementById("schedIntervalSelect");
        const activeBadge = document.getElementById("schedActiveBadge");
        const jobStateBadge = document.getElementById("schedJobStateBadge");
        const nextRunEl = document.getElementById("schedNextRunTime");
        const lastRunEl = document.getElementById("schedLastRunTime");
        const lastErrorRow = document.getElementById("schedLastErrorRow");
        const lastErrorMsg = document.getElementById("schedLastErrorMsg");
        const sysMsgEl = document.getElementById("schedSystemMsg");

        if (toggle) toggle.checked = Boolean(data.enabled);
        if (intervalSelect && data.interval_minutes) {
            intervalSelect.value = String(data.interval_minutes);
        }

        if (activeBadge) {
            if (data.enabled) {
                activeBadge.className = "table-badge badge-success";
                activeBadge.textContent = data.execution_mode === "vercel_schedule" ? "Vercel Cron" : "Active";
            } else {
                activeBadge.className = "table-badge badge-neutral";
                activeBadge.textContent = "Disabled";
            }
        }

        if (jobStateBadge) {
            const state = String(data.job_state || (data.enabled ? "pending" : "disabled")).toLowerCase();
            if (state === "completed") {
                jobStateBadge.className = "table-badge badge-success";
                jobStateBadge.textContent = "Completed";
            } else if (state === "running") {
                jobStateBadge.className = "table-badge badge-primary";
                jobStateBadge.textContent = "Running";
            } else if (state === "failed") {
                jobStateBadge.className = "table-badge badge-critical";
                jobStateBadge.textContent = "Failed";
            } else if (state === "pending") {
                jobStateBadge.className = "table-badge badge-warning";
                jobStateBadge.textContent = "Pending";
            } else {
                jobStateBadge.className = "table-badge badge-neutral";
                jobStateBadge.textContent = "Disabled";
            }
        }

        if (nextRunEl) {
            nextRunEl.textContent = data.next_run_at
                ? `${new Date(data.next_run_at).toLocaleString()} (approx.)`
                : "None";
        }
        if (lastRunEl) {
            lastRunEl.textContent = data.last_run_at ? new Date(data.last_run_at).toLocaleString() : "Never";
        }
        if (lastErrorRow && lastErrorMsg) {
            if (data.last_error) {
                lastErrorMsg.textContent = data.last_error;
                lastErrorRow.style.display = "block";
            } else {
                lastErrorMsg.textContent = "";
                lastErrorRow.style.display = "none";
            }
        }
        if (sysMsgEl) {
            sysMsgEl.textContent = data.system_message || (data.scheduler_active ? "Local background worker running" : "Vercel external schedule mode");
        }
    } catch (err) {
        console.error("Error loading scheduler status:", err);
    }
}

/**
 * Instant visual feedback when toggle is clicked
 */
function handleSchedulerToggleChange() {
    const toggle = document.getElementById("schedToggle");
    const activeBadge = document.getElementById("schedActiveBadge");
    if (!toggle || !activeBadge) return;

    if (toggle.checked) {
        activeBadge.className = "table-badge badge-success";
        activeBadge.textContent = "Pending Save";
    } else {
        activeBadge.className = "table-badge badge-neutral";
        activeBadge.textContent = "Pending Save";
    }
}

/**
 * Persists scheduler configuration to backend
 */
async function saveSchedulerConfig() {
    if (!AppState.isAuthenticated) {
        showToast("Please sign in to configure the scheduler.", "warning");
        return;
    }

    const toggle = document.getElementById("schedToggle");
    const intervalSelect = document.getElementById("schedIntervalSelect");
    const btn = document.getElementById("btnSaveSchedule");

    if (!toggle || !intervalSelect) return;

    const enabled = toggle.checked;
    const intervalMinutes = parseInt(intervalSelect.value, 10);

    if (btn) btn.disabled = true;

    try {
        const res = await FitFlowAPI.updateSchedulerConfig(enabled, intervalMinutes);
        AppState.monitoring.scheduler = res;
        showToast(res.system_message || "Scheduler settings updated.", "success");
        await loadSchedulerStatus();
    } catch (err) {
        console.error("Error updating scheduler:", err);
        showToast(formatApiErrorMessage(err, "Failed to update scheduler.", true), "error", 6000);
    } finally {
        if (btn) btn.disabled = false;
    }
}

/**
 * Manually executes the automated ETL pipeline and refreshes all metrics
 */
async function triggerManualPipelineRun() {
    if (!AppState.isAuthenticated) {
        showToast("Please sign in to trigger an automated pipeline execution.", "warning");
        return;
    }

    if (AppState.monitoring.isExecuting) return;

    const btn = document.getElementById("btnTriggerPipeline");
    const btnText = document.getElementById("btnTriggerPipelineText");

    AppState.monitoring.isExecuting = true;
    if (btn) btn.disabled = true;
    if (btnText) btnText.textContent = "Executing...";

    try {
        const result = await FitFlowAPI.executeAutomatedPipeline("manual");
        showToast(`Pipeline execution finished: Quality Score ${result.quality_score}%. (${result.duration_ms} ms)`, "success");
        
        // Refresh telemetry, data quality, anomalies, and dashboard charts
        await Promise.all([
            loadMonitoringDashboard(),
            refreshDashboardData()
        ]);
    } catch (err) {
        console.error("Error running manual pipeline:", err);
        showToast(formatApiErrorMessage(err, "Pipeline execution failed.", true), "error", 6000);
    } finally {
        AppState.monitoring.isExecuting = false;
        if (btn) btn.disabled = false;
        if (btnText) btnText.textContent = "Run Pipeline Now";
    }
}

/**
 * Fetches and displays Data Quality Score & 4-Pillar breakdown
 */
async function loadDataQualitySummary() {
    if (!AppState.isAuthenticated) return;

    try {
        const data = await FitFlowAPI.getDataQualitySummary();
        AppState.monitoring.quality = data;

        const score = data.quality_score !== undefined ? data.quality_score : 100.0;
        const scoreNumEl = document.getElementById("dqScoreNumber");
        const scorePillEl = document.getElementById("dqScorePill");
        const circleDisplay = document.getElementById("dqCircleDisplay");

        if (scoreNumEl) scoreNumEl.textContent = Math.round(score);
        if (scorePillEl) scorePillEl.textContent = `${score.toFixed(1)} / 100`;

        // Color coding
        if (circleDisplay && scorePillEl) {
            if (score >= 85) {
                circleDisplay.style.borderColor = "var(--color-primary)";
                circleDisplay.style.background = "var(--color-primary-subtle)";
                scoreNumEl.style.color = "var(--color-primary)";
                scorePillEl.className = "table-badge badge-success";
            } else if (score >= 70) {
                circleDisplay.style.borderColor = "var(--color-warning)";
                circleDisplay.style.background = "var(--color-warning-subtle)";
                scoreNumEl.style.color = "var(--color-warning)";
                scorePillEl.className = "table-badge badge-warning";
            } else {
                circleDisplay.style.borderColor = "#DC2626";
                circleDisplay.style.background = "#FEE2E2";
                scoreNumEl.style.color = "#DC2626";
                scorePillEl.className = "table-badge badge-critical";
            }
        }

        // 4 pillars
        const compEl = document.getElementById("pillarCompleteness");
        const valEl = document.getElementById("pillarValidity");
        const consEl = document.getElementById("pillarConsistency");
        const uniqEl = document.getElementById("pillarUniqueness");

        if (compEl) compEl.textContent = `${(data.completeness_score || 100).toFixed(0)}%`;
        if (valEl) valEl.textContent = `${(data.validity_score || 100).toFixed(0)}%`;
        if (consEl) consEl.textContent = `${(data.consistency_score || 100).toFixed(0)}%`;
        if (uniqEl) uniqEl.textContent = `${(data.uniqueness_score || 100).toFixed(0)}%`;

        // Badges
        const validBadge = document.getElementById("dqValidBadge");
        const warnBadge = document.getElementById("dqWarnBadge");

        if (validBadge) validBadge.textContent = `${data.valid_records || 0} Valid`;
        if (warnBadge) warnBadge.textContent = `${data.warning_count || 0} Warnings`;

    } catch (err) {
        console.error("Error loading data quality summary:", err);
    }
}

/**
 * Fetches and displays detected anomalies table
 */
async function loadAnomalies() {
    if (!AppState.isAuthenticated) return;

    try {
        const anomalies = await FitFlowAPI.getDataQualityAnomalies(50);
        AppState.monitoring.anomalies = Array.isArray(anomalies) ? anomalies : [];

        const anomPill = document.getElementById("anomaliesCountPill");
        const anomSubtitle = document.getElementById("anomaliesSubtitle");
        const anomCritEl = document.getElementById("anomCritCount");
        const anomWarnEl = document.getElementById("anomWarnCount");
        const tbody = document.getElementById("anomaliesTableBody");

        let critCount = 0;
        let warnCount = 0;
        AppState.monitoring.anomalies.forEach(a => {
            if (a.severity === "critical") critCount++;
            else warnCount++;
        });

        if (anomPill) {
            anomPill.textContent = `${AppState.monitoring.anomalies.length} Flags`;
            anomPill.className = AppState.monitoring.anomalies.length > 0 ? "table-badge badge-warning" : "table-badge badge-neutral";
        }
        if (anomSubtitle) anomSubtitle.textContent = `${AppState.monitoring.anomalies.length} items flagged for review`;
        if (anomCritEl) anomCritEl.textContent = critCount;
        if (anomWarnEl) anomWarnEl.textContent = warnCount;

        if (!tbody) return;

        if (AppState.monitoring.anomalies.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--color-text-secondary); padding: 20px;">No anomalies detected. All fitness logs match expected physiological parameters.</td></tr>`;
            return;
        }

        tbody.innerHTML = "";
        AppState.monitoring.anomalies.forEach(anom => {
            const tr = document.createElement("tr");

            const methodClass = `badge-method-${anom.method || "threshold"}`;
            const sevClass = anom.severity === "critical" ? "badge-severity-critical" : "badge-severity-warning";

            const fmtVal = anom.metric === "protein" ? `${anom.value} g` :
                           anom.metric === "water" ? `${Math.round(anom.value)} ml` :
                           anom.metric === "calories" ? `${Math.round(anom.value)} kcal` :
                           `${Math.round(anom.value).toLocaleString()} steps`;

            const baselineStr = anom.baseline_mean !== null && anom.baseline_mean !== undefined ?
                `${anom.baseline_mean} ± ${anom.baseline_std || 0}` : "Threshold Rule";

            tr.innerHTML = `
                <td style="font-weight: 600; white-space: nowrap;">${escapeHtml(anom.record_date)}</td>
                <td><span class="table-badge badge-neutral" style="text-transform: capitalize;">${escapeHtml(anom.metric)}</span></td>
                <td style="font-weight: 700; color: var(--color-text);">${escapeHtml(fmtVal)}</td>
                <td style="font-size: 11.5px; color: var(--color-text-secondary);">${escapeHtml(baselineStr)}</td>
                <td><span class="table-badge ${methodClass}">${escapeHtml((anom.method || "").toUpperCase())}</span></td>
                <td><span class="table-badge ${sevClass}">${escapeHtml(anom.severity)}</span></td>
                <td style="font-size: 12px; line-height: 1.4; color: var(--color-text); max-width: 320px;">${escapeHtml(anom.explanation)}</td>
            `;
            tbody.appendChild(tr);
        });

    } catch (err) {
        console.error("Error loading anomalies:", err);
    }
}

/**
 * Fetches and displays enhanced pipeline execution telemetry
 */
async function loadPipelineMonitoring() {
    if (!AppState.isAuthenticated) return;

    try {
        const telemetry = await FitFlowAPI.getPipelineMonitoring(20);
        AppState.monitoring.telemetry = Array.isArray(telemetry) ? telemetry : [];

        const subTitle = document.getElementById("telemetrySubtitle");
        const tbody = document.getElementById("telemetryTableBody");

        if (subTitle) subTitle.textContent = `${AppState.monitoring.telemetry.length} execution runs logged`;
        if (!tbody) return;

        if (AppState.monitoring.telemetry.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--color-text-secondary); padding: 20px;">No automated pipeline runs recorded yet. Click "Run Pipeline Now" to execute.</td></tr>`;
            return;
        }

        tbody.innerHTML = "";
        AppState.monitoring.telemetry.forEach(run => {
            const tr = document.createElement("tr");

            const triggerClass = `badge-trigger-${run.trigger_type || "manual"}`;
            const statusClass = `badge-status-${run.status}`;
            const qScore = run.quality_score !== null && run.quality_score !== undefined ? `${run.quality_score.toFixed(1)}%` : "—";
            const duration = run.duration_ms !== null && run.duration_ms !== undefined ? `${run.duration_ms} ms` : "—";

            const execTime = run.completed_at ? new Date(run.completed_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : "—";

            const recordsSummary = `${run.records_examined || run.total_rows || 0} / ${run.records_valid || run.successful_rows || 0} / ${run.records_invalid || run.rejected_rows || 0}`;

            tr.innerHTML = `
                <td style="font-family: var(--font-family-mono); font-size: 11.5px; font-weight: 600;">${escapeHtml(run.run_id)}</td>
                <td><span class="table-badge ${triggerClass}">${escapeHtml((run.trigger_type || "manual").toUpperCase())}</span></td>
                <td><span class="table-badge ${statusClass}">${escapeHtml(run.status)}</span></td>
                <td style="font-size: 12px; font-weight: 600;">${duration}</td>
                <td style="font-weight: 700; color: var(--color-primary);">${qScore}</td>
                <td style="font-size: 12px; white-space: nowrap;">${recordsSummary}</td>
                <td style="font-size: 11.5px; color: var(--color-text-secondary); white-space: nowrap;">${execTime}</td>
                <td style="font-size: 11.5px; color: var(--color-text-secondary); max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${escapeHtml(run.error_summary || "")}">
                    ${escapeHtml(run.error_summary || "Completed successfully")}
                </td>
            `;
            tbody.appendChild(tr);
        });

    } catch (err) {
        console.error("Error loading pipeline telemetry:", err);
    }
}


// ==========================================================================
// SYSTEM ARCHITECTURE COMPONENT METADATA & CONTROLLER
// ==========================================================================

const ARCH_COMPONENTS = {
    "ui-dashboard": {
        title: "Frontend UI Dashboard (HTML5, CSS3, Vanilla JavaScript)",
        layer: "Client Presentation Tier (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 1, 2, 3)",
        files: "static/index.html, static/script.js, static/style.css",
        endpoints: "Consumes all /auth, /fitness, /analytics, /goals, /achievements, /pipeline APIs",
        description: "Zero-framework, high-performance vanilla JavaScript UI. Renders dynamic activity charts via Chart.js, handles date switching, inputs daily records, displays consistency streaks, and manages mobile-responsive layouts."
    },
    "api-client": {
        title: "Centralized FitFlowAPI Service Module",
        layer: "Client HTTP Layer (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 2 & 5)",
        files: "static/api.js",
        endpoints: "Relative same-origin Fetch wrapper with credentials: 'include'",
        description: "Encapsulates all RESTful communication over relative same-origin API paths with automatic HttpOnly cookie transmission, extended cold-start timeouts (AbortController), slow wake-up status callbacks, and structured error translation."
    },
    "csv-upload-ui": {
        title: "CSV Ingestion & Column Mapping UI",
        layer: "Client Pipeline Tier",
        status: "implemented",
        statusText: "Implemented (Phase 4C)",
        files: "index.html (#pipelineSection), api.js, script.js",
        endpoints: "POST /pipeline/preview, POST /pipeline/import",
        description: "Provides drag-and-drop file ingestion using raw multipart/form-data File uploads (up to 3.5 MB / 3,500,000 bytes), column header detection, automatic destination field mapping, duplicate policy toggles ('skip' vs 'upsert'), and error CSV export."
    },
    "monitoring-ui": {
        title: "Data Quality & Pipeline Monitoring Dashboard",
        layer: "Client Monitoring Tier",
        status: "implemented",
        statusText: "Implemented (Phase 5)",
        files: "index.html (#monitoringSection), script.js",
        endpoints: "GET /scheduler/status, POST /scheduler/config, GET /data-quality/summary, GET /data-quality/anomalies, GET /pipeline/monitoring",
        description: "Real-time dashboard displaying in-process scheduler state, next scheduled execution time, 4-pillar quality scores (Completeness, Validity, Consistency, Uniqueness), detected statistical anomalies, and execution duration telemetry."
    },
    "auth-service": {
        title: "Authentication & Session Management Service",
        layer: "FastAPI Backend Tier (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 2)",
        files: "main.py (lines 80-103, 228-360, 440-520)",
        endpoints: "POST /auth/register, POST /auth/login, POST /auth/logout, GET /auth/me",
        description: "Enforces multi-user isolation using Bcrypt password hashing (12 rounds of salting), server-managed session tokens stored in SQLite with 7-day TTL, and HttpOnly session cookies."
    },
    "analytics-engine": {
        title: "Fitness CRUD & Advanced Analytics Engine",
        layer: "FastAPI Backend Tier (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 1, 2, 3)",
        files: "main.py (lines 530-1080)",
        endpoints: "GET/POST /fitness, GET /fitness/history, GET /analytics/summary, GET /analytics/trends, GET/POST /goals, GET /achievements",
        description: "Executes rolling window aggregations (daily, weekly, monthly, all-time), streaks calculation, goal compliance scoring, and milestone badge unlocking partitioned by user_id."
    },
    "etl-pipeline": {
        title: "4-Stage Transactional ETL Pipeline",
        layer: "FastAPI Backend Tier (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 4)",
        files: "main.py (lines 1300-1750)",
        endpoints: "POST /pipeline/preview, POST /pipeline/import, GET /pipeline/runs, GET /pipeline/runs/{id}/errors/download",
        description: "Executes 4-stage pipeline: (1) Preview & auto-mapping, (2) Validation against date formats and non-negative bounds, (3) Atomic SQLite upsert/skip loading, and (4) Diagnostic CSV error report download with formula injection defense."
    },
    "quality-engine": {
        title: "Four-Pillar Data Quality Scoring Engine",
        layer: "FastAPI Backend Tier (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 5)",
        files: "main.py (calculate_data_quality, execute_automated_etl)",
        endpoints: "GET /data-quality/summary, POST /pipeline/execute",
        description: "Calculates deterministic, mathematically grounded 0–100 Quality Score across Completeness (25%), Validity (25%), Consistency (25%), and Uniqueness (25%). Persists report history in data_quality_reports table."
    },
    "anomaly-engine": {
        title: "Explainable Anomaly Detection Engine",
        layer: "FastAPI Backend Tier (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 5)",
        files: "main.py (detect_anomalies_for_records)",
        endpoints: "GET /data-quality/anomalies",
        description: "Monitors steps, calories, protein, and water. Employs physiological domain boundaries for small datasets (N < 5) and statistical Z-score (|Z| >= 2.5) / IQR fences for historical datasets (N >= 5). Explains reasons without destructive modifications."
    },
    "scheduler-service": {
        title: "Vercel & Durable Automated ETL Scheduler",
        layer: "FastAPI Backend Tier + Vercel Schedules",
        status: "implemented",
        statusText: "Implemented (Phase 4B-2)",
        files: "main.py (trigger_vercel_scheduler_tick, _process_due_scheduler_jobs), vercel.json",
        endpoints: "POST /internal/scheduler/tick, GET /scheduler/status, POST /scheduler/config",
        description: "In production on Vercel, a 15-minute protected schedule posts to /internal/scheduler/tick with CRON_SECRET and CloudEvents validation, claiming due user intervals (15m..24h) durably in Turso with leases, retries, and approximate execution timing due to Vercel Hobby jitter. Local dev preserves the background worker."
    },
    "monitoring-telemetry": {
        title: "Pipeline Execution Telemetry & Audit Service",
        layer: "FastAPI Backend Tier (Same Origin)",
        status: "implemented",
        statusText: "Implemented (Phase 4 & 5)",
        files: "main.py (lines 1730-1877, 2400-2550)",
        endpoints: "GET /pipeline/monitoring, GET /pipeline/runs/{run_id}",
        description: "Logs execution duration in milliseconds, trigger types (manual, scheduled, csv_import), quality score, status, examined/valid/invalid record counts, and failure diagnostics in pipeline_runs."
    },
    "db-auth": {
        title: "Authentication Tables (users, sessions)",
        layer: "Storage Tier (SQLite fitflow.db)",
        status: "implemented",
        statusText: "Implemented (Phase 2)",
        files: "fitflow.db (users, sessions)",
        endpoints: "Foreign Key constraints, ON DELETE CASCADE, unique email COLLATE NOCASE",
        description: "Stores user accounts and server-side sessions with UTC expiration timestamps and user_id foreign keys."
    },
    "db-fitness": {
        title: "Fitness Records Table (fitness_records)",
        layer: "Storage Tier (SQLite fitflow.db)",
        status: "implemented",
        statusText: "Implemented (Phase 1 & 2)",
        files: "fitflow.db (fitness_records)",
        endpoints: "Indexed on (user_id, record_date), UNIQUE(user_id, record_date)",
        description: "Core historical fitness table partitioned strictly per user. Supports idempotent UPSERT operations for steps, calories, protein, and water."
    },
    "db-goals": {
        title: "Goals & Streaks Tables (user_goals, user_achievements)",
        layer: "Storage Tier (SQLite fitflow.db)",
        status: "implemented",
        statusText: "Implemented (Phase 3)",
        files: "fitflow.db (user_goals, user_achievements)",
        endpoints: "Indexed on user_id, UNIQUE(user_id, achievement_key)",
        description: "Stores personalized daily target goals and unlocked milestone badges with timestamps."
    },
    "db-pipeline": {
        title: "ETL Audit Tables (pipeline_runs, pipeline_run_errors)",
        layer: "Storage Tier (SQLite fitflow.db)",
        status: "implemented",
        statusText: "Implemented (Phase 4 & 5)",
        files: "fitflow.db (pipeline_runs, pipeline_run_errors)",
        endpoints: "Indexed on run_id and user_id",
        description: "Stores execution telemetry (duration_ms, trigger_type, quality_score) and row-level diagnostic validation errors."
    },
    "db-phase5": {
        title: "Phase 5 Tables (scheduler_config, data_quality_reports, detected_anomalies)",
        layer: "Storage Tier (SQLite fitflow.db)",
        status: "implemented",
        statusText: "Implemented (Phase 5)",
        files: "fitflow.db (scheduler_config, data_quality_reports, detected_anomalies)",
        endpoints: "Foreign keys to users(id), indexed on user_id and record_date",
        description: "Dedicated persistence for user scheduling preferences, 4-pillar quality score history, and explainable anomaly flags."
    },
    "future-scope": {
        title: "Distributed Message Broker & Cloud Storage (Future Scope)",
        layer: "External Infrastructure (Not Implemented)",
        status: "not_implemented",
        statusText: "Not Implemented / Future Consideration",
        files: "None (Planned for high-scale distributed cloud deployment)",
        endpoints: "N/A",
        description: "For multi-worker distributed cloud deployments, an external message queue (e.g. Celery + Redis) and cloud blob storage (AWS S3) could replace the current in-process asyncio scheduler and local streaming. Intentionally omitted in FitFlow local SQLite architecture."
    }
};

/**
 * Open the System Architecture Interactive Modal
 */
function openArchitectureModal() {
    const backdrop = document.getElementById("architectureModalBackdrop");
    if (backdrop) {
        backdrop.classList.add("open");
        // Default to inspecting the backend ETL pipeline
        inspectArchComponent("etl-pipeline");
    }
}

/**
 * Close the System Architecture Interactive Modal
 */
function closeArchitectureModal() {
    const backdrop = document.getElementById("architectureModalBackdrop");
    if (backdrop) {
        backdrop.classList.remove("open");
    }
}

/**
 * Interactive inspection: updates detail card below SVG and highlights node
 */
function inspectArchComponent(componentId) {
    const data = ARCH_COMPONENTS[componentId];
    if (!data) return;

    // Remove active class from all SVG nodes
    document.querySelectorAll(".arch-node").forEach(node => {
        node.classList.remove("active");
    });

    // Add active class to clicked node
    const activeNode = document.getElementById(`node-${componentId}`);
    if (activeNode) {
        activeNode.classList.add("active");
    }

    const panel = document.getElementById("archInspectorPanel");
    if (!panel) return;

    const isImplemented = data.status === "implemented";
    const statusBadge = isImplemented
        ? `<span class="table-badge badge-success" style="font-weight: 700;">&check; ${escapeHtml(data.statusText)}</span>`
        : `<span class="table-badge badge-neutral" style="border: 1px dashed #9CA3AF; color: #6B7280; font-weight: 700;">&empty; ${escapeHtml(data.statusText)}</span>`;

    panel.innerHTML = `
        <div style="display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 8px;">
            <div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <h4 style="margin: 0; font-size: 15px; color: var(--color-text-main);">${escapeHtml(data.title)}</h4>
                    ${statusBadge}
                </div>
                <div style="font-size: 11.5px; color: var(--color-text-secondary); margin-top: 2px;">
                    <strong>Layer:</strong> ${escapeHtml(data.layer)} &bull; <strong>Files:</strong> <code>${escapeHtml(data.files)}</code>
                </div>
            </div>
        </div>
        <p style="margin: 6px 0 8px 0; font-size: 12.5px; line-height: 1.5; color: var(--color-text-main);">
            ${escapeHtml(data.description)}
        </p>
        <div style="font-size: 11.5px; color: var(--color-text-secondary); background: #FFFFFF; padding: 6px 10px; border-radius: var(--radius-sm); border: 1px solid var(--color-border);">
            <strong>Endpoints / Contracts:</strong> ${escapeHtml(data.endpoints)}
        </div>
    `;
}
