/**
 * FitFlow - Centralized API Service Module
 * Phase 2: Session-based Authentication & User-Specific Fitness Analytics
 * Handles all network requests to the FastAPI backend with health checking,
 * credentials management (cookies), unified error handling, and timeout safeguards.
 */

const FitFlowAPI = (function () {
    // Default candidate ports to probe if connection fails (8001 is default for Phase 2)
    const CANDIDATE_PORTS = [8001, 8000, 8002];
    
    // Stored base URL or default to port 8001
    let activeBaseUrl = localStorage.getItem("fitflow_api_url") || "http://127.0.0.1:8001";
    let isConnected = false;
    let lastCheckedTime = null;

    /**
     * Get the active backend URL
     */
    function getBaseUrl() {
        return activeBaseUrl;
    }

    /**
     * Set a new base URL and save to localStorage
     */
    function setBaseUrl(newUrl) {
        if (!newUrl) return;
        activeBaseUrl = newUrl.replace(/\/+$/, ""); // trim trailing slash
        localStorage.setItem("fitflow_api_url", activeBaseUrl);
    }

    /**
     * Internal fetch helper with credentials, timeout, and structured error reporting
     */
    async function request(endpoint, options = {}, timeoutMs = 8000) {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

        try {
            const url = `${activeBaseUrl}${endpoint}`;
            const response = await fetch(url, {
                ...options,
                credentials: "include", // Essential for HttpOnly session cookie handling
                signal: controller.signal,
                headers: {
                    "Content-Type": "application/json",
                    ...(options.headers || {})
                }
            });
            clearTimeout(timeoutId);

            if (!response.ok) {
                let errorMsg = `HTTP Error ${response.status}: ${response.statusText}`;
                let detailObj = null;
                try {
                    const errBody = await response.json();
                    if (errBody) {
                        detailObj = errBody.detail;
                        if (typeof errBody.detail === "string") {
                            errorMsg = errBody.detail;
                        } else if (Array.isArray(errBody.detail)) {
                            // Pydantic validation error list
                            errorMsg = errBody.detail.map(e => e.msg || JSON.stringify(e)).join(", ");
                        } else if (errBody.message) {
                            errorMsg = errBody.message;
                        }
                    }
                } catch (_) {}

                const err = new Error(errorMsg);
                err.status = response.status;
                err.detail = detailObj;
                throw err;
            }

            isConnected = true;
            lastCheckedTime = new Date();
            return await response.json();
        } catch (err) {
            clearTimeout(timeoutId);
            if (err.name === "AbortError") {
                const timeoutErr = new Error(`Request to ${endpoint} timed out after ${timeoutMs / 1000}s`);
                timeoutErr.status = 408;
                throw timeoutErr;
            }
            throw err;
        }
    }

    /**
     * Check backend health. If configured port fails, probes candidate ports automatically.
     */
    async function checkHealth() {
        // Try activeBaseUrl first
        try {
            const data = await request("/health", { method: "GET" }, 2500);
            if (data && data.status === "healthy") {
                isConnected = true;
                return { ok: true, url: activeBaseUrl, data };
            }
        } catch (e) {
            console.warn(`Health check failed on ${activeBaseUrl}:`, e.message);
        }

        // Try probing candidate ports on 127.0.0.1
        for (const port of CANDIDATE_PORTS) {
            const probeUrl = `http://127.0.0.1:${port}`;
            if (probeUrl === activeBaseUrl) continue;

            try {
                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), 1500);
                const resp = await fetch(`${probeUrl}/health`, { signal: controller.signal });
                clearTimeout(timeoutId);

                if (resp.ok) {
                    const d = await resp.json();
                    if (d && d.status === "healthy") {
                        console.info(`Auto-detected FitFlow backend at ${probeUrl}`);
                        setBaseUrl(probeUrl);
                        isConnected = true;
                        return { ok: true, url: probeUrl, data: d };
                    }
                }
            } catch (_) {
                // port not responding, continue probe
            }
        }

        isConnected = false;
        return {
            ok: false,
            url: activeBaseUrl,
            error: `Could not connect to FastAPI backend at ${activeBaseUrl}. Please ensure server is running.`
        };
    }

    // -------------------------------------------------------------------------
    // AUTHENTICATION APIS (Phase 2)
    // -------------------------------------------------------------------------

    /**
     * Register a new user
     * payload: { full_name, email, password, confirm_password }
     */
    async function register(payload) {
        return await request("/auth/register", {
            method: "POST",
            body: JSON.stringify(payload)
        });
    }

    /**
     * Log in user
     * credentials: { email, password }
     */
    async function login(credentials) {
        return await request("/auth/login", {
            method: "POST",
            body: JSON.stringify(credentials)
        });
    }

    /**
     * Log out current user and clear server session
     */
    async function logout() {
        return await request("/auth/logout", {
            method: "POST"
        });
    }

    /**
     * Get current authenticated user details
     */
    async function getCurrentUser() {
        return await request("/auth/me", {
            method: "GET"
        });
    }

    // -------------------------------------------------------------------------
    // FITNESS TRACKING APIS (User-Specific)
    // -------------------------------------------------------------------------

    /**
     * Fetch fitness record for a specific date (YYYY-MM-DD) for authenticated user
     * Backend returns 0-valued record if date has no record.
     */
    async function getFitnessByDate(dateStr) {
        return await request(`/fitness?record_date=${encodeURIComponent(dateStr)}`, {
            method: "GET"
        });
    }

    /**
     * Fetch full historical fitness records for authenticated user
     * Returns array of { id, user_id, record_date, steps, calories, protein, water }
     */
    async function getFitnessHistory() {
        return await request("/fitness/history", {
            method: "GET"
        });
    }

    /**
     * Save or update a fitness record for authenticated user
     * data: { record_date: "YYYY-MM-DD", steps: int, calories: int, protein: float, water: int }
     */
    async function saveFitness(data) {
        return await request("/fitness", {
            method: "POST",
            body: JSON.stringify(data)
        });
    }

    // -------------------------------------------------------------------------
    // PHASE 3 APIS: Analytics, Goals & Achievements
    // -------------------------------------------------------------------------

    /**
     * Fetch aggregated analytics summary for a period (weekly, monthly, all_time)
     */
    async function getAnalyticsSummary(period = "weekly") {
        return await request(`/analytics/summary?period=${encodeURIComponent(period)}`, {
            method: "GET"
        });
    }

    /**
     * Fetch trend buckets (weekly or monthly)
     */
    async function getAnalyticsTrends(period = "weekly", limit = 12) {
        return await request(`/analytics/trends?period=${encodeURIComponent(period)}&limit=${limit}`, {
            method: "GET"
        });
    }

    /**
     * Fetch user goals (or defaults)
     */
    async function getGoals() {
        return await request("/goals", {
            method: "GET"
        });
    }

    /**
     * Update user goals
     * payload: { steps_goal, calories_goal, protein_goal, water_goal }
     */
    async function updateGoals(data) {
        return await request("/goals", {
            method: "PUT",
            body: JSON.stringify(data)
        });
    }

    /**
     * Fetch goals progress for a specific date (defaults to today)
     */
    async function getGoalsProgress(dateStr) {
        const query = dateStr ? `?record_date=${encodeURIComponent(dateStr)}` : "";
        return await request(`/goals/progress${query}`, {
            method: "GET"
        });
    }

    /**
     * Fetch user achievements with earned status and progress hints
     */
    async function getAchievements() {
        return await request("/achievements", {
            method: "GET"
        });
    }

    // -------------------------------------------------------------------------
    // PHASE 4 APIS: Data Ingestion & ETL Pipeline
    // -------------------------------------------------------------------------

    /**
     * Upload CSV text and receive structural preview, column auto-mapping, and validation diagnostics
     * payload: { filename, csv_content, max_preview_rows }
     */
    async function previewPipeline(payload) {
        return await request("/pipeline/preview", {
            method: "POST",
            body: JSON.stringify(payload)
        });
    }

    /**
     * Execute full ETL pipeline import with custom mapping and duplicate policy
     * payload: { filename, csv_content, column_mapping, duplicate_policy }
     */
    async function importPipeline(payload) {
        return await request("/pipeline/import", {
            method: "POST",
            body: JSON.stringify(payload)
        });
    }

    /**
     * Fetch pipeline execution history for the authenticated user
     */
    async function getPipelineRuns(limit = 50) {
        return await request(`/pipeline/runs?limit=${limit}`, {
            method: "GET"
        });
    }

    /**
     * Fetch metadata for a specific pipeline execution
     */
    async function getPipelineRunDetail(runId) {
        return await request(`/pipeline/runs/${encodeURIComponent(runId)}`, {
            method: "GET"
        });
    }

    /**
     * Fetch row-level error diagnostics for a pipeline execution
     */
    async function getPipelineRunErrors(runId, limit = 200) {
        return await request(`/pipeline/runs/${encodeURIComponent(runId)}/errors?limit=${limit}`, {
            method: "GET"
        });
    }

    /**
     * Returns full download URL for pipeline run errors CSV
     */
    function getPipelineErrorsDownloadUrl(runId) {
        return `${activeBaseUrl}/pipeline/runs/${encodeURIComponent(runId)}/errors/download`;
    }

    /**
     * Phase 5: Fetch scheduler configuration and live status
     */
    async function getSchedulerStatus() {
        return await request("/scheduler/status", { method: "GET" });
    }

    /**
     * Phase 5: Update scheduler configuration (enabled, intervalMinutes)
     */
    async function updateSchedulerConfig(enabled, intervalMinutes) {
        return await request("/scheduler/config", {
            method: "POST",
            body: JSON.stringify({
                enabled: Boolean(enabled),
                interval_minutes: parseInt(intervalMinutes, 10)
            })
        });
    }

    /**
     * Phase 5: Manually trigger automated ETL pipeline execution
     */
    async function executeAutomatedPipeline(triggerType = "manual", records = null) {
        const payload = { trigger_type: triggerType };
        if (records) payload.records = records;
        return await request("/pipeline/execute", {
            method: "POST",
            body: JSON.stringify(payload)
        });
    }

    /**
     * Phase 5: Fetch Data Quality summary and 4-pillar scores
     */
    async function getDataQualitySummary() {
        return await request("/data-quality/summary", { method: "GET" });
    }

    /**
     * Phase 5: Fetch detected anomalies
     */
    async function getDataQualityAnomalies(limit = 50) {
        return await request(`/data-quality/anomalies?limit=${limit}`, { method: "GET" });
    }

    /**
     * Phase 5: Fetch enhanced pipeline monitoring telemetry
     */
    async function getPipelineMonitoring(limit = 20) {
        return await request(`/pipeline/monitoring?limit=${limit}`, { method: "GET" });
    }

    return {
        getBaseUrl,
        setBaseUrl,
        checkHealth,
        register,
        login,
        logout,
        getCurrentUser,
        getFitnessByDate,
        getFitnessHistory,
        saveFitness,
        getAnalyticsSummary,
        getAnalyticsTrends,
        getGoals,
        updateGoals,
        getGoalsProgress,
        getAchievements,
        previewPipeline,
        importPipeline,
        getPipelineRuns,
        getPipelineRunDetail,
        getPipelineRunErrors,
        getPipelineErrorsDownloadUrl,
        getSchedulerStatus,
        updateSchedulerConfig,
        executeAutomatedPipeline,
        getDataQualitySummary,
        getDataQualityAnomalies,
        getPipelineMonitoring,
        getConnectionStatus: () => isConnected,
        getLastCheckedTime: () => lastCheckedTime
    };
})();

// Expose globally for browser usage
window.FitFlowAPI = FitFlowAPI;
