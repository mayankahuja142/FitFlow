/**
 * FitFlow - Centralized Same-Origin API Service Module
 * Handles all network requests to the FastAPI backend using relative same-origin
 * paths, HttpOnly session cookie credentials, cold-start wake-up notifications,
 * and structured error reporting.
 */

const FitFlowAPI = (function () {
    const HEALTH_TIMEOUT_MS = 85000;
    const REQUEST_TIMEOUT_MS = 85000;
    const SLOW_WAKEUP_DELAY_MS = 4000;

    let isConnected = false;
    let lastCheckedTime = null;
    let slowWakeupHandler = null;
    let lastRequestWasSlow = false;

    // Clear any stale localhost API override saved in browser storage by older local builds
    function clearLegacyStoredBaseUrl() {
        try {
            localStorage.removeItem("fitflow_api_url");
        } catch (_) { }
    }

    clearLegacyStoredBaseUrl();

    /**
     * Get the active same-origin base URL for display purposes
     */
    function getBaseUrl() {
        clearLegacyStoredBaseUrl();
        if (typeof window !== "undefined" && window.location && window.location.origin) {
            return window.location.origin;
        }
        return "";
    }

    /**
     * Preserved no-op compatibility hook; always enforces same-origin routing
     */
    function setBaseUrl() {
        clearLegacyStoredBaseUrl();
    }

    /**
     * Register a callback invoked when any API request exceeds SLOW_WAKEUP_DELAY_MS
     */
    function setSlowWakeupHandler(handler) {
        slowWakeupHandler = typeof handler === "function" ? handler : null;
    }

    /**
     * Internal fetch helper using relative same-origin paths, credentials,
     * cold-start-tolerant timeout, and slow wake-up detection.
     * Never automatically retries write operations.
     */
    async function request(endpoint, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
        let slowNotified = false;
        lastRequestWasSlow = false;
        const slowTimerId = setTimeout(() => {
            slowNotified = true;
            lastRequestWasSlow = true;
            if (slowWakeupHandler) {
                try {
                    slowWakeupHandler({
                        active: true,
                        endpoint,
                        isHealth: endpoint === "/health",
                        elapsedMs: SLOW_WAKEUP_DELAY_MS
                    });
                } catch (_) { }
            }
        }, SLOW_WAKEUP_DELAY_MS);

        try {
            const targetPath = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
            const isFormData = typeof FormData !== "undefined" && options.body instanceof FormData;
            const requestHeaders = { ...(options.headers || {}) };
            if (!isFormData && !requestHeaders["Content-Type"]) {
                requestHeaders["Content-Type"] = "application/json";
            }
            const response = await fetch(targetPath, {
                ...options,
                credentials: "include", // Essential for HttpOnly session cookie handling
                signal: controller.signal,
                headers: requestHeaders
            });
            clearTimeout(timeoutId);
            clearTimeout(slowTimerId);
            if (slowNotified && slowWakeupHandler) {
                try {
                    slowWakeupHandler({
                        active: false,
                        ok: response.ok,
                        endpoint,
                        isHealth: endpoint === "/health"
                    });
                } catch (_) { }
            }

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
                            errorMsg = errBody.detail.map(e => e.msg || JSON.stringify(e)).join(", ");
                        } else if (errBody.message) {
                            errorMsg = errBody.message;
                        }
                    }
                } catch (_) { }

                const err = new Error(errorMsg);
                err.status = response.status;
                err.detail = detailObj;
                err.wasSlow = slowNotified;
                if (response.status === 502 || response.status === 503 || response.status === 504) {
                    err.isTransientServerError = true;
                }
                throw err;
            }

            isConnected = true;
            lastCheckedTime = new Date();
            return await response.json();
        } catch (err) {
            clearTimeout(timeoutId);
            clearTimeout(slowTimerId);
            if (slowNotified && slowWakeupHandler) {
                try {
                    slowWakeupHandler({
                        active: false,
                        ok: false,
                        endpoint,
                        isHealth: endpoint === "/health"
                    });
                } catch (_) { }
            }
            if (err && err.name === "AbortError") {
                isConnected = false;
                const timeoutErr = new Error(
                    `Request to ${endpoint} timed out after ${Math.round(timeoutMs / 1000)}s. The server may still be waking up.`
                );
                timeoutErr.status = 408;
                timeoutErr.isTimeout = true;
                timeoutErr.wasSlow = slowNotified;
                throw timeoutErr;
            }
            if (err && err.status === undefined) {
                isConnected = false;
                err.isNetworkError = true;
                err.wasSlow = slowNotified;
            }
            throw err;
        }
    }

    /**
     * Check same-origin backend health with cold-start timeout tolerance.
     */
    async function checkHealth() {
        try {
            const data = await request("/health", { method: "GET" }, HEALTH_TIMEOUT_MS);
            if (data && data.status === "healthy") {
                isConnected = true;
                return { ok: true, url: getBaseUrl(), data, wasSlow: lastRequestWasSlow };
            }
            isConnected = false;
            return {
                ok: false,
                url: getBaseUrl(),
                error: "Server responded unexpectedly during health check."
            };
        } catch (e) {
            console.warn("Health check failed:", e.message);
            isConnected = false;
            return {
                ok: false,
                url: getBaseUrl(),
                wasSlow: lastRequestWasSlow,
                isTimeout: Boolean(e.isTimeout),
                isNetworkError: Boolean(e.isNetworkError),
                isTransientServerError: Boolean(e.isTransientServerError),
                error: e.message || "Could not connect to the FitFlow server."
            };
        }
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
     * Upload raw CSV File via multipart/form-data and receive structural preview and auto-mapping
     * file: Browser File/Blob object; options: { filename, maxPreviewRows }
     */
    async function previewPipeline(file, options = {}) {
        const formData = new FormData();
        const filename = options.filename || (file && file.name) || "fitness_data.csv";
        formData.append("file", file, filename);
        formData.append("filename", filename);
        formData.append("max_preview_rows", String(options.maxPreviewRows || 10));
        return await request("/pipeline/preview", {
            method: "POST",
            body: formData
        });
    }

    /**
     * Execute full ETL pipeline import via multipart/form-data without JSON-escaping CSV content
     * file: Browser File/Blob object; options: { filename, columnMapping, duplicatePolicy }
     */
    async function importPipeline(file, options = {}) {
        const formData = new FormData();
        const filename = options.filename || (file && file.name) || "fitness_data.csv";
        formData.append("file", file, filename);
        formData.append("filename", filename);
        formData.append("column_mapping", JSON.stringify(options.columnMapping || {}));
        formData.append("duplicate_policy", options.duplicatePolicy || "skip");
        return await request("/pipeline/import", {
            method: "POST",
            body: formData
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
     * Returns relative same-origin download URL for pipeline run errors CSV
     */
    function getPipelineErrorsDownloadUrl(runId) {
        return `/pipeline/runs/${encodeURIComponent(runId)}/errors/download`;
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
        setSlowWakeupHandler,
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
