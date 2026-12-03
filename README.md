# FitFlow: Fitness Data Pipeline and Analytics Dashboard

FitFlow is a local web application for recording daily fitness metrics,
viewing personal analytics, and importing fitness data from CSV files.
It combines a plain HTML/CSS/JavaScript dashboard with a FastAPI backend
and a SQLite database. Its five implementation phases progress from user
sessions to data-pipeline monitoring.

## Table of Contents

-   [Project Overview](#project-overview)
-   [Problem Statement](#problem-statement)
-   [Project Objectives](#project-objectives)
-   [Key Features](#key-features)
-   [Phase-wise Implementation](#phase-wise-implementation)
-   [Technology Stack](#technology-stack)
-   [System Architecture](#system-architecture)
-   [Project Folder Structure](#project-folder-structure)
-   [Database Design and Tables](#database-design-and-tables)
-   [API Endpoints](#api-endpoints)
-   [Data Pipeline Workflow](#data-pipeline-workflow)
-   [Data Quality Scoring
    Methodology](#data-quality-scoring-methodology)
-   [Anomaly Detection Methodology](#anomaly-detection-methodology)
-   [Installation Requirements](#installation-requirements)
-   [Step-by-Step Setup for Windows](#step-by-step-setup-for-windows)
-   [Run the Backend](#run-the-backend)
-   [Run the Frontend](#run-the-frontend)
-   [Access the Application and Swagger
    UI](#access-the-application-and-swagger-ui)
-   [How to Use the Application](#how-to-use-the-application)
-   [Upload a Sample Dataset](#upload-a-sample-dataset)
-   [Automated Testing and Test
    Coverage](#automated-testing-and-test-coverage)
-   [Troubleshooting and Common
    Errors](#troubleshooting-and-common-errors)
-   [Current Limitations](#current-limitations)
-   [Future Scope](#future-scope)

## Project Overview

FitFlow lets a user log steps, calories, protein, and water for a date,
then review the information in a dashboard. Users can inspect weekly,
monthly, and all-time summaries, compare activity over time, set
personal goals, and track milestones. CSV import supports preview and
column mapping before records are validated and saved.

The backend exposes a JSON API and stores data locally in SQLite.
Account-specific records and pipeline diagnostics are separated by user.
The dashboard is a static frontend; it communicates with the backend
over HTTP.

## Problem Statement

Fitness information is often recorded across separate devices,
spreadsheets, or applications. This makes it harder to review a
consistent history, compare progress with personal targets, and notice
incomplete or unusual values when importing data. FitFlow provides a
small, local system to record, summarize, and validate these metrics in
one place.

## Project Objectives

-   Provide registration, login, logout, and user-specific sessions.
-   Record daily fitness metrics and retrieve a user's history.
-   Summarize activity and show weekly or monthly trends.
-   Let users define goals and view progress and earned achievements.
-   Preview, validate, and import CSV data with row-level diagnostics.
-   Run an optional backend-process scheduler and report data quality,
    anomalies, and pipeline activity.

## Key Features

  -----------------------------------------------------------------------
  Area                                Implemented behavior
  ----------------------------------- -----------------------------------
  Accounts                            Registration and login, bcrypt
                                      password hashes, server-side
                                      sessions, and logout

  Fitness logs                        Per-user daily steps, calories,
                                      protein, and water records

  Dashboard                           Date selection, summary cards,
                                      history, and Chart.js
                                      visualizations

  Progress                            Weekly/monthly/all-time summaries,
                                      configurable goals, goal progress,
                                      streaks, and achievements

  CSV pipeline                        CSV preview, automatic column
                                      suggestions, editable mapping,
                                      validation, duplicate handling, run
                                      history, and downloadable error
                                      reports

  Monitoring                          Pipeline telemetry, four-pillar
                                      quality reports, anomaly
                                      explanations, and scheduler status
  -----------------------------------------------------------------------

These features are implemented in the checked-in source files. The
[Future Scope](#future-scope) section describes proposed additions that
are **not** currently implemented.

## Phase-wise Implementation

### Phase 1: Authentication and User Sessions

The backend provides registration, login, logout, and current-user
endpoints. Passwords are stored as bcrypt hashes. Successful
authentication creates a server-managed session in SQLite and sets the
`fitflow_session` HttpOnly cookie; sessions expire after seven days. The
frontend keeps the session cookie with its API requests.

### Phase 2: Fitness Records and Data Management

Authenticated users can create or update one daily record for a date,
retrieve a record by date, and list their history. A unique constraint
on `(user_id, record_date)` supports one record per user per day. The
backend scopes fitness queries to the signed-in user.

### Phase 3: Analytics, Goals, Achievements and Trends

-   Summary periods: weekly, monthly, and all-time.
-   Trend buckets: weekly or monthly.
-   Per-user goals for steps, calories, protein, and water, with
    date-specific progress.
-   Achievement status for milestones such as a first log, goal
    completion, step counts, active weeks, and multi-day streaks.

### Phase 4: CSV Upload, Validation and ETL Pipeline

The browser reads a selected CSV file and sends its text to the API as
JSON. A preview reports headers, suggested field mappings, sample rows,
missing values, validation results, and likely duplicates without
importing data. The user can confirm or change the mapping, then import.
Import supports `skip` and `upsert` duplicate policies; rows that fail
validation are reported, and pipeline runs and row errors are stored for
later review. The import operation uses a SQLite transaction.

Supported destination fields are `record_date`, `steps`, `calories`,
`protein`, and `water`. The source headers can use common aliases such
as `activity_date`, `step_count`, `calories_burned`, `protein_g`, and
`water_ml`.

### Phase 5: Automated Scheduling, Data Quality, Anomaly Detection and Monitoring

An authenticated user can configure a recurring interval (1--10,080
minutes) or start an automated pipeline run manually. The backend
records run duration, trigger type, quality score, row counts, and
warnings. Data quality and anomaly results are available in the
monitoring dashboard.

The scheduler is an **in-process asynchronous task** managed by the
FastAPI application. It polls configuration while the backend is
running; it is not a separate service or a durable operating-system job.
**It only runs while the backend process is active.** Stopping or
restarting the backend stops the current scheduler loop; starting it
again resumes only when the stored configuration is enabled.

## Technology Stack

  -----------------------------------------------------------------------
  Technology                          Use in FitFlow
  ----------------------------------- -----------------------------------
  Python                              Backend language and
                                      standard-library SQLite access

  FastAPI                             JSON API, request validation, and
                                      interactive OpenAPI documentation

  Pydantic                            API request and response data
                                      validation

  bcrypt                              Password hashing

  SQLite                              Local relational storage in
                                      `fitflow.db`

  HTML5 and CSS3                      Static dashboard markup and styling

  Vanilla JavaScript                  Dashboard behavior and API requests

  Chart.js                            Activity charts, loaded by the page
                                      from jsDelivr

  Google Fonts                        Plus Jakarta Sans font, loaded by
                                      the page from Google Fonts

  pytest and Starlette TestClient     Automated API and behavior tests
  -----------------------------------------------------------------------

The project has no JavaScript package manifest or frontend build step.
The frontend uses external CDN resources for Chart.js and the font.

## System Architecture

``` mermaid
flowchart LR
    U[User's browser]
    FS[Static file server<br/>127.0.0.1:3000]
    UI[HTML, CSS, vanilla JS<br/>Chart.js]
    API[FastAPI backend<br/>127.0.0.1:8001]
    DB[(SQLite<br/>fitflow.db)]
    SCH[In-process async scheduler]

    U --> FS
    FS --> UI
    UI <-->|JSON requests and responses| API
    API <--> DB
    API --> SCH
    SCH -->|scheduled ETL| DB
```

In the local setup, a static server serves `index.html`, `style.css`,
`api.js`, and `script.js`. The browser calls the backend at
`http://127.0.0.1:8001`. The backend reads and writes `fitflow.db`
beside `main.py`. The scheduler runs inside that backend process.

## Project Folder Structure

This is the project directory containing `main.py` and `index.html`:

``` text
FitFlow/
├── .gitignore
├── .vscode/
│   └── settings.json
├── README.md
├── main.py
├── api.js
├── script.js
├── style.css
├── index.html
├── requirements.txt
├── sample_fitness_import.csv
├── sample_fitness_with_errors.csv
├── test_phase2.py
├── test_phase3.py
├── test_phase4.py
└── test_phase5.py
```

The SQLite database and `.venv/` directory are local runtime artifacts,
not source files to publish. The application creates or migrates
`fitflow.db` beside `main.py` when the backend module is loaded. Local
database backups are not required for a fresh setup.

The repository includes a `.gitignore` file to keep local virtual
environments, Python cache files, environment files, and SQLite database
files out of version control. The database is created locally when the
backend starts; it is not included in the GitHub repository.

## Database Design and Tables

FitFlow uses SQLite with foreign-key relationships and user-specific
queries. Initialization creates missing tables and applies the Phase
1-to-5 schema migrations. The current schema contains these application
tables:

  -----------------------------------------------------------------------
  Table                               Main data
  ----------------------------------- -----------------------------------
  `users`                             User ID, full name, unique email,
                                      bcrypt password hash, and creation
                                      time

  `sessions`                          Session ID, owning user, creation
                                      time, and expiration time

  `fitness_records`                   User, date, steps, calories,
                                      protein, and water; unique per user
                                      and date

  `user_goals`                        Per-user targets for the four
                                      fitness metrics and last update
                                      time

  `user_achievements`                 Achievement key, name, description,
                                      and earned time for each user

  `pipeline_runs`                     CSV or automated run details,
                                      status, row counts, timestamps, and
                                      Phase 5 telemetry

  `pipeline_run_errors`               Row number, field, reason, and raw
                                      row data for a failed or rejected
                                      import row

  `scheduler_config`                  Per-user enabled state, interval,
                                      and last/next run times

  `data_quality_reports`              Overall and per-pillar scores,
                                      counts, detailed diagnostics, and
                                      report time

  `detected_anomalies`                Metric/date/value, detection
                                      method, severity, baseline values,
                                      and explanation
  -----------------------------------------------------------------------

`pipeline_runs` includes Phase 5 telemetry fields such as
`trigger_type`, `duration_ms`, `quality_score`, warning count, and
examined/valid/invalid/inserted/updated/skipped record counts. Internal
SQLite tables such as `sqlite_sequence` are managed by SQLite and are
not application data tables.

## API Endpoints

All endpoints are served from `http://127.0.0.1:8001`. Unless marked
**Public**, the endpoints below require an authenticated session. The
frontend uses the session cookie; the backend also supports session
identifiers through supported authentication headers. Request and
response schemas are available in Swagger.

  -------------------------------------------------------------------------------------------------------------
  Method            Endpoint                                                Access            Description
  ----------------- ------------------------------------------------------- ----------------- -----------------
  `GET`             `/`                                                     Public            Basic API service
                                                                                              information

  `GET`             `/health`                                               Public            Health status

  `POST`            `/auth/register`                                        Public            Register an
                                                                                              account

  `POST`            `/auth/login`                                           Public            Authenticate and
                                                                                              create a session

  `POST`            `/auth/logout`                                          Authenticated     Invalidate the
                                                                                              current session

  `GET`             `/auth/me`                                              Authenticated     Return the
                                                                                              current user's
                                                                                              profile

  `POST`            `/fitness`                                              Authenticated     Create or update
                                                                                              a daily fitness
                                                                                              record

  `GET`             `/fitness?record_date=YYYY-MM-DD`                       Authenticated     Get the user's
                                                                                              record for a date

  `GET`             `/fitness/history`                                      Authenticated     List the user's
                                                                                              fitness history

  `GET`             `/analytics/summary?period=weekly\|monthly\|all_time`   Authenticated     Return aggregate
                                                                                              metrics for a
                                                                                              period

  `GET`             `/analytics/trends?period=weekly\|monthly&limit=12`     Authenticated     Return
                                                                                              time-bucketed
                                                                                              activity trends

  `GET`             `/goals`                                                Authenticated     Read goals, using
                                                                                              defaults if none
                                                                                              have been saved

  `PUT`             `/goals`                                                Authenticated     Save or replace
                                                                                              the user's metric
                                                                                              goals

  `GET`             `/goals/progress?record_date=YYYY-MM-DD`                Authenticated     Compare a date's
                                                                                              activity with the
                                                                                              user's goals

  `GET`             `/achievements`                                         Authenticated     Return earned
                                                                                              achievements and
                                                                                              progress status

  `POST`            `/pipeline/preview`                                     Authenticated     Preview CSV
                                                                                              structure,
                                                                                              mappings, and
                                                                                              validation

  `POST`            `/pipeline/import`                                      Authenticated     Validate and
                                                                                              import CSV rows
                                                                                              using the
                                                                                              selected mapping
                                                                                              and duplicate
                                                                                              policy

  `GET`             `/pipeline/runs?limit=50`                               Authenticated     List the user's
                                                                                              pipeline runs

  `GET`             `/pipeline/runs/{run_id}`                               Authenticated     Get one of the
                                                                                              user's pipeline
                                                                                              run details

  `GET`             `/pipeline/runs/{run_id}/errors?limit=200`              Authenticated     List row-level
                                                                                              errors for a run

  `GET`             `/pipeline/runs/{run_id}/errors/download`               Authenticated     Download a CSV of
                                                                                              row-level errors

  `GET`             `/scheduler/status`                                     Authenticated     Read scheduler
                                                                                              configuration and
                                                                                              process status

  `POST`            `/scheduler/config`                                     Authenticated     Enable/disable
                                                                                              scheduling and
                                                                                              set its interval

  `POST`            `/pipeline/execute`                                     Authenticated     Trigger an
                                                                                              automated
                                                                                              pipeline run

  `GET`             `/data-quality/summary`                                 Authenticated     Read the latest
                                                                                              quality score and
                                                                                              report history

  `GET`             `/data-quality/anomalies?limit=50`                      Authenticated     List detected
                                                                                              anomalies and
                                                                                              explanations

  `GET`             `/pipeline/monitoring?limit=20`                         Authenticated     List recent run
                                                                                              telemetry
  -------------------------------------------------------------------------------------------------------------

CSV preview and import accept JSON containing `filename` and
`csv_content`. Import also accepts a `column_mapping` object and
`duplicate_policy` (`skip` or `upsert`). Automated execution accepts a
`trigger_type` and can optionally accept records. See `/docs` for exact
field validation and response models.

## Data Pipeline Workflow

``` mermaid
flowchart TD
    A[Choose a CSV in the browser] --> B[Read CSV text]
    B --> C[POST /pipeline/preview]
    C --> D[Detect headers and suggest mappings]
    D --> E[Preview rows, missing values, duplicates, and validation]
    E --> F[Confirm mapping and duplicate policy]
    F --> G[POST /pipeline/import]
    G --> H{Validate each row}
    H -->|Valid| I[Insert or update fitness record]
    H -->|Invalid| J[Record row-level diagnostic]
    I --> K[Commit import and store run summary]
    J --> K
    K --> L[Review run history or download errors]
```

The preview stage does not alter fitness records. During import, date
and metric values are parsed and validated, duplicate dates are handled
according to the selected policy, accepted data is written to SQLite,
and run/error details are saved. The error-download endpoint sanitizes
values intended for spreadsheet use.

## Data Quality Scoring Methodology

The Phase 5 quality evaluator calculates four scores from 0 to 100 and
weights them equally:

  ------------------------------------------------------------------------
  Pillar                                      Weight What is evaluated
  --------------------- ---------------------------- ---------------------
  Completeness                                   25% Missing or empty
                                                     values among date,
                                                     steps, calories,
                                                     protein, and water

  Validity                                       25% Invalid date/metric
                                                     values, non-numeric
                                                     values, and metric
                                                     bounds

  Consistency                                    25% Logical
                                                     contradictions, such
                                                     as at least 20,000
                                                     steps with zero
                                                     calories

  Uniqueness                                     25% Distinct valid dates
                                                     compared with the
                                                     total number of
                                                     records
  ------------------------------------------------------------------------

The overall score is the arithmetic mean of the four pillar scores. Each
pillar is rounded to one decimal place and bounded to 0--100. The
implemented metric bounds are steps `0–200,000`, calories `0–20,000`,
protein `0–1,000 g`, and water `0–20,000 ml`. Consistency checks also
flag at least 5,000 calories with both zero steps and zero water.

For `n` input rows, the implementation uses these component formulas
(scores are clamped to 0--100):

``` text
Completeness = 100 × (1 − missing_fields / (5 × n))
Validity     = 100 × (1 − invalid_fields / (4 × n))
Consistency  = 100 × (1 − inconsistencies / n)
Uniqueness   = 100 × (distinct_valid_dates / n)
Overall      = (Completeness + Validity + Consistency + Uniqueness) / 4
```

For an empty input, each score is set to 100 directly. Date errors
contribute to `invalid_fields`, while the validity denominator remains
four metric fields per row, as implemented.

The report includes counts and issue details, not just a score.

## Anomaly Detection Methodology

Detection evaluates non-negative steps, calories, protein, and water
values. It flags values for review and stores an explanation; it does
not change or delete fitness records.

-   With fewer than five usable values for a metric, fixed thresholds
    are used: steps above 35,000 (critical at 60,000), calories above
    6,000 (critical at 9,000), water above 8,000 ml (critical at 12,000
    ml), and protein above 350 g (critical at 500 g). Values below the
    first threshold are not flagged.
-   With at least five usable values for a metric, it calculates a mean
    and sample standard deviation. An absolute Z-score of at least 2.5
    is flagged; severity is critical at 3.5 or greater and warning
    otherwise.
-   If the Z-score rule did not flag a value, the implementation checks
    the 1.5-IQR fences. An IQR outlier is flagged as a warning.

Results include the date, metric, value, method, severity, explanation,
and baseline statistics when applicable. These are heuristic checks for
conspicuous values, not medical advice or a clinical assessment.

## Installation Requirements

-   Windows with PowerShell.
-   Python installed and available as `py` or `python`.
-   Internet access when installing Python packages and loading the
    page's external Chart.js/font resources.
-   A modern browser.

The `requirements.txt` file lists the Python packages needed to run the
backend and test suite: FastAPI, Uvicorn, bcrypt, `email-validator`,
pytest, and httpx. Install them from the project directory using the
setup commands below.

## Step-by-Step Setup for Windows

Open PowerShell in the directory containing `main.py` and `index.html`,
then create and activate a virtual environment:

``` powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation scripts, allow it only for the current
PowerShell process, then activate:

``` powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

You can also run commands using `.\.venv\Scripts\python.exe` without
activating the environment. Keep the environment active in each terminal
where you run the backend or tests.

## Run the Backend

In the first PowerShell terminal, from the project directory with the
virtual environment activated:

``` powershell
python -m uvicorn main:app --reload --host 127.0.0.1 --port 8001
```

Uvicorn imports `main.py`; the application initializes or migrates the
SQLite database as part of that import. Keep this terminal open while
using the app. Stop the backend with `Ctrl+C`.

## Run the Frontend

Open a **second** PowerShell terminal, navigate to the same project
directory, and serve the static frontend:

``` powershell
python -m http.server 3000 --bind 127.0.0.1
```

This is a simple static file server; no Node.js build or package
installation is required. Keep this terminal open separately from the
backend terminal. Stop it with `Ctrl+C`.

## Access the Application and Swagger UI

-   **Frontend:** <http://127.0.0.1:3000>
-   **Backend health:** <http://127.0.0.1:8001/health>
-   **Swagger UI:** <http://127.0.0.1:8001/docs>

The frontend's default API base URL is `http://127.0.0.1:8001`. Use the
dashboard's API settings if you deliberately run the backend on another
supported local port.

## How to Use the Application

1.  Open the frontend and register an account, then sign in.
2.  Select a date and enter steps, calories, protein, and water. Save
    the daily activity record.
3.  Use the dashboard and activity history to review recorded metrics.
4.  Open analytics to view summaries and weekly/monthly trends.
5.  Edit goals to compare activity with personal targets; check goal
    progress and achievements.
6.  To import data, open the CSV pipeline area, choose a file, review
    the preview and field mapping, select a duplicate policy, and run
    the import.
7.  Open monitoring to review pipeline runs, quality scores, anomaly
    explanations, and scheduler status. Scheduling is optional and only
    runs while the backend remains active.

Some user-specific screens require a signed-in session. An
unauthenticated visitor can use the registration/login controls to
create or access an account.

## Upload a Sample Dataset

Two sample CSV files are included:

-   `sample_fitness_import.csv` is the clean sample. Its headers are
    `activity_date`, `step_count`, `calories_burned`, `protein_g`, and
    `water_ml`; the dates use `DD-MM-YYYY`, which the backend parser
    accepts and normalizes to ISO dates.
-   `sample_fitness_with_errors.csv` contains examples such as negative
    steps, an invalid date, and a non-numeric calorie value. Use it to
    inspect preview validation and row-level error reporting.

To try an import, sign in, open the CSV upload/pipeline section, select
`sample_fitness_import.csv`, review the suggested mappings, and import
using the default duplicate policy (`skip`) or choose `upsert` to
replace an existing record for the same date. Use the file with errors
to see rejected rows and diagnostics. CSV upload is sent as text in a
JSON request; it is not a multipart file-upload endpoint.

## Automated Testing and Test Coverage

The provided phase test files contain 73 pytest test functions in total:

  --------------------------------------------------------------------------
  File                                    Test cases Main coverage
  --------------------- ---------------------------- -----------------------
  `test_phase2.py`                                12 Public endpoints,
                                                     registration/login
                                                     validation,
                                                     authentication, fitness
                                                     records/history, user
                                                     isolation, logout, and
                                                     preservation of legacy
                                                     data

  `test_phase3.py`                                29 Regression checks,
                                                     summaries/trends, goals
                                                     and validation, goal
                                                     progress,
                                                     achievements/streaks,
                                                     and user isolation

  `test_phase4.py`                                17 CSV preview/import,
                                                     mappings, validation,
                                                     duplicates, run
                                                     history, error CSV, and
                                                     user isolation

  `test_phase5.py`                                15 Scheduler
                                                     configuration,
                                                     automated pipeline,
                                                     quality scoring,
                                                     anomalies, telemetry,
                                                     errors, regression
                                                     behavior, and user
                                                     isolation
  --------------------------------------------------------------------------

The phase fixtures point test requests at temporary SQLite databases,
using available phase backup copies when present. There is no separate
`test_phase1.py`; authentication and earlier behavior are exercised by
the Phase 2 tests and later regression tests. The suite does not
configure or report a line-coverage percentage.

From the project directory with the virtual environment active, run:

``` powershell
python -m pytest -q test_phase2.py test_phase3.py test_phase4.py test_phase5.py
```

At README preparation, this command completed with **73 passed**. It
emitted deprecation warnings from the current Starlette
test-client/httpx integration and FastAPI startup/shutdown event hooks;
those warnings did not fail the tests.

## Troubleshooting and Common Errors

  ------------------------------------------------------------------------
  Symptom                             Check
  ----------------------------------- ------------------------------------
  `No module named ...`               Confirm the `.venv` virtual
                                      environment is active and install
                                      packages with
                                      `pip install -r requirements.txt`.

  PowerShell refuses to activate      Use the process-scoped
  `.venv`                             execution-policy command above, or
                                      invoke `.\.venv\Scripts\python.exe`
                                      directly.

  Frontend says it cannot reach the   Start the backend terminal and check
  API                                 `http://127.0.0.1:8001/health`.
                                      Confirm the dashboard API setting
                                      points to port `8001`.

  Port 8001 or 3000 is already in use Stop the process using that port or
                                      select another local port and update
                                      the frontend API setting if the
                                      backend port changes.

  Frontend looks unstyled or          Serve the folder over HTTP instead
  charts/fonts are missing            of opening `index.html` directly.
                                      Chart.js and the font are loaded
                                      from external CDNs and need network
                                      access.

  A protected API request returns     Sign in again; the session is stored
  `401`                               server-side and expires after seven
                                      days.

  CSV rows are rejected               Review the preview mapping, date
                                      format, numeric values, and
                                      row-level error report. Dates must
                                      be parseable and metric values must
                                      meet the backend's bounds.

  Scheduled runs do not happen after  The scheduler is in-process; restart
  closing the terminal                the backend and keep it running. It
                                      is not an independent persistent
                                      worker.
  ------------------------------------------------------------------------

## Current Limitations

-   SQLite and the API run locally; the project does not currently
    provide a hosted or distributed deployment.
-   The scheduler lives in one FastAPI process and stops when that
    process stops. It is not a multi-worker distributed job system.
-   CSV data is submitted as request-body text and stored in the local
    database; no cloud object storage is implemented.
-   The frontend is static and has no build pipeline or JavaScript
    dependency manifest.
-   Chart.js and the dashboard font are external resources, so those UI
    resources may be unavailable without internet access.
-   The provided metrics and anomaly thresholds are simple fitness
    tracking heuristics, not a substitute for professional health
    guidance.

## Future Scope

The architecture notes in the frontend identify a distributed message
broker and cloud blob storage as future work, not implemented features.
Possible next steps include:

-   Replace the single-process scheduler with a durable distributed
    worker system such as Celery with Redis for multi-worker
    deployments.
-   Store uploaded source files in cloud object storage such as Amazon
    S3 when deploying beyond local SQLite.
-   Add deployment-specific configuration, operational monitoring, and
    documented backup/restore procedures.
-   Maintain a populated, versioned dependency manifest so installations
    are repeatable.

The first two items extend the future-scope direction already noted in
the project; the latter items are additional suggestions, not existing
functionality.
