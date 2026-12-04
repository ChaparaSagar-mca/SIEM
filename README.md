# SIEM Lite – Security Information and Event Management with AI-Based Log Analysis

SIEM Lite is a lightweight Security Information and Event Management (SIEM) application that collects web-server access logs, processes and stores events, applies rule-based detection, compares predictions from multiple machine-learning models, and presents monitoring information through a web dashboard.

The project combines operational log monitoring with security-event analysis. Its purpose is to help an administrator review incoming activity, identify potentially suspicious behaviour, inspect generated alerts, and compare machine-learning classifications.

## Table of Contents

- [Project Overview](#project-overview)
- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Log Collection and Processing Workflow](#log-collection-and-processing-workflow)
- [Understanding Processing Success Rate](#understanding-processing-success-rate)
- [Security Detection](#security-detection)
- [Machine-Learning Analysis](#machine-learning-analysis)
- [Dashboard](#dashboard)
- [Database Design](#database-design)
- [Project Structure](#project-structure)
- [Technology Stack](#technology-stack)
- [Local Setup](#local-setup)
- [API Endpoints](#api-endpoints)
- [Dataset and Model Evaluation](#dataset-and-model-evaluation)
- [Deployment](#deployment)
- [Limitations and Scope](#limitations-and-scope)

## Project Overview

Traditional log review can require administrators to inspect a large number of records manually. SIEM Lite provides a centralized workflow for collecting configured log sources, parsing access-log entries, storing processed records, generating rule-based alerts, and applying machine-learning classifiers.

The application presents operational and security information separately:

- **Operational monitoring** indicates whether the SIEM pipeline is successfully processing incoming log records.
- **Security monitoring** presents alerts and machine-learning predictions that may indicate suspicious activity.

Keeping these measurements separate is important. A security event can be detected successfully even when the event itself describes an unsuccessful login or an application/server error.

## Key Features

- Configurable log-source monitoring through `agents/config.yaml`.
- Collection of existing log entries followed by continuous monitoring of newly appended entries.
- Parsing of supported web-server access-log records.
- SQLite storage for collected logs, alerts, processing outcomes, and machine-learning predictions.
- Event fingerprinting to prevent duplicate log records from being processed as new events.
- Rule-based alert generation for selected HTTP access patterns.
- Comparison of five machine-learning classifiers.
- Dashboard cards and visualizations for operational and security monitoring.
- Security Logs page with searchable, paginated log records.
- REST API endpoints for dashboard statistics, alerts, logs, and model predictions.

## System Architecture

The application is organized into the following main components:

| Component | Responsibility |
|---|---|
| Log Collector – `agents/log_collector.py` | Reads configured log files, parses supported access-log entries, and monitors appended records. |
| Log Configuration – `agents/config.yaml` | Defines the log file paths monitored by the collector. |
| Flask Backend – `server/analyzer.py` | Coordinates log processing, rule-based analysis, database operations, and REST API responses. |
| AI Integration – `ai-integration/integrator.py` | Loads the configured machine-learning components and obtains predictions from the comparison models. |
| React Dashboard – `dashboard/src/App.js` | Displays dashboard metrics, alerts, and visual monitoring information. |
| Security Logs Page – `dashboard/src/SecurityLogs.js` | Presents collected log records with search and pagination functionality. |
| SQLite Database – `siem_data.db` | Persists logs, alerts, processing results, and model predictions. |

### High-Level Processing Flow

1. The log collector reads the configured access-log source.
2. New log lines are parsed into structured fields such as timestamp, IP address, HTTP method, request path, status code, and user agent.
3. The backend checks an event fingerprint to avoid treating duplicate records as new events.
4. A new event is stored in the SQLite database.
5. The configured machine-learning models generate predictions for the event.
6. Rule-based checks evaluate selected request patterns and create alerts when applicable.
7. The processing outcome is recorded as successful or failed.
8. The dashboard retrieves database-backed information through the REST API.

## Log Collection and Processing Workflow

The collector is configured through `agents/config.yaml`. The current example configuration monitors:

```yaml
logs:
  - path: test_logs/access.log
```

The collector first reads existing entries in the configured file and then follows the file for newly appended lines. The current parser is designed for the supported common web-server access-log format.

For each newly accepted event, the backend uses a SHA-256 fingerprint derived from the event fields. This helps prevent identical entries from being inserted and counted repeatedly as new processing attempts.

A parsed record is treated as successfully processed when the configured processing operation completes, including the required database operations and the enabled analysis steps. If an exception interrupts processing of an individual parsed record, the backend records a failed processing outcome with an error message.

**Current implementation note:** the collector currently prints a message when a line does not match its access-log parser and skips that line before it reaches the backend processing worker. Such parser-rejected lines are therefore not currently guaranteed to appear as failed rows in `processing_results`. The processing success-rate metric reflects the outcomes that the backend actually records in that table. To include parser-rejected lines in the failure-rate calculation, the collector would need to pass those failures to the backend and record them explicitly.

## Understanding Processing Success Rate

### Processing reliability is different from threat detection

The Processing Success Rate measures the reliability of the SIEM processing pipeline. It does **not** measure how many incoming logs are normal, suspicious, malicious, or unsuccessful at the application level.

For example, a failed login attempt may be a security-relevant event. If SIEM Lite successfully collects that record, analyzes it, stores the required results, and completes the processing workflow, the processing outcome is successful.

Similarly, an HTTP 500 response appearing in an access log describes the response returned by the monitored application or server. It does not, by itself, mean that SIEM Lite failed to process the log.

By contrast, a malformed or unreadable record that cannot be parsed, a database write failure, or an exception in the processing pipeline can represent an SIEM processing failure when the record's processing operation cannot be completed.

| Incoming record or condition | SIEM outcome | Processing result |
|---|---|---|
| Normal login or request | Collected, analyzed, and stored | Successful |
| Failed login attempt | Successfully examined and, where applicable, flagged | Successful |
| Suspicious network request | Successfully analyzed and classified | Successful |
| Malware-related event | Successfully analyzed by the configured detection workflow | Successful |
| HTTP 500 response in the source log | The application error is recorded and analyzed successfully | Successful |
| Unreadable or unsupported record that cannot be processed | Processing cannot be completed | Failed |
| Database write exception | Required data cannot be persisted | Failed |
| Processing or analysis pipeline exception | The required processing operation is interrupted | Failed |

The backend calculates the metric from recorded processing outcomes:

\[
\text{Processing Success Rate} =
\frac{\text{Successful Processing Attempts}}
{\text{Total Recorded Processing Attempts}}
\times 100
\]

Where:

\[
\text{Total Attempts} = \text{Successful Attempts} + \text{Failed Attempts}
\]

For example, if 90 processing attempts succeed and 10 fail:

\[
\frac{90}{100}\times100 = 90\%
\]

The dashboard obtains these values from the `processing_results` table. Duplicate event fingerprints are skipped and are not counted as new processing attempts.

**Interpretation:** A high processing success rate indicates that the SIEM pipeline is handling records reliably. It does not mean that the environment is free from threats. A system can have a 100% processing success rate while detecting many suspicious events.

## Security Detection

SIEM Lite includes rule-based checks for selected HTTP access patterns. The current backend includes checks such as:

- HTTP 401 responses, which can generate high-severity unauthorized-login alerts.
- HTTP 401 and 403 responses, which can generate medium-severity potential brute-force alerts.
- Requests for `/admin` or `/wp-admin` paths that return HTTP 404, which can generate medium-severity administrative-page access alerts.

These rules identify patterns that may require investigation. An individual HTTP status code should not automatically be treated as proof of an attack. Alerts are indicators for review and should be interpreted with the surrounding event context.

Rule-based alerts and machine-learning predictions are stored and presented as distinct types of security information.

## Machine-Learning Analysis

SIEM Lite integrates five machine-learning classifiers for comparative event prediction:

1. Random Forest
2. XGBoost
3. Support Vector Machine (SVM)
4. Logistic Regression
5. Gradient Boosting

The integration records the predictions from the comparison models for processed events. The dashboard and prediction API make these model outputs available for review.

The project dataset, `datasets/security_events_v2.csv`, contains 10,000 quality-checked security-event records with the following labels:

- `normal`
- `failed_authentication`
- `suspicious_network_activity`
- `malware_related_activity`
- `unauthorized_access`
- `anomalous_system_activity`

The model evaluation workflow uses a held-out test set and compares the models using accuracy, macro precision, macro recall, and macro F1-score. Confusion matrices are used to inspect class-level prediction behaviour. Reported evaluation values should be taken from the generated experiment results rather than inferred from live dashboard activity.

## Dashboard

The React dashboard presents a consolidated view of SIEM Lite's operational and security information. Dashboard statistics are retrieved from the Flask backend and calculated from SQLite records.

### Main dashboard metrics

| Metric | Meaning |
|---|---|
| Total Logs | Number of log records stored by the application. |
| Total Alerts | Number of rule-based security alerts stored in the database. |
| Processing Success Rate | Percentage of recorded processing attempts that completed successfully. |
| Processing Attempts | Total recorded successful and failed processing outcomes. |
| Predicted Threat Events | Number of prediction records in which at least one of the five model outputs is not `normal`. |

The backend also provides alert-severity counts and recent alerts for dashboard use.

### Dashboard visualizations

The dashboard's charts provide a visual way to review stored monitoring information. Depending on the chart, they can help an administrator understand alert severity distribution, changes in processing activity over time, and differences in the outputs of the machine-learning comparison models.

Charts should be interpreted according to their labels, axes, time range, and underlying data source. A chart of alerts represents generated alerts, not necessarily every suspicious log. Likewise, model prediction results should not be confused with rule-based alerts or processing failures.

### Security Logs page

The Security Logs page provides access to collected log records. It supports searching and pagination so that an administrator can review records without loading the entire log history at once.

## Database Design

SIEM Lite uses SQLite for persistent application data. The main tables include:

| Table | Purpose |
|---|---|
| `logs` | Stores parsed log records and their event fingerprints. |
| `alerts` | Stores rule-generated security alerts, severity, source, and resolution state. |
| `processing_results` | Records successful and failed processing outcomes, including error details for failures. |
| `ml_predictions` | Stores the outputs of the five machine-learning comparison models for each processed log. |

Dashboard operational and security metrics are calculated from these stored records rather than from hard-coded demonstration values.

## Project Structure

The main project directories and files are organized as follows:

```text
SIEM/
├── agents/
│   ├── config.yaml
│   ├── log_collector.py
│   └── test_logs/
│       └── access.log
├── ai-integration/
│   └── integrator.py
├── dashboard/
│   └── src/
│       ├── App.js
│       └── SecurityLogs.js
├── datasets/
│   └── security_events_v2.csv
├── models/
│   └── security_v2/
├── results/
│   └── security_v2/
├── scripts/
│   └── generate_security_dataset.py
├── server/
│   └── analyzer.py
├── tests/
├── render_start.py
├── requirements.txt
└── README.md
```

Some generated model files, local databases, and experiment outputs may be excluded from version control depending on repository configuration.

## Technology Stack

| Area | Technologies |
|---|---|
| Backend | Python, Flask |
| Log processing | Python, pandas, regular expressions |
| Log monitoring | File tailing with the configured collector |
| Database | SQLite |
| Machine learning | scikit-learn, XGBoost |
| Frontend | React, Material UI |
| Data visualization | Chart.js |
| API communication | REST API, JSON |
| Deployment | Render |

## Local Setup

The following steps describe a typical local development setup. Run commands from the project root unless otherwise stated.

### 1. Clone the repository

```bash
git clone https://github.com/ChaparaSagar-mca/SIEM.git
cd SIEM
```

### 2. Create and activate a Python virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script activation, use the appropriate execution policy for your environment or activate the environment from a supported terminal.

**Linux/macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure the log source

Check `agents/config.yaml` and ensure that the configured log file exists. The example configuration uses:

```text
agents/test_logs/access.log
```

The collector expects entries in the access-log format supported by the parser.

### 5. Start the backend

From the project root, run:

```bash
python server/analyzer.py
```

The backend exposes the dashboard and API routes. The health endpoint can be checked at:

```text
http://127.0.0.1:5000/health
```

### 6. Start the React dashboard for development

Open another terminal:

```bash
cd dashboard
npm install
npm start
```

The React development server normally opens at:

```text
http://localhost:3000
```

The frontend API base URL should point to the backend being used. The application supports the `REACT_APP_API_URL` environment variable, with the configured deployed backend URL used as its fallback in the current frontend configuration.

## API Endpoints

The Flask backend provides the following endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Returns backend health information. |
| `GET` | `/api/dashboard` | Returns database-backed dashboard statistics. |
| `GET` | `/api/alerts` | Returns alerts with pagination and optional severity filtering. |
| `GET` | `/api/logs` | Returns processed log records with pagination. |
| `GET` | `/api/ml-predictions` | Returns stored predictions from the five comparison models. |
| `POST` | `/api/analyze` | Applies the rule-based analysis to a supplied log object and stores generated alerts. |

### Example health check

```bash
curl http://127.0.0.1:5000/health
```

### Example dashboard request

```bash
curl http://127.0.0.1:5000/api/dashboard
```

The dashboard response includes alert statistics, processing outcome counts, processing success rate, machine-learning prediction totals, and the source of the metrics.

## Dataset and Model Evaluation

The security-event dataset is used for model development and evaluation. It contains six event classes and 10,000 quality-checked records.

The evaluation compares all five classifiers using the same held-out test set. Preprocessing should be fitted using training data only and then applied to the held-out test data to avoid data leakage.

Recommended evaluation outputs include:

- Accuracy
- Macro precision
- Macro recall
- Macro F1-score
- Confusion matrix for each model

Live dashboard predictions and offline model evaluation results serve different purposes. Dashboard predictions show the output of the configured models for incoming records; evaluation metrics measure model performance on a labelled test dataset.

## Deployment

The backend is configured for deployment on Render using the project entry point `render_start.py`. The deployed backend URL currently used by the frontend is:

```text
https://siem-9hkp.onrender.com
```

```text
https://siem-lite-frontend.onrender.com
```
The frontend API URL must point to the backend deployment that contains the data being monitored. The local SQLite database and the deployed SQLite database are separate environments unless a shared persistence solution is configured. Consequently, local database changes should not be assumed to appear automatically in the deployed dashboard.

After changing backend or frontend code, deploy the corresponding service so that the running application uses the updated version.

## Limitations and Scope

- The current log parser is designed for the configured access-log format; other log formats require suitable parsing support.
- Rule-based detections cover selected HTTP access patterns and should not be interpreted as exhaustive attack detection.
- Machine-learning predictions are model outputs and should be reviewed in context; they are not a guarantee that an event is malicious.
- The processing success rate measures SIEM pipeline execution, not the security quality or normality of incoming events.
- Local and deployed databases maintain separate data unless persistence is deliberately shared.
- The application is a lightweight project implementation and should not be represented as a complete enterprise SIEM replacement.

## Project Repository

GitHub: https://github.com/ChaparaSagar-mca/SIEM
