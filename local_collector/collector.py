"""
AlgoSafe — collector.py
The main monitoring loop. Ties everything together.

What this file does:
  1. Every COLLECTION_INTERVAL seconds:
     a. Calls MetricsCollector to get a system snapshot.
     b. Saves the snapshot to SQLite via Storage.
     c. Checks the snapshot against thresholds via AlertMonitor.
     d. Logs what was collected (and any alerts) to the console.
  2. Handles collection errors gracefully — a single failed cycle
     does NOT stop the agent. It logs the error and retries.
  3. Stops cleanly when the user presses Ctrl+C.

Usage:
    from local_collector.collector import Collector
    collector = Collector()
    collector.run()          # starts the loop
    collector.run_once()     # single cycle (useful for scripts and tests)
"""

import time
import logging
from typing import Optional, Dict, Any, List

from local_collector.metrics import MetricsCollector
from local_collector.storage import Storage, DEFAULT_DB_PATH
from local_collector.monitoring import AlertMonitor
from anomaly_detector import AnomalyDetector, AnomalyResult

# How often to collect metrics (in seconds)
COLLECTION_INTERVAL: int = 5

# -----------------------------------------------------------------
# Console logger — shows timestamps and log levels
# Format: "2026-11-20 21:00:00 [AlgoSafe] INFO — ..."
# -----------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AlgoSafe] %(levelname)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("algosafe")


class Collector:
    """
    Orchestrates the AlgoSafe local monitoring agent.

    Brings together:
      - MetricsCollector (reads system stats)
      - Storage (saves to SQLite)
      - AlertMonitor (checks thresholds, deduplicates alerts)

    Args:
        db_path:  Path to the SQLite file. Defaults to data/algosafe.db.
                  Pass ":memory:" in tests for an isolated, temporary database.
        interval: Seconds between collection cycles. Defaults to 5.
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        interval: int = COLLECTION_INTERVAL,
        privacy_gateway: Optional[Any] = None,
        enable_privacy_gateway: bool = True,
        anomaly_detector: Optional[Any] = None,
        enable_anomaly_detector: bool = True,
        event_correlation_engine: Optional[Any] = None,
        enable_event_correlation: bool = True,
    ):
        self.interval = interval
        # Use the provided db_path, or fall back to the default location
        self.storage = Storage(db_path=db_path) if db_path else Storage()
        self.metrics_collector = MetricsCollector()
        self.monitor = AlertMonitor(self.storage)
        self._running = False

        # Phase 3B: Dual-Path Privacy Gateway
        self.enable_privacy_gateway = enable_privacy_gateway
        if enable_privacy_gateway:
            if privacy_gateway is not None:
                self.privacy_gateway = privacy_gateway
            else:
                from privacy_engine.gateway import PrivacyGateway
                self.privacy_gateway = PrivacyGateway()
        else:
            self.privacy_gateway = None

        # Phase 4A: Local AI Anomaly Detector
        self.enable_anomaly_detector = enable_anomaly_detector
        self.last_anomaly_result: Optional[AnomalyResult] = None
        if enable_anomaly_detector:
            if anomaly_detector is not None:
                self.anomaly_detector = anomaly_detector
            else:
                self.anomaly_detector = AnomalyDetector()
            # Bootstrap clean baseline from validated historical records
            try:
                self.anomaly_detector.bootstrap_from_storage(self.storage)
            except Exception as e:
                logger.warning("Anomaly detector bootstrap failed safely: %s", e)
        else:
            self.anomaly_detector = None

        # Phase 4C: Local Root-Cause Analysis & Event Correlation Engine
        self.enable_event_correlation = enable_event_correlation
        self.last_incident_result: Optional[Dict[str, Any]] = None
        if enable_event_correlation:
            if event_correlation_engine is not None:
                self.event_correlation_engine = event_correlation_engine
            else:
                from event_correlation import EventCorrelationEngine
                self.event_correlation_engine = EventCorrelationEngine(storage=self.storage)
        else:
            self.event_correlation_engine = None

    # ------------------------------------------------------------------
    # Single collection cycle
    # ------------------------------------------------------------------

    def run_once(self) -> Dict[str, Any]:
        """
        Perform a single collection cycle:
          1. Collect system metrics (raw).
          2. Save raw metrics to the local database.
          3. Check for threshold alerts (on raw metrics).
          4. Transform into sanitized ExportReadyPayload via PrivacyGateway (in-memory only).
          5. Evaluate AI anomaly detection (local Isolation Forest baseline).
          6. Log results to the console.

        Returns:
            dict with keys:
              - "metric_id"      (int)   : DB row ID of the saved metric.
              - "metric"         (SystemMetrics): The raw collected snapshot.
              - "new_alerts"     (list)  : Any newly created alert dicts.
              - "export_payload" (ExportReadyPayload or None): Sanitized export-ready container.
              - "anomaly_result" (AnomalyResult or None): Output from local anomaly detector.

        Raises:
            RuntimeError: If metric collection fails (e.g. OS permission error).
                          The run() loop catches this and continues.
        """
        # Step 1: Collect — may raise RuntimeError
        metric = self.metrics_collector.collect()

        # Step 2: Save to database (raw local monitoring preserved)
        metric_id = self.storage.save_metric(metric)

        # Step 2b: Automatic recovery — resolve any open 'collector' offline alert
        self.storage.resolve_alert("collector")

        # Step 3: Check thresholds (raw metrics evaluated locally)
        new_alerts: List[Dict[str, Any]] = self.monitor.check(metric)

        # Step 4: Dual-Path Privacy Gateway (in-memory export-ready staging)
        export_payload = None
        if self.enable_privacy_gateway and self.privacy_gateway is not None:
            try:
                export_payload = self.privacy_gateway.sanitize_for_export(metric)
            except Exception:
                # Security Rule: Privacy failure must NEVER interrupt local monitoring or crash agent
                export_payload = None

        # Step 4b: Local AI Anomaly Detection (fail-safe)
        anomaly_result: Optional[AnomalyResult] = None
        if self.enable_anomaly_detector and self.anomaly_detector is not None:
            try:
                anomaly_result = self.anomaly_detector.evaluate(metric, storage=self.storage)
                self.last_anomaly_result = anomaly_result
                if anomaly_result.event_action == "OPENED":
                    logger.warning(
                        "🧠 AI Anomaly Detected [%s, Score: %.2f] — %s",
                        anomaly_result.severity.upper(),
                        anomaly_result.anomaly_score,
                        anomaly_result.explanation,
                    )
                elif anomaly_result.event_action == "UPGRADED":
                    logger.warning(
                        "🧠 AI Anomaly Upgraded [%s, Score: %.2f] — %s",
                        anomaly_result.severity.upper(),
                        anomaly_result.anomaly_score,
                        anomaly_result.explanation,
                    )
                elif anomaly_result.event_action == "RESOLVED":
                    logger.info("🧠 AI Anomaly Auto-Resolved — Baseline telemetry recovered.")
            except Exception as e:
                # Security / Reliability Rule: Anomaly detector error must NEVER interrupt local monitoring
                logger.warning("AI anomaly detection evaluated safely with error: %s", e)

        # Step 5: Log to console
        logger.info(
            "Collected → CPU: %.1f%% | RAM: %.1f%% | Disk: %.1f%% | "
            "↑ %.1f KB/s | ↓ %.1f KB/s | Uptime: %.0fs",
            metric.cpu_percent,
            metric.ram_percent,
            metric.disk_percent,
            metric.net_upload_rate / 1024,    # Convert bytes/s to KB/s for readability
            metric.net_download_rate / 1024,
            metric.uptime_seconds,
        )

        for alert in new_alerts:
            logger.warning("🚨 %s", alert["message"])

        # Step 4c: Local Event Correlation & Root-Cause Analysis (fail-safe)
        incident_result: Optional[Dict[str, Any]] = None
        if self.enable_event_correlation and self.event_correlation_engine is not None:
            try:
                # Detect metric spikes if deviation is significant (z >= 2.0)
                # Evaluated on the standardized feature vector matching FeaturePreprocessor scaling
                metric_spikes: List[Dict[str, Any]] = []
                if (self.anomaly_detector and hasattr(self.anomaly_detector, "model") and
                        getattr(self.anomaly_detector.model, "is_trained", False)):
                    prep = self.anomaly_detector.model.preprocessor
                    if getattr(prep, "is_fitted", False) and prep.feature_means is not None and prep.feature_stds is not None:
                        from anomaly_detector.features import FeaturePreprocessor
                        vec = FeaturePreprocessor.extract_vector(metric)
                        if vec is not None:
                            raw_vals = [
                                metric.cpu_percent,
                                metric.ram_percent,
                                metric.disk_percent,
                                metric.net_upload_rate,
                                metric.net_download_rate,
                            ]
                            names = ["cpu", "ram", "disk", "net_upload", "net_download"]
                            for i, name in enumerate(names):
                                mean = float(prep.feature_means[i])
                                std = float(prep.feature_stds[i])
                                feat_val = float(vec[i])
                                z = (feat_val - mean) / (std + 1e-6)
                                if abs(z) >= 2.0:
                                    if i < 3:
                                        baseline_mean = mean * 100.0
                                    else:
                                        import math
                                        baseline_mean = float(math.expm1(mean))
                                    metric_spikes.append({
                                        "metric_name": name,
                                        "value": float(raw_vals[i]),
                                        "baseline_mean": baseline_mean,
                                        "z_score": z,
                                        "timestamp": metric.timestamp,
                                    })

                # Check for any unresolved threshold alerts in local storage
                open_alerts = self.storage.get_open_alerts()
                active_threshold_alerts = [a for a in open_alerts if a.get("metric_name") != "collector"]

                is_clean = (
                    not new_alerts and
                    not active_threshold_alerts and
                    (anomaly_result is None or (anomaly_result.anomaly_score < 0.50 and not getattr(anomaly_result, "is_anomaly", False))) and
                    not metric_spikes
                )

                incident_result = self.event_correlation_engine.process_cycle(
                    new_alerts=new_alerts,
                    anomaly_result=anomaly_result,
                    metric_spikes=metric_spikes,
                    is_clean_cycle=is_clean,
                    collector_online=True,
                    cycle_timestamp=metric.timestamp,
                )
                self.last_incident_result = incident_result

                for act in incident_result.get("actions", []):
                    if act.startswith("INCIDENT_OPENED"):
                        logger.warning("🔍 Unified Incident Opened — %s", act.split(":", 1)[-1])
                    elif act.startswith("INCIDENT_RESOLVED"):
                        logger.info("✅ Incident Auto-Resolved — Telemetry recovered.")
            except Exception as e:
                # Security / Reliability Rule: Correlation failure must NEVER interrupt local monitoring
                logger.warning("Event correlation evaluated safely with error: %s", e)

        return {
            "metric_id": metric_id,
            "metric": metric,
            "new_alerts": new_alerts,
            "export_payload": export_payload,
            "anomaly_result": anomaly_result,
            "incident_result": incident_result,
        }

    # ------------------------------------------------------------------
    # Continuous monitoring loop
    # ------------------------------------------------------------------

    def run(self):
        """
        Start the continuous monitoring loop.

        - Collects metrics every self.interval seconds.
        - Logs results to the console.
        - Handles individual cycle errors gracefully (logs and retries).
        - Stops cleanly when the user presses Ctrl+C.
        """
        self._running = True
        logger.info(
            "AlgoSafe monitoring agent started. Collecting every %ds. "
            "Data stored in: %s",
            self.interval,
            self.storage.db_path,
        )
        logger.info("Press Ctrl+C to stop.")

        try:
            while self._running:
                try:
                    self.run_once()
                except RuntimeError as e:
                    # A single failed cycle should NOT crash the agent.
                    # Log the error and try again on the next cycle.
                    logger.error("Collection error (will retry next cycle): %s", e)

                time.sleep(self.interval)

        except KeyboardInterrupt:
            # User pressed Ctrl+C — shut down cleanly
            logger.info("AlgoSafe stopped by user. Goodbye.")
            self._running = False

    def stop(self):
        """
        Signal the monitoring loop to stop after the current cycle.
        Useful for programmatic shutdown (e.g. in tests or scripts).
        """
        self._running = False
