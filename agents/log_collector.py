
import os
import yaml
import pandas as pd
import re
from queue import Queue
import time
import threading
import tailer

# Regex to parse common Apache access log format
LOG_REGEX = re.compile(
    r'(?P<ip>[\d\.]+) - - \[(?P<timestamp>.*?)\] '
    r'"(?P<method>\w+) (?P<path>.*?) (?P<protocol>.*?)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+) ".*?" "(?P<user_agent>.*?)"'
)


class LogCollector:
    def __init__(self, config_path=None):
        if config_path is None:
            config_path = os.path.join(
                os.path.dirname(__file__), "config.yaml"
            )

        self.config = self.load_config(config_path)
        self.log_queue = Queue()
        self.shutdown_event = threading.Event()
        self.log_sources = self.config.get("logs", [])

    def start(self):
        self.threads = []

        for log_source in self.log_sources:
            log_path = log_source.get("path")

            if log_path:
                thread = threading.Thread(
                    target=self._collect_logs_worker,
                    args=(log_path,),
                    daemon=True
                )
                thread.start()
                self.threads.append(thread)
                print(f"Started monitoring: {log_path}")

    def load_config(self, config_path: str) -> dict:
        """Load YAML config with log sources."""
        try:
            with open(config_path, "r", encoding="utf-8") as file:
                return yaml.safe_load(file) or {
                    "logs": [{"path": "test_logs/access.log"}]
                }
        except FileNotFoundError:
            print(f"Config file {config_path} not found. Using default.")
            return {"logs": [{"path": "test_logs/access.log"}]}

    def _collect_logs_worker(self, log_file_path: str):
        """Read existing logs once, then continuously monitor new logs."""

        if os.path.isabs(log_file_path):
            log_file = log_file_path
        else:
            log_file = os.path.join(
                os.path.dirname(__file__), log_file_path
            )

        try:
            # Diagnostic: inspect the actual deployed file.
            with open(
                log_file, "r", encoding="utf-8", errors="replace"
            ) as diagnostic_file:
                diagnostic_lines = diagnostic_file.readlines()

            print(
                f"DIAGNOSTIC: Actual log file path: {os.path.abspath(log_file)}"
            )
            print(
                f"DIAGNOSTIC: Total lines in log file: {len(diagnostic_lines)}"
            )
            print(
                "DIAGNOSTIC: First line: "
                + (diagnostic_lines[0].strip() if diagnostic_lines else "EMPTY")
            )
            print(
                "DIAGNOSTIC: Last line: "
                + (diagnostic_lines[-1].strip() if diagnostic_lines else "EMPTY")
            )

            # Read existing entries and then monitor appended entries.
            with open(
                log_file, "r", encoding="utf-8", errors="replace"
            ) as file:

                queued_count = 0

                for line in file:
                    if self.shutdown_event.is_set():
                        return

                    if line.strip():
                        self.log_queue.put(line.strip())
                        queued_count += 1

                print(f"Collected existing logs from: {log_file}")
                print(
                    f"DIAGNOSTIC: Existing non-empty lines queued: {queued_count}"
                )

                # Monitor newly appended entries.
                for line in tailer.follow(file):
                    if self.shutdown_event.is_set():
                        break

                    if line.strip():
                        self.log_queue.put(line.strip())
                        print("DIAGNOSTIC: New log line added to queue")

        except FileNotFoundError:
            print(f"Log file {log_file} not found.")
        except Exception as e:
            print(f"An error occurred while tailing log file: {e}")

        print(f"Collector worker for {log_file_path} is shutting down.")

    def process_logs(self):
        """Process queued logs into structured records."""
        logs = []
        rejected_count = 0

        while not self.log_queue.empty():
            log = self.log_queue.get()
            match = LOG_REGEX.match(log)

            if match:
                logs.append(match.groupdict())
            else:
                rejected_count += 1
                print(f"Could not parse log line: {log}")

        print(f"DIAGNOSTIC: Successfully parsed lines: {len(logs)}")
        print(f"DIAGNOSTIC: Rejected lines: {rejected_count}")

        return pd.DataFrame(logs)

    def run(self):
        """Main loop to collect and process logs."""
        threads = []

        if not self.log_sources:
            print("No log sources configured. Exiting.")
            return

        for log_source in self.log_sources:
            log_path = log_source.get("path")

            if log_path:
                thread = threading.Thread(
                    target=self._collect_logs_worker,
                    args=(log_path,),
                    daemon=True
                )
                thread.start()
                threads.append(thread)
                print(f"Started monitoring: {log_path}")

        print("Log collector running...")

        while not self.shutdown_event.is_set():
            try:
                df = self.process_logs()

                if not df.empty:
                    print(f"Processed {len(df)} log entries.")
                    print(df.to_dict("records"))

                time.sleep(5)

            except KeyboardInterrupt:
                print("\nShutting down log collector.")
                self.shutdown_event.set()
                break


if __name__ == "__main__":
    collector = LogCollector()
    collector.run()
