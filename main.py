"""
AlgoSafe — main.py
Entry point for the AlgoSafe local monitoring agent.

HOW TO RUN:
    python main.py

WHAT IT DOES:
    - Starts collecting system metrics every 5 seconds.
    - Stores all data in data/algosafe.db (local SQLite file).
    - Prints live metrics to the console.
    - Fires alerts if CPU > 85%, RAM > 85%, or Disk > 90%.
    - Runs until you press Ctrl+C.

PRIVACY:
    - No data is sent to the internet or any cloud service.
    - Only local OS counters are read (CPU, RAM, disk, network).
    - All data stays in the data/ folder on this machine.
"""

from local_collector.collector import Collector


def main():
    """
    Start the AlgoSafe local monitoring agent.
    All configuration uses safe defaults defined in collector.py.
    """
    collector = Collector()
    collector.run()


if __name__ == "__main__":
    main()
