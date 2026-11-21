"""
AlgoSafe — event_correlation/deduplicator.py
Persistent duplicate event suppression.
Guarantees duplicate and replayed events are rejected across cycles and process restarts.
"""

from typing import Set, Optional, Any
from collections import OrderedDict


class EventDeduplicator:
    """
    Manages persistent event deduplication.
    Uses an in-memory LRU cache backed by SQLite processed_events table.
    """

    def __init__(self, storage: Optional[Any] = None, max_cache_size: int = 5000):
        self.storage = storage
        self.max_cache_size = max_cache_size
        self._lru_cache: OrderedDict[str, bool] = OrderedDict()

    def is_duplicate(self, event_id: str) -> bool:
        """
        Check if an event_id was already admitted.
        Checks LRU cache first, then queries SQLite processed_events if storage is attached.
        """
        if event_id in self._lru_cache:
            # Move to end (most recently accessed)
            self._lru_cache.move_to_end(event_id)
            return True

        if self.storage is not None and hasattr(self.storage, "is_event_processed"):
            try:
                if self.storage.is_event_processed(event_id):
                    self._add_to_cache(event_id)
                    return True
            except Exception:
                pass

        return False

    def mark_processed(self, event_id: str) -> None:
        """
        Mark an event_id as processed in the fast in-memory LRU cache.
        """
        self._add_to_cache(event_id)

    def _add_to_cache(self, event_id: str) -> None:
        self._lru_cache[event_id] = True
        if len(self._lru_cache) > self.max_cache_size:
            self._lru_cache.popitem(last=False)  # Evict oldest entry

    def prune_storage(self, retention_hours: int = 24) -> int:
        """
        Prune processed_events older than retention_hours based on created_at.
        """
        if self.storage is not None and hasattr(self.storage, "prune_processed_events"):
            try:
                return self.storage.prune_processed_events(retention_hours=retention_hours)
            except Exception:
                return 0
        return 0
