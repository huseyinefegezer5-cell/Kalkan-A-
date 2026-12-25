"""Safe QThread worker runner with tracked lifecycle, main-thread callback marshaling, and clean shutdown."""
from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QObject, QThread, Qt, Signal, Slot


class Worker(QObject):
    """Executes a callable on a background QThread and emits finished/failed safely."""

    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, function: Callable[[], Any]):
        super().__init__()
        self.function = function

    @Slot()
    def run(self) -> None:
        try:
            self.finished.emit(self.function())
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class _MainThreadRelay(QObject):
    """Main-thread QObject receiver ensuring worker callbacks ALWAYS run on the GUI thread."""

    def __init__(
        self,
        runner: "AsyncRunner",
        thread: QThread,
        worker: Worker,
        on_success: Callable[[Any], None],
        on_failure: Callable[[str], None] | None,
    ):
        super().__init__(runner)
        self._runner = runner
        self._thread = thread
        self._worker = worker
        self._on_success = on_success
        self._on_failure = on_failure

    @Slot(object)
    def deliver_success(self, payload: Any) -> None:
        if not self._runner._closing:
            self._on_success(payload)

    @Slot(str)
    def deliver_failure(self, message: str) -> None:
        if not self._runner._closing and self._on_failure is not None:
            self._on_failure(message)

    @Slot()
    def cleanup(self) -> None:
        self._runner._release(self._thread, self._worker, self)


class AsyncRunner(QObject):
    """Tracks background QThreads, marshals results onto the GUI thread, and shuts down cleanly."""

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self._active: list[tuple[QThread, Worker, _MainThreadRelay]] = []
        self._closing = False

    @property
    def active_count(self) -> int:
        return len(self._active)

    def _release(self, thread: QThread, worker: Worker, relay: _MainThreadRelay) -> None:
        self._active = [(t, w, r) for (t, w, r) in self._active if t is not thread]
        worker.deleteLater()
        relay.deleteLater()
        thread.deleteLater()

    def run(
        self,
        function: Callable[[], Any],
        on_success: Callable[[Any], None],
        on_failure: Callable[[str], None] | None = None,
    ) -> QThread | None:
        if self._closing:
            return None
        thread = QThread(self)
        worker = Worker(function)
        worker.moveToThread(thread)
        relay = _MainThreadRelay(self, thread, worker, on_success, on_failure)

        thread.started.connect(worker.run)
        # Explicit QueuedConnection to a main-thread QObject guarantees GUI-thread execution.
        worker.finished.connect(relay.deliver_success, Qt.ConnectionType.QueuedConnection)
        worker.failed.connect(relay.deliver_failure, Qt.ConnectionType.QueuedConnection)
        worker.finished.connect(thread.quit)
        worker.failed.connect(thread.quit)
        thread.finished.connect(relay.cleanup, Qt.ConnectionType.QueuedConnection)

        self._active.append((thread, worker, relay))
        thread.start()
        return thread

    def shutdown(self, wait_ms: int = 2000) -> bool:
        """Stop accepting new jobs and wait cleanly for active worker threads to exit."""
        self._closing = True
        all_stopped = True
        for thread, _worker, _relay in list(self._active):
            try:
                if thread.isRunning():
                    thread.requestInterruption()
                    thread.quit()
                    if not thread.wait(max(200, int(wait_ms))):
                        all_stopped = False
            except RuntimeError:
                continue
        if all_stopped:
            self._active.clear()
        return all_stopped


__all__ = ["Worker", "AsyncRunner"]
