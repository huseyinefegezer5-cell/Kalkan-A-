"""Interactive QGraphicsView-based Incident Relationship Graph widget (PAKET 3I).

Security & UI Invariants:
- Pure PySide6 `QGraphicsView` / `QGraphicsScene` (zero external graph libraries).
- Strictly read-only (`Tespit != Engelleme`): clicking a node displays sanitized text in the bottom strip only;
  NEVER opens URLs, executes files, or triggers system actions.
- Theme-aware (Light/Dark) and `retranslate_ui(i18n)` preserves the active graph & selected node.
"""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsEllipseItem,
    QGraphicsItem,
    QGraphicsLineItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.engines.incident_graph import GraphData, GraphNode
from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic, sanitize_ui_text
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeMode, ThemeTokens

_NODE_W = 152.0
_NODE_H = 44.0


class _ClickableRectNode(QGraphicsRectItem):
    """Selectable rounded-box node storing read-only GraphNode metadata."""

    def __init__(self, node: GraphNode, rect: QRectF, on_select):
        super().__init__(rect)
        self.graph_node = node
        self._on_select = on_select
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, event) -> None:  # noqa: N802
        super().mousePressEvent(event)
        self._on_select(self.graph_node)


class _ClickableEllipseNode(QGraphicsEllipseItem):
    """Selectable ellipse node for related neighbor incidents."""

    def __init__(self, node: GraphNode, rect: QRectF, on_select):
        super().__init__(rect)
        self.graph_node = node
        self._on_select = on_select
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, event) -> None:  # noqa: N802
        super().mousePressEvent(event)
        self._on_select(self.graph_node)


class IncidentGraphView(QWidget):
    """Interactive read-only relationship graph widget with zoom/fit controls and detail strip."""

    node_selected = Signal(object)  # GraphNode

    def __init__(
        self,
        *,
        tokens: ThemeTokens = LIGHT_TOKENS,
        i18n: I18nManager | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._tokens = tokens
        self._i18n = i18n or I18nManager(language="tr")
        self._graph_data: GraphData | None = None
        self._selected_node: GraphNode | None = None
        self._node_items: dict[str, QGraphicsItem] = {}
        self._fit_timer = QTimer(self)
        self._fit_timer.setSingleShot(True)
        self._fit_timer.timeout.connect(self.fit_graph)

        root = QVBoxLayout(self)
        root.setContentsMargins(4, 2, 4, 2)
        root.setSpacing(4)

        # Compact responsive toolbar
        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.title_label = QLabel()
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setProperty("role", "section-title")
        bar.addWidget(self.title_label)

        self.stats_label = QLabel()
        self.stats_label.setTextFormat(Qt.TextFormat.PlainText)
        self.stats_label.setProperty("role", "caption")
        bar.addWidget(self.stats_label, 1)

        self.zoom_in_btn = QPushButton("+")
        self.zoom_in_btn.setFixedSize(34, 28)
        self.zoom_in_btn.setProperty("variant", "secondary")
        self.zoom_in_btn.setStyleSheet("padding: 0px; font-size: 15px; font-weight: 700;")
        self.zoom_in_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.zoom_in_btn.clicked.connect(lambda: self.view.scale(1.18, 1.18))
        bar.addWidget(self.zoom_in_btn)

        self.zoom_out_btn = QPushButton("-")
        self.zoom_out_btn.setFixedSize(34, 28)
        self.zoom_out_btn.setProperty("variant", "secondary")
        self.zoom_out_btn.setStyleSheet("padding: 0px; font-size: 15px; font-weight: 700;")
        self.zoom_out_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.zoom_out_btn.clicked.connect(lambda: self.view.scale(1.0 / 1.18, 1.0 / 1.18))
        bar.addWidget(self.zoom_out_btn)

        self.fit_btn = QPushButton()
        self.fit_btn.setFixedHeight(28)
        self.fit_btn.setProperty("variant", "secondary")
        self.fit_btn.setStyleSheet("padding: 0px 10px;")
        self.fit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.fit_btn.clicked.connect(self.fit_graph)
        bar.addWidget(self.fit_btn)
        root.addLayout(bar)

        self.scene = QGraphicsScene(self)
        self.view = QGraphicsView(self.scene, self)
        self.view.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self.view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.view.setFrameShape(QFrame.Shape.NoFrame)
        self.view.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.view.setMinimumHeight(52)
        root.addWidget(self.view, 1)

        # Read-only detail strip strictly below the graph canvas (never overlaps nodes/edges)
        self.detail_strip_label = QLabel()
        self.detail_strip_label.setTextFormat(Qt.TextFormat.PlainText)
        self.detail_strip_label.setProperty("role", "caption")
        self.detail_strip_label.setWordWrap(True)
        self.detail_strip_label.setMinimumHeight(20)
        self.detail_strip_label.setContentsMargins(2, 2, 2, 0)
        self.detail_strip_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        root.addWidget(self.detail_strip_label, 0)

        self.retranslate_ui(self._i18n)
        self.apply_theme(tokens)

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    @property
    def graph_data(self) -> GraphData | None:
        return self._graph_data

    @property
    def selected_node(self) -> GraphNode | None:
        return self._selected_node

    def clear(self) -> None:
        self._fit_timer.stop()
        self._graph_data = None
        self._selected_node = None
        self._node_items.clear()
        self.scene.clear()
        self._refresh_labels()

    def schedule_fit(self) -> None:
        if self._graph_data is not None and self._graph_data.nodes:
            self._fit_timer.start(0)

    def set_graph(self, graph_data: GraphData | None) -> None:
        self._graph_data = graph_data
        self._selected_node = None
        self._render_scene()
        self._refresh_labels()
        self.fit_graph()
        self.schedule_fit()

    def fit_graph(self) -> None:
        rect = self.scene.itemsBoundingRect()
        if not rect.isNull() and rect.width() > 0 and rect.height() > 0:
            padded = rect.adjusted(-28, -28, 28, 28)
            self.scene.setSceneRect(padded)
            self.view.resetTransform()
            self.view.fitInView(padded, Qt.AspectRatioMode.KeepAspectRatio)

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self.schedule_fit()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if self.isVisible():
            self.schedule_fit()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._fit_timer.stop()
        super().closeEvent(event)

    def _on_node_clicked(self, node: GraphNode) -> None:
        self._selected_node = node
        self._refresh_detail_strip()
        self.node_selected.emit(node)

    def _node_palette(self, node_type: str) -> tuple[QColor, QColor, QColor]:
        """Return `(fill, border, text)` QColors tuned for Light or Dark mode."""
        is_dark = self._tokens.mode == ThemeMode.DARK
        if node_type == "incident":
            return (
                QColor("#7f1d1d") if is_dark else QColor("#fee2e2"),
                QColor("#f87171") if is_dark else QColor("#dc2626"),
                QColor("#fef2f2") if is_dark else QColor("#7f1d1d"),
            )
        if node_type == "ioc":
            return (
                QColor("#78350f") if is_dark else QColor("#fef3c7"),
                QColor("#fbbf24") if is_dark else QColor("#d97706"),
                QColor("#fffbeb") if is_dark else QColor("#78350f"),
            )
        if node_type == "mitre":
            return (
                QColor("#1e3a5f") if is_dark else QColor("#dbeafe"),
                QColor("#60a5fa") if is_dark else QColor("#2563eb"),
                QColor("#eff6ff") if is_dark else QColor("#1e3a8a"),
            )
        # related_incident
        return (
            QColor("#3b0764") if is_dark else QColor("#f3e8ff"),
            QColor("#c084fc") if is_dark else QColor("#9333ea"),
            QColor("#faf5ff") if is_dark else QColor("#581c87"),
        )

    def _render_scene(self) -> None:
        self.scene.clear()
        self._node_items.clear()
        is_dark = self._tokens.mode == ThemeMode.DARK
        bg = QColor("#0f172a") if is_dark else QColor("#f8fafc")
        self.view.setBackgroundBrush(QBrush(bg))

        gd = self._graph_data
        if gd is None or not gd.nodes:
            return

        pos_by_id = {n.id: (n.x, n.y) for n in gd.nodes}
        edge_pen = QPen(QColor("#64748b") if is_dark else QColor("#94a3b8"), 1.5)

        # Draw edges underneath nodes
        for edge in gd.edges:
            p1 = pos_by_id.get(edge.source_id)
            p2 = pos_by_id.get(edge.target_id)
            if p1 is None or p2 is None:
                continue
            line = QGraphicsLineItem(p1[0], p1[1], p2[0], p2[1])
            line.setPen(edge_pen)
            line.setZValue(0)
            self.scene.addItem(line)

        label_font = QFont("Segoe UI", 8)
        bold_font = QFont("Segoe UI", 8)
        bold_font.setBold(True)

        # Draw positioned nodes
        for node in gd.nodes:
            fill_c, border_c, text_c = self._node_palette(node.node_type)
            rect = QRectF(node.x - _NODE_W / 2.0, node.y - _NODE_H / 2.0, _NODE_W, _NODE_H)
            if node.node_type == "related_incident":
                item: QGraphicsItem = _ClickableEllipseNode(node, rect, self._on_node_clicked)
                item.setBrush(QBrush(fill_c))
                item.setPen(QPen(border_c, 1.8))
            else:
                item = _ClickableRectNode(node, rect, self._on_node_clicked)
                item.setBrush(QBrush(fill_c))
                item.setPen(QPen(border_c, 2.0 if node.node_type == "incident" else 1.6))
            item.setZValue(1)
            item.setToolTip(sanitize_ui_text(node.full_detail, max_len=200))
            self.scene.addItem(item)
            self._node_items[node.id] = item

            safe_lbl = sanitize_ui_text(node.label, max_len=26)
            txt_item = QGraphicsSimpleTextItem(safe_lbl, item)
            txt_item.setFont(bold_font if node.node_type == "incident" else label_font)
            txt_item.setBrush(QBrush(text_c))
            br = txt_item.boundingRect()
            txt_item.setPos(node.x - br.width() / 2.0, node.y - br.height() / 2.0)

    def _refresh_detail_strip(self) -> None:
        if self._selected_node is not None:
            prefix = self._tr("graph.selected_prefix", "Seçili Düğüm")
            clean_detail = sanitize_ui_text(self._selected_node.full_detail, max_len=240)
            self.detail_strip_label.setText(f"{prefix}: {clean_detail}")
        elif self._graph_data is not None and self._graph_data.nodes:
            self.detail_strip_label.setText(
                self._tr("graph.hint_click_node", "Ayrıntı görmek için grafikte bir düğüme tıklayın (salt okunur).")
            )
        else:
            self.detail_strip_label.setText(
                self._tr("graph.empty_hint", "Olay ilişki grafiğini görmek için listeden bir olay seçin.")
            )

    def _refresh_labels(self) -> None:
        gd = self._graph_data
        if gd is None or not gd.nodes:
            self.stats_label.setText(self._tr("graph.stats_empty", "Düğüm: 0 · Kenar: 0"))
        else:
            base = self._tr(
                "graph.stats_count",
                "Düğüm: {nodes} · Kenar: {edges}",
                nodes=len(gd.nodes),
                edges=len(gd.edges),
            )
            if gd.truncated:
                base += f" · {self._tr('graph.truncated_badge', 'Üst sınıra kırpıldı')}"
            self.stats_label.setText(base)
        self._refresh_detail_strip()

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Retranslate toolbar & hints while preserving the currently loaded graph and selected node."""
        self._i18n = i18n
        self.title_label.setText(i18n.tr("graph.title"))
        self.fit_btn.setText(escape_qt_mnemonic(i18n.tr("graph.btn_fit")))
        self._refresh_labels()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self._render_scene()


__all__ = ["IncidentGraphView"]
