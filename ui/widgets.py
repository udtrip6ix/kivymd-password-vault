from kivy.app import App
from kivy.metrics import dp, sp
from kivy.properties import ObjectProperty, StringProperty
from kivymd.uix.boxlayout import MDBoxLayout
from kivymd.uix.button import MDIconButton
from kivymd.uix.card import MDCard
from kivymd.uix.label import MDLabel

from core.database import VaultEntry
from core.password_tools import PasswordAuditIssue


class VaultEntryCard(MDCard):
    entry = ObjectProperty(None)
    title_text = StringProperty("")
    subtitle_text = StringProperty("")
    category_text = StringProperty("")

    def __init__(self, entry: VaultEntry, on_open, on_copy, on_toggle_favorite=None, **kwargs) -> None:
        super().__init__(**kwargs)
        self.entry = entry
        self._on_open = on_open
        self._on_copy = on_copy
        self._on_toggle_favorite = on_toggle_favorite

        app = App.get_running_app()
        scale = app.ui_scale if app else 1.0
        self._scale = scale

        self.orientation = "horizontal"
        self.size_hint_y = None
        self.height = dp(96 * scale)
        self.padding = [dp(12 * scale), dp(10 * scale)]
        self.spacing = dp(4 * scale)
        self.radius = [dp(12 * scale)]
        self.elevation = 1
        self.ripple_behavior = True

        self.title_text = entry.title
        user_part = entry.username or "без логина"
        cat_part = entry.category or "Общее"
        self.subtitle_text = f"{user_part} • {cat_part}"
        self.category_text = cat_part

        self._info_box = MDBoxLayout(
            orientation="vertical",
            spacing=dp(4 * scale),
            size_hint_x=1,
            size_hint_y=None,
            pos_hint={"center_y": 0.5},
        )
        self._info_box.bind(minimum_height=self._info_box.setter("height"))

        title_lbl = MDLabel(
            text=self.title_text,
            bold=True,
            shorten=True,
            shorten_from="right",
            adaptive_height=True,
        )
        title_lbl.font_size = sp(30 * scale)

        sub_lbl = MDLabel(
            text=self.subtitle_text,
            theme_text_color="Secondary",
            shorten=True,
            shorten_from="right",
            adaptive_height=True,
        )
        sub_lbl.font_size = sp(18 * scale)

        self._info_box.add_widget(title_lbl)
        self._info_box.add_widget(sub_lbl)

        self.add_widget(self._info_box)

        if self._on_toggle_favorite is not None:
            fav_btn = MDIconButton(
                icon="star" if entry.is_favorite else "star-outline",
                pos_hint={"center_y": 0.5},
                on_release=lambda _btn: self._on_toggle_favorite(self.entry),
            )
            self.add_widget(fav_btn)

        copy_btn = MDIconButton(
            icon="content-copy",
            pos_hint={"center_y": 0.5},
            on_release=lambda _btn: self._on_copy(self.entry),
        )
        self.add_widget(copy_btn)

        self._info_box.bind(height=self._sync_card_height)
        self._sync_card_height(self._info_box, self._info_box.height)

    def _sync_card_height(self, _box, box_height: float) -> None:
        vertical_padding = dp(20 * self._scale)
        min_height = dp(92 * self._scale)
        self.height = max(min_height, box_height + vertical_padding)

    def on_release(self) -> None:
        if self._on_open and self.entry is not None:
            self._on_open(self.entry)


class AuditIssueCard(MDCard):
    issue = ObjectProperty(None)

    def __init__(self, issue: PasswordAuditIssue, on_fix, **kwargs) -> None:
        super().__init__(**kwargs)
        self.issue = issue
        self._on_fix = on_fix

        app = App.get_running_app()
        scale = app.ui_scale if app else 1.0
        self._scale = scale

        self.orientation = "horizontal"
        self.size_hint_y = None
        self.padding = [dp(12 * scale), dp(10 * scale)]
        self.spacing = dp(8 * scale)
        self.radius = [dp(12 * scale)]
        self.elevation = 1
        self.ripple_behavior = True

        self._info_box = MDBoxLayout(
            orientation="vertical",
            spacing=dp(4 * scale),
            size_hint_x=1,
            size_hint_y=None,
            pos_hint={"center_y": 0.5},
        )
        self._info_box.bind(minimum_height=self._info_box.setter("height"))

        title_lbl = MDLabel(
            text=issue.entry.title,
            bold=True,
            shorten=True,
            shorten_from="right",
            adaptive_height=True,
        )
        title_lbl.font_size = sp(15 * scale)

        reasons_text = "\n".join(issue.reasons) if issue.reasons else "Требует проверки"
        self._reason_lbl = MDLabel(
            text=reasons_text,
            theme_text_color="Error",
            adaptive_height=True,
        )
        self._reason_lbl.font_size = sp(12 * scale)

        self._info_box.add_widget(title_lbl)
        self._info_box.add_widget(self._reason_lbl)

        edit_btn = MDIconButton(
            icon="pencil-outline",
            pos_hint={"center_y": 0.5},
            on_release=lambda _btn: self._on_fix(self.issue.entry),
        )

        self.add_widget(self._info_box)
        self.add_widget(edit_btn)

        self._info_box.bind(width=self._sync_text_width)
        self._info_box.bind(height=self._sync_card_height)
        self._sync_text_width(self._info_box, self._info_box.width)
        self._sync_card_height(self._info_box, self._info_box.height)

    def _sync_text_width(self, _box, width: float) -> None:
        if width > 0:
            self._reason_lbl.text_size = (width, None)

    def _sync_card_height(self, _box, box_height: float) -> None:
        vertical_padding = dp(20 * self._scale)
        min_height = dp(68 * self._scale)
        self.height = max(min_height, box_height + vertical_padding)

    def on_release(self) -> None:
        if self._on_fix and self.issue is not None:
            self._on_fix(self.issue.entry)