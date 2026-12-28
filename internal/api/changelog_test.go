package api

import (
	"reflect"
	"testing"

	"mayak"
	"mayak/internal/config"
)

func TestParseNotes(t *testing.T) {
	got := parseNotes("# Изменения\r\n\r\nФормат: x\r\n\r\n## Unreleased\r\n\r\n- **Скоро.** Не показывать.\r\n\r\n## 0.2.0 — 2026-12-24\r\n\r\nКарта\r\nсети.\r\n\r\nМиграция 7.\r\n\r\n- **Одно.** Начало\r\n  и конец.\r\n\r\n  Второй абзац\r\n  его же.\r\n- Другое `x`.\r\n\r\n## 0.1.9 — 2026-12-23\r\n\r\n- Старое.\r\n\r\n## 0.1.8 — 2026-12-22\r\n\r\n- Не поместилось.\r\n", 2)
	want := []ReleaseNotes{
		{Version: "0.2.0", Date: "2026-12-24", Intro: []string{"Карта сети.", "Миграция 7."}, Items: []string{"**Одно.** Начало и конец.\nВторой абзац его же.", "Другое `x`."}},
		{Version: "0.1.9", Date: "2026-12-23", Intro: []string{}, Items: []string{"Старое."}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
}

// The changelog built in is read: every version shown has something to say.
func TestReleaseNotes(t *testing.T) {
	list := parseNotes(mayak.Changelog, notesShown)
	if len(list) != notesShown {
		t.Fatalf("%d versions", len(list))
	}
	for _, n := range list {
		if len(n.Items) == 0 && len(n.Intro) == 0 {
			t.Errorf("%s says nothing", n.Version)
		}
	}
	_ = config.Version
}
