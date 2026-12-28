package notify

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Queue 52: every event has a title and a text in Russian and Ukrainian,
// filled in completely, that is not the English one.
func TestEveryEventInEveryLanguage(t *testing.T) {
	cyrillic := regexp.MustCompile(`[а-яіїєґ]{3}`)
	for _, e := range Events {
		if _, ok := titles[e.Name]; !ok {
			t.Errorf("%s: no title in Russian and Ukrainian", e.Name)
		}
		en, _, _ := Sample("en", e.Name)
		for _, lang := range []string{"ru", "uk"} {
			ev, _, ok := Sample(lang, e.Name)
			if !ok || ev.Summary == en.Summary || !cyrillic.MatchString(ev.Summary) {
				t.Errorf("%s in %s: %q", e.Name, lang, ev.Summary)
			}
			for _, bad := range []string{"%!", "<nil>", "%v", "  "} {
				if strings.Contains(ev.Summary, bad) {
					t.Errorf("%s in %s has %q: %q", e.Name, lang, bad, ev.Summary)
				}
			}
			if ev.Type != en.Type || len(ev.Data) != len(en.Data) {
				t.Errorf("%s: the data depends on the language", e.Name)
			}
		}
	}
	for name := range titles {
		if !Known(name) {
			t.Errorf("a title of an unknown event %s", name)
		}
	}
}

func TestTextDetails(t *testing.T) {
	d := dev()
	for _, c := range []struct {
		lang, want string
		ev         Event
	}{
		{"ru", " всё ещё отказ во входе — уже 5 д 3 ч, последний ответ x UTC", Event{Type: "device.still-offline", Data: map[string]any{"status": "auth-failed", "for": "5 d 3 h", "since": "x"}}},
		{"uk", " уже 3 год 20 хв,", Event{Type: "device.still-offline", Data: map[string]any{"status": "offline", "for": "3 h 20 min", "since": "x"}}},
		{"en", " is still offline — for 3 h 20 min,", Event{Type: "device.still-offline", Data: map[string]any{"status": "offline", "for": "3 h 20 min", "since": "x"}}},
		{"ru", "температура 71 °C — выше 70 °C, опросов подряд: 3", Event{Type: "metric.exceeded", Data: map[string]any{"metric": "temperature", "value": 71.0, "threshold": 70, "samples": 3}}},
		{"ru", "список адресов ddos, записей: 12 — достигнут предел 10", Event{Type: "metric.exceeded", Data: map[string]any{"metric": "addrlist:ddos", "value": 12.0, "threshold": 10}}},
		{"en", "Login-attack blocking paused: the whitelist is empty", Event{Type: "ids.paused", Data: map[string]any{"reason": "the whitelist is empty"}}},
		{"ru", "Автоблокировка остановлена: the whitelist is empty", Event{Type: "ids.paused", Data: map[string]any{"reason": "the whitelist is empty"}}},
	} {
		if got := Text(c.lang, c.ev, d); !strings.Contains(got, c.want) {
			t.Errorf("%s %s: %q, want %q in it", c.lang, c.ev.Type, got, c.want)
		}
	}
	for lang, want := range map[string]string{"en": " (for 15m0s)", "": " (for 15m0s)", "ru": " (уже 15 мин)", "uk": " (уже 15 хв)"} {
		if got := heldFor(lang, 15*time.Minute); got != want {
			t.Errorf("held in %q: %q", lang, got)
		}
	}
}

// Queue 63, 65: the router's own state in the three languages, and what the
// morning summary calls it.
func TestRouterStateTexts(t *testing.T) {
	for _, x := range []struct {
		metric       string
		value        float64
		en, ru, what string
	}{
		{"storage", 212, "free storage 212 KiB — under the limit of 512 KiB", "свободно флеш-памяти 212 КиБ — меньше предела 512 КиБ", "мало свободной флеш-памяти"},
		{"clock", -754, "clock 754 s behind — more than 512 s off", "часы отстают на 754 с — допускается не больше 512 с", "часы идут неверно"},
		{"bad-blocks", 7.5, "bad flash blocks 7.5 % — above 512 %", "плохих блоков флеш-памяти 7.5 % — выше 512 %", "плохие блоки флеш-памяти выше порога"},
		{"pool:lan", 95, "DHCP pool lan: 95 % in use — the limit is 512 %, new devices may soon get no address",
			"пул DHCP lan занят на 95 % — предел 512 %, новым устройствам скоро может не хватить адресов", "пул DHCP lan почти заполнен"},
	} {
		ev := Event{Type: "metric.exceeded", Data: map[string]any{"metric": x.metric, "value": x.value, "threshold": 512, "samples": 1}}
		for lang, want := range map[string]string{"en": x.en, "ru": x.ru} {
			if got := strings.TrimPrefix(Text(lang, ev, nil), ": "); got != want {
				t.Errorf("%s %s: %q", lang, x.metric, got)
			}
		}
		if got := whatText("ru", x.metric); got != x.what {
			t.Errorf("summary, %s: %q", x.metric, got)
		}
	}
}

// Queue 92: an uplink that works badly, in the three languages.
func TestUplinkQualityTexts(t *testing.T) {
	for _, x := range []struct {
		metric           string
		value            float64
		en, ru, uk, what string
	}{
		{"uplink-loss:ether1", 23.3, "uplink ether1 (WAN1): packet loss 23.3 % — the limit is 10 %, the last 3 checks together",
			"канал ether1 (WAN1): потери 23.3 % — предел 10 %, последних проверок: 3", "канал ether1 (WAN1): втрати 23.3 % — межа 10 %, останніх перевірок: 3", "канал ether1 теряет пакеты"},
		{"uplink-rtt:ether1", 180, "uplink ether1 (WAN1): delay 180 ms — the limit is 10 ms, the last 3 checks together",
			"канал ether1 (WAN1): задержка 180 мс — предел 10 мс, последних проверок: 3", "канал ether1 (WAN1): затримка 180 мс — межа 10 мс, останніх перевірок: 3", "канал ether1 отвечает медленно"},
		{"uplink-jitter:ether1", 60.5, "uplink ether1 (WAN1): jitter 60.5 ms — the limit is 10 ms, the last 3 checks together",
			"канал ether1 (WAN1): разброс задержки 60.5 мс — предел 10 мс, последних проверок: 3", "канал ether1 (WAN1): розкид затримки 60.5 мс — межа 10 мс, останніх перевірок: 3", "канал ether1: задержка скачет"},
	} {
		data := map[string]any{"metric": x.metric, "value": x.value, "threshold": 10, "samples": 3, "interface": "ether1", "comment": "WAN1"}
		for lang, want := range map[string]string{"en": x.en, "ru": x.ru, "uk": x.uk} {
			if got := strings.TrimPrefix(Text(lang, Event{Type: "metric.exceeded", Data: data}, nil), ": "); got != want {
				t.Errorf("%s %s: %q", lang, x.metric, got)
			}
		}
		if got := whatText("ru", x.metric); got != x.what {
			t.Errorf("summary, %s: %q", x.metric, got)
		}
	}
	back := Event{Type: "metric.recovered", Data: map[string]any{"metric": "uplink-loss:ether1", "value": 0.0, "threshold": 10, "interface": "ether1"}}
	if got := Text("ru", back, nil); got != ": канал ether1: потери 0 % — снова в норме, предел 10 %" {
		t.Errorf("recovered: %q", got)
	}
	back.Data["reason"] = "not measured for an hour"
	if got := Text("ru", back, nil); got != ": канал ether1: потери — тревога снята: час нет измерений" {
		t.Errorf("ended: %q", got)
	}
}

// Every reason the alerts end for by themselves is told in the language of
// the webhook.
func TestClearedReasons(t *testing.T) {
	src, err := os.ReadFile("../alerts/alerts.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:why = |w\.recover\([^\n]*, )"([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		found[m[1]] = true
		if _, ok := cleared[m[1]]; !ok {
			t.Errorf("%q: not in Russian and Ukrainian", m[1])
		}
	}
	for why := range cleared {
		if !found[why] {
			t.Errorf("%q: a reason nobody gives", why)
		}
	}
}
