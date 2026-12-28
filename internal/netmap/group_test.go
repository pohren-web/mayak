package netmap

import "testing"

func TestGroupOf(t *testing.T) {
	groups := []Group{{1, "Бухгалтерия", []string{"buh"}}, {2, "Склад", []string{"sklad", "wh"}}, {3, "Цех", []string{"ceh", "buhta"}}, {4, "Приёмка", []string{"wh"}}}
	for _, c := range []struct {
		what               string
		hand, port, device int64
		label              string
		names              []string
		want               Placed
	}{
		{"nothing is known", 0, 0, 0, "PC: x", []string{"desktop-1"}, Placed{}},
		{"said of the switch", 0, 0, 3, "", []string{"desktop-1"}, Placed{3, ByDevice, false}},
		{"the comment is more than the switch", 0, 0, 3, "PC: buh-pc27", nil, Placed{1, ByLabel, false}},
		{"the name of the computer", 0, 0, 3, "", []string{"", "BUH2"}, Placed{1, ByName, false}},
		{"the department itself in the comment", 0, 0, 0, "NET: склад", nil, Placed{2, ByLabel, false}},
		{"the comment and the name do not agree", 0, 0, 0, "PC: buh-pc27", []string{"SKLAD-3"}, Placed{1, ByLabel, true}},
		{"a word inside another one is not it", 0, 0, 0, "PC: zabuh", nil, Placed{}},
		{"the longer word", 0, 0, 0, "", []string{"buhta-1"}, Placed{3, ByName, false}},
		{"one word of two departments", 0, 0, 0, "", []string{"wh-7"}, Placed{2, ByName, true}},
		{"said of the port", 0, 2, 3, "PC: buh-pc27", nil, Placed{2, ByPort, false}},
		{"said of the thing", 4, 2, 3, "PC: buh-pc27", nil, Placed{4, ByHand, false}},
	} {
		if got := GroupOf(groups, c.hand, c.port, c.device, c.label, c.names...); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
	}
}
