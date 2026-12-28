package fleet

import "testing"

// A list is read without the routing; the replacement must still find it.
func TestListWithoutRouting(t *testing.T) {
	if listCols == deviceCols {
		t.Fatal("the list reads the routing of every device")
	}
}
