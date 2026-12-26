package server

import (
	"testing"

	"wayhop/internal/model"
)

// Two lists under one name could not be told apart on the dashboard, in Set route or in the bot.
func TestDuplicateListName(t *testing.T) {
	p := model.Profile{RoutingLists: []model.RoutingList{
		{ID: "streaming", Name: "Streaming unblock"},
		{ID: "twin", Name: "Twin"},
		{ID: "twin-2", Name: "twin"}, // shared before the check existed
	}}
	for _, c := range []struct {
		rl   model.RoutingList
		want string
	}{
		{model.RoutingList{ID: "new", Name: "  streaming UNBLOCK "}, "Streaming unblock"},
		{model.RoutingList{ID: "streaming", Name: "Streaming unblock"}, ""}, // itself
		{model.RoutingList{ID: "twin-2", Name: "twin"}, ""},                 // keeps the name it has
		{model.RoutingList{ID: "streaming", Name: "Twin"}, "Twin"},          // renamed onto another
		{model.RoutingList{ID: "new", Name: "Work"}, ""},
		{model.RoutingList{ID: "new", Name: "  "}, ""},
	} {
		if got := duplicateListName(p, c.rl); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.rl.ID, c.rl.Name, got, c.want)
		}
	}
}

// The same for device groups, which a list's device picker names.
func TestDuplicateDeviceGroupName(t *testing.T) {
	p := model.Profile{DeviceGroups: []model.DeviceGroup{{ID: "kids", Name: "Kids"}}}
	if got := duplicateDeviceGroupName(p, model.DeviceGroup{ID: "kids-2", Name: " kids"}); got != "Kids" {
		t.Errorf("a second Kids: got %q", got)
	}
	if got := duplicateDeviceGroupName(p, model.DeviceGroup{ID: "kids", Name: "Kids"}); got != "" {
		t.Errorf("the group itself: got %q", got)
	}
}
