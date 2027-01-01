// SPDX-License-Identifier: AGPL-3.0-or-later

package desktopmenu

import (
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/menu/keys"
)

func New(emit func(string)) *menu.Menu {
	bar := menu.NewMenuFromItems(menu.AppMenu(), menu.EditMenu(), menu.WindowMenu())
	bar.AddText("Settings…", keys.CmdOrCtrl(","), func(*menu.CallbackData) {
		emit("open-settings")
	})
	bar.AddText("Report a Bug…", nil, func(*menu.CallbackData) {
		emit("report-bug")
	})
	return bar
}
