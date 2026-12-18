# SPDX-License-Identifier: AGPL-3.0-or-later
# dmgbuild settings for the Decant-macOS.dmg installer window: the app on the left, an
# Applications shortcut on the right, and a background with an arrow between them.
# build-macos.sh passes -D app=<Decant.app> -D background=<background.png>, and dmgbuild
# provides them as the `defines` global.
import os.path

application = defines["app"]  # noqa: F821
appname = os.path.basename(application)

format = "UDZO"
filesystem = "HFS+"
files = [application]
symlinks = {"Applications": "/Applications"}
hide_extensions = [appname]
icon = os.path.join(application, "Contents", "Resources", "Decant.icns")

# dmgbuild combines background.png with the background@2x.png beside it for Retina screens.
background = defines["background"]  # noqa: F821
window_rect = ((200, 120), (640, 400))
default_view = "icon-view"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
show_icon_preview = False
arrange_by = None
icon_size = 128
text_size = 13
label_pos = "bottom"
# Centres of the icons, matching the arrow in background.png.
icon_locations = {appname: (160, 190), "Applications": (480, 190)}
