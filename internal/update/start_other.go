// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package update

import "errors"

func startDetached(string, []string) error {
	return errors.New("Decant cannot update itself on this system")
}
