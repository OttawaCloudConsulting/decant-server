// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package update

func ownedByUser(string) bool { return false }
