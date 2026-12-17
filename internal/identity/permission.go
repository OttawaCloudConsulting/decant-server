// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import "slices"

// Permission is what a management route needs. A role is a set of permissions, and the api
// package names the permission that each route needs.
type Permission string

const (
	// PermSignedIn is held by every signed-in caller, a person with no role included.
	PermSignedIn Permission = "signed_in"
	// PermOwnTokens lets a person create, list and revoke their own personal tokens.
	PermOwnTokens Permission = "own_tokens"
	// PermExplainOwn lets a person explain decisions for their own account.
	PermExplainOwn Permission = "explain_own"
	// PermExplainAny lets a person explain decisions for any account.
	PermExplainAny Permission = "explain_any"
	// PermReadUsers lets a person list local users.
	PermReadUsers Permission = "read_users"
	// PermReadPolicy lets a person read rules, settings and anonymous access.
	PermReadPolicy Permission = "read_policy"
	// PermWritePolicy lets a person add and delete rules other than block_hard ones, and change
	// thresholds.
	PermWritePolicy Permission = "write_policy"
	// PermAdminister covers everything else, and turns "own" into "any" where a route checks
	// whose token or password it changes.
	PermAdminister Permission = "administer"
	// PermRequestException lets a person ask for an exception for their own account.
	PermRequestException Permission = "request_exception"
	// PermDecideException lets a person approve or deny another person's exception request, and
	// revoke any approved exception.
	PermDecideException Permission = "decide_exception"
	// PermReadDashboards lets a person read the dashboards: blocks, fail-open events, the
	// advisory impact and exception turnaround.
	PermReadDashboards Permission = "read_dashboards"
)

// rolePermissions is each role's permissions, from decision 4 of the fifth slice, extended by
// decision 5 of the sixth. Roles are cumulative.
var rolePermissions = map[Role][]Permission{
	RoleViewer:          {PermReadDashboards},
	RoleDeveloper:       {PermReadDashboards, PermOwnTokens, PermExplainOwn, PermRequestException},
	RoleSecurityAnalyst: {PermReadDashboards, PermOwnTokens, PermExplainOwn, PermRequestException, PermExplainAny, PermReadPolicy, PermReadUsers, PermDecideException},
	RolePolicyAdmin:     {PermReadDashboards, PermOwnTokens, PermExplainOwn, PermRequestException, PermExplainAny, PermReadPolicy, PermDecideException, PermWritePolicy},
	RoleAdmin:           {PermReadDashboards, PermOwnTokens, PermExplainOwn, PermRequestException, PermExplainAny, PermReadPolicy, PermDecideException, PermWritePolicy, PermReadUsers, PermAdminister},
}

// Can reports whether one of the actor's roles grants p. Every actor holds PermSignedIn.
func (a Actor) Can(p Permission) bool {
	if p == PermSignedIn {
		return true
	}
	for _, r := range a.Roles {
		if slices.Contains(rolePermissions[r], p) {
			return true
		}
	}
	return false
}

func (a Actor) Permissions() []Permission {
	out := []Permission{PermSignedIn}
	for _, role := range a.Roles {
		out = append(out, rolePermissions[role]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
