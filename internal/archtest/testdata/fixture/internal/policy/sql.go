package policy

const (
	schema = `CREATE TABLE policy_rule (
		id      INTEGER PRIMARY KEY,
		osv_gen INTEGER NOT NULL
	)`
	findings = `SELECT a.id
		FROM osv_advisory a
		JOIN "osv_affected" f ON f.advisory_id = a.id
		WHERE a.package = ?`
	stray = "CREATE TABLE cache_x (id INTEGER)"
)
