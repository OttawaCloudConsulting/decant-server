package osv

const (
	schema = `CREATE TABLE osv_advisory (
		id      TEXT PRIMARY KEY,
		package TEXT NOT NULL
	)`
	lookup = `SELECT id FROM osv_advisory WHERE package = ?`
)
