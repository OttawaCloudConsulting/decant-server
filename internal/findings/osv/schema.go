// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import "github.com/OttawaCloudConsulting/decant-server/internal/store"

// Times are Unix nanoseconds, because OSV writes fractions of varying length and RFC 3339
// strings with them do not sort as text. Every table is keyed by ecosystem first, so one
// database holds one Source per ecosystem.
//
// osv_state: one row per ecosystem. gen rises with every sync commit, loaded is 1 once a bulk
// load has completed, as_of is when the data was last known current, and cursor is the newest
// modified time, not after the sync's start, that a sync has taken in. pending is 1 from a
// sync's first record commit until that sync finishes: in between, the records are a mix of
// two exports and certify nothing.
//
// osv_advisory: every record of the export that converted, withdrawn ones included. A withdrawn
// record keeps its row and loses its osv_affected rows, so Lookup never returns it.
//
// osv_affected: one row per record and package, with the record's ranges and listed versions
// for that package encoded by encodeSet.
//
// osv_defective and osv_defective_package: records that did not convert, and the packages they
// name, which Lookup reports Unparseable.
var schema = store.Schema{Owner: "osv", Migrations: []string{`
CREATE TABLE osv_state (
	ecosystem TEXT PRIMARY KEY,
	gen       INTEGER NOT NULL,
	loaded    INTEGER NOT NULL,
	as_of     INTEGER NOT NULL,
	cursor    INTEGER NOT NULL,
	pending   INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE osv_advisory (
	ecosystem TEXT NOT NULL,
	id        TEXT NOT NULL,
	modified  INTEGER NOT NULL,
	withdrawn INTEGER,
	class     TEXT NOT NULL,
	severity  TEXT NOT NULL,
	summary   TEXT NOT NULL,
	aliases   TEXT NOT NULL,
	PRIMARY KEY (ecosystem, id)
) STRICT, WITHOUT ROWID;
CREATE TABLE osv_affected (
	ecosystem   TEXT NOT NULL,
	package     TEXT NOT NULL,
	advisory_id TEXT NOT NULL,
	versions    TEXT NOT NULL,
	PRIMARY KEY (ecosystem, package, advisory_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX osv_affected_advisory ON osv_affected (ecosystem, advisory_id);
CREATE TABLE osv_defective (
	ecosystem TEXT NOT NULL,
	id        TEXT NOT NULL,
	modified  INTEGER NOT NULL,
	reason    TEXT NOT NULL,
	PRIMARY KEY (ecosystem, id)
) STRICT, WITHOUT ROWID;
CREATE TABLE osv_defective_package (
	ecosystem TEXT NOT NULL,
	package   TEXT NOT NULL,
	id        TEXT NOT NULL,
	PRIMARY KEY (ecosystem, package, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX osv_defective_package_id ON osv_defective_package (ecosystem, id);
`, `
ALTER TABLE osv_state ADD COLUMN last_success INTEGER NOT NULL DEFAULT 0;
`, `
CREATE INDEX osv_critical ON osv_advisory (ecosystem, modified DESC, id)
    WHERE withdrawn IS NULL AND class = 'vulnerability' AND severity = 'critical';
`}}

const (
	bumpGen = `INSERT INTO osv_state (ecosystem, gen, loaded, as_of, cursor) VALUES (?1, 1, 0, 0, 0)
		ON CONFLICT (ecosystem) DO UPDATE SET gen = gen + 1`
	bumpGenPending = `INSERT INTO osv_state (ecosystem, gen, loaded, as_of, cursor, pending) VALUES (?1, 1, 0, 0, 0, 1)
		ON CONFLICT (ecosystem) DO UPDATE SET gen = gen + 1, pending = 1`
	markPending = `UPDATE osv_state SET pending = 1 WHERE ecosystem = ?1`
	finishSync  = `UPDATE osv_state SET loaded = 1, pending = 0, cursor = ?2, as_of = ?3, last_success = ?4 WHERE ecosystem = ?1`
	readState   = `SELECT gen, loaded, as_of, cursor FROM osv_state WHERE ecosystem = ?1`

	upsertAdvisory = `INSERT INTO osv_advisory (ecosystem, id, modified, withdrawn, class, severity, summary, aliases)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
		ON CONFLICT (ecosystem, id) DO UPDATE SET modified = excluded.modified, withdrawn = excluded.withdrawn,
			class = excluded.class, severity = excluded.severity, summary = excluded.summary, aliases = excluded.aliases`
	insertAffected  = `INSERT INTO osv_affected (ecosystem, package, advisory_id, versions) VALUES (?1, ?2, ?3, ?4)`
	upsertDefective = `INSERT INTO osv_defective (ecosystem, id, modified, reason) VALUES (?1, ?2, ?3, ?4)
		ON CONFLICT (ecosystem, id) DO UPDATE SET modified = max(modified, excluded.modified), reason = excluded.reason`
	insertDefectPkg = `INSERT OR IGNORE INTO osv_defective_package (ecosystem, package, id) VALUES (?1, ?2, ?3)`
	// copyDefectPkgs marks every package the record's stored ranges name, so a defective update
	// whose package names could not be read still makes those packages Unparseable.
	copyDefectPkgs = `INSERT OR IGNORE INTO osv_defective_package (ecosystem, package, id)
		SELECT ecosystem, package, advisory_id FROM osv_affected INDEXED BY osv_affected_advisory WHERE ecosystem = ?1 AND advisory_id = ?2`
	storedNewest = `SELECT coalesce(max(modified), 0) FROM (SELECT modified FROM osv_advisory WHERE ecosystem = ?1 AND id = ?2
		UNION ALL SELECT modified FROM osv_defective WHERE ecosystem = ?1 AND id = ?2)`
	deleteAdvisory = `DELETE FROM osv_advisory WHERE ecosystem = ?1 AND id = ?2`
	// Without INDEXED BY, SQLite plans this DELETE as a scan of every osv_affected row of the
	// ecosystem, though it plans the same WHERE in a SELECT on the index.
	deleteAffected   = `DELETE FROM osv_affected INDEXED BY osv_affected_advisory WHERE ecosystem = ?1 AND advisory_id = ?2`
	deleteDefective  = `DELETE FROM osv_defective WHERE ecosystem = ?1 AND id = ?2`
	deleteDefectPkgs = `DELETE FROM osv_defective_package WHERE ecosystem = ?1 AND id = ?2`

	storedModified = `SELECT modified FROM osv_advisory WHERE ecosystem = ?1 AND id = ?2
		UNION ALL SELECT modified FROM osv_defective WHERE ecosystem = ?1 AND id = ?2`
	allIDs = `SELECT id FROM osv_advisory WHERE ecosystem = ?1 UNION SELECT id FROM osv_defective WHERE ecosystem = ?1`

	// lookup reads everything Lookup needs in one statement: the state row (kind 0), each
	// advisory that names the package (kind 1), and each defective record that names it (kind 2).
	lookup = `SELECT 0, gen, loaded, as_of, pending, '', '', '', '', '', '' FROM osv_state WHERE ecosystem = ?1
		UNION ALL
		SELECT 1, 0, 0, 0, 0, a.id, a.summary, a.aliases, a.class, a.severity, f.versions
			FROM osv_affected f JOIN osv_advisory a ON a.ecosystem = f.ecosystem AND a.id = f.advisory_id
			WHERE f.ecosystem = ?1 AND f.package = ?2
		UNION ALL
		SELECT 2, 0, 0, 0, 0, id, '', '', '', '', '' FROM osv_defective_package WHERE ecosystem = ?1 AND package = ?2
		ORDER BY 1, 6`
)
