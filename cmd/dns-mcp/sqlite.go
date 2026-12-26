package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"dnstoolkit/internal/store"
)

// schema is applied in order; user_version says how many of its steps a file has.
var schema = []string{`
CREATE TABLE entries (
	seq     INTEGER PRIMARY KEY AUTOINCREMENT,
	id      TEXT NOT NULL UNIQUE,
	owner   TEXT NOT NULL,
	client  TEXT NOT NULL, -- address of who called
	peer    TEXT NOT NULL, -- the other side of the connection, such as a proxy
	tool    TEXT NOT NULL,
	target  TEXT NOT NULL,
	args    TEXT,
	state   TEXT NOT NULL,
	job     INTEGER NOT NULL,
	resume  INTEGER NOT NULL,
	problem INTEGER NOT NULL,
	summary TEXT NOT NULL,
	created INTEGER NOT NULL, -- microseconds since 1970
	updated INTEGER NOT NULL,
	result  TEXT,
	size    INTEGER NOT NULL, -- bytes of args and result, to add up without reading them
	events  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX entries_owner ON entries (owner, seq);
CREATE INDEX entries_state ON entries (state, updated);
CREATE TABLE events (
	entry INTEGER NOT NULL REFERENCES entries (seq) ON DELETE CASCADE,
	seq   INTEGER NOT NULL,
	time  INTEGER NOT NULL,
	data  TEXT NOT NULL,
	PRIMARY KEY (entry, seq)
) WITHOUT ROWID;
`}

// sqlite is a store.Store in a file.
type sqlite struct{ db *sql.DB }

func openSQLite(path string) (store.Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// The results are only for the owner of the server, and SQLite copies the
	// permissions of the file to those that go with it.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	q := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "journal_size_limit(67108864)", "synchronous(NORMAL)", "foreign_keys(ON)"}, "_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: q.Encode()}).String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	s := &sqlite{db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func (s *sqlite) migrate() error {
	return s.tx(context.Background(), func(tx *sql.Tx) error {
		var version int
		if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if version > len(schema) {
			return errors.New("the file was written by a newer version of dns-mcp")
		}
		for ; version < len(schema); version++ {
			if _, err := tx.Exec(schema[version]); err != nil {
				return err
			}
		}
		_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", version))
		return err
	})
}

func (s *sqlite) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

const columns = "id, owner, client, peer, tool, target, args, state, job, resume, problem, summary, created, updated"

func (s *sqlite) Put(ctx context.Context, e store.Entry) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO entries (`+columns+`, result, size) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (id) DO UPDATE SET owner=excluded.owner, client=excluded.client, peer=excluded.peer, tool=excluded.tool, target=excluded.target, args=excluded.args,
		state=excluded.state, job=excluded.job, resume=excluded.resume, problem=excluded.problem, summary=excluded.summary,
		created=excluded.created, updated=excluded.updated, result=excluded.result, size=excluded.size`,
		e.ID, e.Owner, e.Client, e.Peer, e.Tool, e.Target, text(e.Args), e.State, e.Job, e.Resume, e.Problem, e.Summary,
		e.Created.UnixMicro(), e.Updated.UnixMicro(), text(e.Result), len(e.Args)+len(e.Result))
	return err
}

func text(raw json.RawMessage) any {
	if raw == nil {
		return nil
	}
	return string(raw)
}

func scan(row interface{ Scan(...any) error }, more ...any) (store.Entry, error) {
	var e store.Entry
	var args sql.NullString
	var created, updated int64
	err := row.Scan(append([]any{&e.ID, &e.Owner, &e.Client, &e.Peer, &e.Tool, &e.Target, &args, &e.State, &e.Job, &e.Resume, &e.Problem, &e.Summary, &created, &updated}, more...)...)
	if args.Valid {
		e.Args = json.RawMessage(args.String)
	}
	e.Created, e.Updated = time.UnixMicro(created).UTC(), time.UnixMicro(updated).UTC()
	return e, err
}

func (s *sqlite) Get(ctx context.Context, id string) (*store.Entry, error) {
	var result sql.NullString
	e, err := scan(s.db.QueryRowContext(ctx, "SELECT "+columns+", result FROM entries WHERE id = ?", id), &result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if result.Valid {
		e.Result = json.RawMessage(result.String)
	}
	return &e, nil
}

func (s *sqlite) List(ctx context.Context, f store.Filter) ([]store.Entry, error) {
	where, args := []string{"1"}, []any{}
	add := func(cond string, v ...any) { where, args = append(where, cond), append(args, v...) }
	if !f.Anyone {
		add("owner = ?", f.Owner)
	}
	if f.Tool != "" {
		add("tool = ?", f.Tool)
	}
	if f.Target != "" {
		add("instr(lower(target), lower(?)) > 0", f.Target)
	}
	if f.State != "" {
		add("state = ?", f.State)
	}
	if f.Jobs {
		add("job")
	}
	if f.Resume {
		add("resume")
	}
	if !f.Before.IsZero() {
		add("created < ?", f.Before.UnixMicro())
	}
	limit := f.Limit
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+columns+" FROM entries WHERE "+strings.Join(where, " AND ")+" ORDER BY seq DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Entry{}
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *sqlite) Delete(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM entries WHERE id = ?", id)
	return err
}

func (s *sqlite) AddEvent(ctx context.Context, id string, data json.RawMessage, max int) (seq int64, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var entry int64
		err := tx.QueryRowContext(ctx, "UPDATE entries SET events = events + 1 WHERE id = ? RETURNING seq, events", id).Scan(&entry, &seq)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNone
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO events VALUES (?,?,?,?)", entry, seq, time.Now().UnixMicro(), string(data)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM events WHERE entry = ? AND seq <= ?", entry, seq-int64(max))
		return err
	})
	return seq, err
}

func (s *sqlite) Events(ctx context.Context, id string, after int64, limit int) ([]store.Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT v.seq, v.time, v.data FROM events v JOIN entries e ON e.seq = v.entry
		WHERE e.id = ? AND v.seq > ? ORDER BY v.seq LIMIT ?`, id, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Event{}
	for rows.Next() {
		var e store.Event
		var at int64
		var data string
		if err := rows.Scan(&e.Seq, &at, &data); err != nil {
			return nil, err
		}
		e.Time, e.Data = time.UnixMicro(at).UTC(), json.RawMessage(data)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *sqlite) Prune(ctx context.Context, before time.Time, max int, maxBytes int64) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM entries WHERE state <> ? AND (updated < ?
		OR seq NOT IN (SELECT seq FROM entries ORDER BY (state = ?) DESC, seq DESC LIMIT ?)
		OR seq IN (SELECT seq FROM (SELECT seq, SUM(size) OVER (ORDER BY seq DESC) AS newer FROM entries) WHERE newer > ?))`,
		store.Working, before.UnixMicro(), store.Working, max, maxBytes)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func (s *sqlite) Close() error { return s.db.Close() }
