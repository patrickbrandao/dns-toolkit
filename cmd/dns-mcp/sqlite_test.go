package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstoolkit/internal/store"
	"dnstoolkit/internal/store/storetest"
)

func TestSQLite(t *testing.T) {
	// The name has what a URL would read as something else.
	path := filepath.Join(t.TempDir(), "new dir", "a?b#c%20.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	storetest.Run(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("the file may be read by others: %v", st.Mode())
	}

	s, err = openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	if list, err := s.List(context.Background(), store.Filter{Anyone: true}); err != nil || len(list) != 82 {
		t.Errorf("after opening again: %d entries, %v", len(list), err)
	}
	if _, err := s.(*sqlite).db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := openSQLite(path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("a file of a newer version: %v", err)
	}
}
