package threatreview

import (
	"context"
	"fmt"
)

// SQLiteSettings describes the SQLite connection and connection pool used by the queue.
type SQLiteSettings struct {
	Version            string `json:"version"`
	JournalMode        string `json:"journal_mode"`
	Synchronous        int    `json:"synchronous"`
	BusyTimeoutMS      int    `json:"busy_timeout_ms"`
	MaxOpenConnections int    `json:"max_open_connections"`
}

// SQLiteSettings reads configuration from one connection without setting any PRAGMAs.
func (store *Store) SQLiteSettings(ctx context.Context) (SQLiteSettings, error) {
	var settings SQLiteSettings
	conn, err := store.db.Conn(ctx)
	if err != nil {
		return settings, err
	}
	defer conn.Close()
	row := conn.QueryRowContext(ctx, `SELECT sqlite_version(), journal_mode, synchronous, timeout
		FROM pragma_journal_mode(), pragma_synchronous(), pragma_busy_timeout()`)
	if err := row.Scan(&settings.Version, &settings.JournalMode, &settings.Synchronous, &settings.BusyTimeoutMS); err != nil {
		return SQLiteSettings{}, fmt.Errorf("read queue SQLite settings: %w", err)
	}
	settings.MaxOpenConnections = store.db.Stats().MaxOpenConnections
	return settings, nil
}
