package threatreview

import (
	"context"
	"fmt"
)

const MaxHistoryLimit = 100

// ListHistory returns a page of reviews ordered by submission time and task ID,
// both descending. The boolean reports whether another page follows.
func (store *Store) ListHistory(ctx context.Context, offset, limit int) ([]Task, bool, error) {
	if offset < 0 {
		return nil, false, fmt.Errorf("P6 review history offset must be nonnegative")
	}
	if limit < 1 || limit > MaxHistoryLimit {
		return nil, false, fmt.Errorf("P6 review history limit must be between 1 and %d", MaxHistoryLimit)
	}
	rows, err := store.db.QueryContext(ctx, `SELECT `+taskColumns+` FROM p6_reviews
		ORDER BY queued_at DESC, task_id DESC LIMIT ? OFFSET ?`, limit+1, offset)
	if err != nil {
		return nil, false, fmt.Errorf("list P6 review history: %w", err)
	}
	defer rows.Close()
	tasks := make([]Task, 0, limit)
	for rows.Next() {
		if len(tasks) == limit {
			return tasks, true, nil
		}
		task, err := scanTask(rows)
		if err != nil {
			return nil, false, fmt.Errorf("read P6 review history: %w", err)
		}
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("list P6 review history: %w", err)
	}
	return tasks, false, nil
}
