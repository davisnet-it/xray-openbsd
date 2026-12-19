package webintel

import (
	"context"
	"testing"
)

func TestStorageReadOnly(t *testing.T) {
	storage := newAggregationTestStorage(t)
	ctx := context.Background()

	const snapshot = `
SELECT *
FROM http_events
ORDER BY id;
`

	before, err := storage.queryReadOnly(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}

	if len(before) == 0 {
		t.Fatal("empty read-only response")
	}

	tests := []struct {
		name  string
		query string
	}{
		{
			"delete",
			"DELETE FROM http_events;",
		},
		{
			"update",
			"UPDATE http_events SET status = 200;",
		},
		{
			"create table",
			"CREATE TABLE forbidden (id INTEGER);",
		},
		{
			"drop table",
			"DROP TABLE http_events;",
		},
		{
			"disable query_only",
			"PRAGMA query_only=OFF; DELETE FROM http_events;",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			_, err := storage.queryReadOnly(
				ctx, tc.query,
			)

			if err == nil {
				t.Fatal("write operation unexpectedly allowed")
			}
		})
	}

	after, err := storage.queryReadOnly(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}

	if string(before) != string(after) {
		t.Fatal("database contents changed")
	}
}
