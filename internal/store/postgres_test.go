//go:build integration

package store

import (
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestPostgres(t *testing.T) {
	c, err := testcontainers.GenericContainer(t.Context(), testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: "postgres:17-alpine", ExposedPorts: []string{"5432/tcp"},
			Env:        map[string]string{"POSTGRES_PASSWORD": "test"},
			WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(time.Minute),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := c.PortEndpoint(t.Context(), "5432/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	url := "postgres://postgres:test@" + addr + "/postgres?sslmode=disable"
	// Replicas start at the same time and all create the schema.
	stores := make(chan *Postgres, 4)
	for range cap(stores) {
		go func() {
			s, err := NewPostgres(t.Context(), url, nil)
			if err != nil {
				t.Error(err)
			}
			stores <- s
		}()
	}
	var db *Postgres
	for range cap(stores) {
		if s := <-stores; s != nil {
			t.Cleanup(s.Close)
			db = s
		}
	}
	if db == nil {
		t.FailNow()
	}
	contract(t, db)
}
