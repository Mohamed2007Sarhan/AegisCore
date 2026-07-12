package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"security-core/internal/config"
	"security-core/internal/models"
)

type PostgresStorage struct {
	db *sql.DB
}

// NewPostgresStorage creates a connection pool and initializes the schema.
func NewPostgresStorage(cfg config.DatabaseConfig) (*PostgresStorage, error) {
	connStr := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=disable",
		cfg.Host, cfg.Port, cfg.Username, cfg.Password, cfg.DBName)

	db, err := sql.Open("postgres", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to open database connection: %w", err)
	}

	// Connection pool configurations
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	storage := &PostgresStorage{db: db}
	if err := storage.initializeSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	return storage, nil
}

func (s *PostgresStorage) initializeSchema() error {
	schemaSQL := `
	CREATE TABLE IF NOT EXISTS security_events (
		id VARCHAR(128) NOT NULL,
		source VARCHAR(64) NOT NULL,
		event_type VARCHAR(64) NOT NULL,
		severity VARCHAR(32) NOT NULL,
		timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
		source_ip VARCHAR(64),
		destination_ip VARCHAR(64),
		source_port INT,
		dest_port INT,
		protocol VARCHAR(16),
		description TEXT NOT NULL,
		tags TEXT[],
		metadata JSONB,
		raw_data TEXT NOT NULL,
		PRIMARY KEY (id, timestamp)
	);

	CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp DESC);
	CREATE INDEX IF NOT EXISTS idx_events_source ON security_events(source);
	CREATE INDEX IF NOT EXISTS idx_events_source_ip ON security_events(source_ip);
	CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);
	CREATE INDEX IF NOT EXISTS idx_events_metadata_gin ON security_events USING gin(metadata);
	CREATE INDEX IF NOT EXISTS idx_events_tags_gin ON security_events USING gin(tags);
	`

	_, err := s.db.Exec(schemaSQL)
	if err != nil {
		return fmt.Errorf("failed to create database tables and indexes: %w", err)
	}

	// Graceful TimescaleDB hypertable setup (conditional)
	_, _ = s.db.Exec("CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;")
	_, _ = s.db.Exec("SELECT create_hypertable('security_events', 'timestamp', if_not_exists => TRUE);")

	return nil
}

// SaveEvent inserts a security event.
func (s *PostgresStorage) SaveEvent(event models.SecurityEvent) error {
	// Validate event first
	if err := event.Validate(); err != nil {
		return fmt.Errorf("event validation failed before database insert: %w", err)
	}

	insertSQL := `
	INSERT INTO security_events (
		id, source, event_type, severity, timestamp, 
		source_ip, destination_ip, source_port, dest_port, 
		protocol, description, tags, metadata, raw_data
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
	ON CONFLICT (id, timestamp) DO NOTHING;
	`

	// Handle SQL null wrappers safely
	var srcIP, destIP sql.NullString
	if event.SourceIP != "" {
		srcIP = sql.NullString{String: event.SourceIP, Valid: true}
	}
	if event.DestinationIP != "" {
		destIP = sql.NullString{String: event.DestinationIP, Valid: true}
	}

	var srcPort, destPort sql.NullInt64
	if event.SourcePort > 0 {
		srcPort = sql.NullInt64{Int64: int64(event.SourcePort), Valid: true}
	}
	if event.DestPort > 0 {
		destPort = sql.NullInt64{Int64: int64(event.DestPort), Valid: true}
	}

	var protocol sql.NullString
	if event.Protocol != "" {
		protocol = sql.NullString{String: event.Protocol, Valid: true}
	}

	_, err := s.db.Exec(insertSQL,
		event.ID,
		event.Source,
		event.EventType,
		event.Severity,
		event.Timestamp,
		srcIP,
		destIP,
		srcPort,
		destPort,
		protocol,
		event.Description,
		pq.Array(event.Tags),
		event.Metadata,
		event.RawData,
	)

	if err != nil {
		return fmt.Errorf("database insertion error: %w", err)
	}

	return nil
}

// GetEvents returns a list of recent events.
func (s *PostgresStorage) GetEvents(limit int, offset int) ([]models.SecurityEvent, error) {
	querySQL := `
	SELECT 
		id, source, event_type, severity, timestamp, 
		COALESCE(source_ip, ''), COALESCE(destination_ip, ''), 
		COALESCE(source_port, 0), COALESCE(dest_port, 0), 
		COALESCE(protocol, ''), description, tags, metadata, raw_data
	FROM security_events
	ORDER BY timestamp DESC
	LIMIT $1 OFFSET $2;
	`

	rows, err := s.db.Query(querySQL, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("failed to query database: %w", err)
	}
	defer rows.Close()

	return s.scanRows(rows)
}

// GetEventByID returns a single event.
func (s *PostgresStorage) GetEventByID(id string) (models.SecurityEvent, error) {
	querySQL := `
	SELECT 
		id, source, event_type, severity, timestamp, 
		COALESCE(source_ip, ''), COALESCE(destination_ip, ''), 
		COALESCE(source_port, 0), COALESCE(dest_port, 0), 
		COALESCE(protocol, ''), description, tags, metadata, raw_data
	FROM security_events
	WHERE id = $1
	LIMIT 1;
	`

	row := s.db.QueryRow(querySQL, id)
	var e models.SecurityEvent
	var srcIP, destIP, protocol string
	var srcPort, destPort int

	err := row.Scan(
		&e.ID,
		&e.Source,
		&e.EventType,
		&e.Severity,
		&e.Timestamp,
		&srcIP,
		&destIP,
		&srcPort,
		&destPort,
		&protocol,
		&e.Description,
		pq.Array(&e.Tags),
		&e.Metadata,
		&e.RawData,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return models.SecurityEvent{}, fmt.Errorf("event not found: %w", err)
		}
		return models.SecurityEvent{}, fmt.Errorf("row scanning failed: %w", err)
	}

	e.SourceIP = srcIP
	e.DestinationIP = destIP
	e.SourcePort = srcPort
	e.DestPort = destPort
	e.Protocol = protocol

	return e, nil
}

// SearchEvents executes a dynamic parameterized query.
func (s *PostgresStorage) SearchEvents(filters map[string]interface{}, limit int, offset int) ([]models.SecurityEvent, error) {
	querySQL := `
	SELECT 
		id, source, event_type, severity, timestamp, 
		COALESCE(source_ip, ''), COALESCE(destination_ip, ''), 
		COALESCE(source_port, 0), COALESCE(dest_port, 0), 
		COALESCE(protocol, ''), description, tags, metadata, raw_data
	FROM security_events
	WHERE 1=1
	`

	var args []interface{}
	argCount := 1

	if source, ok := filters["source"].(string); ok && source != "" {
		querySQL += fmt.Sprintf(" AND source = $%d", argCount)
		args = append(args, source)
		argCount++
	}

	if severity, ok := filters["severity"].(string); ok && severity != "" {
		querySQL += fmt.Sprintf(" AND severity = $%d", argCount)
		args = append(args, severity)
		argCount++
	}

	if srcIP, ok := filters["source_ip"].(string); ok && srcIP != "" {
		querySQL += fmt.Sprintf(" AND source_ip = $%d", argCount)
		args = append(args, srcIP)
		argCount++
	}

	querySQL += fmt.Sprintf(" ORDER BY timestamp DESC LIMIT $%d OFFSET $%d;", argCount, argCount+1)
	args = append(args, limit, offset)

	rows, err := s.db.Query(querySQL, args...)
	if err != nil {
		return nil, fmt.Errorf("dynamic query execution failed: %w", err)
	}
	defer rows.Close()

	return s.scanRows(rows)
}

func (s *PostgresStorage) scanRows(rows *sql.Rows) ([]models.SecurityEvent, error) {
	var events []models.SecurityEvent

	for rows.Next() {
		var e models.SecurityEvent
		var srcIP, destIP, protocol string
		var srcPort, destPort int

		err := rows.Scan(
			&e.ID,
			&e.Source,
			&e.EventType,
			&e.Severity,
			&e.Timestamp,
			&srcIP,
			&destIP,
			&srcPort,
			&destPort,
			&protocol,
			&e.Description,
			pq.Array(&e.Tags),
			&e.Metadata,
			&e.RawData,
		)
		if err != nil {
			return nil, fmt.Errorf("rows scan failed: %w", err)
		}

		e.SourceIP = srcIP
		e.DestinationIP = destIP
		e.SourcePort = srcPort
		e.DestPort = destPort
		e.Protocol = protocol

		events = append(events, e)
	}

	return events, nil
}

// Close closes the database connections.
func (s *PostgresStorage) Close() error {
	return s.db.Close()
}
