package logger

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type Level string

const (
	LevelDebug Level = "DEBUG"
	LevelInfo  Level = "INFO"
	LevelWarn  Level = "WARN"
	LevelError Level = "ERROR"
)

// LogEntry represents a single structured log message.
type LogEntry struct {
	Timestamp time.Time              `json:"timestamp"`
	Level     Level                  `json:"level"`
	Component string                 `json:"component,omitempty"`
	RequestID string                 `json:"request_id,omitempty"`
	Message   string                 `json:"message"`
	Fields    map[string]interface{} `json:"fields,omitempty"`
}

// Logger handles structured logging to stdout.
type Logger struct {
	mu        sync.Mutex
	component string
	requestID string
	encoder   *json.Encoder
}

// NewLogger creates a new structured JSON logger.
func NewLogger(component string) *Logger {
	return &Logger{
		component: component,
		encoder:   json.NewEncoder(os.Stdout),
	}
}

// WithComponent creates a child logger with a new component name.
func (l *Logger) WithComponent(name string) *Logger {
	return &Logger{
		component: name,
		requestID: l.requestID,
		encoder:   l.encoder,
	}
}

// WithRequestID creates a child logger with a correlation request ID.
func (l *Logger) WithRequestID(id string) *Logger {
	return &Logger{
		component: l.component,
		requestID: id,
		encoder:   l.encoder,
	}
}

func (l *Logger) log(level Level, msg string, fields map[string]interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     level,
		Component: l.component,
		RequestID: l.requestID,
		Message:   msg,
		Fields:    fields,
	}

	_ = l.encoder.Encode(entry)
}

// Debug logs a debug severity message.
func (l *Logger) Debug(msg string, fields map[string]interface{}) {
	l.log(LevelDebug, msg, fields)
}

// Info logs an informational message.
func (l *Logger) Info(msg string, fields map[string]interface{}) {
	l.log(LevelInfo, msg, fields)
}

// Warn logs a warning message.
func (l *Logger) Warn(msg string, fields map[string]interface{}) {
	l.log(LevelWarn, msg, fields)
}

// Error logs an error message.
func (l *Logger) Error(msg string, fields map[string]interface{}) {
	l.log(LevelError, msg, fields)
}

// Fatal logs an error message and terminates execution.
func (l *Logger) Fatal(msg string, fields map[string]interface{}) {
	l.log(LevelError, "[FATAL] "+msg, fields)
	os.Exit(1)
}
func (l *Logger) Errorf(format string, args ...interface{}) {
	l.log(LevelError, fmt.Sprintf(format, args...), nil)
}
func (l *Logger) Infof(format string, args ...interface{}) {
	l.log(LevelInfo, fmt.Sprintf(format, args...), nil)
}
