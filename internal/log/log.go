package log

import (
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"

	"gopkg.in/natefinch/lumberjack.v2"
)

// Config holds the logging configuration.
type Config struct {
	Level      string
	Output     string
	FilePath   string
	MaxSize    int
	MaxBackups int
	MaxAge     int
	Compress   bool

	// Console receives the on-screen copy of the log; nil means stdout. A
	// command that prints JSON on stdout points it at stderr.
	Console io.Writer
}

var (
	logger atomic.Pointer[slog.Logger]

	// mu guards rotator, which is replaced on re-init (config reload).
	mu      sync.Mutex
	rotator *lumberjack.Logger
)

func init() {
	logger.Store(slog.Default())
}

// InitLogger initializes the structured logger with rotation, writing to the
// configured FilePath.
func InitLogger(cfg *Config) {
	InitLoggerWithPath(cfg.FilePath, cfg)
}

// InitLoggerWithPath initializes the global slog logger writing to the given
// path with rotation from cfg. Falls back to cfg.FilePath when path is empty.
func InitLoggerWithPath(logFilePath string, cfg *Config) {
	effectivePath := logFilePath
	if effectivePath == "" {
		effectivePath = cfg.FilePath
	}

	console := cfg.Console
	if console == nil {
		console = os.Stdout
	}

	logWriter := console
	var newRotator *lumberjack.Logger

	if cfg.Output == "file" && effectivePath != "" {
		newRotator = &lumberjack.Logger{
			Filename:   effectivePath,
			MaxSize:    cfg.MaxSize,
			MaxBackups: cfg.MaxBackups,
			MaxAge:     cfg.MaxAge,
			Compress:   cfg.Compress,
		}
		logWriter = io.MultiWriter(console, newRotator)
	}

	level := slog.LevelInfo
	if err := level.UnmarshalText([]byte(cfg.Level)); err != nil {
		level = slog.LevelInfo
	}

	l := slog.New(slog.NewTextHandler(logWriter, &slog.HandlerOptions{Level: level}))
	logger.Store(l)
	slog.SetDefault(l)

	// Close the previous file handle so repeated re-init does not leak one per reload.
	mu.Lock()
	old := rotator
	rotator = newRotator
	mu.Unlock()

	if old != nil {
		old.Close()
	}
}

// Debug logs a debug message.
func Debug(msg string, args ...any) {
	logger.Load().Debug(msg, args...)
}

// Info logs an info message.
func Info(msg string, args ...any) {
	logger.Load().Info(msg, args...)
}

// Warn logs a warning message.
func Warn(msg string, args ...any) {
	logger.Load().Warn(msg, args...)
}

// Error logs an error message.
func Error(msg string, args ...any) {
	logger.Load().Error(msg, args...)
}
