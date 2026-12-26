package honeypot

import (
	"io"
	"log/slog"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/logrotate"
)

// maxLogSize is the size, in megabytes, at which a log file is rotated.
const maxLogSize = 50

// logs opens the log files that honeypots write to. Honeypots with the same log
// path share a log file.
type logs struct {
	// monitor receives a copy of everything that's logged.
	monitor *logmonitor.Monitor

	files   []*logrotate.File
	loggers map[string]*slog.Logger
}

// logger returns the logger for a honeypot. It opens the log file if it isn't
// already open.
func (l *logs) logger(srv config.Server) (*slog.Logger, error) {
	// If no log path is specified or logging is disabled, only write to the
	// monitor. No log data is written to disk.
	if srv.LogPath == "" || (!srv.LogInteractions && !srv.LogConnections) {
		return slog.New(slog.NewJSONHandler(l.monitor, nil)), nil
	}

	if logger, ok := l.loggers[srv.LogPath]; ok {
		return logger, nil
	}

	file, err := logrotate.OpenFile(srv.LogPath, maxLogSize)
	if err != nil {
		return nil, err
	}

	logger := slog.New(slog.NewJSONHandler(
		io.MultiWriter(file, l.monitor),
		&slog.HandlerOptions{
			ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
				switch a.Key {
				case slog.MessageKey:
					// Rename the default 'msg' field to 'event_type'.
					return slog.String("event_type", a.Value.String())
				case slog.LevelKey:
					// Remove the default 'level' field.
					return slog.Attr{}
				}
				return a
			},
		},
	))

	l.files = append(l.files, file)
	l.loggers[srv.LogPath] = logger
	return logger, nil
}

// close closes all open log files.
func (l *logs) close() {
	for _, file := range l.files {
		_ = file.Close()
	}
	l.files = nil
	clear(l.loggers)
}
