package log

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"time"

	"github.com/bitsbuster/utils/v3/contextkeys"
	"github.com/bitsbuster/utils/v3/types"
)

// slogLevels maps each LogLevelValue to its slog level.
var slogLevels = []slog.Level{
	TRACE: slog.LevelDebug - 4,
	DEBUG: slog.LevelDebug,
	INFO:  slog.LevelInfo,
	WARN:  slog.LevelWarn,
	ERROR: slog.LevelError,
	FATAL: slog.LevelError + 4,
}

var levelColours = []int{TRACE: Cyan, DEBUG: Magenta, INFO: Green, WARN: Yellow, ERROR: Red, FATAL: Red}

const (
	keyRequestID = "request_id"
	keyCaller    = "caller"
	keyUser      = "user"
	keyEnv       = "env"
)

// emit builds a slog record and passes it to the handler of the current format.
func emit(ctx *context.Context, level LogLevelValue, pc uintptr, ok bool, message string) {
	recordCtx := context.Background()
	if ctx != nil && *ctx != nil {
		recordCtx = *ctx
	}

	record := slog.NewRecord(time.Now(), slogLevels[level], message, 0)
	if id, found := recordCtx.Value(contextkeys.CtxKeyRequestID).(string); found && id != "" {
		record.AddAttrs(slog.String(keyRequestID, id))
	}
	var caller string
	if ok {
		caller = _funcName(pc)
		record.AddAttrs(slog.String(keyCaller, caller))
	}
	if user, found := recordCtx.Value(contextkeys.CtxKeyUser).(types.SqlUuid); found {
		record.AddAttrs(slog.String(keyUser, user.String()))
	}
	if Environment != "" {
		record.AddAttrs(slog.String(keyEnv, Environment))
	}

	var handler slog.Handler = textHandler{}
	if format == JSON {
		handler = jsonHandler
	}
	// There is nowhere to report a failure to write a log entry.
	_ = handler.Handle(recordCtx, record)
}

func _funcName(pc uintptr) string {
	name := runtime.FuncForPC(pc).Name()
	return name[strings.LastIndex(name, "/")+1:]
}

// stdWriter sends what slog writes to the output set with SetOutput.
type stdWriter struct{}

func (stdWriter) Write(p []byte) (int, error) {
	return len(p), std.Output(2, string(p))
}

// jsonHandler keeps the field names of LogEntry.
var jsonHandler slog.Handler = slog.NewJSONHandler(stdWriter{}, &slog.HandlerOptions{
	Level: slog.LevelDebug - 4,
	ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) > 0 {
			return a
		}
		switch a.Key {
		case slog.TimeKey:
			return slog.String("timestamp", a.Value.Time().UTC().Format(time.RFC3339Nano))
		case slog.LevelKey:
			if level, ok := a.Value.Any().(slog.Level); ok {
				return slog.String("level", levelNames[levelFromSlog(level)])
			}
		case slog.MessageKey:
			a.Key = "message"
		}
		return a
	},
})

func levelFromSlog(level slog.Level) LogLevelValue {
	for value, candidate := range slogLevels {
		if level <= candidate {
			return LogLevelValue(value)
		}
	}
	return FATAL
}

// textHandler writes the coloured, human readable lines of the RAW format.
type textHandler struct{}

func (textHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h textHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h textHandler) WithGroup(string) slog.Handler { return h }

func (textHandler) Handle(_ context.Context, record slog.Record) error {
	var caller, requestID string
	record.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case keyCaller:
			caller = a.Value.String()
		case keyRequestID:
			requestID = a.Value.String()
		}
		return true
	})
	level := levelFromSlog(record.Level)
	line := fmt.Sprintf("%-5s [%s] %s", levelNames[level], caller, record.Message)
	if requestID != "" {
		line += " " + keyRequestID + "=" + requestID
	}
	return std.Output(2, Colourize(line, levelColours[level]))
}
