package log

import (
	"context"
	"fmt"
	"runtime"
	"strings"
)

type LogFormat uint8

const (
	RAW LogFormat = iota
	JSON
)

var format LogFormat = RAW

type LogLevelValue uint8

const (
	TRACE LogLevelValue = iota
	DEBUG
	INFO
	WARN
	ERROR
	FATAL
)

var levelNames []string = []string{"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"}

type LogEntry struct {
	Timestamp  string  `json:"timestamp"`
	Level      string  `json:"level"`
	RequestID  string  `json:"request_id,omitempty"`
	Caller     string  `json:"caller,omitempty"`
	User       string  `json:"user,omitempty"`
	Method     string  `json:"method,omitempty"`
	Path       string  `json:"path,omitempty"`
	Status     int     `json:"status,omitempty"`
	IP         string  `json:"ip,omitempty"`
	DurationMS float64 `json:"duration_ms,omitempty"`
	App        string  `json:"app,omitempty"`
	Env        string  `json:"env,omitempty"`
	Message    string  `json:"message"`
}

var Environment string

func init() {
	SetFlags(LstdFlags | Lmicroseconds)
}

// SetFormat changes the log format to the given format.
//
// If the format is JSON, the logger will not include the date and time
// in the log entry. If the format is RAW, the logger will include the
// date and time in the log entry.
func SetFormat(f LogFormat) {
	if f == JSON {
		SetFlags(LstdFlags &^ (Ldate | Ltime))
		format = f
	} else {
		SetFlags(LstdFlags | Lmicroseconds)
		format = RAW
	}
}

func (p *LogLevelValue) FromString(s string) {
	for i, v := range levelNames {
		if strings.EqualFold(v, s) {
			*p = LogLevelValue(i)
			return
		}
	}
	*p = INFO

}

func (p *LogLevelValue) String() string {
	return levelNames[*p]
}

// Stores the log level to use. The default is ERROR
var LogLevel LogLevelValue = ERROR

// any is an alias for interface{} and is equivalent to interface{} in all ways.
type any = interface{}

func Tracef(ctx *context.Context, str string, v ...any) {
	logF(ctx, TRACE, str, v...)
}

func Traceln(ctx *context.Context, v ...any) {
	logN(ctx, TRACE, v...)
}
func Debugf(ctx *context.Context, str string, v ...any) {
	logF(ctx, DEBUG, str, v...)
}

func Debugln(ctx *context.Context, v ...any) {
	logN(ctx, DEBUG, v...)
}
func Infof(ctx *context.Context, str string, v ...any) {
	logF(ctx, INFO, str, v...)
}

func Infoln(ctx *context.Context, v ...any) {
	logN(ctx, INFO, v...)
}

func Warnf(ctx *context.Context, str string, v ...any) {
	logF(ctx, WARN, str, v...)
}

func Warnln(ctx *context.Context, v ...any) {
	logN(ctx, WARN, v...)
}
func Fatal(v ...any) {
	fatal(v...)
}

func Errorf(ctx *context.Context, str string, v ...any) {
	logF(ctx, ERROR, str, v...)
}

func Errorln(ctx *context.Context, v ...any) {
	logN(ctx, ERROR, v...)
}

func logF(ctx *context.Context, level LogLevelValue, str string, v ...any) {
	if level < LogLevel {
		return
	}
	pc, _, _, ok := runtime.Caller(2)
	emit(ctx, level, pc, ok, fmt.Sprintf(str, v...))
}

func logN(ctx *context.Context, level LogLevelValue, v ...any) {
	if level < LogLevel {
		return
	}
	pc, _, _, ok := runtime.Caller(2)
	// Sprintln puts a space between all the arguments.
	emit(ctx, level, pc, ok, strings.TrimSuffix(fmt.Sprintln(v...), "\n"))
}

func Println(ctx *context.Context, v ...any) {
	logN(ctx, INFO, v...)
}

// Printf calls Output to print to the standard logger.
// Arguments are handled in the manner of fmt.Printf.
func Printf(ctx *context.Context, format string, v ...any) {
	logF(ctx, INFO, format, v...)
}
