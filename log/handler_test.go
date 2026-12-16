package log_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bitsbuster/utils/v3/contextkeys"
	"github.com/bitsbuster/utils/v3/log"
)

func capture(t *testing.T, format log.LogFormat) *bytes.Buffer {
	t.Helper()
	output := &bytes.Buffer{}
	previous, level := log.Writer(), log.LogLevel
	log.SetOutput(output)
	log.SetFormat(format)
	log.LogLevel = log.TRACE
	t.Cleanup(func() {
		log.SetOutput(previous)
		log.SetFormat(log.RAW)
		log.LogLevel = level
	})
	return output
}

func requestContext() context.Context {
	return context.WithValue(context.Background(), contextkeys.CtxKeyRequestID, "req-1")
}

func TestJSONEntry(t *testing.T) {
	output := capture(t, log.JSON)
	ctx := requestContext()

	for name, write := range map[string]func(){
		"ln": func() { log.Errorln(&ctx, "failed", "to save", 3) },
		"f":  func() { log.Errorf(&ctx, "failed %s %d", "to save", 3) },
	} {
		output.Reset()
		write()
		var entry map[string]any
		if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
			t.Fatalf("%s: %v in %q", name, err, output.String())
		}
		if entry["message"] != "failed to save 3" || entry["request_id"] != "req-1" || entry["level"] != "ERROR" {
			t.Errorf("%s: entry = %v", name, entry)
		}
		if caller, _ := entry["caller"].(string); !strings.Contains(caller, "TestJSONEntry") {
			t.Errorf("%s: caller = %q", name, caller)
		}
		if entry["timestamp"] == nil {
			t.Errorf("%s: no timestamp", name)
		}
	}

	output.Reset()
	log.Traceln(nil, "without context")
	if got := output.String(); !strings.Contains(got, `"level":"TRACE"`) || strings.Contains(got, "request_id") {
		t.Errorf("entry = %q", got)
	}
}

func TestTextEntry(t *testing.T) {
	output := capture(t, log.RAW)
	ctx := requestContext()

	log.Warnln(&ctx, "failed", "to save", 3)

	got := output.String()
	for _, want := range []string{"WARN  [", "TestTextEntry] failed to save 3 request_id=req-1"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q does not contain %q", got, want)
		}
	}
}

func TestLevelFilter(t *testing.T) {
	output := capture(t, log.RAW)
	log.LogLevel = log.ERROR

	log.Infof(nil, "hidden")
	log.Debugln(nil, "hidden")

	if output.Len() != 0 {
		t.Errorf("output = %q", output.String())
	}
}
