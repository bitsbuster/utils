package types_test

import (
	"fmt"
	"testing"

	"github.com/bitsbuster/utils/v3/types"
)

func TestScan(t *testing.T) {
	id := types.NewSqlUuid()
	binary, err := id.Value()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{binary, id.String(), []byte(id.String())} {
		var got types.SqlUuid
		if err := got.Scan(value); err != nil || got != id {
			t.Errorf("Scan(%T) = %v, %v", value, got, err)
		}
	}
	var got types.SqlUuid
	if err := got.Scan(nil); err == nil {
		t.Error("Scan(nil) accepted")
	}
}

func TestNew(t *testing.T) {
	kk := types.SqlUuid{}
	kk.New()

	fmt.Printf("kk: %v\n", kk)
}
