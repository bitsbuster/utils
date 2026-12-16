package types

import (
	"database/sql/driver"
	"fmt"

	"github.com/google/uuid"
)

// SqlUuid -> type to use as binary uuid in BBDD
type SqlUuid uuid.UUID

// StringToSqlUuid -> parse string to MYTYPE
func StringToSqlUuid(s string) (SqlUuid, error) {
	id, err := uuid.Parse(s)
	return SqlUuid(id), err
}

func NewSqlUuid() SqlUuid {
	return SqlUuid(uuid.New())

}

// New -> Creates a new SqlUuid
func (my *SqlUuid) New() {
	u := uuid.New()
	*my = SqlUuid(u)

}

// String -> String Representation of Binary16
func (my SqlUuid) String() string {
	return uuid.UUID(my).String()
}

// GormDataType -> sets type to binary(16)
func (my SqlUuid) GormDataType() string {
	return "binary(16)"
}

func (my SqlUuid) MarshalJSON() ([]byte, error) {
	s := uuid.UUID(my)
	str := "\"" + s.String() + "\""
	return []byte(str), nil
}

func (my *SqlUuid) UnmarshalJSON(by []byte) error {
	s, err := uuid.ParseBytes(by)
	*my = SqlUuid(s)
	return err
}
func (my *SqlUuid) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var t string

	if err := unmarshal(&t); err != nil {
		return nil
	}
	k, _ := StringToSqlUuid(t)
	*my = k
	return nil
}

// Scan --> tells GORM how to receive from the database
func (my *SqlUuid) Scan(value interface{}) error {

	// MySQL binary(16) columns arrive as 16 bytes, PostgreSQL uuid columns as text.
	var parsed uuid.UUID
	var err error
	switch v := value.(type) {
	case string:
		parsed, err = uuid.Parse(v)
	case []byte:
		if len(v) == 16 {
			parsed, err = uuid.FromBytes(v)
		} else {
			parsed, err = uuid.ParseBytes(v)
		}
	default:
		err = fmt.Errorf("cannot scan %T into SqlUuid", value)
	}
	*my = SqlUuid(parsed)
	return err
}

// Value -> tells GORM how to save into the database
func (my SqlUuid) Value() (driver.Value, error) {
	return uuid.UUID(my).MarshalBinary()
}
