package postgres

import (
	"errors"

	commons "github.com/bitsbuster/utils/v3/errors"
	"github.com/bitsbuster/utils/v3/log"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// PostgreSQL error codes, see https://www.postgresql.org/docs/current/errcodes-appendix.html
const (
	codeForeignKeyViolation  = "23503"
	codeUniqueViolation      = "23505"
	codeSerializationFailure = "40001"
	codeDeadlockDetected     = "40P01"
)

func code(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// IsNotFound reports whether a query expected a row and got none.
func IsNotFound(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}

// IsUniqueViolation reports whether err is a duplicate in a unique index.
func IsUniqueViolation(err error) bool {
	return code(err) == codeUniqueViolation
}

// IsForeignKeyViolation reports whether err breaks a foreign key.
func IsForeignKeyViolation(err error) bool {
	return code(err) == codeForeignKeyViolation
}

// IsRetryable reports whether the whole transaction can be tried again.
func IsRetryable(err error) bool {
	c := code(err)
	return c == codeSerializationFailure || c == codeDeadlockDetected
}

// ConstraintName returns the constraint that err violates, or "" if there is none.
func ConstraintName(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.ConstraintName
	}
	return ""
}

// AsCommonsError translates a database error into the codes of the errors
// package, like database.GetSqlError. Unexpected errors are logged and returned
// without their detail, so it can be sent to a client.
func AsCommonsError(err error) error {
	switch {
	case err == nil:
		return nil
	case IsNotFound(err):
		return commons.NewErrorEmptySqlResult("Empty sql result")
	case IsUniqueViolation(err):
		return commons.NewErrorDatabaseDuplicated("Duplicated entity")
	}
	log.Errorf(nil, "database error: %+v", err)
	return commons.New("ERROR_DATABASE", "Database error")
}
