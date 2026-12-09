// Package deps pins the modules used by the Go port so go.mod stays stable
// while individual packages are ported in parallel.
package deps

import (
	_ "github.com/golang-jwt/jwt/v5"
	_ "github.com/gorilla/websocket"
	_ "github.com/jackc/pgx/v5"
	_ "golang.org/x/crypto/nacl/box"
	_ "modernc.org/sqlite"
)
