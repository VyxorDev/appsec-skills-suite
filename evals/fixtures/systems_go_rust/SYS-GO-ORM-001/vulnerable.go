package main

import "fmt"

func q(db DB, id string) {
	db.Raw(fmt.Sprintf("SELECT * FROM users WHERE id=%s", id))
}
