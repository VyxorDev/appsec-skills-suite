package main

func q(db DB, id string) {
	db.Raw("SELECT * FROM users WHERE id = ?", id)
}
