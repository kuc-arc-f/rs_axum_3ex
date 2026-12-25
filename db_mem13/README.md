# db_mem13

 Version: 0.9.1

 date    : 2026/12/23

 update :

***

Rust Axum API , memory DB SQLite example

* sqlite3 use
* rustc 1.97.1
* Linux

***
### related DB Server

https://github.com/kuc-arc-f/rs_db_mem_rest

***
* table add
```
sqlite3 ./data/backup.db < table.sql
sqlite3 ./data/backup.db < task.sql
```

***
* build
```
cargo build --release
```

***
* start
```
./start.sh
```

***