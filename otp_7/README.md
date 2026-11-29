# otp_7

 Version: 0.9.1

 Author  : 

 date    : 2026/11/26
 
 update  :

***

Rust Axum , phone Authrize PostgreSQL Example

* phone app: Google Authenticator
* PostgreSQL DB
* rustc 1.100.0 
* Linux

***
### related Server

https://github.com/kuc-arc-f/rs_auth_phone_pg


***
* .env
```
DATABASE_URL=postgres://root:admin@localhost:5432/mydb
# HTTPS 本番環境では true にする（Cookie に Secure 属性を付与）
COOKIE_SECURE=false
RUST_LOG=info
```

***
* start
```
cargo build
cargo run
```

***
### version
* V_0_9_1: new

***
### blog

