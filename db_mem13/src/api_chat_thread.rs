use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::Json,
    routing::{delete, get, post},
    Router,
};
use rusqlite::{params, Connection};
use rusqlite::{types::ValueRef};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::fs;
use std::io;
use serde_json::{json, Map, Value};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ListPost {
    pub chat_post_id: i64,
}

pub async fn select_handle(
    State(state): State<super::AppState>,
    Json(payload): Json<super::UpdataReq>,
) -> (StatusCode, String) {
    let conn = state.lock().unwrap();
    
    let table_name = &payload.table;
    let sql = &payload.sql;
    // ---- 1. テーブルの列情報 (名前, 型) を取得 ----
    // PRAGMA table_info で列名・型を取得
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", table_name)).unwrap();
    let columns: Vec<(String, String)> = stmt
        .query_map([], |row| {
            let name: String = row.get(1)?; // cid=0, name=1, type=2, ...
            let col_type: String = row.get(2)?;
            Ok((name, col_type))
        }).expect("error, stmt.query_map")
        .collect::<rusqlite::Result<Vec<_>>>().unwrap();

    if columns.is_empty() {
        eprintln!("テーブル '{}' が存在しないか、列がありません。", table_name);
        //return Ok(());
        return (StatusCode::CREATED, "[]".to_string())
    }
    // スキーマ情報を JSON にまとめる
    let schema: Vec<Value> = columns
        .iter()
        .map(|(name, ty)| json!({ "name": name, "type": ty }))
        .collect();    
    // ---- 2. 全行を取得 ----
    //let sql = format!("SELECT * FROM {}", table_name);
    let mut stmt = conn.prepare(&sql).unwrap();
    let col_count = stmt.column_count();

    let mut rows_json: Vec<Value> = Vec::new();

    let mut rows = stmt.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let mut obj = Map::new();
        for i in 0..col_count {
            let col_name = columns[i].0.clone();
            let value = row.get_ref(i).unwrap();

            // ValueRef を serde_json::Value に変換
            let json_val = match value {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(f) => json!(f),
                ValueRef::Text(t) => {
                    json!(String::from_utf8_lossy(t).to_string())
                }
                ValueRef::Blob(b) => {
                    // Blob は Base64 エンコードせず、バイト配列として出力
                    json!(b)
                }
            };
            obj.insert(col_name, json_val);
        }
        rows_json.push(Value::Object(obj));
    }        

    let output = json!({
        "table": table_name,
        "schema": schema,
        "rows": rows_json,
    });

    //println!("{}", serde_json::to_string_pretty(&output).unwrap());
    let json_str: String = serde_json::to_string_pretty(&output).unwrap();
    println!("{}", &json_str);    
    
    (StatusCode::CREATED, json_str.to_string())
}


pub async fn list(
    State(state): State<super::AppState>,
    Json(payload): Json<ListPost>,
) -> (StatusCode, String) {    
    let user = super::mod_model::UserRes {
        email: "".to_string(),
        password: "".to_string(),
    };
    let conn = state.lock().unwrap();

    let mut stmt = conn
  .prepare(r#"SELECT 
  thread.id
  ,thread.chat_id
  ,thread.chat_post_id
  ,thread.user_id
  ,thread.body
  ,thread.created_at
  ,user.name
  FROM thread
  INNER JOIN chat_post ON
  (thread.chat_post_id = chat_post.id)        
  LEFT OUTER JOIN user ON
  (user.id = thread.user_id)
  WHERE thread.chat_post_id = ?1
  ORDER BY thread.id DESC
  LIMIT 1000;"#)
        .unwrap();    
    let mut rows = stmt.query(params![payload.chat_post_id]).unwrap();
    #[derive(Debug, Serialize, Deserialize)]
    struct OutPost {
        id: i64,
        chat_id: i64,
        chat_post_id: i64,
        user_id: i64,
        name: String,
        body: String,
        created_at: String,
    }    
    let mut items_posts: Vec<OutPost> = Vec::new();
    let mut user_ct = 0;
    let mut db_pass = "".to_string();
    while let Some(row) = rows.next().unwrap() {
        user_ct += 1;
        let post_row = OutPost {
            id: row.get(0).unwrap(),
            chat_id: row.get(1).unwrap(),
            chat_post_id: row.get(2).unwrap(),
            user_id: row.get(3).unwrap(),
            body: row.get(4).unwrap(),
            created_at: row.get(5).unwrap(),
            name: row.get(6).unwrap(),
        };
        items_posts.push(post_row);        
    }
    println!("user_ct={}", user_ct);
    //println!("db_pass={}", &db_pass);
    //if user_ct == 0 {
    //    return (StatusCode::BAD_REQUEST , "user_ct = NONE".to_string());
    //} 
    let out_data = serde_json::to_string(&items_posts).unwrap();   
    (StatusCode::OK, out_data.to_string())
}