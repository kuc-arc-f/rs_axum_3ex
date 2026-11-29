//use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct RegisterReq {
    pub email: String, 
    pub password: String 
}

#[derive(Debug, Deserialize)]
pub struct LoginReq { 
    pub email: String, 
    pub password: String 
}

#[derive(Debug, Deserialize)]
pub struct SetupReq { 
    pub session_id: String, 
    pub user_id: String, 
    pub state: String, 
    pub code: String, 
}

#[derive(Debug, Deserialize)]
pub struct UserEmailReq { 
    pub user_id: Uuid 
}
#[derive(Debug, Deserialize)]
pub struct UserMeReq { 
    pub email: String 
}
