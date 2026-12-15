const fs=require("fs");
const {Pool}=require("pg");
(async()=>{const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_SSL==="false"?false:{rejectUnauthorized:false}});try{const sql=fs.readFileSync("schema.sql","utf8");await pool.query(sql);console.log("MyFans database schema ready.");}catch(e){console.error("Database migration failed:",e.message);process.exitCode=1;}finally{await pool.end();}})();
