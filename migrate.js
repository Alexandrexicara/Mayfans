const fs = require("fs");
const { Pool } = require("pg");

(async () => {
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false }
  });

  try {
    const sql = fs.readFileSync("schema.sql", "utf8");
    const statements = sql.split(";").map(statement => statement.trim()).filter(Boolean);
    for (const statement of statements) {
      await pool.query(statement);
    }
    console.log("MyFans database schema ready.");
  } catch (error) {
    console.error("Database migration failed:", error);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
})();
