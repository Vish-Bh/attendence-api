const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

function createDatabase(databasePath = process.env.DB_PATH) {
  if (!databasePath) throw new Error("DB_PATH must be configured with a persistent database file path.");
  fs.mkdirSync(path.dirname(databasePath), { recursive: true });
  const db = new DatabaseSync(databasePath);
  db.exec("PRAGMA foreign_keys = ON");
  db.exec("PRAGMA journal_mode = WAL");
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      applied_at TEXT NOT NULL
    )
  `);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      staff_id TEXT UNIQUE,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('ADMIN', 'TEACHER')),
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS classrooms (
      id TEXT PRIMARY KEY,
      room_code TEXT NOT NULL UNIQUE,
      building TEXT,
      floor TEXT,
      subnet_cidr TEXT,
      ble_secret TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS classes (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      subject TEXT NOT NULL,
      teacher_id TEXT,
      room_id TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      FOREIGN KEY (teacher_id) REFERENCES users(id),
      FOREIGN KEY (room_id) REFERENCES classrooms(id)
    );
    CREATE TABLE IF NOT EXISTS students (
      id TEXT PRIMARY KEY,
      roll_no TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      class_id TEXT,
      enrollment_status TEXT NOT NULL DEFAULT 'PENDING',
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      FOREIGN KEY (class_id) REFERENCES classes(id)
    );
    CREATE TABLE IF NOT EXISTS enroll_tokens (
      id TEXT PRIMARY KEY,
      student_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      issued_by TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
      FOREIGN KEY (issued_by) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY,
      student_id TEXT NOT NULL UNIQUE,
      public_key TEXT,
      binding_hash TEXT,
      key_attestation_verified INTEGER NOT NULL DEFAULT 0,
      model TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING', 'APPROVED', 'REVOKED')),
      approved_by TEXT,
      approved_at TEXT,
      revoked_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
      FOREIGN KEY (approved_by) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS lecture_sessions (
      id TEXT PRIMARY KEY,
      class_id TEXT,
      teacher_id TEXT NOT NULL,
      room_id TEXT,
      subject TEXT NOT NULL,
      started_at TEXT NOT NULL,
      planned_end_at TEXT NOT NULL,
      start_window_end TEXT,
      end_window_start TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT NOT NULL,
      FOREIGN KEY (class_id) REFERENCES classes(id),
      FOREIGN KEY (teacher_id) REFERENCES users(id),
      FOREIGN KEY (room_id) REFERENCES classrooms(id)
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      actor_id TEXT,
      action TEXT NOT NULL,
      target_type TEXT,
      target_id TEXT,
      reason TEXT,
      old_value TEXT,
      new_value TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (actor_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS attendance_nonces (
      nonce TEXT PRIMARY KEY,
      student_id TEXT,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (student_id) REFERENCES students(id)
    );
    CREATE TABLE IF NOT EXISTS lecture_attendance (
      id TEXT PRIMARY KEY,
      session_id TEXT NOT NULL,
      student_id TEXT NOT NULL,
      start_at TEXT,
      end_at TEXT,
      ip_verified INTEGER NOT NULL DEFAULT 0,
      hash_verified INTEGER NOT NULL DEFAULT 0,
      signature_verified INTEGER NOT NULL DEFAULT 1,
      technical_failure INTEGER NOT NULL DEFAULT 0,
      final_status TEXT NOT NULL DEFAULT 'PENDING',
      override_status TEXT,
      override_reason TEXT,
      overridden_by TEXT,
      overridden_at TEXT,
      source_ip TEXT,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES lecture_sessions(id) ON DELETE CASCADE,
      FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
      UNIQUE(session_id, student_id)
    );
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      subject TEXT NOT NULL,
      ssid_profile TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      started_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS attendance_records (
      id TEXT PRIMARY KEY,
      session_id TEXT NOT NULL,
      roll_no TEXT NOT NULL,
      name TEXT NOT NULL,
      device_id TEXT NOT NULL,
      ssid TEXT NOT NULL,
      method TEXT NOT NULL,
      source_ip TEXT,
      timestamp TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
      UNIQUE(session_id, roll_no),
      UNIQUE(session_id, device_id)
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions(active, expires_at);
    CREATE INDEX IF NOT EXISTS idx_records_session ON attendance_records(session_id);
  `);
  function applyMigration(version, migrate) {
    db.exec("BEGIN IMMEDIATE");
    try {
      migrate();
      db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(
        version,
        new Date().toISOString(),
      );
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  let version = db.prepare("SELECT MAX(version) AS version FROM schema_migrations").get().version || 0;
  if (version < 1) {
    applyMigration(1, () => {});
    version = 1;
  }
  if (version < 2) {
    applyMigration(2, () => {
      const columns = new Set(db.prepare("PRAGMA table_info(lecture_attendance)").all().map((column) => column.name));
      const additions = [
        ["technical_failure", "ALTER TABLE lecture_attendance ADD COLUMN technical_failure INTEGER NOT NULL DEFAULT 0"],
        ["override_status", "ALTER TABLE lecture_attendance ADD COLUMN override_status TEXT"],
        ["override_reason", "ALTER TABLE lecture_attendance ADD COLUMN override_reason TEXT"],
        ["overridden_by", "ALTER TABLE lecture_attendance ADD COLUMN overridden_by TEXT"],
        ["overridden_at", "ALTER TABLE lecture_attendance ADD COLUMN overridden_at TEXT"],
      ];
      for (const [column, statement] of additions) {
        if (!columns.has(column)) db.exec(statement);
      }
    });
    version = 2;
  }
  const recordColumns = db.prepare("PRAGMA table_info(attendance_records)").all().map((column) => column.name);
  if (version < 3) {
    applyMigration(3, () => {
      if (!recordColumns.includes("source_ip")) db.exec("ALTER TABLE attendance_records ADD COLUMN source_ip TEXT");
    });
  }
  return db;
}

module.exports = { createDatabase };
