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
    CREATE TABLE IF NOT EXISTS courses (
      id TEXT PRIMARY KEY,
      code TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      semester INTEGER NOT NULL,
      working_days TEXT NOT NULL DEFAULT '["MON","TUE","WED","THU","FRI"]',
      max_lectures_per_day INTEGER NOT NULL DEFAULT 6,
      slot_duration_minutes INTEGER NOT NULL DEFAULT 60,
      day_start_time TEXT NOT NULL DEFAULT '09:00',
      break_slots TEXT NOT NULL DEFAULT '[]',
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS batches (
      id TEXT PRIMARY KEY,
      course_id TEXT NOT NULL,
      name TEXT NOT NULL,
      strength INTEGER NOT NULL DEFAULT 0,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      UNIQUE(course_id, name)
    );
    CREATE TABLE IF NOT EXISTS subjects (
      id TEXT PRIMARY KEY,
      course_id TEXT NOT NULL,
      code TEXT NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL CHECK(type IN ('THEORY','LAB')),
      weekly_lectures_required INTEGER NOT NULL,
      consecutive_slots INTEGER NOT NULL DEFAULT 1,
      requires_room_type TEXT NOT NULL CHECK(requires_room_type IN ('CLASSROOM','LAB')),
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      UNIQUE(course_id, code)
    );
    CREATE TABLE IF NOT EXISTS rooms (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      type TEXT NOT NULL CHECK(type IN ('CLASSROOM','LAB')),
      capacity INTEGER NOT NULL,
      network_profile TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS enrollments (
      id TEXT PRIMARY KEY,
      student_id TEXT NOT NULL,
      course_id TEXT NOT NULL,
      batch_id TEXT,
      subject_id TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      FOREIGN KEY (batch_id) REFERENCES batches(id) ON DELETE CASCADE,
      FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE,
      UNIQUE(student_id, course_id, batch_id, subject_id)
    );
    CREATE TABLE IF NOT EXISTS teacher_assignments (
      id TEXT PRIMARY KEY,
      teacher_id TEXT NOT NULL,
      course_id TEXT NOT NULL,
      batch_id TEXT NOT NULL,
      subject_id TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      FOREIGN KEY (teacher_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      FOREIGN KEY (batch_id) REFERENCES batches(id) ON DELETE CASCADE,
      FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE,
      UNIQUE(teacher_id, course_id, batch_id, subject_id)
    );
    CREATE TABLE IF NOT EXISTS timetable_slots (
      id TEXT PRIMARY KEY,
      batch_id TEXT NOT NULL,
      course_id TEXT NOT NULL,
      subject_id TEXT NOT NULL,
      teacher_id TEXT NOT NULL,
      room_id TEXT NOT NULL,
      day_of_week TEXT NOT NULL,
      slot_index INTEGER NOT NULL,
      start_time TEXT NOT NULL,
      end_time TEXT NOT NULL,
      is_recurring INTEGER NOT NULL DEFAULT 1,
      date_override TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      FOREIGN KEY (batch_id) REFERENCES batches(id) ON DELETE CASCADE,
      FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE,
      FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE CASCADE,
      FOREIGN KEY (teacher_id) REFERENCES users(id),
      FOREIGN KEY (room_id) REFERENCES rooms(id)
    );
    CREATE TABLE IF NOT EXISTS lecture_requests (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL CHECK(type IN ('TAKEOVER','SWAP','EXTRA_LECTURE')),
      requester_teacher_id TEXT NOT NULL,
      target_teacher_id TEXT,
      target_slot_id TEXT,
      swap_slot_id TEXT,
      proposed_room_id TEXT,
      proposed_day TEXT,
      proposed_slot_index INTEGER,
      proposed_date TEXT,
      subject_id TEXT,
      batch_id TEXT,
      reason TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','APPROVED','REJECTED','CANCELLED')),
      created_at TEXT NOT NULL,
      resolved_at TEXT,
      resolved_by TEXT,
      FOREIGN KEY (requester_teacher_id) REFERENCES users(id),
      FOREIGN KEY (target_teacher_id) REFERENCES users(id),
      FOREIGN KEY (target_slot_id) REFERENCES timetable_slots(id),
      FOREIGN KEY (swap_slot_id) REFERENCES timetable_slots(id),
      FOREIGN KEY (proposed_room_id) REFERENCES rooms(id),
      FOREIGN KEY (subject_id) REFERENCES subjects(id),
      FOREIGN KEY (batch_id) REFERENCES batches(id)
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
    version = 3;
  }
  if (version < 4) {
    applyMigration(4, () => {
      const lectureColumns = new Set(db.prepare("PRAGMA table_info(lecture_sessions)").all().map((column) => column.name));
      const additions = [
        ["timetable_slot_id", "ALTER TABLE lecture_sessions ADD COLUMN timetable_slot_id TEXT"],
        ["subject_id", "ALTER TABLE lecture_sessions ADD COLUMN subject_id TEXT"],
        ["batch_id", "ALTER TABLE lecture_sessions ADD COLUMN batch_id TEXT"],
        ["session_type", "ALTER TABLE lecture_sessions ADD COLUMN session_type TEXT DEFAULT 'REGULAR'"],
        ["manual_review_state", "ALTER TABLE lecture_sessions ADD COLUMN manual_review_state TEXT DEFAULT 'OPEN'"],
      ];
      for (const [column, statement] of additions) {
        if (!lectureColumns.has(column)) db.exec(statement);
      }
      db.exec(`
        CREATE UNIQUE INDEX IF NOT EXISTS idx_timetable_slot_position
        ON timetable_slots(batch_id, day_of_week, slot_index, date_override)
        WHERE active = 1;
        CREATE INDEX IF NOT EXISTS idx_teacher_slot
        ON timetable_slots(teacher_id, day_of_week, slot_index, date_override);
        CREATE INDEX IF NOT EXISTS idx_room_slot
        ON timetable_slots(room_id, day_of_week, slot_index, date_override);
        CREATE INDEX IF NOT EXISTS idx_enrollment_student
        ON enrollments(student_id, course_id, batch_id, subject_id);
      `);
    });
    version = 4;
  }
  if (version < 5) {
    applyMigration(5, () => {
      const classroomColumns = new Set(db.prepare("PRAGMA table_info(classrooms)").all().map((column) => column.name));
      if (!classroomColumns.has("network_profile")) {
        db.exec("ALTER TABLE classrooms ADD COLUMN network_profile TEXT");
      }
      db.exec(`
        CREATE TABLE IF NOT EXISTS holidays (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          start_date TEXT NOT NULL,
          end_date TEXT NOT NULL,
          type TEXT NOT NULL CHECK(type IN ('HOLIDAY','EXAM')),
          created_by TEXT,
          created_at TEXT NOT NULL,
          CHECK(start_date <= end_date),
          FOREIGN KEY (created_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS faculty_leaves (
          id TEXT PRIMARY KEY,
          teacher_id TEXT NOT NULL,
          leave_date TEXT NOT NULL,
          reason TEXT,
          status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','RESOLVED','CANCELLED')),
          created_at TEXT NOT NULL,
          resolved_at TEXT,
          resolved_by TEXT,
          FOREIGN KEY (teacher_id) REFERENCES users(id),
          FOREIGN KEY (resolved_by) REFERENCES users(id),
          UNIQUE(teacher_id, leave_date)
        );
        CREATE TABLE IF NOT EXISTS timetable_snapshots (
          id TEXT PRIMARY KEY,
          course_ids_json TEXT NOT NULL,
          batch_ids_json TEXT NOT NULL,
          slots_json TEXT NOT NULL,
          created_by TEXT,
          created_at TEXT NOT NULL,
          FOREIGN KEY (created_by) REFERENCES users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_holidays_dates ON holidays(start_date, end_date);
        CREATE INDEX IF NOT EXISTS idx_faculty_leave_date ON faculty_leaves(leave_date, status);
        CREATE INDEX IF NOT EXISTS idx_timetable_snapshots_created ON timetable_snapshots(created_at);
      `);
    });
    version = 5;
  }
  if (version < 6) {
    applyMigration(6, () => {
      const attendanceColumns = new Set(db.prepare("PRAGMA table_info(lecture_attendance)").all().map((column) => column.name));
      const sessionColumns = new Set(db.prepare("PRAGMA table_info(lecture_sessions)").all().map((column) => column.name));
      const slotColumns = new Set(db.prepare("PRAGMA table_info(timetable_slots)").all().map((column) => column.name));
      if (!attendanceColumns.has("verification_method")) {
        db.exec("ALTER TABLE lecture_attendance ADD COLUMN verification_method TEXT DEFAULT 'DEVICE'");
      }
      if (!sessionColumns.has("academic_room_id")) {
        db.exec("ALTER TABLE lecture_sessions ADD COLUMN academic_room_id TEXT");
      }
      if (!slotColumns.has("slot_type")) {
        db.exec("ALTER TABLE timetable_slots ADD COLUMN slot_type TEXT NOT NULL DEFAULT 'REGULAR'");
      }
      db.exec(`
        CREATE TABLE IF NOT EXISTS attendance_disputes (
          id TEXT PRIMARY KEY,
          student_id TEXT NOT NULL,
          session_id TEXT NOT NULL,
          subject_id TEXT,
          reason TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','APPROVED','REJECTED')),
          created_at TEXT NOT NULL,
          resolved_at TEXT,
          resolved_by TEXT,
          FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
          FOREIGN KEY (session_id) REFERENCES lecture_sessions(id) ON DELETE CASCADE,
          FOREIGN KEY (subject_id) REFERENCES subjects(id),
          FOREIGN KEY (resolved_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS attendance_pin_attempts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          session_id TEXT NOT NULL,
          source_ip TEXT NOT NULL,
          attempted_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_attendance_disputes_session_status
          ON attendance_disputes(session_id,status,created_at);
        CREATE INDEX IF NOT EXISTS idx_pin_attempts_session_ip_time
          ON attendance_pin_attempts(session_id,source_ip,attempted_at);
      `);
    });
    version = 6;
  }
  if (version < 7) {
    applyMigration(7, () => {
      const attemptColumns = new Set(db.prepare("PRAGMA table_info(attendance_pin_attempts)").all().map((column) => column.name));
      if (!attemptColumns.has("student_id")) {
        db.exec("ALTER TABLE attendance_pin_attempts ADD COLUMN student_id TEXT");
      }
      db.exec(`
        CREATE INDEX IF NOT EXISTS idx_pin_attempts_session_student_time
          ON attendance_pin_attempts(session_id,student_id,attempted_at);
      `);
    });
    version = 7;
  }
  return db;
}

module.exports = { createDatabase };
