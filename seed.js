const bcrypt = require("bcryptjs");
const { randomUUID } = require("node:crypto");
const { createDatabase } = require("./db");

const databasePath = process.env.DB_PATH || "./data/attendance.db";
const db = createDatabase(databasePath);

function insertOrIgnore(sql, values) {
  db.prepare(sql).run(...values);
}

try {
  const now = new Date().toISOString();
  const courseId = "crs_bsc_cs";
  insertOrIgnore(
    "INSERT OR IGNORE INTO courses (id,code,name,semester,working_days,max_lectures_per_day,slot_duration_minutes,day_start_time,break_slots,active,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    [courseId, "BSC-CS", "Bachelor of Science in Computer Science", 1,
      JSON.stringify(["MON","TUE","WED","THU","FRI"]),
      6, 60, "09:00", JSON.stringify([3]), 1, now],
  );
  const batchId = "bat_fy_a";
  insertOrIgnore("INSERT OR IGNORE INTO batches (id,course_id,name,strength,active,created_at) VALUES (?,?,?,?,?,?)",
    [batchId, courseId, "FY-A", 60, 1, now]);

  const subjects = [
    ["CS-101","Programming Fundamentals","THEORY",4,1,"CLASSROOM"],
    ["CS-102","Data Structures","THEORY",4,1,"CLASSROOM"],
    ["CS-103","Database Systems","THEORY",3,1,"CLASSROOM"],
    ["CS-104","Computer Networks","THEORY",3,1,"CLASSROOM"],
    ["CS-105","Programming Lab","LAB",2,2,"LAB"],
  ];
  const subjectIds = {};
  for (const [code, name, type, quota, consecutive, roomType] of subjects) {
    const id = `sub_${code.toLowerCase().replace(/-/g, "_")}`;
    subjectIds[code] = id;
    insertOrIgnore(`
      INSERT OR IGNORE INTO subjects
        (id,course_id,code,name,type,weekly_lectures_required,consecutive_slots,requires_room_type,active,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)
    `, [id, courseId, code, name, type, quota, consecutive, roomType, 1, now]);
  }

  for (const [name, type, capacity] of [
    ["Room 101","CLASSROOM",80],["Room 102","CLASSROOM",60],
    ["CS Lab 1","LAB",40],
  ]) {
    insertOrIgnore("INSERT OR IGNORE INTO rooms (id,name,type,capacity,network_profile,active,created_at) VALUES (?,?,?,?,?,?,?)",
      [`room_${name.toLowerCase().replace(/\s+/g, "_")}`, name, type, capacity, null, 1, now]);
  }

  const teacherSpecs = [
    ["Teacher A","teacher-a@school.local","Teacher123!"],
    ["Teacher B","teacher-b@school.local","Teacher123!"],
    ["Teacher C","teacher-c@school.local","Teacher123!"],
    ["Teacher D","teacher-d@school.local","Teacher123!"],
  ];
  for (let index = 0; index < teacherSpecs.length; index += 1) {
    const [name, email, password] = teacherSpecs[index];
    const id = `tch_${randomUUID()}`;
    insertOrIgnore(`
      INSERT OR IGNORE INTO users
        (id,staff_id,email,name,password_hash,role,active,created_at)
      VALUES (?,?,?,?,?,?,1,?)
    `, [id, `T00${index + 1}`, email, name, bcrypt.hashSync(password, 12), "TEACHER", now]);
  }

  const teachers = db.prepare("SELECT id,email FROM users WHERE role='TEACHER' ORDER BY email").all();
  const subjectCodes = Object.keys(subjectIds);
  for (let index = 0; index < subjectCodes.length; index += 1) {
    const code = subjectCodes[index];
    const teacher = teachers[index % teachers.length];
    insertOrIgnore(`
      INSERT OR IGNORE INTO teacher_assignments
        (id,teacher_id,course_id,batch_id,subject_id,active,created_at)
      VALUES (?,?,?,?,?,?,?)
    `, [`tas_${code}`, teacher.id, courseId, batchId, subjectIds[code], 1, now]);
  }

  console.log("V2 seed complete");
  console.log(`Course: ${courseId}, Batch: ${batchId}, Subjects: ${subjects.length}, Teachers: ${teachers.length}`);
} finally {
  db.close();
}
